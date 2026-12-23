#!/usr/bin/env python3
"""
generate-monitor-html.py — 以太网监控仪表板
放置位置: <HTTP_ROOT>/monitor/generate-monitor-html.py
生成文件: <HTTP_ROOT>/monitor/monitor.html

数据来源:
  Switch Status: Ethernet / InfiniBand / NVLink 最新 tar.gz
  Link Monitor:  SPX / InfiniBand / NVLink 近7天 CSV
  Topology:      99-output-p2p/ 中 Ethernet / InfiniBand 最新验证 XLSX
  Diagrams:      99-output-p2p/ 中最新 *-lldpq.dot / *-air.dot（自动生成或更新 HTML）

建议 cron（在 ethernet/monitor/cron.sh 完成后 5 分钟运行）：
  5 * * * * python3 <HTTP_ROOT>/monitor/generate-monitor-html.py \
            >> <HTTP_ROOT>/monitor/generate-monitor.log 2>&1
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import csv
from decimal import Decimal, InvalidOperation
import fcntl
import hashlib
import json
import math
import os
import re
import stat
import sys
import tarfile
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
from typing import Iterable, Mapping, Optional
from urllib.parse import quote
from xml.etree import ElementTree as ET
from zoneinfo import ZoneInfo

_SCRIPT_PATH = Path(__file__).resolve()
TEMPLATES_DIR = _SCRIPT_PATH.parent / "templates"
MONITOR_TOOLS_DIR = _SCRIPT_PATH.parent / "tools"
if str(MONITOR_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(MONITOR_TOOLS_DIR))
from dot_to_html import convert as convert_dot_to_html
try:
    import link_id_ledger as _link_id_ledger
except ImportError:
    _link_id_ledger = None  # type: ignore[assignment]
try:
    from switch_status_xlsx import (
        DEFAULT_XLSX_HEADERS, _is_psu_only_health_reason, _resolve_nvl_ha_text,
        build_switch_xlsx_bytes, build_switch_xlsx_filename, format_switch_xlsx_row, is_sn2201_m_model,
    )
except ImportError:
    DEFAULT_XLSX_HEADERS = ("Category", "Hostname", "SN", "Model", "SW Version", "BIOS Version", "SSD Version", "ASIC Version", "ASIC Temp", "PSU Temp", "PSU", "FAN", "CPU Use", "Disk Use", "Mem Use", "NTP Sync", "Interfaces", "BGP", "HA", "Health", "Uptime", "Collection")
    def build_switch_xlsx_filename(scope: str, gen_time_slug: str) -> str:
        s = scope if scope in {"prod", "air", "all"} else "all"
        return f"switch-status-{s}-{re.sub(r'[^0-9-]', '', str(gen_time_slug or '')).strip('-') or '00000000-0000'}.xlsx"
    def format_switch_xlsx_row(sw: dict, *, category_label: str, family: str, plans=None, planned_ports_fn=None) -> list[str]:
        return [category_label, str(sw.get("hostname") or "-"), str(sw.get("serial") or "-"), *(["-"] * 19)]
    is_sn2201_m_model = lambda sw: "SN2201_M" in (str(sw.get("model") or sw.get("system_type") or "") if isinstance(sw, Mapping) else str(sw or "")).strip().upper()
    _is_psu_only_health_reason = lambda sw: False
    _resolve_nvl_ha_text = lambda sw: "-"
    build_switch_xlsx_bytes = None  # type: ignore[assignment]

# ``generate-monitor-html.py`` may be invoked from the repository root, the
# monitor directory, or a collector directory.  Resolve the repository root
# dynamically so shared runtime inventory helpers remain importable in any cwd.
HTTP_ROOT = Path(__file__).resolve().parents[1]
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))
TOOLS_ROOT = HTTP_ROOT / "tools"
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))
try:
    import bringup_state as _bringup_state_mod
except ImportError:
    _bringup_state_mod = None  # type: ignore[assignment]
try:
    import cli_args as _cli_args_mod
except ImportError:
    _cli_args_mod = None  # type: ignore[assignment]
from project_contract import (
    DEFAULT_BER_THRESHOLD,
    MIN_CONTINUOUS_INTERVAL_MINUTES,
    MAX_CONTINUOUS_INTERVAL_MINUTES,
    MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES,
    MAX_CONTINUOUS_BACKUP_INTERVAL_MINUTES,
    normalize_ber_threshold,
    release_inventory_for_csv,
    recheck_release_inventory,
    topology_qualified_runtime_air_device,
)
from ztp.tools.dynamic_air_inventory import dynamic_air_devices
from device_identity import (
    AmbiguousNameError,
    normalize_mac,
    read_device_aliases,
    resolve_with_aliases,
    same_device,
    short_key,
    short_name,
)
from ztp.tools.config_sync_authority import monitor_observation_allows_completion
from tools.log_rotation import rotate as rotate_log_file

try:
    from ztp.tools.p2p_standardize import natural_location_sort_key
except ImportError:
    _FALLBACK_SU_POD_RE = re.compile(r"^(su|pod)[\s_-]*([0-9]+)$", re.IGNORECASE)

    def natural_location_sort_key(
        location: str, *, is_air: bool = False,
    ) -> tuple[int, int, int, str]:
        air_rank = 0 if is_air else 1
        cleaned = str(location or "").strip()
        match = _FALLBACK_SU_POD_RE.fullmatch(cleaned)
        if match:
            prefix = match.group(1).upper()
            num = int(match.group(2))
            if prefix == "SU":
                return (air_rank, 0, num, f"su{num}")
            return (air_rank, 1, num, f"pod{num}")
        if not cleaned or cleaned.casefold() == "core":
            return (air_rank, 2, 0, "core")
        return (air_rank, 3, 0, cleaned.casefold())

# ── 路径配置 ──────────────────────────────────────────────────────────────────
BASE_DIR     = Path(os.path.dirname(os.path.abspath(__file__)))
GLOBAL_FILE  = BASE_DIR / "01-global.yaml"
ETH_MON_DIR  = BASE_DIR / "ethernet"
IB_MON_DIR   = BASE_DIR / "infiniband"
NV_MON_DIR   = BASE_DIR / "nvlink"
ETH_INFO_DIR = ETH_MON_DIR / "eth-info"
ETH_STATUS_DIR = ETH_MON_DIR / "eth-status"
SPX_LINK_DIR = ETH_MON_DIR / "spx-link"
IB_INFO_DIR  = IB_MON_DIR  / "ib-info"
IB_STATUS_DIR = IB_MON_DIR / "ib-status"
IBL_LINK_DIR = IB_MON_DIR  / "ib-link"
UFM_INFO_DIR = IB_MON_DIR  / "ufm-info"
UFM_STATUS_DIR = IB_MON_DIR / "ufm-status"
NV_INFO_DIR  = NV_MON_DIR  / "nvsw-info"
NV_STATUS_DIR = NV_MON_DIR / "nvsw-status"
NVL_LINK_DIR = NV_MON_DIR  / "nvsw-link"
_DEFAULT_STATUS_DIRS = {
    "eth": ETH_STATUS_DIR,
    "ib": IB_STATUS_DIR,
    "ufm": UFM_STATUS_DIR,
    "nvl": NV_STATUS_DIR,
}
OUTPUT       = BASE_DIR / "monitor.html"
LOG_FILE     = BASE_DIR / "generate-monitor.log"
GENERATION_LOCK = BASE_DIR / ".generate-monitor-html.lock"
DEVICES_CSV  = BASE_DIR / "02-devices_config.csv"
P2P_OUTPUT_DIR = BASE_DIR / "99-output-p2p"
ZTP_STATUS_DIR = BASE_DIR / "ztp-status"
ZTP_WATCH_STATE_NAME = ".ztp-monitor-watch-state.json"
ZTP_WATCH_STATE_KEYS = {
    "schema_version", "project", "scope", "pid", "state",
    "consecutive_failures", "last_success_at", "last_failure_at",
    "next_retry_at", "category", "message",
}
ZTP_WATCH_STATE_MAX_BYTES = 16 * 1024
ACTIVE_AIR_JSON = BASE_DIR.parent / "ztp/config/isc-dhcp-server/p2p-air.json"
P2P_INPUT_LINK = (
    BASE_DIR.parent / "ztp/config/cumulus/template/P2P/p2p.xlsx"
)
ETH_LOG      = DEVICES_CSV
# R-016 §10.2 (decision E, owner 2026-11-04): the IB/UFM inventory is the project's ib.csv, through the
# collectors' alias (by default a link to 02-devices_config.csv, so unsplit projects read the same rows).
IB_LOG       = BASE_DIR.parent / "infiniband/monitor/ib.csv"
NV_LOG       = DEVICES_CSV

def load_display_timezone(path: Optional[Path] = None):
    """Read the active project's display timezone with a safe local fallback."""
    path = path or GLOBAL_FILE
    timezone_name = os.environ.get("MONITOR_TIMEZONE", "").strip()
    if not timezone_name and path.is_file():
        try:
            import yaml

            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            system = data.get("common", {}).get("switch", {}).get("system", {})
            timezone_name = str(
                system.get("date-time", {}).get("timezone", "")
                or data.get("common", {}).get("mgmt", {}).get("timezone", "")
            ).strip()
        except (OSError, UnicodeError, AttributeError, TypeError, ValueError):
            timezone_name = ""
        except ImportError:
            # Monitor should still start on a reduced Python installation.  A
            # project global file normally contains a single timezone field.
            try:
                match = re.search(
                    r"(?m)^\s*timezone\s*:\s*['\"]?([^\s#'\"]+)",
                    path.read_text(encoding="utf-8"),
                )
                timezone_name = match.group(1) if match else ""
            except (OSError, UnicodeError):
                timezone_name = ""
    try:
        return ZoneInfo(timezone_name or "Asia/Shanghai")
    except (ValueError, KeyError):
        print(
            f"[WARN] Invalid monitor timezone {timezone_name!r}; "
            "falling back to Asia/Shanghai",
            file=sys.stderr,
        )
        return ZoneInfo("Asia/Shanghai")


# 交换机采集脚本及归档文件名使用 UTC；页面统一显示为项目所在时区。
SOURCE_TZ    = timezone.utc
DISPLAY_TZ   = load_display_timezone()
ENVIRONMENT_SCOPE = "all"


def selected_environments(scope: str) -> tuple[str, ...]:
    if scope == "air":
        return ("air",)
    if scope == "prod":
        return ("production",)
    return ("air", "production")


def selected_ztp_environments(scope: str) -> tuple[str, ...]:
    """Include unclassified runtime observations only on the combined page."""
    if scope == "all":
        return ("air", "production", "unknown")
    return selected_environments(scope)


ZTP_SORT_STATUS_RANK = {
    "failed": 0,
    "warning": 1,
    "running": 2,
    "pending": 3,
    "unknown": 4,
    "skipped": 5,
    "not_applicable": 6,
    "success": 7,
}

LINK_NUMERIC_HEADERS = frozenset({
    "Effective-BER", "Effective-Error", "Carrier-Transitions", "ECN-Marked",
    "PFC-Receive", "PFC-Send", "Carrier-Down-Count", "QP1-Drops-Receive",
    "QP1-Drops-Transmit", "RX-Physical-Errors", "TX-Physical-Errors",
    "Link-Downed", "QP1-Drops", "Transceiver Temp",
})


def natural_text_key(value: object) -> list[tuple[int, object]]:
    """Return a case-insensitive natural key without conflating decimals."""
    return [
        (0, int(part)) if part.isdigit() else (1, part.casefold())
        for part in re.split(r"(\d+)", str(value))
    ]


def ipv4_sort_number(value: object) -> Optional[int]:
    """Return the unsigned IPv4 integer used by the browser sort protocol."""
    parts = str(value).strip().split(".")
    if len(parts) != 4 or any(not re.fullmatch(r"\d+", part) for part in parts):
        return None
    octets = [int(part) for part in parts]
    if any(octet < 0 or octet > 255 for octet in octets):
        return None
    result = 0
    for octet in octets:
        result = result * 256 + octet
    return result


def _sort_attributes(kind: str, value: object, *, missing: bool = False) -> str:
    return (
        f'data-sort-kind="{escape(kind, quote=True)}" '
        f'data-sort-value="{escape(str(value), quote=True)}" '
        f'data-sort-missing="{str(bool(missing)).lower()}"'
    )


def _status_sort_attributes(status: object) -> str:
    safe = str(status) if str(status) in ZTP_SORT_STATUS_RANK else "unknown"
    return (
        f'{_sort_attributes("status", ZTP_SORT_STATUS_RANK[safe])} '
        f'data-sort-status="{safe}"'
    )


def link_sort_kind(header: str) -> str:
    return "number" if header in LINK_NUMERIC_HEADERS else "text"


def _link_sort_attributes(header: str, raw_value: object) -> str:
    value = str(raw_value).strip()
    kind = link_sort_kind(header)
    missing = value == ""
    if kind == "number" and not missing:
        try:
            missing = not Decimal(value).is_finite()
        except InvalidOperation:
            missing = True
    return _sort_attributes(kind, value if not missing else "", missing=missing)

# ── SPX 链路配置（以太网 SPX 交换机）──────────────────────────────────────────
SPX_DIFF_HOURS   = [1, 4, 12, 24, 48, 72, 168]
SPX_KEY_COLS     = 2
SPX_MAX_SNAPS    = 240
SPX_WATCH_FIELDS = ["Effective-Error", "Carrier-Transitions", "ECN-Marked", "PFC-Receive", "PFC-Send"]

# ── IB 链路配置（InfiniBand 交换机）──────────────────────────────────────────
IBL_DIFF_HOURS   = [1, 4, 12, 24, 48, 72, 168]
IBL_KEY_COLS     = 2
IBL_MAX_SNAPS    = 240
IBL_WATCH_FIELDS = ["Effective-Error", "Carrier-Down-Count", "QP1-Drops-Receive", "QP1-Drops-Transmit"]

# ── NVLink 链路配置（NVSwitch）────────────────────────────────────────────────
NVL_DIFF_HOURS   = [1, 4, 12, 24, 48, 72, 168]
NVL_KEY_COLS     = 2
NVL_MAX_SNAPS    = 240
NVL_WATCH_FIELDS = ["Effective-Error", "Link-Downed", "QP1-Drops"]

# ── 日志 ──────────────────────────────────────────────────────────────────────
def log(msg: str) -> None:
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}"
    print(line, flush=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


def rotate_own_log() -> None:
    """Owner 2026-10-22: whoever writes a log rotates it (tools/log_rotation.py: 10 MB, 7 copies)."""
    try:
        message = rotate_log_file(LOG_FILE)
    except OSError as exc:
        message = f"{LOG_FILE.name} 压缩失败，原文件保留: {exc}"
    if message:
        log(f"[LOG] {message}")


@contextmanager
def generation_lock(path: Optional[Path] = None):
    """Serialize all readers/builders that publish the shared monitor page."""
    path = path or GENERATION_LOCK
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = (
        os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = os.open(path, flags, 0o600)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError(f"invalid monitor generation lock: {path}")
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def atomic_write_text(path: Path, content: str) -> None:
    """Publish HTML atomically so Apache never serves a partially written page."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        try:
            existing = path.stat()
        except OSError:
            existing = None
        if existing is not None:
            os.chown(temporary, existing.st_uid, existing.st_gid)
        os.replace(temporary, path)
        directory_fd = os.open(
            path.parent, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def _diff_label(h: int) -> str:
    """将小时数转为显示标签：整天数用 Xd，否则用 Xh。"""
    return f"{h // 24}d" if h % 24 == 0 else f"{h}h"


def committed_mini_inventory(csv_path: Path):
    """Committed mini selection for this CSV, else None (ordinary projects keep the DEV readers).

    Only a parent that declares a derived CSV (generated_inputs) is a mini selection (v3.1.8 guide :199;
    plan principle 8 keeps every ordinary committed project, including a CSV edited after load, as before).
    A mini authority that is missing, damaged or changed raises instead of falling back to the full CSV.
    """
    try:
        selected = release_inventory_for_csv(csv_path)
    except ValueError:
        if _declares_mini_inventory(csv_path):
            raise
        return None
    if selected is None or selected.effective_path == selected.source_path:
        return None
    return selected


def _declares_mini_inventory(csv_path: Path) -> bool:
    """Whether the logical or resolved project is a mini project whose authority failed.

    Mini: the committed parent declares generated_inputs, or no usable parent can be read while the
    project still holds a derived .load-inventory-* directory (the authority is missing or damaged).
    """
    logical = Path(os.path.abspath(os.fspath(csv_path)))
    for path in (logical, logical.resolve(strict=False)):
        project = path.parent.parent if path.parent.name.startswith(".load-inventory-") else path.parent
        try:
            parent = json.loads((project / "99-output-ztp/current-release.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            parent = None
        if isinstance(parent, dict) and "generated_inputs" in parent:
            return True
        if (not (isinstance(parent, dict) and isinstance(parent.get("inputs"), dict))
                and any(project.glob(".load-inventory-*"))):
            return True
    return False


def _in_selected_air_targets(hostname: str, selected_inventory) -> bool:
    if selected_inventory is None:
        return True
    folded = str(hostname or "").strip().casefold()
    if folded in selected_inventory.air_targets:
        return True
    skey = short_key(hostname)
    if not skey:
        return False
    return any(short_key(item) == skey for item in selected_inventory.air_targets)


def load_ztp_inventory(path: Optional[Path] = None) -> dict[str, dict[str, str]]:
    """Return current type/template metadata used to enrich older ZTP reports."""
    path = path or DEVICES_CSV
    selected_inventory = committed_mini_inventory(path)
    paths = [selected_inventory.effective_path if selected_inventory is not None else path]
    try:
        result = {}
        for inventory_path in paths:
            if not inventory_path.is_file():
                continue
            with inventory_path.open(
                newline="", encoding="utf-8-sig", errors="replace"
            ) as stream:
                result.update({
                    str(row.get("hostname") or "").strip().casefold(): {
                        "hostname": str(row.get("hostname") or "").strip(),
                        "type": str(row.get("type") or "").strip(),
                        "template": str(row.get("template") or "").strip(),
                        "eth0_ip": str(row.get("eth0_ip") or "").strip(),
                        "eth0_mac": str(row.get("eth0_mac") or "").strip(),
                        "eth1_ip": str(row.get("eth1_ip") or "").strip(),
                        "eth1_mac": str(row.get("eth1_mac") or "").strip(),
                    }
                    for row in csv.DictReader(stream)
                    if str(row.get("hostname") or "").strip()
                })
        production = [
            (hostname, value) for hostname, value in result.items()
            if value.get("type") in {"eth", "eth_spx", "spx"}
        ]
        for hostname, value in result.items():
            if value.get("type") != "air" or value.get("template"):
                # AIR 清单经常使用通用 oob-leaf 模板；若对应 Production
                # 设备明确属于 OOBofOOB，分类仍应跟随真实设备角色。
                if value.get("type") != "air":
                    continue
            # 与 setup 的 _is_matching_production_air_pair 同一规则（I-007，v3.1.7 H10a-O5 (a)）：
            # 只配 air- 开头的行；去掉前缀后按短名与生产名相等优先，否则取以 -<生产短名> 结尾的最长者。
            air_short = short_key(hostname)
            if not air_short.startswith("air-") or air_short == "air-host":
                continue
            air_base = air_short[4:]
            matches = [
                (short_key(name), candidate) for name, candidate in production
                if short_key(name) and short_key(name) == air_base
            ] or [
                (short_key(name), candidate) for name, candidate in production
                if short_key(name) and air_base.endswith("-" + short_key(name))
            ]
            if matches:
                _name, source = max(matches, key=lambda item: len(item[0]))
                source_template = source.get("template", "")
                if not value.get("template") or "oobofoob" in source_template.casefold():
                    value["template"] = source_template
        if selected_inventory is not None:
            result = {
                key: value for key, value in result.items()
                if value.get("type") != "air"
                or _in_selected_air_targets(value.get("hostname") or key, selected_inventory)
            }
            recheck_release_inventory(selected_inventory.source_path.parent, selected_inventory.binding)
        return result
    except (OSError, UnicodeError, csv.Error) as exc:
        if selected_inventory is not None:
            raise ValueError(f"committed inventory read failed: {exc}") from exc
        return {}


def load_dynamic_air_inventory(path: Optional[Path] = None) -> list[dict[str, str]]:
    """Return AIR-only topology devices, including unresolved DHCP clients."""
    path = path or DEVICES_CSV
    selected_inventory = committed_mini_inventory(path)
    try:
        active_source = None
        try:
            if path.resolve() == DEVICES_CSV.resolve() and ACTIVE_AIR_JSON.is_file():
                active_source = ACTIVE_AIR_JSON
        except OSError:
            pass
        devices = dynamic_air_devices(
            selected_inventory.effective_path if selected_inventory is not None else path.resolve(),
            air_json=active_source,
        )
        if selected_inventory is not None:
            devices = [
                device for device in devices
                if _in_selected_air_targets(device["hostname"], selected_inventory)
            ]
            recheck_release_inventory(selected_inventory.source_path.parent, selected_inventory.binding)
        return devices
    except (OSError, UnicodeError, csv.Error, ValueError) as exc:
        if selected_inventory is not None:
            raise ValueError(f"committed inventory topology read failed: {exc}") from exc
        return []


def _load_ztp_watch_state(directory: Path, *, projects: list[str], scope: str) -> Optional[dict]:
    path = directory / ZTP_WATCH_STATE_NAME
    descriptor = -1
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size <= 0 or before.st_size > ZTP_WATCH_STATE_MAX_BYTES:
            return None
        remaining, chunks = before.st_size, []
        while remaining:
            chunk = os.read(descriptor, min(4096, remaining))
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size) != (after.st_dev, after.st_ino, after.st_size):
            return None
        payload = json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if (
        not isinstance(payload, dict) or set(payload) != ZTP_WATCH_STATE_KEYS
        or payload.get("schema_version") != 1 or payload.get("state") not in {"healthy", "unhealthy"}
        or payload.get("project") not in projects or (scope != "all" and payload.get("scope") != scope)
        or not isinstance(payload.get("pid"), int) or not isinstance(payload.get("consecutive_failures"), int)
        or any(not isinstance(payload.get(k), str) for k in ("project", "scope", "state", "last_success_at", "last_failure_at", "next_retry_at", "category", "message"))
    ):
        return None
    return payload


def load_ztp_status(directory: Optional[Path] = None, inventory: Optional[Path] = None, scope: str = "all") -> dict:
    """Read and merge the latest AIR and Production ZTP structured reports."""
    directory, inventory = directory or ZTP_STATUS_DIR, inventory or DEVICES_CSV
    selected_inventory = committed_mini_inventory(inventory)
    if not directory.is_dir():
        return {"available": False, "source": "(No Data)", "generated_at": "-",
                "project": "-", "devices": [], "counts": {}}

    metadata = load_ztp_inventory(inventory)
    dynamic_metadata = {
        str(item.get("hostname") or "").casefold(): item
        for item in load_dynamic_air_inventory(inventory)
        if str(item.get("hostname") or "").strip()
    }
    expected_metadata = dict(metadata)
    for hostname, item in dynamic_metadata.items():
        expected_metadata[hostname] = {
            "hostname": str(item.get("hostname") or ""),
            "type": "air", "template": str(item.get("template") or ""),
            "eth0_ip": str(item.get("ip") or ""),
            "eth0_mac": str(item.get("mac") or ""),
            "dynamic_dhcp": True,
            "address_source": str(item.get("address_source") or "unresolved"),
            "runtime_issue": str(item.get("issue") or ""),
        }
    current_by_mac = {}
    for item in metadata.values():
        for field in ("eth0_mac", "eth1_mac"):
            # Inventory side by the M4 rule (I-018); the report side below keeps its own reading,
            # so the key stays the 12 plain digits.  Unreadable values are skipped as before.
            try:
                mac = normalize_mac(str(item.get(field) or ""))
            except ValueError:
                continue
            if mac:
                current_by_mac[mac.replace(":", "")] = item
    reports = []
    runtime_diagnostics = []
    seen: set[Path] = set()
    errors = []
    for report_path in directory.glob("*/report.json"):
        try:
            resolved = report_path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            devices = report.get("devices", [])
            if not isinstance(devices, list):
                raise ValueError("devices 必须是列表")
            if selected_inventory is not None:
                if (report.get("scope") in {"air", "all"}
                        and report.get("release_id") != selected_inventory.release_id):
                    raise ValueError("AIR report release differs from committed inventory")
                if report.get("scope") in {"air", "all"}:
                    if report.get("publication_state") != "published":
                        raise ValueError("AIR report inventory authority is not published")
                    recheck_release_inventory(selected_inventory.source_path.parent,
                                              report.get("inventory_authority"))
                diagnostics = report.get("runtime_diagnostics", [])
                if not isinstance(diagnostics, list):
                    raise ValueError("runtime_diagnostics 必须是列表")
                runtime_diagnostics.extend(item for item in diagnostics if isinstance(item, dict))
            enriched = []
            for original in devices:
                if not isinstance(original, dict):
                    continue
                device = dict(original)
                hostname_key = str(device.get("hostname") or "").casefold()
                current = expected_metadata.get(hostname_key)
                promoted_from_unbound = False
                if current is None and device.get("unbound_identity"):
                    report_mac = re.sub(
                        r"[^0-9a-f]", "", str(device.get("mac") or "").casefold()
                    )
                    current = current_by_mac.get(report_mac)
                    promoted_from_unbound = current is not None
                # Historical/imported reports may contain topology placeholders
                # or a pre-promotion alias no longer present in the current
                # inventory.  Current inventory/MAC resolution defines the
                # dashboard population; stale report members are ignored.
                if current is None and not device.get("unbound_identity"):
                    continue
                if current is None:
                    if (selected_inventory is not None
                            and selected_inventory.effective_path != selected_inventory.source_path
                            and not topology_qualified_runtime_air_device(device, ACTIVE_AIR_JSON)):
                        runtime_diagnostics.append(device)
                        continue
                    enriched.append(device)
                    continue
                if promoted_from_unbound:
                    dynamic_ip = str(device.get("ip") or "")
                    device["hostname"] = str(current.get("hostname") or device.get("hostname") or "")
                    device["type"] = str(current.get("type") or device.get("type") or "")
                    device["template"] = str(current.get("template") or "")
                    if current.get("eth0_ip"):
                        device["ip"] = current["eth0_ip"]
                    if current.get("eth0_mac"):
                        device["mac"] = current["eth0_mac"]
                    if dynamic_ip and dynamic_ip != str(device.get("ip") or ""):
                        device["dynamic_lease_ips"] = [dynamic_ip]
                    device["promotion_pending"] = True
                    device["unbound_identity"] = False
                    device["identity_pending"] = False
                    device["address_source"] = "dhcp-lease-transition"
                    device["trigger_source"] = "inventory_promotion"
                    for item in (device.get("stages") or {}).values():
                        if isinstance(item, dict):
                            item["success_index"] = 0
                    device["overall"] = "warning"
                    issues = device.setdefault("issues", [])
                    issues.append({
                        "code": "STATIC_PROMOTION_PENDING",
                        "severity": "warning",
                        "message": (
                            "Previously unbound DHCP MAC now matches a project device; awaiting ZTP "
                            "re-run via the current release DHCP/YAML/MAC binding."
                        ),
                    })
                if current.get("type"):
                    device["type"] = current["type"]
                if current.get("template"):
                    device["template"] = current["template"]
                if current.get("dynamic_dhcp"):
                    device["dynamic_dhcp"] = True
                    device["address_source"] = current.get("address_source", "unresolved")
                    if current.get("eth0_ip"):
                        device["ip"] = current["eth0_ip"]
                    if current.get("eth0_mac"):
                        device["mac"] = current["eth0_mac"]
                # A current static AIR row supersedes a historical AIR-only
                # dynamic report.  Do not keep painting the old lease yellow
                # or classifying the canonical device as a default-config
                # client while waiting for the next monitor snapshot.
                if (
                    current.get("type") == "air"
                    and device.get("dynamic_dhcp")
                    and not current.get("dynamic_dhcp")
                ):
                    if current.get("eth0_ip"):
                        device["ip"] = current["eth0_ip"]
                    if current.get("eth0_mac"):
                        device["mac"] = current["eth0_mac"]
                    device.pop("dynamic_dhcp", None)
                    device.pop("address_source", None)
                    device.pop("runtime_issue", None)
                    device.pop("ip_probe", None)
                    device["promotion_pending"] = True
                    device["trigger_source"] = "inventory_promotion"
                    for item in (device.get("stages") or {}).values():
                        if isinstance(item, dict):
                            item["success_index"] = 0
                    device["overall"] = "warning"
                    issues = device.setdefault("issues", [])
                    if not any(
                        isinstance(issue, dict)
                        and issue.get("code") == "STATIC_PROMOTION_PENDING"
                        for issue in issues
                    ):
                        issues.append({
                            "code": "STATIC_PROMOTION_PENDING",
                            "severity": "warning",
                            "message": (
                                "Device promoted to static inventory; awaiting manual ZTP/reset to apply dedicated YAML."
                            ),
                        })
                enriched.append(device)
            # A historical report can contain both a planned canonical
            # placeholder and its DHCP-discovered alias.  Promotion maps both
            # to the same hostname; retain exactly one row, preferring the
            # promotion row because it carries the old default-ZTP evidence
            # and the required dedicated-config warning.
            deduplicated = {}
            for device in enriched:
                key = (
                    ztp_environment(device),
                    str(device.get("hostname") or "").casefold(),
                )
                existing = deduplicated.get(key)
                score = (
                    1 if device.get("promotion_pending") else 0,
                    int((device.get("progress") or {}).get("done") or 0),
                    len(device.get("events") or []),
                )
                existing_score = (
                    1 if existing and existing.get("promotion_pending") else 0,
                    int(((existing or {}).get("progress") or {}).get("done") or 0),
                    len((existing or {}).get("events") or []),
                )
                if existing is None or score > existing_score:
                    deduplicated[key] = device
            enriched = list(deduplicated.values())
            generated_at = str(report.get("generated_at") or "")
            try:
                sort_time = datetime.fromisoformat(
                    generated_at.replace("Z", "+00:00")
                ).timestamp()
            except ValueError:
                sort_time = report_path.stat().st_mtime
            reports.append((sort_time, report_path, report, enriched))
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
            errors.append(f"{report_path}: {exc}")

    environments = selected_ztp_environments(scope)
    try:
        include_current_placeholders = inventory.resolve() == DEVICES_CSV.resolve()
    except OSError:
        include_current_placeholders = False
    selected = {}
    for environment in environments:
        candidates = [
            item for item in reports
            if any(ztp_environment(device) == environment for device in item[3])
        ]
        if candidates:
            selected[environment] = max(
                candidates, key=lambda item: (item[0], item[1].parent.name)
            )
    if not selected:
        detail = errors[-1] if errors else "No valid ZTP monitor report under ztp/status."
        return {"available": False, "source": "(No Data)", "generated_at": "-",
                "project": "-", "devices": [], "counts": {}, "error": detail}

    devices = []
    sources = {}
    environment_updates = {}
    environment_releases = {}
    projects = []
    for environment in environments:
        if environment not in selected:
            continue
        _sort_time, report_path, report, report_devices = selected[environment]
        generated_at = str(report.get("generated_at") or "-")
        sources[environment] = str(report_path)
        environment_updates[environment] = generated_at
        environment_releases[environment] = {
            "release_id": str(report.get("release_id") or "-"),
            "generated_at": str(report.get("release_generated_at") or "-"),
        }
        project = str(report.get("project") or "")
        if project and project not in projects:
            projects.append(project)
        for original in report_devices:
            if ztp_environment(original) != environment:
                continue
            device = dict(original)
            device["_report_generated_at"] = generated_at
            device["_report_source"] = str(report_path)
            devices.append(device)

    # Keep the page aligned with the current project even when the newest
    # imported report predates a newly discovered or newly planned device.
    # It starts as pending until 12-ztp-monitor writes real evidence.
    seen_devices = {
        str(device.get("hostname") or "").casefold() for device in devices
    }
    stage_names = (
        "dhcp", "bootstrap", "config_http", "ssh", "network", "version",
        "config_apply", "ssh_keys", "complete",
    )
    for hostname_key, current in expected_metadata.items():
        if not include_current_placeholders:
            break
        device_type = str(current.get("type") or "").casefold()
        if device_type not in {"air", "eth", "eth_spx", "spx", "ib", "nvl"}:
            continue
        environment = "air" if device_type == "air" else "production"
        if environment not in environments or hostname_key in seen_devices:
            continue
        original_hostname = str(current.get("hostname") or hostname_key)
        pending = {
            "hostname": original_hostname, "type": device_type,
            "template": str(current.get("template") or ""),
            "ip": str(current.get("eth0_ip") or ""),
            "mac": str(current.get("eth0_mac") or ""),
            "dynamic_dhcp": bool(current.get("dynamic_dhcp")),
            "address_source": str(current.get("address_source") or ""),
            "ztp_round": 1, "overall": "pending", "observed_at": "",
            "stages": {
                name: {"status": "pending", "detail": "", "timestamp": "",
                       "success_index": 0}
                for name in stage_names
            },
            "progress": {"done": 0, "total": len(stage_names), "percent": 0},
            "issues": [], "_report_generated_at": "",
            "_report_source": "current-inventory-placeholder",
        }
        runtime_issue = str(current.get("runtime_issue") or "")
        if runtime_issue:
            pending["issues"].append({
                "code": "DYNAMIC_ADDRESS_CONFLICT", "severity": "warning",
                "message": runtime_issue,
            })
        devices.append(pending)
        seen_devices.add(hostname_key)

    counts: dict[str, int] = {}
    for device in devices:
        overall = str(device.get("overall", "unknown"))
        counts[overall] = counts.get(overall, 0) + 1
    newest_update = max(
        environment_updates.values(),
        key=lambda value: format_ztp_write_time(value),
        default="-",
    )
    release_ids = list(dict.fromkeys(
        value["release_id"] for value in environment_releases.values()
        if value["release_id"] not in {"-", "—"}
    ))
    release_times = list(dict.fromkeys(
        value["generated_at"] for value in environment_releases.values()
        if value["generated_at"] not in {"-", "—"}
    ))
    result = {
        "available": True,
        "source": "; ".join(
            f"{environment.upper()}: {path}"
            for environment, path in sources.items()
        ),
        "sources": sources, "environment_updates": environment_updates,
        "environment_releases": environment_releases,
        "generated_at": newest_update,
        "release_id": " / ".join(release_ids) or "-",
        "release_generated_at": " / ".join(release_times) or "-",
        "project": " / ".join(projects) or "-", "devices": devices,
        "counts": counts,
        "runtime_diagnostics": list({
            str(item.get("mac") or item.get("hostname") or ""): item
            for item in runtime_diagnostics
        }.values()),
    }
    watch_state = _load_ztp_watch_state(
        directory, projects=projects, scope=scope,
    )
    if watch_state is not None:
        result["watch_state"] = watch_state
    if selected_inventory is not None:
        recheck_release_inventory(selected_inventory.source_path.parent, selected_inventory.binding)
    return result


ZTP_DEVICE_GROUPS = (
    ("oobofoob", "OOBofOOB"),
    ("border_oob", "OOB / Border"),
    ("tan", "TAN"),
    ("ib", "IB"),
    ("nvl", "NVL"),
    ("other", "Other"),
)
ZTP_ENVIRONMENTS = (
    ("air", "AIR"),
    ("production", "Production"),
    ("unknown", "Unknown"),
)
ZTP_HEAD_DONE: tuple[str, ...] = ("success", "warning")
ZTP_HEAD_TODO: tuple[str, ...] = ("running", "pending", "failed", "unknown")
ZTP_FILTER_STATUSES: tuple[str, ...] = ("success", "warning", "running", "pending", "failed")
ZTP_HASH_KEYS: tuple[str, ...] = ("st", "q")

_ASCII_TEXT_SUBS: tuple[tuple[str, str], ...] = (
    ("（无数据）", "(No Data)"), ("（读取失败）", "(Read Error)"), ("（当前环境未选择）", "(Not Selected)"),
    ("本批次未返回 UFM 采集文件", "No UFM snapshot returned in current batch"),
    ("本批次未返回采集文件", "No snapshot returned in current batch"),
    ("本轮未返回采集数据", "No snapshot returned in current round"),
    ("本轮未选中采集且记录期内尚无成功采集", "Not selected in current round; no prior successful snapshot"),
    ("本轮未选中采集；保留上次离线记录", "Not selected in current round; keeping last offline state"),
    ("拓扑校验未通过或缺少预期 DOT", "Topology check failed or expected DOT is missing"),
    ("尚未完成 SSH 身份校验", "SSH identity verification pending"),
    ("尚未取得可验证的 SSH 地址", "Verified SSH address unavailable"),
    ("尚未通过 SSH 身份校验，不能信任远端时间", "SSH identity not yet verified; remote clock untrusted"),
    ("SSH 身份已验证，但远端未返回有效时间戳", "SSH identity verified, but remote host returned no valid timestamp"),
    ("eth0(DHCP过渡)", "eth0(DHCP-transit)"), ("(DHCP过渡)", "(DHCP-transit)"), ("DHCP动态", "DHCP-dynamic"),
    ("IP=未分配", "IP=Unassigned"), ("已收到 DHCP 请求，等待地址分配", "DHCP request received; awaiting IP lease"),
    ("动态 DHCP 地址 ", "Dynamic DHCP IP "), ("收到 DHCPNAK", "Received DHCPNAK"),
    ("设备身份校验失败", "Device identity verification failed"),
    ("已由交换机 ZTP 日志确认 bootstrap 执行", "Bootstrap confirmed via switch ZTP log"),
    ("ZTP 网络检查通过", "ZTP network check passed"), ("ZTP 无法访问管理服务器", "ZTP cannot reach management server"),
    ("运行版本匹配", "Running OS version matches target"), ("版本不匹配，已按 no-upgrade 继续", "OS version mismatch; continuing per no-upgrade"),
    ("正在安装目标镜像", "Installing target OS image"), ("交换机已下载专用 YAML", "Dedicated YAML fetched"),
    ("专用 YAML apply/save 成功", "Dedicated YAML applied & saved"),
    ("未安装有效公钥", "No valid SSH public key installed"), ("未知错误", "Unknown error"),
    ("不在集群", "Not in Cluster"), ("未就绪", "Not Ready"), ("离线", "Offline"),
    ("主 · 在线", "Primary | Online"), ("备 · 在线", "Standby | Online"), ("在线", "Online"),
    ("当前方法配置不可晋升", "current method config cannot be promoted"),
    ("自 load 后已变", "changed since load"),
    ("需重新 load", "rerun load"),
    ("重新 load", "rerun load"),
    ("默认链接到它", "linked to it by default"),
    ("复原未完成", "restore incomplete"),
    ("表头自动检测失败", "header auto-detection failed"),
    ("仅兼容旧工作簿时显式使用", "pass explicitly only for legacy workbooks"),
    ("部署锁不存在（本项目尚未 load），本次不生成", "Deployment lock absent (project not yet loaded); skipped generation"),
    ("部署父进程持锁中，本次不生成", "Deployment parent holds lock; skipped generation"),
    ("超时，部分结果", "timed out, partial output"),
    (" · ", " | "), ("·", "|"), ("—", "-"), ("–", "-"), ("↓", " down"), ("↑", " up"),
    ("→", "->"), ("←", "<-"), ("↔", "<->"), ("×", "x"), ("±", "+/-"), ("°C", "C"), ("°", " deg"),
    ("（", " ("), ("）", ")"), ("：", ": "), ("；", "; "), ("，", ", "), ("。", "."), ("、", ", "), ("…", "..."),
)


def _ascii_ui(value: object) -> str:
    txt = str(value or "")
    if txt.isascii():
        return txt
    for src, dst in _ASCII_TEXT_SUBS:
        if src in txt:
            txt = txt.replace(src, dst)
    if txt.isascii():
        return txt
    return "".join(ch if ord(ch) < 128 else f"\\u{ord(ch):04x}" for ch in txt)


def ztp_overall_status(device: dict) -> str:
    """Return the overall used by the ZTP header counts; anything else is unknown."""
    overall = str(device.get("overall", "unknown"))
    return overall if overall in ZTP_FILTER_STATUSES else "unknown"


def format_ztp_write_time(value: object) -> str:
    """Format the report write time in the dashboard display timezone."""
    raw = str(value or "").strip()
    if not raw or raw in {"-", "—"}:
        return "-"
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=SOURCE_TZ)
        displayed = parsed.astimezone(DISPLAY_TZ)
        offset = displayed.strftime("%z")
        formatted_offset = f"{offset[:3]}:{offset[3:]}" if offset else ""
        return f'{displayed.strftime("%Y-%m-%d %H:%M:%S")} UTC{formatted_offset}'
    except ValueError:
        return raw


def ztp_environment(device: dict) -> str:
    """Return the explicit environment without guessing unknown as production."""
    explicit = str(device.get("environment") or "").strip().casefold()
    if explicit == "prod":
        return "production"
    if explicit in {"air", "production", "unknown"}:
        return explicit
    hostname = str(device.get("hostname") or "").casefold()
    device_type = str(device.get("type") or "").casefold()
    return "air" if device_type == "air" or hostname.startswith("air-") else "production"


def ztp_device_group(device: dict) -> str:
    """Classify the ordered ZTP waves using names for Ethernet and type for NVOS."""
    hostname = short_name(str(device.get("hostname") or "")).casefold()   # I-007 rule 8: the short name only
    template = str(device.get("template") or "").casefold()
    device_type = str(device.get("type") or "").casefold()
    if "oobofoob" in hostname or "oobofoob" in template:
        return "oobofoob"
    if "tan" in hostname or "tan" in template:
        return "tan"
    if device_type == "ib":
        return "ib"
    if device_type == "nvl":
        return "nvl"
    if ("oob" in hostname or "border" in hostname
            or "oob" in template or "border" in template):
        return "border_oob"
    return "other"


def ztp_completed(device: dict) -> bool:
    """Show completion only for the current nine-stage machine handoff proof."""
    if not isinstance(device, dict):
        return False
    device_type = str(device.get("type") or "").strip().casefold()
    progress = device.get("progress")
    if (device_type not in {"eth", "eth_spx", "spx", "air", "ib", "nvl"}
            or not monitor_observation_allows_completion(device)
            or not isinstance(progress, dict)
            or progress.get("percent") != 100
            or any(device.get(flag, False) is not False for flag in (
                "unbound_identity", "identity_pending", "promotion_pending",
                "round_authority_invalid",
            ))
            or device.get("overall") not in {"success", "warning"}):
        return False
    current_round = device.get("ztp_round")
    if type(current_round) is not int or current_round < 1:
        return False
    if (device.get("manual_operation") == "reset"
            and device.get("reset_reboot_observed") is not True):
        return False

    def comparable_time(value: object) -> bool:
        text = str(value or "").strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return False
        return parsed.tzinfo is not None and parsed.utcoffset() is not None

    if current_round > 1 and not comparable_time(device.get("cycle_started_at")):
        return False
    boundary = str(device.get("cycle_started_at") or "")
    boundary_time = (
        datetime.fromisoformat(boundary.replace("Z", "+00:00"))
        if current_round > 1 else None
    )
    stages = device.get("stages")
    if not isinstance(stages, dict):
        return False
    manual_current_cycle = (
        str(device.get("trigger_source") or "") in {
            "manual_web", "manual_cli", "manual_reset_web", "manual_reset_cli",
        }
        and str(device.get("manual_cycle_marker") or "") == boundary
    )
    command_digest = str(device.get("manual_command_ztp_log_sha256") or "")
    operation_start = str(device.get("manual_command_started_at") or "")
    operation_finish = str(device.get("manual_command_finished_at") or boundary)

    def in_operation_window(value: object) -> bool:
        if not all(comparable_time(item) for item in (
            value, operation_start, operation_finish,
        )):
            return False
        event_time = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        start_time = datetime.fromisoformat(operation_start.replace("Z", "+00:00"))
        finish_time = datetime.fromisoformat(operation_finish.replace("Z", "+00:00"))
        return (finish_time >= start_time and
                start_time - timedelta(seconds=30) <= event_time <=
                finish_time + timedelta(seconds=30))

    manual_command_log_current = bool(
        manual_current_cycle
        and device.get("manual_operation") != "reset"
        and device.get("manual_command_ztp_complete") is True
        and re.fullmatch(r"[0-9a-f]{64}", command_digest)
        and command_digest == str(device.get("ztp_log_sha256") or "")
        and device.get("ztp_log_current_boot") is True
        and "complete" in (device.get("ztp_log_stage_names") or [])
        and all(
            isinstance(stages.get(name), dict)
            and stages[name].get("status") in {"success", "warning"}
            and in_operation_window(stages[name].get("timestamp"))
            for name in ("bootstrap", "config_http")
        )
    )
    for name in (
        "dhcp", "bootstrap", "config_http", "ssh", "network", "version",
        "config_apply", "ssh_keys", "complete",
    ):
        stage_value = stages.get(name)
        if not isinstance(stage_value, dict):
            return False
        stage_status = str(stage_value.get("status") or "")
        if stage_status not in {"success", "warning", "skipped"}:
            return False
        if name in {"config_apply", "ssh_keys"} and stage_status != "success":
            return False
        stage_round = stage_value.get("success_index")
        if type(stage_round) is not int:
            return False
        if stage_round != current_round:
            return False
        if current_round > 1:
            timestamp = stage_value.get("timestamp")
            if not comparable_time(timestamp):
                return False
            stage_time = datetime.fromisoformat(
                str(timestamp).replace("Z", "+00:00")
            )
            if not (
                stage_time >= boundary_time
                or (manual_current_cycle
                    and stage_time >= boundary_time - timedelta(seconds=30))
                or (manual_command_log_current
                    and name in (device.get("ztp_log_stage_names") or []))
            ):
                return False
    return stages["complete"]["status"] == "success"


def render_runtime_inventory_diagnostics(status: dict) -> str:
    devices = status.get("runtime_diagnostics", [])
    if not devices:
        return ""
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(_ascii_ui(device.get(field) or '-'))}</td>"
                         for field in ("hostname", "mac", "platform_family", "ip")) + "</tr>"
        for device in devices if isinstance(device, dict)
    )
    return ('<details class="ztp-runtime-diagnostics"><summary>Runtime Identity Diagnostics '
            '(Excluded from Main ZTP Progress)</summary><table><thead><tr>'
            '<th>Observed Name</th><th>MAC</th><th>Platform Fingerprint</th><th>Address</th>'
            '</tr></thead><tbody>' + rows + '</tbody></table></details>')


def render_ztp_status_rows(status: dict) -> str:
    if not status.get("available"):
        detail = _ascii_ui(status.get("error", "No ZTP monitor report under ztp/status."))
        return (f'<tr class="ztp-empty"><td colspan="18">'
                f'{escape(str(detail))}</td></tr>')
    labels = {
        "pending": "Pending", "running": "Running", "success": "Success",
        "warning": "Warning", "failed": "Failed", "unknown": "Unknown",
        "not_applicable": "N/A", "skipped": "Skipped",
    }
    def badge(value: str, ztp_round: int = 0, extra_class: str = "") -> str:
        safe = value if value in labels else "unknown"
        suffix = str(ztp_round) if ztp_round > 0 else ""
        classes = f"ztp-state ztp-{safe}"
        if extra_class:
            classes += f" {extra_class}"
        return f'<span class="{classes}">{labels[safe]}{suffix}</span>'
    write_time = format_ztp_write_time(status.get("generated_at"))
    grouped = {
        environment: {name: [] for name, _label in ZTP_DEVICE_GROUPS}
        for environment, _label in ZTP_ENVIRONMENTS
    }
    for device in status.get("devices", []):
        grouped[ztp_environment(device)][ztp_device_group(device)].append(device)

    def status_head(name: str, scope: str, scope_label: str, devices: list) -> str:
        """Three header lines (R-045 contract 1); the counts are this scope's rows."""
        counts = dict.fromkeys(ZTP_HEAD_DONE + ZTP_HEAD_TODO, 0)
        for device in devices:
            counts[ztp_overall_status(device)] += 1
        done = sum(counts[value] for value in ZTP_HEAD_DONE)
        todo = sum(counts[value] for value in ZTP_HEAD_TODO)

        def count(value: str) -> str:
            data = (f'data-scope="{scope}" data-status="{value}" '
                    f'data-count="{counts[value]}"')
            text = f"{labels[value]} {counts[value]}"
            if value not in ZTP_FILTER_STATUSES:
                return f'<span class="ztp-chip ztp-{value}" {data}>{text}</span>'
            return (
                f'<button type="button" class="ztp-chip ztp-{value}" {data} '
                f'data-scope-label="{escape(scope_label, quote=True)}" aria-pressed="false" '
                f'onclick="toggleZtpStatusTag(event,this)" '
                f'onkeydown="event.stopPropagation()"'
                f'{" disabled" if counts[value] == 0 else ""}>{text}</button>'
            )

        return (
            f'<div class="ztp-head">'
            f'<div class="ztp-head-line"><strong>{escape(name)}</strong> '
            f'Total: {len(devices)} - Completed {done} | Incomplete {todo}</div>'
            f'<div class="ztp-head-line">Completed: {done} - '
            f'{" ".join(count(value) for value in ZTP_HEAD_DONE)}</div>'
            f'<div class="ztp-head-line">Incomplete: {todo} - '
            f'{" ".join(count(value) for value in ZTP_HEAD_TODO)}</div></div>'
        )

    rows = []
    for environment, environment_label in ZTP_ENVIRONMENTS:
        environment_devices = [
            device for devices in grouped[environment].values() for device in devices
        ]
        rows.append(
            f'<tr class="ztp-environment" data-environment="{environment}" '
            f'role="button" tabindex="0" aria-expanded="true" '
            f'onclick="toggleZtpEnvironment(this)" '
            f'onkeydown="handleZtpToggleKey(event,this,\'environment\')">'
            f'<td colspan="18">'
            f'{status_head(environment_label, environment, environment_label, environment_devices)}'
            f'</td></tr>'
        )
        for group_name, group_label in ZTP_DEVICE_GROUPS:
            group_id = f"{environment}__{group_name}"
            devices = sorted(
                grouped[environment][group_name],
                key=lambda device: natural_text_key(device.get("hostname", "")),
            )
            rows.append(
                f'<tr class="ztp-group" data-environment="{environment}" '
                f'data-group="{group_id}" role="button" tabindex="0" '
                f'aria-expanded="true" onclick="toggleZtpGroup(this)" '
                f'onkeydown="handleZtpToggleKey(event,this,\'group\')">'
                f'<td colspan="18">'
                f'{status_head(group_label, group_id, f"{environment_label} | {group_label}", devices)}'
                f'</td></tr>'
            )
            for device in devices:
                rows.append(_render_ztp_device_row(
                    device, group_id, labels, badge, environment, write_time,
                ))
    rows.append('<tr id="ztp-no-match" class="ztp-empty hidden"><td colspan="18">No devices match the current filters.</td></tr>')
    return "".join(rows)


def _render_ztp_device_row(device: dict, group_name: str, labels: dict, badge, environment: str, write_time: str) -> str:
        stages = device.get("stages", {})
        try:
            ztp_round = max(1, int(device.get("ztp_round", 1)))
        except (TypeError, ValueError):
            ztp_round = 1
        reset_cycle = str(device.get("manual_operation") or "") == "reset"
        is_dynamic_dhcp = str(device.get("dynamic_dhcp") or "").strip().casefold() in {"1", "true", "yes"}
        is_unbound_identity = bool(device.get("unbound_identity"))
        is_managed_discovery = bool(device.get("managed_ztp"))
        promotion_pending = bool(device.get("promotion_pending"))
        dynamic_lease_ips = {str(v).strip() for v in device.get("dynamic_lease_ips", []) if str(v).strip()}
        ztp_transport_ips = {str(v).strip() for v in device.get("ztp_transport_ips", []) if str(v).strip()}

        def state(name: str) -> tuple[str, str]:
            item = stages.get(name, {})
            has_success_index = "success_index" in item
            try:
                success_index = max(0, int(item.get("success_index", 0)))
            except (TypeError, ValueError):
                success_index = 0
            raw_status = str(item.get("status", "unknown"))
            index_is_current = success_index == ztp_round if has_success_index else True
            stale_success = raw_status in {"success", "warning", "skipped"} and not index_is_current
            badge_index = ztp_round if stale_success and reset_cycle else (0 if stale_success else success_index)
            if reset_cycle and not success_index and raw_status in {"pending", "running", "unknown"}:
                badge_index = ztp_round
            detail = _ascii_ui(item.get("detail") or "")
            dynamic_success = name == "dhcp" and (is_dynamic_dhcp or any(addr in detail for addr in dynamic_lease_ips)) and raw_status == "success" and not stale_success
            display_status = "pending" if stale_success else raw_status
            if display_status not in ZTP_SORT_STATUS_RANK:
                display_status = "unknown"
            status_badge = badge(display_status, badge_index, "ztp-dhcp-dynamic" if dynamic_success else "")
            event_time = format_ztp_write_time(item.get("timestamp"))
            event_time_html = f'<span class="ztp-event-time">{escape("-" if stale_success else event_time)}</span>'
            title_parts = []
            if stale_success:
                title_parts.append(f"Previous round succeeded (index={success_index}); awaiting Round {ztp_round} evidence" if success_index else f"Awaiting Round {ztp_round} success evidence")
            if event_time != "-":
                title_parts.append(f"Event time: {event_time}")
            if detail:
                title_parts.append(detail)
            if dynamic_success:
                title_parts.append("Address dynamically assigned via DHCP")
            if not title_parts:
                return status_badge + event_time_html, display_status
            return f'<span class="ztp-stage-event" title="{escape("; ".join(title_parts), quote=True)}">{status_badge}</span>{event_time_html}', display_status

        issues = device.get("issues", [])
        issue_text = []
        for issue in issues:
            issue_time = format_ztp_write_time(issue.get("timestamp"))
            time_prefix = f"[{issue_time}] " if issue_time != "-" else ""
            text = f"{time_prefix}{_ascii_ui(issue.get('code', 'UNKNOWN'))}: {_ascii_ui(issue.get('message', ''))}"
            if diagnostics := (issue.get("diagnostics") or []):
                text += "; " + "; ".join(_ascii_ui(item) for item in diagnostics)
            issue_text.append(text)
        diagnosis_text = "; ".join(issue_text) or "-"
        overall = str(device.get("overall", "unknown"))
        trigger_source = str(device.get("trigger_source") or "automatic")
        trigger_source_label = _ascii_ui({
            "manual_web": "Web Manual", "manual_cli": "CLI Manual", "manual_reset_web": "Web Reset", "manual_reset_cli": "CLI Reset",
            "manual_config_sync_web": "Web Config Sync", "manual_config_sync_cli": "CLI Config Sync", "automatic": "Auto", "inventory_promotion": "Static Promotion",
        }.get(trigger_source, trigger_source))
        complete_stage = stages.get("complete", {})
        complete_has_index = isinstance(complete_stage, dict) and "success_index" in complete_stage
        try:
            complete_index = int(complete_stage.get("success_index") or 0)
        except (TypeError, ValueError, AttributeError):
            complete_index = 0
        complete_is_current = isinstance(complete_stage, dict) and str(complete_stage.get("status") or "") in {"success", "warning"} and (complete_index == ztp_round or not complete_has_index)
        device_write_time = format_ztp_write_time(complete_stage.get("timestamp")) if complete_is_current else "-"
        observed_raw = device.get("observed_at") or device.get("_report_generated_at")
        device_observed_time = format_ztp_write_time(observed_raw) if observed_raw else write_time
        progress = device.get("progress", {}).get("percent", 0)
        time_sync = device.get("time_sync") if isinstance(device.get("time_sync"), dict) else {}
        time_status = str(time_sync.get("status") or "unknown")
        try:
            time_offset = float(time_sync.get("offset_seconds"))
        except (TypeError, ValueError):
            time_offset = None
        time_label = "Synced" if time_status == "success" else (f"{time_offset:+.1f}s" if time_offset is not None else "Unverified")
        time_title = _ascii_ui(time_sync.get("detail") or "Trusted clock measurement unavailable")
        time_checked_at = format_ztp_write_time(time_sync.get("checked_at"))
        if time_checked_at != "-":
            time_title += f"; Checked: {time_checked_at}"
        time_badge_status = "success" if time_status == "success" else ("warning" if time_status == "warning" else "unknown")
        time_sync_html = f'<span class="ztp-stage-event" title="{escape(time_title, quote=True)}"><span class="ztp-state ztp-{time_badge_status}">{escape(time_label)}</span></span><span class="ztp-event-time">{escape(time_checked_at)}</span>'
        config_sync_label = "Unknown (Unbound)" if is_unbound_identity else "Unsynced"
        config_sync_sort = "unknown" if is_unbound_identity else "pending"
        config_sync_html = f'<span class="ztp-state ztp-{config_sync_sort}">{escape(config_sync_label)}</span>'
        ip_probe = device.get("ip_probe") if isinstance(device.get("ip_probe"), dict) else {}
        candidates = ip_probe.get("candidates") if isinstance(ip_probe.get("candidates"), list) else []
        if not candidates:
            configured_ip = str(device.get("ip") or "").strip()
            candidates = [configured_ip] if configured_ip else list(dict.fromkeys([*device.get("ssh_ips", []), *sorted(ztp_transport_ips)]))
        candidate_values = list(dict.fromkeys(str(value).strip() for value in candidates if str(value).strip()))
        attempts = ip_probe.get("attempts") if isinstance(ip_probe.get("attempts"), list) else []
        interfaces = ip_probe.get("interfaces") if isinstance(ip_probe.get("interfaces"), dict) else {}
        attempted = {str(item.get("ip", "")): str(item.get("status", "")).casefold() for item in attempts if isinstance(item, dict) and item.get("ip")}
        connected_ip = str(ip_probe.get("connected_ip") or "")
        admission = device.get("collection_admission") if isinstance(device.get("collection_admission"), dict) else {}
        admission_by_address = {str(item.get("address") or ""): item for item in admission.get("addresses", []) if isinstance(item, dict) and item.get("address")}
        admission_labels = {"http_identity_claim": "HTTP identity claim", "unique_inventory_address": "Unique inventory IP", "dhcp_mac_owner": "DHCP MAC owner", "posthoc_device_identity": "Post-hoc device identity", "inventory_collection_authority": "Inventory collection authority"}
        rendered_ips = []
        for candidate in candidate_values:
            transit_candidate = candidate in ztp_transport_ips
            interface_name = _ascii_ui(interfaces.get(candidate) or ("ZTP transit" if transit_candidate else ("eth0" if candidate == str(device.get("ip") or "") else "SVI")))
            dynamic_candidate = (is_dynamic_dhcp and candidate == str(device.get("ip") or "")) or candidate in dynamic_lease_ips or transit_candidate
            if attempted.get(candidate) == "failed":
                css_class = "ztp-ip-failed"
                title = "ZTP transit address probe failed" if transit_candidate else ("Dynamic DHCP address probe failed" if dynamic_candidate else "Address probe failed")
            elif candidate in admission_by_address and admission_by_address[candidate].get("eligible") is False:
                css_class = "ztp-ip-neutral ztp-ip-insufficient"
                missing = [admission_labels.get(str(value), str(value)) for value in admission_by_address[candidate].get("missing_evidence", [])]
                paths = admission_by_address[candidate].get("paths", {})
                posthoc = paths.get("posthoc_identity", {}) if isinstance(paths, dict) else {}
                posthoc_detail = {"identity_mismatch": "; post-hoc device identity mismatches unique inventory row", "probe_failed": "; post-hoc device identity probe failed", "identity_incomplete": "; post-hoc device identity probe incomplete", "probe_unavailable": "; post-hoc device identity probe unavailable"}.get(str(posthoc.get("status") or ""), "")
                title = "Insufficient identity attribution evidence; missing: " + ", ".join(missing) + "; shared addresses require device self-report or trusted attribution" + posthoc_detail
            elif dynamic_candidate:
                css_class = "ztp-ip-dynamic"
                if transit_candidate:
                    title = "No eth0 IP in inventory; ZTP transit IP verified via dual MAC check and used for temporary collection" if candidate == connected_ip or attempted.get(candidate) == "success" else "No eth0 IP in inventory; temporary ZTP transit IP (not yet collected)"
                else:
                    title = "Management IP dynamically assigned via DHCP and used for collection" if candidate == connected_ip or attempted.get(candidate) == "success" else "Management IP dynamically assigned via DHCP; probe result not yet recorded"
            elif candidate == connected_ip:
                css_class, title = "ztp-ip-success", "SSH reachable, identity verified, and used in this collection round"
            elif attempted.get(candidate) == "success":
                css_class, title = "ztp-ip-standby", "SSH reachable and identity verified (standby management IP)"
            else:
                css_class, title = "ztp-ip-neutral", "Address not yet probed or result unrecorded"
            rendered_ips.append(f'<span class="ztp-ip {css_class}" title="{escape(title, quote=True)}"><span class="ztp-ip-interface">{escape(interface_name)}:</span> {escape(candidate)}</span>')
        ip_html = "".join(rendered_ips) if rendered_ips else ('<span class="ztp-ip ztp-ip-neutral" title="Dynamic DHCP lease not yet assigned or resolved">DHCP Unassigned</span>' if is_dynamic_dhcp else "-")
        primary_ip_sort = ipv4_sort_number(candidate_values[0]) if candidate_values else None
        search = _ascii_ui(" ".join(str(value) for value in (
            device.get("hostname", ""), device.get("type", ""), *candidates, device.get("mac", ""), overall, f"round {ztp_round}",
            device.get("platform_family", ""), device.get("product", ""), device.get("serial", ""),
            trigger_source, trigger_source_label, time_label, time_title, device_write_time, device_observed_time, *issue_text,
        ))).lower()
        reset_button = ""
        if str(device.get("type") or "").casefold() in {"eth", "eth_spx", "spx", "air"}:
            reset_button = f'<button class="manual-reset-button" type="button" disabled data-hostname="{escape(str(device.get("hostname", "")), quote=True)}" data-device-type="{escape(str(device.get("type", "")), quote=True)}" onclick="requestManualReset(this)">Manual Reset</button>'
        if is_unbound_identity:
            action_text = "Renew DHCP (Bind First)" if is_managed_discovery else "Manual ID Required"
            action_title = (
                "Device entered default ZTP via platform fingerprint; binding MAC in 02-devices_config.csv is a source write: "
                "on Native/systemd run DAY0-Prepare/11-load.py; on Docker/Supervisor run infra/docker/deploy.sh deploy "
                "(or deploy-preloaded <IMAGE_ID> for a verified image; do not run deploy.sh load after source writes)."
                if is_managed_discovery else
                "Unknown platform fingerprint; ZTP was not served. Identify manually via console or physical inspection."
            )
            operation_html = (
                f'<button class="manual-ztp-button" type="button" disabled data-manual-eligible="false" data-managed-discovery="{str(is_managed_discovery).lower()}" '
                f'data-hostname="{escape(str(device.get("hostname", "")), quote=True)}" data-device-type="{escape(str(device.get("type", "")), quote=True)}" title="{escape(action_title, quote=True)}">{action_text}</button>'
                '<button class="time-sync-button" type="button" disabled title="Identity unbound; remote time modification disabled">Time Sync</button>'
                '<button class="config-sync-button" type="button" disabled title="Identity unbound; config sync disabled">Config Sync</button>'
            )
        else:
            primary_action = "renew" if promotion_pending else "trigger"
            primary_label = "Renew DHCP/ZTP" if promotion_pending else "Manual ZTP"
            primary_handler = "requestManualRenew(this)" if promotion_pending else "requestManualZtp(this)"
            renew_effective = "reset" if (promotion_pending and str(device.get("type") or "").casefold() in {"eth", "eth_spx", "spx", "air"} and dynamic_lease_ips) else "ztp"
            operation_html = (
                f'<button class="manual-ztp-button" type="button" disabled data-manual-eligible="true" data-default-action="{primary_action}" data-renew-effective="{renew_effective}" '
                f'data-hostname="{escape(str(device.get("hostname", "")), quote=True)}" data-device-type="{escape(str(device.get("type", "")), quote=True)}" onclick="{primary_handler}">{primary_label}</button>{reset_button}'
                f'<button class="time-sync-button" type="button" disabled data-hostname="{escape(str(device.get("hostname", "")), quote=True)}" data-device-type="{escape(str(device.get("type", "")), quote=True)}" onclick="requestTimeSync(this)">Time Sync</button>'
                f'<button class="config-sync-button" type="button" disabled data-hostname="{escape(str(device.get("hostname", "")), quote=True)}" data-device-type="{escape(str(device.get("type", "")), quote=True)}" onclick="requestConfigSync(this)">Config Sync</button>'
            )
        stage_names = ("dhcp", "bootstrap", "config_http", "ssh", "network", "version", "config_apply", "ssh_keys", "complete")
        stage_cells = {name: state(name) for name in stage_names}
        overall_sort_status = overall if overall in ZTP_SORT_STATUS_RANK else "unknown"
        time_sort_status = time_status if time_status in ZTP_SORT_STATUS_RANK else "unknown"
        return (
            f'<tr class="ztp-row" data-environment="{environment}" data-group="{group_name}" data-overall="{ztp_overall_status(device)}" '
            f'data-hostname="{escape(str(device.get("hostname", "")), quote=True)}" data-ztp-round="{ztp_round}" data-trigger-source="{escape(trigger_source, quote=True)}" '
            f'data-trigger-id="{escape(str(device.get("trigger_id") or ""), quote=True)}" data-manual-operation="{escape(str(device.get("manual_operation") or ""), quote=True)}" '
            f'data-manual-cycle-marker="{escape(str(device.get("manual_cycle_marker") or ""), quote=True)}" data-cycle-started-at="{escape(str(device.get("cycle_started_at") or ""), quote=True)}" '
            f'data-reset-reboot-observed="{str(bool(device.get("reset_reboot_observed"))).lower()}" data-search="{escape(search, quote=True)}">'
            f'<td>{escape(_ascii_ui(device.get("hostname", "")))}</td><td>{escape(_ascii_ui(device.get("type", "")))}</td>'
            f'<td class="ztp-ip-cell" {_sort_attributes("ip", primary_ip_sort if primary_ip_sort is not None else "", missing=primary_ip_sort is None)}>{ip_html}</td>'
            f'<td>{escape(_ascii_ui(device.get("mac", "")))}</td>'
            f'<td data-ztp-stage="dhcp" {_status_sort_attributes(stage_cells["dhcp"][1])}>{stage_cells["dhcp"][0]}</td>'
            f'<td data-ztp-stage="bootstrap" {_status_sort_attributes(stage_cells["bootstrap"][1])}>{stage_cells["bootstrap"][0]}</td>'
            f'<td data-ztp-stage="config_http" {_status_sort_attributes(stage_cells["config_http"][1])}>{stage_cells["config_http"][0]}</td>'
            f'<td data-ztp-stage="ssh" {_status_sort_attributes(stage_cells["ssh"][1])}>{stage_cells["ssh"][0]}</td>'
            f'<td data-ztp-stage="network" {_status_sort_attributes(stage_cells["network"][1])}>{stage_cells["network"][0]}</td>'
            f'<td data-ztp-stage="version" {_status_sort_attributes(stage_cells["version"][1])}>{stage_cells["version"][0]}</td>'
            f'<td data-ztp-stage="config_apply" {_status_sort_attributes(stage_cells["config_apply"][1])}>{stage_cells["config_apply"][0]}</td>'
            f'<td data-ztp-stage="ssh_keys" {_status_sort_attributes(stage_cells["ssh_keys"][1])}>{stage_cells["ssh_keys"][0]}</td>'
            f'<td data-ztp-stage="complete" {_status_sort_attributes(stage_cells["complete"][1])}>{stage_cells["complete"][0]}</td>'
            f'<td data-ztp-stage="progress" {_sort_attributes("number", progress)}><strong>{escape(str(progress))}%</strong><div class="ztp-progress"><i style="width:{max(0, min(100, int(progress or 0)))}%"></i></div></td>'
            f'<td data-time-sync="status" {_status_sort_attributes(time_sort_status)}>{time_sync_html}</td>'
            f'<td data-config-sync="status" {_status_sort_attributes(config_sync_sort)}>{config_sync_html}</td>'
            f'<td data-ztp-stage="overall" {_status_sort_attributes(overall_sort_status)}><div class="ztp-overall-meta">'
            f'<div class="ztp-meta-row ztp-overall-result">{badge(overall, ztp_round)}<span class="ztp-write-time">Source: {escape(trigger_source_label)}</span></div>'
            f'<div class="ztp-meta-row"><span class="ztp-write-time">Checked: {escape(device_observed_time)}</span>'
            f'<span class="ztp-diagnosis" title="{escape(" | ".join(issue_text), quote=True)}">Reason: {escape(diagnosis_text)}</span></div></div></td>'
            f'<td>{operation_html}</td></tr>'
        )


def read_host_csv(path: Path, types: set) -> list:
    """读取设备 CSV，按 type 列过滤并返回 hostname 列表。"""
    selected_inventory = committed_mini_inventory(path)
    if selected_inventory is not None:
        path = selected_inventory.effective_path
    if not path.is_file():
        return []
    hosts = []
    # 项目清单可能包含由 Excel/macOS 写入的非 UTF-8 备注字符；hostname、
    # type、template 都是 ASCII 字段，替换无效备注字节不会影响设备识别。
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.reader(f)
        try:
            header = [h.strip().lower() for h in next(reader)]
        except StopIteration:
            return []
        try:
            hc = header.index("hostname")
            tc = header.index("type")
        except ValueError:
            return []
        for row in reader:
            if len(row) <= max(hc, tc):
                continue
            h = row[hc].strip()
            t = row[tc].strip().lower()
            if h and not h.startswith("#") and t in types:
                if selected_inventory is None or t != "air" or _in_selected_air_targets(h, selected_inventory):
                    hosts.append(h)
    if selected_inventory is not None:
        recheck_release_inventory(selected_inventory.source_path.parent, selected_inventory.binding)
    return hosts


# ZTP 报告只展示交换机：eth_jump 是跳板；server/server_mgmt 是管理服务器；
# server_ufm 是 UFM，由 UFM 区块展示，不进 ZTP 报告（owner 2026-10-19..22）。
ZTP_REPORT_EXCLUDED_TYPES = frozenset({"eth_jump", "server", "server_mgmt", "server_ufm"})


def ztp_report_excluded_hostnames(devices_csv: Path) -> set[str]:
    """Return casefolded CSV hostnames whose rows never belong in the ZTP report."""
    return {
        hostname.casefold()
        for hostname in read_host_csv(devices_csv, set(ZTP_REPORT_EXCLUDED_TYPES))
    }


def ztp_report_devices(devices, excluded_hostnames: set[str]) -> list[dict]:
    """Keep ZTP report rows that are switches by report type and by CSV hostname."""
    return [
        device for device in devices
        if isinstance(device, dict)
        and str(device.get("type") or "").strip().casefold()
        not in ZTP_REPORT_EXCLUDED_TYPES
        and str(device.get("hostname") or "").strip().casefold()
        not in excluded_hostnames
    ]


_NAME_WARNINGS: set[tuple[str, str]] = set()   # (查找对象, 短名)：本轮已记过警告的，每轮生成开始时清空


def short_name_matches(name: str, candidates, what: str) -> list:
    """I-007 规则 4：短名与 name 相同的候选。多于一台时（规则 5）记一行警告（同一轮同一对象同一短名只记一次，
    温度列按接口逐个查），调用方按没找到处理、不取其中一台。"""
    found = [candidate for candidate in candidates if same_device(str(candidate), name)]
    if len(found) > 1 and (what, short_key(name)) not in _NAME_WARNINGS:
        _NAME_WARNINGS.add((what, short_key(name)))
        log(f"[NAME] {what}中有 {len(found)} 台短名为 {short_key(name)} 的设备，不猜，按没找到处理（I-007 规则 5）")
    return found


def match_inventory_metadata(
    hostname: str, inventory: dict[str, dict[str, str]],
) -> dict[str, str]:
    """先按短名匹配设备清单（I-007 规则 4，同短名多台不猜）；没有时再按去除机架前缀后的后缀兜底（H10a-O1）。"""
    same = short_name_matches(hostname, inventory, "设备清单")
    if same:
        return inventory[same[0]] if len(same) == 1 else {}
    normalized = hostname.casefold()
    hostname_is_air = is_air_hostname(hostname)
    matches = [
        (name, value) for name, value in inventory.items()
        if is_air_hostname(name) == hostname_is_air
        and normalized.endswith("-" + name)
    ]
    return max(matches, key=lambda item: len(item[0]))[1] if matches else {}


def host_matched(log_host: str, info_hostnames) -> bool:
    """检查 log 主机名是否与恰好一个 info 主机名短名相同（I-007 规则 4）；没有时再看后缀匹配（ETH 设备名带机架前缀，H10a-O1）。"""
    lh = log_host.upper()
    log_is_air = is_air_hostname(log_host)
    names = [hn for hn in info_hostnames if is_air_hostname(hn) == log_is_air]
    same = short_name_matches(log_host, names, "采集结果")
    if same:
        return len(same) == 1
    return any(hn.upper().endswith("-" + lh) for hn in names)


def _load_optional_device_aliases(inventory_path: Path):
    """Best-effort read of optional `04-device-aliases.csv` beside the project inventory."""
    candidate_dirs: list[Path] = []
    logical = Path(os.path.abspath(os.fspath(inventory_path)))
    parent = logical.parent
    if parent.name.startswith(".load-inventory-"):
        candidate_dirs.append(parent.parent)
    candidate_dirs.append(parent)
    try:
        resolved_parent = inventory_path.resolve(strict=False).parent
    except OSError:
        resolved_parent = None
    if resolved_parent is not None:
        if resolved_parent.name.startswith(".load-inventory-"):
            candidate_dirs.append(resolved_parent.parent)
        candidate_dirs.append(resolved_parent)
    seen: set[Path] = set()
    for directory in candidate_dirs:
        alias_path = directory / "04-device-aliases.csv"
        if alias_path in seen:
            continue
        seen.add(alias_path)
        try:
            snap = read_device_aliases(alias_path, allow_missing=True)
        except (OSError, ValueError):
            continue
        if snap.state != "missing":
            return snap
    return None


def _align_snapshots_to_expected(
    devices: list[dict],
    expected_hostnames: list[str],
    *,
    network: str,
    label: str,
    aliases=None,
) -> tuple[list[dict], set[str]]:
    """Pre-align archive snapshots to same-network/same-environment expected CSV hostnames.

    - Exact `device_identity.short_key` (rule 4) first; >=2 inventory rows or >=2 snapshots
      sharing a short name are never guessed (rule 5 / S3).
    - Optional `04-device-aliases.csv` within `network` scope next.
    - Rack-prefix `-<short_name>` fallback (`H10a-O1`) last when unambiguous.
    - Matched snapshots retain CSV's exact `hostname` (preserving FQDN) for display;
      snapshots absent from the expected inventory slice are logged and dropped.
    """
    dedup_expected: list[str] = []
    seen_casefold: set[str] = set()
    for raw_host in expected_hostnames:
        cleaned = str(raw_host or "").strip()
        if not cleaned:
            continue
        folded = cleaned.casefold()
        if folded in seen_casefold:
            continue
        seen_casefold.add(folded)
        dedup_expected.append(cleaned)

    claimed_indices: dict[int, str] = {}
    matched_expected: set[str] = set()
    snapshot_names = [str(device.get("hostname") or "").strip() for device in devices]
    expected_short_keys = {short_key(h) for h in dedup_expected if short_key(h)}

    for exp_host in dedup_expected:
        exp_is_air = is_air_hostname(exp_host)
        env_expected = [h for h in dedup_expected if is_air_hostname(h) == exp_is_air]
        same_inv = short_name_matches(exp_host, env_expected, "设备清单")
        if len(same_inv) > 1:
            continue

        env_snap_indices = [
            idx for idx, name in enumerate(snapshot_names)
            if name and is_air_hostname(name) == exp_is_air
        ]
        env_snap_names = [snapshot_names[idx] for idx in env_snap_indices]
        same_snap = short_name_matches(exp_host, env_snap_names, "采集结果")
        if len(same_snap) > 1:
            continue

        chosen_idx: Optional[int] = None
        if len(same_snap) == 1:
            target_name = same_snap[0]
            matching_indices = [
                idx for idx in env_snap_indices
                if idx not in claimed_indices and snapshot_names[idx] == target_name
            ]
            if len(matching_indices) == 1:
                chosen_idx = matching_indices[0]
        elif aliases is not None and getattr(aliases, "state", "") == "loaded" and network:
            unclaimed_candidates = [
                (network, snapshot_names[idx])
                for idx in env_snap_indices
                if idx not in claimed_indices and short_key(snapshot_names[idx])
            ]
            try:
                resolved = resolve_with_aliases(
                    exp_host, unclaimed_candidates, aliases, network=network,
                )
            except (AmbiguousNameError, ValueError):
                resolved = None
            if resolved is not None:
                _net, matched_snap_name = resolved
                # Also verify no other unclaimed expected host resolves to the same snapshot.
                try:
                    rev = resolve_with_aliases(
                        matched_snap_name,
                        [(network, h) for h in env_expected if h not in matched_expected],
                        aliases,
                        network=network,
                    )
                except (AmbiguousNameError, ValueError):
                    rev = None
                if rev is not None and rev[1] == exp_host:
                    matching_indices = [
                        idx for idx in env_snap_indices
                        if idx not in claimed_indices and snapshot_names[idx] == matched_snap_name
                    ]
                    if len(matching_indices) == 1:
                        chosen_idx = matching_indices[0]

        if chosen_idx is None:
            # H10a-O1 rack-prefix fallback when snapshot's own short_key is not an inventory device.
            fallback_indices = [
                idx for idx in env_snap_indices
                if idx not in claimed_indices
                and short_key(snapshot_names[idx]) not in expected_short_keys
                and host_matched(exp_host, [snapshot_names[idx]])
            ]
            if len(fallback_indices) == 1:
                chosen_idx = fallback_indices[0]

        if chosen_idx is not None:
            claimed_indices[chosen_idx] = exp_host
            matched_expected.add(exp_host)

    kept: list[dict] = []
    for idx, device in enumerate(devices):
        canonical_host = claimed_indices.get(idx)
        if canonical_host is None:
            log(f"[{label}] 忽略不在当前清单中的旧归档设备: {device.get('hostname', '')}")
            continue
        aligned = dict(device)
        aligned["hostname"] = canonical_host
        kept.append(aligned)
    return kept, matched_expected


def align_with_inventory(
    devices: list[dict], inventory_path: Path, types: set, sw_type: str, label: str,
    attempt_time: str, *, device_kind: str = "",
    latest_tar: Optional[Path] = None, prior_tars: Optional[list[Path]] = None,
) -> list[dict]:
    """IB/NVL/UFM 按 Ethernet 的清单规则对齐一个已读取的归档（含 REQ16 subset 增量合并）。"""
    if not inventory_path.is_file():
        return devices
    expected = read_host_csv(inventory_path, types)
    network = "nvl" if sw_type == "NVL" else "ib"
    aliases = _load_optional_device_aliases(inventory_path)
    kept, matched_expected = _align_snapshots_to_expected(
        devices, expected, network=network, label=label, aliases=aliases,
    )
    latest_meta = read_archive_collection_meta(latest_tar) if latest_tar is not None else {}
    found = {device["hostname"] for device in kept}
    seen_expected: set[str] = set()
    for hostname in expected:
        folded = hostname.casefold()
        if folded in seen_expected:
            continue
        seen_expected.add(folded)
        if hostname in matched_expected or host_matched(hostname, found):
            continue
        if latest_tar is not None and latest_meta.get("subset") and device_kind != "ufm":
            subset_merged = _resolve_subset_archive_missing_device(
                hostname, sw_type=sw_type, network=network, environment="production",
                latest_tar=latest_tar, prior_tars=list(prior_tars or []),
                latest_meta=latest_meta, expected_hostnames=expected, aliases=aliases,
            )
            if subset_merged is not None:
                kept.append(subset_merged)
                found.add(hostname)
                continue
        log(f"[{label}] 缺失设备: {hostname}")
        missing = make_missing_switch(hostname, sw_type)
        missing["collection_attempt_time"] = attempt_time
        if device_kind:
            missing["device_kind"] = device_kind
        kept.append(missing)
        found.add(hostname)
    return kept


def make_missing_switch(hostname: str, sw_type: str) -> dict:
    """为未采集到 info 数据的设备创建占位信息字典。"""
    return {
        "hostname": hostname, "sw_type": sw_type, "system_type": "",
        "collect_time": "", "version": "", "health": "missing", "system_health_reason": "",
        "collection_attempted": True, "collection_attempt_time": "", "collection_error": "No snapshot returned in current batch",
        "temperature": [], "temperature_details": [], "temp_max": None,
        "transceiver_temps": {}, "transceiver_signals": {},
        "interfaces_up": 0, "interfaces_total": 0, "interfaces_down": [], "interfaces_down_count": 0,
        "bgp_established": 0, "bgp_total": 0,
        "evpn_bond_up": 0, "evpn_bond_total": 0, "evpn_bond_details": [],
        "mlag_bond_up": 0, "mlag_bond_total": 0, "mlag_bond_details": [],
        "ib_asic_count": 0, "ib_asic_type": "", "ib_devices": [],
        "model": "", "serial": "", "asic": "",
        "bios_version": "", "ssd_version": "", "asic_version": "",
        "bmc_version": "", "fpga_version": "", "erot_version": "", "erot_slots": [], "erot_diverged": False,
        "leakage_status": "uncollected", "leakage_sensors": [],
        "nmx_status": "-", "nmx_ha": "", "nmx_c": None, "nmx_t": None, "nmx_detail": "",
        "asic_temperatures": [], "psu_temperatures": [],
        "asic_temperature_details": [], "psu_temperature_details": [],
        "cpu_use": None, "disk_use": {}, "mem_use": None, "ntp_sync": None, "uptime": "",
        "psu_ok": 0, "psu_fail": 0, "fan_ok": 0, "fan_fail": 0,
    }


def runtime_switch_placeholder(device: dict, *, platform_group: str) -> dict:
    """Build a non-success Switch Status row for one unbound DHCP identity.

    ``platform_group=cumulus`` is eligible for the Ethernet collector after its
    default bootstrap installs the project key.  Every other platform remains
    in a separate unbound/unclassified section: the dashboard must preserve the
    observation, but it must not imply that SSH collection was attempted.
    """
    platform = str(device.get("platform_family") or "unknown").casefold()
    hostname = str(device.get("hostname") or "").strip()
    sw_type = "ETH" if platform_group == "cumulus" else (
        "NVOS" if platform == "nvos" else "UNKNOWN"
    )
    placeholder = make_missing_switch(hostname, sw_type)
    placeholder.update({
        "environment": ztp_environment(device),
        "dynamic_dhcp": True,
        "management_ip": str(device.get("ip") or ""),
        "template": str(device.get("template") or "default"),
        "model": str(device.get("product") or ""),
        "serial": str(device.get("serial") or ""),
        "collection_attempted": False,
        "collection_attempt_time": format_ztp_write_time(
            device.get("observed_at") or device.get("_report_generated_at")
        ),
    })
    lease_state = str(device.get("lease_state") or "").strip()
    if platform_group == "cumulus":
        placeholder["collection_error"] = (
            "Unbound Cumulus placeholder retained; no Switch Status archive available yet"
        )
    elif platform == "nvos":
        placeholder["collection_error"] = (
            "NVOS platform detected, but project identity is unbound; Switch Status SSH collection skipped"
        )
    else:
        placeholder["collection_error"] = (
            "Unknown platform awaiting manual console/physical identification; Switch Status SSH collection skipped"
        )
    if lease_state and lease_state not in {"active", "observed"}:
        placeholder["collection_error"] += f"; DHCP lease={lease_state}"
    return placeholder


def infer_device_role(hostname: str) -> str:
    """根据设备名识别 Leaf/Spine；无法可靠判断时返回空字符串。

    支持完整角色词、兼容的 EDIBS/EDIBLE 编码、常见 SP/LF 简写和 TOR。
    """
    name = short_name(hostname).upper()   # I-007 规则 8：只看短名
    if not name:
        return ""

    # 明文命名优先，避免缩写规则覆盖明确角色。
    if "SPINE" in name:
        return "Spine"
    if "LEAF" in name:
        return "Leaf"

    # 兼容既有命名：...EDIBS01 = IB Spine；...EDIBLE01 = IB Leaf。
    if re.search(r"EDIBS\d*$", name):
        return "Spine"
    if re.search(r"EDIBLE\d*$", name):
        return "Leaf"

    # 常见角色缩写需要位于分隔符之后，降低普通单词误匹配概率。
    if re.search(r"(?:^|[-_.])SP(?:[-_.]?\d+)*$", name):
        return "Spine"
    if re.search(r"(?:^|[-_.])LF(?:[-_.]?\d+)*$", name):
        return "Leaf"

    # TOR（Top of Rack）在当前网络设计中属于 Leaf 层。
    if re.search(r"(?:^|[-_.])TOR(?:[-_.]?\d+)?$", name):
        return "Leaf"
    return ""


_ROLE_ORDER = {
    "Firewall": 0,
    "Border": 1,
    "Spine": 2,
    "Core": 3,
    "Leaf": 4,
    "Other": 99,
}


def switch_role_group(hostname: str) -> str:
    """Return the display role used below an Ethernet network category."""
    explicit = infer_device_role(hostname)
    if explicit:
        return explicit
    name = short_name(hostname).upper()   # I-007 规则 8：只看短名
    if "BORDER" in name:
        return "Border"
    if "FIREWALL" in name or re.search(r"(?:^|[-_.])FW(?:[-_.]?\d+)?$", name):
        return "Firewall"
    if "CORE" in name:
        return "Core"
    return "Other"


def group_switches_by_role(switches: list[dict]) -> list[tuple[str, list[dict]]]:
    """Group a network category by role with stable network-layer ordering."""
    grouped: dict[str, list[dict]] = {}
    for switch in switches:
        role = "UFM" if switch.get("device_kind") == "ufm" else switch_role_group(switch["hostname"])
        grouped.setdefault(role, []).append(switch)
    return sorted(
        grouped.items(),
        key=lambda item: (_ROLE_ORDER.get(item[0], 98), _nat_key(item[0])),
    )


# ══════════════════════════════════════════════════════════════════════════════
# TOPOLOGY VALIDATION XLSX 解析
# ══════════════════════════════════════════════════════════════════════════════

_XLSX_NS = {"x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
_REL_NS = {"r": "http://schemas.openxmlformats.org/package/2006/relationships"}
_DOC_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_TOPOLOGY_SHEETS = (("Matching", "Matching_Links"), ("Miswired", "Miswired_Links"), ("Missing", "Missing_Links"), ("Undefined", "Undefined_Links"))
_IB_UNCHECKED_SHEET = ("Unchecked", "Unchecked_Links")
_TOPOLOGY_FILTER_MODES = (("contains", "Contains"), ("not_contains", "Not Contains"), ("equals", "Equals"), ("not_equals", "Not Equals"), ("starts_with", "Starts With"), ("ends_with", "Ends With"), ("regex", "Regex Pattern"))


def _topology_filter_options() -> str:
    return "".join(f'<option value="{value}">{label}</option>' for value, label in _TOPOLOGY_FILTER_MODES)


def find_latest_topology_report(directory: Path, network: str) -> Optional[Path]:
    """按网络类型和修改时间返回最新验证报告，忽略 Excel 锁文件。"""
    reports = find_topology_reports(directory, network)
    return reports[0] if reports else None


def find_topology_reports(directory: Path, network: str) -> list[Path]:
    """按修改时间倒序返回指定网络的全部验证报告。"""
    network_patterns = {
        "ethernet": ("*ethernet-topology-validation.xlsx",),
        "infiniband": ("*iblinkinfo*-topology-validation.xlsx", "*ibdiagnet*-topology-validation.xlsx", "*infiniband-topology-validation.xlsx"),
    }
    patterns = network_patterns.get(network)
    if patterns is None:
        raise ValueError(f"Unsupported topology network: {network}")
    candidates = {path for pattern in patterns for path in directory.glob(pattern) if path.is_file() and not path.name.startswith("~$")}
    return sorted(candidates, key=lambda path: (path.stat().st_mtime_ns, path.name), reverse=True)


def load_latest_diagram(directory: Path, html_pattern: str) -> dict:
    """Return latest matching diagram HTML path and display metadata."""
    files = [path for path in directory.glob(html_pattern) if path.is_file() and not path.name.startswith("~$")]
    if not files:
        return {"path": None, "source": "(No Data)", "href": "", "modified": "-"}
    path = max(files, key=lambda item: (item.stat().st_mtime_ns, item.name))
    modified = datetime.fromtimestamp(path.stat().st_mtime, DISPLAY_TZ).strftime("%Y-%m-%d %H:%M:%S")
    return {"path": path, "source": path.name, "href": "99-output-p2p/" + quote(path.name), "modified": modified}


def ensure_latest_diagram(directory: Path, dot_pattern: str, html_pattern: str, preferred_stem: str = "") -> tuple[dict, bool]:
    """确保最新匹配的 DOT 有对应 HTML，并返回页面信息及是否重新生成。"""
    dot_files = [path for path in directory.glob(dot_pattern) if path.is_file() and not path.name.startswith("~$")]
    if not dot_files:
        return load_latest_diagram(directory, html_pattern), False
    preferred_dot = directory / f"{preferred_stem}{dot_pattern[1:]}" if preferred_stem and dot_pattern.startswith("*") else None
    dot_path = preferred_dot if preferred_dot is not None and preferred_dot.is_file() else max(dot_files, key=lambda item: (item.stat().st_mtime_ns, item.name))
    html_path = dot_path.with_suffix(".html")
    generated = not html_path.is_file() or dot_path.stat().st_mtime_ns > html_path.stat().st_mtime_ns
    if generated:
        convert_dot_to_html(dot_path, output=html_path)
    modified = datetime.fromtimestamp(html_path.stat().st_mtime, DISPLAY_TZ).strftime("%Y-%m-%d %H:%M:%S")
    return {"path": html_path, "source": html_path.name, "href": "99-output-p2p/" + quote(html_path.name), "modified": modified}, generated


def preferred_p2p_stem() -> str:
    """返回 setup 所选真实 P2P Excel 的文件名前缀。"""
    try:
        if P2P_INPUT_LINK.is_file():
            return P2P_INPUT_LINK.resolve().stem
    except OSError:
        pass
    return ""


def _xlsx_col_index(cell_ref: str) -> int:
    letters = re.match(r"[A-Z]+", cell_ref.upper())
    if not letters:
        return 0
    value = 0
    for char in letters.group(0):
        value = value * 26 + ord(char) - 64
    return value - 1


def _xlsx_cell_value(cell: ET.Element, shared_strings: list[str]) -> object:
    cell_type = cell.get("t", "")
    if cell_type == "inlineStr":
        return "".join(node.text or "" for node in cell.findall(".//x:t", _XLSX_NS))
    value_node = cell.find("x:v", _XLSX_NS)
    if value_node is None or value_node.text is None:
        return ""
    raw = value_node.text
    if cell_type == "s":
        try:
            return shared_strings[int(raw)]
        except (ValueError, IndexError):
            return raw
    if cell_type in {"str", "e"}:
        return raw
    if cell_type == "b":
        return "Yes" if raw == "1" else "No"
    try:
        number = float(raw)
        return int(number) if number.is_integer() else number
    except ValueError:
        return raw


def read_xlsx_tables(path: Path, *, only_sheets: Optional[set[str]] = None) -> dict[str, list[list[object]]]:
    """Read XLSX worksheet cells and cached formula values using Python stdlib."""
    with zipfile.ZipFile(path) as archive:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in archive.namelist():
            shared_root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
            shared_strings = [
                "".join(node.text or "" for node in item.findall(".//x:t", _XLSX_NS))
                for item in shared_root.findall("x:si", _XLSX_NS)
            ]
        workbook = ET.fromstring(archive.read("xl/workbook.xml"))
        relationships = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
        targets = {rel.get("Id", ""): rel.get("Target", "") for rel in relationships.findall("r:Relationship", _REL_NS)}
        tables: dict[str, list[list[object]]] = {}
        for sheet in workbook.findall("x:sheets/x:sheet", _XLSX_NS):
            name = sheet.get("name", "")
            if only_sheets is not None and name not in only_sheets:
                continue
            target = targets.get(sheet.get(f"{{{_DOC_REL}}}id", ""), "")
            if not target:
                continue
            member = target.lstrip("/")
            root = ET.fromstring(archive.read(member if member.startswith("xl/") else f"xl/{member}"))
            rows: list[list[object]] = []
            for row in root.findall("x:sheetData/x:row", _XLSX_NS):
                values = {_xlsx_col_index(c.get("r", "A1")): _xlsx_cell_value(c, shared_strings) for c in row.findall("x:c", _XLSX_NS)}
                if values:
                    rows.append([values.get(index, "") for index in range(max(values) + 1)])
            tables[name] = rows
        return tables


def _merge_topology_headers(header_lists: list[list[str]]) -> list[str]:
    """Merge topology sheet header lists preserving column order without inventing absent columns."""
    non_empty = [[str(col) for col in hdrs] for hdrs in header_lists if hdrs]
    if not non_empty:
        return []
    primary = max(non_empty, key=len)
    merged = list(primary)
    for hdrs in non_empty:
        for idx, col in enumerate(hdrs):
            norm = col.strip().casefold()
            if not norm or any(existing.strip().casefold() == norm for existing in merged):
                continue
            if norm == "su/pod":
                merged.insert(0, col)
                continue
            inserted = False
            if idx > 0:
                prev_norm = hdrs[idx - 1].strip().casefold()
                for pos, existing in enumerate(merged):
                    if existing.strip().casefold() == prev_norm:
                        merged.insert(pos + 1, col)
                        inserted = True
                        break
            if not inserted and idx + 1 < len(hdrs):
                next_norm = hdrs[idx + 1].strip().casefold()
                for pos, existing in enumerate(merged):
                    if existing.strip().casefold() == next_norm:
                        merged.insert(pos, col)
                        inserted = True
                        break
            if not inserted:
                merged.append(col)
    trailing_map = {h.strip().casefold(): h for h in merged if h.strip().casefold() in {"fix_group", "suggested_action"}}
    if trailing_map:
        merged = [h for h in merged if h.strip().casefold() not in {"fix_group", "suggested_action"}]
        for canonical_key in ("fix_group", "suggested_action"):
            if canonical_key in trailing_map:
                merged.append(trailing_map[canonical_key])
    return merged


def _align_topology_row(
    row: list[object],
    source_headers: list[str],
    target_headers: list[str],
) -> list[object]:
    """Align a topology row to `target_headers` by column name; missing columns become `""`."""
    if not target_headers:
        return list(row)
    src_norms = [str(h).strip().casefold() for h in source_headers]
    tgt_norms = [str(h).strip().casefold() for h in target_headers]
    if src_norms == tgt_norms:
        return [row[i] if i < len(row) else "" for i in range(len(target_headers))]
    buckets: dict[str, list[object]] = {}
    for col_idx, norm in enumerate(src_norms):
        val = row[col_idx] if col_idx < len(row) else ""
        buckets.setdefault(norm, []).append(val)
    used: dict[str, int] = {}
    aligned: list[object] = []
    for norm in tgt_norms:
        vals = buckets.get(norm)
        pos = used.get(norm, 0)
        if vals is not None and pos < len(vals):
            aligned.append(vals[pos])
            used[norm] = pos + 1
        else:
            aligned.append("")
    return aligned


def load_topology_report(path: Path, *, network: str = "") -> dict:
    """读取单个拓扑验证工作簿。"""
    tables = read_xlsx_tables(path)
    summary_rows = tables.get("Summary", [])
    summary = {
        str(row[0]).strip(): row[1] if len(row) > 1 else ""
        for row in summary_rows[1:] if row and str(row[0]).strip()
    }
    sections = []
    counts = {}
    sheets = _TOPOLOGY_SHEETS
    if network == "infiniband" and _IB_UNCHECKED_SHEET[1] in tables:
        sheets += (_IB_UNCHECKED_SHEET,)
    for label, sheet_name in sheets:
        rows = tables.get(sheet_name, [])
        headers = [str(value) for value in rows[0]] if rows else []
        data_rows = sorted(
            rows[1:] if rows else [],
            key=lambda row, hdrs=headers: air_first_row_key(row, hdrs),
        )
        counts[label] = len(data_rows)
        sections.append({
            "label": label, "sheet": sheet_name,
            "headers": headers, "rows": data_rows,
        })
    result = str(summary.get("Validation Result") or "").strip().upper()
    if not result:
        result = (
            "PASS"
            if all(counts.get(label, 0) == 0 for label in ("Miswired", "Missing", "Undefined"))
            else "FAIL"
        )
    if result == "PASS" and counts.get("Unchecked"):
        result = "INCOMPLETE"
    return {
        "path": path,
        "source": path.name,
        "href": "99-output-p2p/" + quote(path.name),
        "generated": _ascii_ui(summary.get("Generated Local") or summary.get("Generated UTC") or "-"),
        "result": result,
        "summary": summary,
        "sections": sections,
        "counts": counts,
    }


def topology_row_environment(row: list[object]) -> str:
    return "air" if any(is_air_hostname(value) for value in row) else "production"


def topology_report_environments(report: dict) -> set[str]:
    """优先使用 -air 文件标记，否则从报告行判断所属环境。"""
    source = str(report.get("source", ""))
    if re.search(r"(?:^|[-_])air(?:[-_.]|$)", source, re.IGNORECASE):
        return {"air"}
    environments = {
        topology_row_environment(row)
        for section in report.get("sections", [])
        for row in section.get("rows", [])
    }
    if environments:
        return environments
    return {"production"}


# I-065: shown after the collection text when the UFM run timed out but its output was usable.
UFM_PARTIAL_SUFFIX = " (Timed out, partial output)"
UFM_PARTIAL_HTML = f'<span class="i-warn">{UFM_PARTIAL_SUFFIX}</span>'   # the existing warning colour


def ufm_report_collection(report_path: Path) -> str:
    """The UFM run behind an IB report, from the receipt infiniband/monitor/post-collect.py writes beside
    it (owner 2026-10-22: which run, which UFM, whether iblinkinfo stood in). Only a receipt naming this
    report's bytes counts; anything else shows nothing."""
    receipt_path = report_path.with_name(report_path.name[:-len(".xlsx")] + ".receipt.json")
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        report = receipt["report"]
        if (receipt.get("schema") != "ufm-ib-report-receipt-v1" or report.get("name") != report_path.name
                or report.get("sha256") != hashlib.sha256(report_path.read_bytes()).hexdigest()):
            return ""
        kind = ("iblinkinfo (degraded: repeated ibdiagnet failures)" if receipt.get("degraded")
                else str(receipt.get("kind", "")))
        # I-065: the collector's .done (kept in the receipt) names a timed-out run with usable output
        collector = receipt.get("collector") or {}
        partial = collector.get("rc") in ("124", "137") and bool(collector.get("reason"))
        return (f"UFM {receipt['node']} | {kind} | run-id {receipt['run_id']}"
                + (UFM_PARTIAL_SUFFIX if partial else ""))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return ""


def load_topology_validation(directory: Path, network: str, scope: str = "all") -> dict:
    """Select latest AIR/Production validation reports and merge results by environment."""
    paths = find_topology_reports(directory, network)
    if not paths:
        return {"path": None, "source": "(No Data)", "generated": "-", "result": "NO DATA", "summary": {}, "sections": [], "counts": {}, "sources": {}, "downloads": []}
    environments = selected_environments(scope)
    selected: dict[str, dict] = {}
    for path in paths:
        report = load_topology_report(path, network=network)
        for environment in topology_report_environments(report):
            if environment in environments:
                selected.setdefault(environment, report)
        if len(selected) == len(environments):
            break
    sections, counts = [], {}
    sheets = _TOPOLOGY_SHEETS + ((_IB_UNCHECKED_SHEET,) if any("Unchecked" in report["counts"] for report in selected.values()) else ())
    for label, sheet_name in sheets:
        env_entries: list[tuple[str, list[str], list[list[object]]]] = []
        for environment in environments:
            report = selected.get(environment)
            section = next((item for item in report["sections"] if item["label"] == label), None) if report is not None else None
            if report is None or section is None:
                continue
            report_environments = topology_report_environments(report)
            selected_rows = [row for row in section["rows"] if report_environments == {environment} or topology_row_environment(row) == environment]
            env_entries.append((environment, list(section["headers"]), selected_rows))
        headers = _merge_topology_headers([sec_hdrs for _, sec_hdrs, _ in env_entries])
        rows: list[list[object]] = []
        environment_rows: dict[str, list[list[object]]] = {"air": [], "production": []}
        for environment, sec_hdrs, selected_rows in env_entries:
            aligned_rows = sorted([_align_topology_row(row, sec_hdrs, headers) for row in selected_rows], key=lambda row, hdrs=headers: air_first_row_key(row, hdrs))
            environment_rows[environment].extend(aligned_rows)
            rows.extend(aligned_rows)
        rows.sort(key=lambda row, hdrs=headers: air_first_row_key(row, hdrs))
        counts[label] = len(rows)
        sections.append({"label": label, "sheet": sheet_name, "headers": headers, "rows": rows, "environment_rows": environment_rows})
    unique_reports, seen_sources = [], set()
    for environment in environments:
        report = selected.get(environment)
        if report and report["source"] not in seen_sources:
            unique_reports.append(report)
            seen_sources.add(report["source"])
    results = {report["result"] for report in unique_reports}
    result = "FAIL" if "FAIL" in results else ("ERROR" if "ERROR" in results else ("INCOMPLETE" if "Unchecked" in counts and (counts["Unchecked"] or "INCOMPLETE" in results) else ("PASS" if results and results == {"PASS"} else "NO DATA")))
    source_labels = {environment: report["source"] for environment, report in selected.items()}
    generated_labels = {environment: report["generated"] for environment, report in selected.items()}
    source = "; ".join(f'{"AIR" if environment == "air" else "Production"}: {source_labels[environment]}' for environment in environments if environment in source_labels)
    generated = "; ".join(f'{"AIR" if environment == "air" else "Production"}: {generated_labels[environment]}' for environment in environments if environment in generated_labels)
    downloads = [{"label": "/".join("AIR" if environment == "air" else "Production" for environment, selected_report in selected.items() if selected_report is report), "href": report["href"]} for report in unique_reports]
    first_report = unique_reports[0] if unique_reports else None
    collection = "; ".join(filter(None, (ufm_report_collection(Path(report["path"])) for report in unique_reports if report.get("path"))))
    return {"path": first_report["path"] if first_report else None, "collection": collection, "source": source or "(No Data)", "generated": generated or "-", "result": result, "summary": {}, "sections": sections, "counts": counts, "sources": source_labels, "downloads": downloads}


def _topology_th_class(header: str, label: str) -> str:
    h, cat = header.strip().casefold(), label.strip().casefold()
    if h in {"id", "link id", "fault id", "su/pod"}:
        return "th-val-su"
    if h.startswith("src") or h in {"link type", "status", "device a", "interface a", "a oper", "device", "interface", "oper status"}:
        return "th-val-src"
    if h.startswith("expected") or (cat == "matching" and h.startswith("dst")):
        return "th-val-exp"
    if h.startswith("actual") or h in {"a remote host", "a remote port", "b oper", "b remote host", "b remote port", "lldp remote host", "lldp remote port"} or (cat != "matching" and h.startswith("dst")):
        return "th-val-act"
    if h in {"detail", "reason", "fix_group", "suggested_action", "source-ref", "source ref"}:
        return "th-val-fix"
    return ""


def render_topology_tables(
    topology: dict,
    prefix: str,
    hidden_headers: tuple[str, ...] = (),
    *,
    network: str = "",
) -> tuple[str, list[str]]:
    """Render topology validation tables and return filterable status values."""
    blocks: list[str] = []
    statuses: set[str] = set()
    hidden = {header.strip().casefold() for header in hidden_headers} | {"operator action"}
    source_sections = topology.get("sections", [])
    topo_path = topology.get("path")
    real_topo_path = Path(topo_path) if topo_path else None
    fault_map: dict[str, dict[str, str]] = {"by_pair": {}, "by_local": {}}
    alias_map: Optional[Mapping[str, str]] = None
    if _link_id_ledger is not None and real_topo_path is not None and real_topo_path.is_file():
        eff_net = network or ("eth" if prefix.strip().casefold().startswith(("etop", "eth")) or "ethernet" in str(real_topo_path).casefold() else "ib")
        mon_dir = _link_id_ledger.resolve_project_monitor_dir(real_topo_path)
        fault_map = _link_id_ledger.load_fault_id_map(mon_dir, eff_net)
        if not (fault_map["by_pair"] or fault_map["by_local"]) and real_topo_path.parent.name == "99-output-p2p":
            fault_map = _link_id_ledger.load_fault_id_map(real_topo_path.parent.parent, eff_net)
        if (fault_map["by_pair"] or fault_map["by_local"]) and mon_dir is not None:
            try:
                snap = read_device_aliases(mon_dir.parent / "04-device-aliases.csv", allow_missing=True)
                if snap.state != "missing":
                    alias_map = snap.alias_to_canonical
            except (OSError, ValueError):
                pass
    has_fault_map = bool(fault_map["by_pair"] or fault_map["by_local"])
    expanded_sections = []
    for environment, environment_label in (("air", "AIR"), ("production", "Production")):
        env_rows_of = lambda sec, env=environment: sec.get("environment_rows", {}).get(env, []) if "environment_rows" in sec else [r for r in sec.get("rows", []) if topology_row_environment(r) == env]
        environment_count = sum(len(env_rows_of(section)) for section in source_sections)
        expanded_sections.append({"_environment": environment, "_environment_label": environment_label, "_environment_count": environment_count})
        if environment_count == 0:
            continue
        for section in source_sections:
            expanded_sections.append({**section, "rows": env_rows_of(section)})

    for section in expanded_sections:
        if "_environment" in section:
            blocks.append(f'<div class="topo-environment" data-environment="{section["_environment"]}">{section["_environment_label"]} ({section["_environment_count"]} rows)</div>')
            continue
        headers = [_ascii_ui(h) for h in section["headers"]]
        hnorms = [h.strip().casefold() for h in headers]
        hmap = {hn: idx for idx, hn in enumerate(hnorms)}
        rows = sorted(section["rows"], key=lambda row, hdrs=headers: air_first_row_key(row, hdrs))
        label = section["label"]
        visible_indices = [idx for idx, hn in enumerate(hnorms) if hn not in hidden]
        if any(hn in {"fix_group", "suggested_action"} for hn in hnorms):
            sref_idxs = [idx for idx in visible_indices if hnorms[idx] in {"source-ref", "source ref"}]
            if sref_idxs and visible_indices[-len(sref_idxs):] != sref_idxs:
                visible_indices = [idx for idx in visible_indices if idx not in sref_idxs] + sref_idxs
        visible_headers = [headers[index] for index in visible_indices]
        id_vis_pos = next((pos for pos, hdr in enumerate(visible_headers) if hdr.strip().casefold() == "id"), None)
        status_index = hmap.get("status")
        head_html = "".join(
            f'<th class="{th_cls}">{escape(header)}</th>' if (th_cls := _topology_th_class(header, label)) else f"<th>{escape(header)}</th>"
            for header in visible_headers
        )
        mode_options = _topology_filter_options()
        filter_html = "".join(
            f'<th><div class="topo-col-filter-wrap">'
            f'<select class="topo-col-mode" data-col="{index}" '
            f'aria-label="{escape(header, quote=True)} filter mode" '
            f'onchange="filterTopology(\'{escape(prefix, quote=True)}\')">'
            f'{mode_options}</select>'
            f'<input class="topo-col-filter" data-col="{index}" type="text" '
            f'aria-label="Filter {escape(header, quote=True)}" placeholder="Filter; !exclude..." '
            f'oninput="filterTopology(\'{escape(prefix, quote=True)}\')"></div></th>'
            for index, header in enumerate(visible_headers)
        )
        body_rows = []
        for row in rows:
            padded = list(row) + [""] * (len(headers) - len(row))
            status = _ascii_ui(padded[status_index]).strip() if status_index is not None else ""
            if status:
                statuses.add(status)
            visible_values = [_ascii_ui(padded[index]) for index in visible_indices]
            if has_fault_map and id_vis_pos is not None and _link_id_ledger is not None:
                pick = lambda *ks: next((str(padded[hmap[k]]).strip() for k in ks if k in hmap and str(padded[hmap[k]]).strip()), "")
                a_n, a_p = pick("device a", "srcdevice", "src", "device", "a-node"), pick("interface a", "srcport", "interface", "port", "a-port")
                z_n, z_p = pick("expected device b", "expected_dstdevice", "dstdevice", "dst", "actual_dstdevice", "a remote host", "lldp remote host", "z-node"), pick("expected interface b", "expected_dstport", "dstport", "actual_dstport", "a remote port", "lldp remote port", "z-port")
                fid = _link_id_ledger.lookup_fault_id(fault_map, a_n, a_p, z_n, z_p, alias_map=alias_map)
                if not fid:
                    az_n, az_p = pick("actual_dstdevice", "a remote host", "lldp remote host"), pick("actual_dstport", "a remote port", "lldp remote port")
                    if (az_n or az_p) and (az_n, az_p) != (z_n, z_p):
                        fid = _link_id_ledger.lookup_fault_id(fault_map, a_n, a_p, az_n, az_p, alias_map=alias_map)
                if fid:
                    cur_id = visible_values[id_vis_pos].strip()
                    m_base = re.match(r"^[A-Za-z]+\d+\s*\(([^()]+)\)$", cur_id)
                    base_id = m_base.group(1).strip() if m_base else cur_id
                    visible_values[id_vis_pos] = _ascii_ui(_link_id_ledger.format_display_id(base_id, fid))
            search_text = " ".join(visible_values).casefold()
            cell_parts = []
            for hdr, vtxt in zip(visible_headers, visible_values):
                hnorm = hdr.strip().casefold()
                if hnorm == "fix_group":
                    inner = f'<span class="fix-grp-badge">{escape(vtxt.strip())}</span>' if vtxt.strip() else ""
                    cell_parts.append(f'<td class="topo-fix-group">{inner}</td>')
                elif hnorm == "suggested_action":
                    cell_parts.append(f'<td class="topo-suggested-action">{escape(vtxt)}</td>')
                elif hnorm == "detail":
                    cell_parts.append(f'<td class="topo-detail">{escape(vtxt)}</td>')
                else:
                    cell_parts.append(f"<td>{escape(vtxt)}</td>")
            cells = "".join(cell_parts)
            body_rows.append(f'<tr class="topo-row" data-category="{label.casefold()}" data-status="{escape(status.casefold(), quote=True)}" data-search="{escape(search_text, quote=True)}">{cells}</tr>')
        colspan = max(1, len(visible_headers))
        body_rows.append(
            f'<tr class="topo-no-match hidden"><td colspan="{colspan}">No records match the current filters.</td></tr>'
            if body_rows else f'<tr class="topo-empty"><td colspan="{colspan}">No {escape(label)} links.</td></tr>'
        )
        defer_matching = label.casefold() == "matching" and len(rows) >= 1000
        raw_body = "".join(body_rows)
        if defer_matching:
            safe_body = raw_body.replace("</script", "<\\/script").replace("</SCRIPT", "<\\/SCRIPT")
            raw_body = f'<script type="text/template" class="deferred-rows" data-row-count="{len(rows)}">{safe_body}</script>'
        sec_cls = "topo-section collapsed" if defer_matching else "topo-section"
        exp_attr = "false" if defer_matching else "true"
        blocks.append(
            f'<section class="{sec_cls}" data-category="{label.casefold()}">'
            f'<h3 role="button" tabindex="0" aria-expanded="{exp_attr}" '
            f'onclick="toggleTopologySection(this)" '
            f'onkeydown="handleTopologySectionKey(event, this)">'
            f'<span class="topo-collapse-icon">v</span>'
            f'<span class="topo-section-title">{escape(_ascii_ui(section["sheet"]))}</span>'
            f'<span class="topo-section-count" data-total="{len(rows)}">{len(rows)}</span></h3>'
            f'<div class="topo-table-wrap"><table class="topo-tbl">'
            f'<thead><tr>{head_html}</tr><tr class="topo-filter-row">{filter_html}</tr></thead>'
            f'<tbody>{raw_body}</tbody>'
            f'</table></div></section>'
        )
    return "".join(blocks), sorted(statuses, key=str.casefold)


def render_topology_panel(
    topology: dict,
    panel_name: str,
    title: str,
    hidden_headers: tuple[str, ...] = (),
) -> str:
    """Render one fabric topology validation tab."""
    prefix = f"{panel_name}-topo"
    net_hint = "eth" if ("eth" in title.casefold() or panel_name.casefold().startswith("e")) else "ib"
    tables, statuses = render_topology_tables(topology, prefix, hidden_headers, network=net_hint)
    counts = topology.get("counts", {})
    result = _ascii_ui(topology.get("result", "NO DATA"))
    result_cls = (
        "topo-pass" if result == "PASS"
        else "topo-fail" if result == "FAIL"
        else "topo-unknown"
    )
    status_options = "".join(
        f'<option value="{escape(status.casefold(), quote=True)}">{escape(status)}</option>'
        for status in statuses
    )
    downloads = topology.get("downloads") or (
        [{"label": "", "href": topology.get("href", "")}]
        if topology.get("path") else []
    )
    download = "".join(
        f'<a class="dl-btn topo-download" href="{escape(item["href"], quote=True)}" '
        f'download>Download{(" " + escape(_ascii_ui(item.get("label", "")))) if item.get("label") else ""} XLSX</a>'
        for item in downloads
    )
    if not tables:
        tables = (
            f'<div class="topo-no-data">No {escape(title)} '
            'topology-validation.xlsx found under 99-output-p2p/.</div>'
        )
    coll_txt = _ascii_ui(topology.get("collection", ""))
    return f'''<!-- {escape(title)} Topology Validation -->
<div id="panel-{panel_name}" class="panel topo-panel">
  <div class="topo-summary">
    <span class="topo-source">
      <strong>{escape(title)}</strong>
      &nbsp;|&nbsp; Latest Report: <strong>{escape(_ascii_ui(topology.get('source', '(No Data)')))}</strong>
      &nbsp;|&nbsp; Generated: <strong>{escape(_ascii_ui(topology.get('generated', '-')))}</strong>
      {f"&nbsp;|&nbsp; Collection: <strong>{escape(coll_txt).replace(UFM_PARTIAL_SUFFIX, UFM_PARTIAL_HTML)}</strong>" if coll_txt else ""}
    </span>
    <span class="topo-result {result_cls}">{escape(result)}</span>
    <span class="topo-count topo-matching">Matching {counts.get('Matching', 0)}</span>
    <span class="topo-count topo-miswired">Miswired {counts.get('Miswired', 0)}</span>
    <span class="topo-count topo-missing">Missing {counts.get('Missing', 0)}</span>
    <span class="topo-count topo-undefined">Undefined {counts.get('Undefined', 0)}</span>
    {f'<span class="topo-count topo-unknown">Unchecked {counts["Unchecked"]}</span>' if "Unchecked" in counts else ""}
    {download}
  </div>
  <div class="topo-toolbar">
    <label>Search:
      <select id="{prefix}-search-mode" onchange="filterTopology('{prefix}')">
        {_topology_filter_options()}
      </select>
      <input id="{prefix}-search" class="link-search" type="text"
             placeholder="Device / Port / Peer; !exclude..." oninput="filterTopology('{prefix}')">
    </label>
    <label>Category:
      <select id="{prefix}-category" onchange="filterTopology('{prefix}')">
        <option value="all">All</option>
        <option value="matching">Matching</option>
        <option value="miswired">Miswired</option>
        <option value="missing">Missing</option>
        <option value="undefined">Undefined</option>
        {'<option value="unchecked">Unchecked</option>' if "Unchecked" in counts else ""}
      </select>
    </label>
    <label>Status:
      <select id="{prefix}-status" onchange="filterTopology('{prefix}')">
        <option value="all">All</option>
        {status_options}
      </select>
    </label>
    <button id="{prefix}-clear" class="topo-clear-btn" type="button"
            onclick="resetTopologyFilters('{prefix}')" disabled>Clear Filters</button>
    <span id="{prefix}-row-info" class="row-info"></span>
  </div>
  <div class="topo-content">{tables}</div>
</div>'''


def render_diagram_panel(
    diagram: dict,
    panel_id: str,
    title: str,
    expected_pattern: str,
) -> str:
    """Embed a standalone topology viewer HTML inside an iframe."""
    source = escape(_ascii_ui(diagram.get("source", "(No Data)")))
    modified = escape(_ascii_ui(diagram.get("modified", "-")))
    if diagram.get("path"):
        href = escape(diagram.get("href", ""), quote=True)
        content = (
            f'<iframe class="p2p-frame" src="{href}" title="{escape(title, quote=True)}" '
            f'loading="lazy"></iframe>'
        )
        open_link = (
            f'<a class="dl-btn p2p-open" href="{href}" target="_blank" '
            f'rel="noopener">Open in New Tab</a>'
        )
    else:
        content = (
            '<div class="p2p-no-data">No '
            f'{escape(expected_pattern)} file found under 99-output-p2p/.</div>'
        )
        open_link = ""
    return f'''<div id="panel-{escape(panel_id, quote=True)}" class="panel p2p-panel">
  <div class="p2p-toolbar">
    <span>{escape(title)}: <strong>{source}</strong>&nbsp; | &nbsp;Modified: <strong>{modified}</strong></span>
    {open_link}
  </div>
  <div class="p2p-frame-wrap">{content}</div>
</div>'''


# ══════════════════════════════════════════════════════════════════════════════
# ETH-INFO 解析
# ══════════════════════════════════════════════════════════════════════════════

def find_all_tars(info_dir: Path) -> list[Path]:
    if not info_dir.is_dir():
        return []
    return sorted((p for p in info_dir.glob("*.tar.gz") if "daily" not in p.name.casefold()), key=lambda p: p.name, reverse=True)


def find_latest_tar(info_dir: Path) -> Optional[Path]:
    tars = find_all_tars(info_dir)
    return tars[0] if tars else None


def read_archive_collection_meta(tar_path: Path) -> dict[str, object]:
    out: dict[str, object] = {"environment": None, "subset": False, "planned_devices": [], "failed_reasons": {}}
    try:
        with tarfile.open(tar_path, "r:gz") as archive:
            member = next((m for m in archive.getmembers() if Path(m.name).name == "collection.json" and m.size <= 262144), None)
            stream = archive.extractfile(member) if member is not None else None
            meta = json.loads(stream.read().decode("utf-8")) if stream is not None else None
            if isinstance(meta, dict):
                env_val = str(meta.get("environment") or "").strip().casefold()
                out["environment"] = "production" if env_val == "prod" else (env_val if env_val in {"air", "production"} else None)
                out["subset"] = bool(meta.get("subset") is True)
                if isinstance(meta.get("planned_devices"), list):
                    out["planned_devices"] = [str(x).split("|", 1)[0].strip() for x in meta["planned_devices"] if isinstance(x, str) and str(x).split("|", 1)[0].strip()]
                if isinstance(meta.get("failed_devices"), list):
                    reasons: dict[str, str] = {}
                    for item in meta["failed_devices"]:
                        if isinstance(item, dict) and item.get("hostname"):
                            hn, rsn = str(item["hostname"]).split("|", 1)[0].strip(), str(item.get("reason") or "").strip()
                            if hn and rsn:
                                reasons[hn.casefold()] = rsn
                                if short_key(hn):
                                    reasons.setdefault(short_key(hn), rsn)
                    out["failed_reasons"] = reasons
    except (OSError, tarfile.TarError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        pass
    return out


def find_eth_tars_by_env(info_dir: Path) -> dict[str, list[Path]]:
    grouped: dict[str, list[Path]] = {"air": [], "production": []}
    for path in find_all_tars(info_dir):
        env = read_archive_collection_meta(path).get("environment")
        if env not in grouped:
            env = "air" if re.search(r"[-_]air\.tar\.gz$", path.name, re.IGNORECASE) else "production"
        grouped[str(env)].append(path)
    return {env: sorted(items, key=lambda p: p.name, reverse=True) for env, items in grouped.items() if items}


def find_latest_eth_tars(info_dir: Path) -> dict[str, Path]:
    return {env: items[0] for env, items in find_eth_tars_by_env(info_dir).items() if items}


def extract_info_files(tar_path: Path, suffix: str = ".info") -> dict[str, str]:
    """返回 {hostname: content} ── 来自 tar.gz 内所有 *<suffix> 文件（默认 .info）。"""
    result = {}
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.name.endswith(suffix):
                continue
            hostname = os.path.basename(member.name)[:-len(suffix)]  # 去掉后缀
            f = tf.extractfile(member)
            if f:
                result[hostname] = f.read().decode("utf-8", errors="replace")
    return result


def split_sections(content: str) -> dict[str, str]:
    """将 .info 文件按 '# Execute Command: xxx' 分块，返回 {cmd: output}。"""
    sections: dict[str, str] = {}
    parts = re.split(r"#{4,}\n# Execute Command: (.+?)\n#{4,}", content)
    i = 1
    while i + 1 < len(parts):
        body = re.sub(
            r"(?:^|\r?\n)={10,}\s*\r?\n#\s*Collect complete\b[\s\S]*$|\r?\n={20,}\s*$",
            "",
            parts[i + 1],
            flags=re.IGNORECASE,
        )
        sections[parts[i].strip()] = body
        i += 2
    return sections


def _fixed_width_columns(
    header: str, labels: tuple[str, ...],
) -> dict[str, tuple[int, Optional[int]]]:
    """Return fixed-width slices keyed by label, independent of column order."""
    starts = {label: header.find(label) for label in labels}
    if any(position < 0 for position in starts.values()):
        return {}
    ordered = sorted((position, label) for label, position in starts.items())
    return {
        label: (position, ordered[index + 1][0] if index + 1 < len(ordered) else None)
        for index, (position, label) in enumerate(ordered)
    }


def _fixed_width_value(
    line: str, columns: dict[str, tuple[int, Optional[int]]], label: str,
) -> str:
    start, end = columns[label]
    return line[start:end].strip()


def _parse_dash_columns(
    lines: list[str] | tuple[str, ...] | str,
) -> tuple[list[str], list[list[str]]]:
    """Slice fixed-width CLI tables delimited by a `---` separator line.

    Returns `(headers, rows)` where each column span starts at character `0` for
    column 0 (or `dash_match.start()` for subsequent columns) and extends up to
    the next column's `dash_match.start()` (with the final column extending to
    end-of-line).  If no multi-column `---` separator follows a header line or
    data rows cut mid-token across column boundaries (synthetic unaligned rows),
    returns `([], [])` so callers can fall back cleanly.
    """
    seq = lines.splitlines() if isinstance(lines, str) else list(lines)
    for idx in range(len(seq) - 1):
        header_line = seq[idx]
        sep_line = seq[idx + 1]
        if not header_line.strip() or re.fullmatch(r"[-\s]+", header_line):
            continue
        if not re.fullmatch(r"\s*-+(?:\s+-+)+\s*", sep_line):
            continue
        dash_matches = list(re.finditer(r"-+", sep_line))
        if len(dash_matches) < 2:
            continue
        spans: list[tuple[int, Optional[int]]] = [
            (
                0 if col_idx == 0 else dash_matches[col_idx].start(),
                dash_matches[col_idx + 1].start() if col_idx + 1 < len(dash_matches) else None,
            )
            for col_idx in range(len(dash_matches))
        ]
        headers = [header_line[start:end].strip() for start, end in spans]
        rows: list[list[str]] = []
        for raw_line in seq[idx + 2:]:
            stripped = raw_line.strip()
            if re.fullmatch(r"={10,}", stripped) or re.match(r"^#\s*Collect complete\b", stripped, re.IGNORECASE):
                break
            if not stripped or re.fullmatch(r"[-\s]+", raw_line):
                continue
            if any(
                0 < start < len(raw_line) and not raw_line[start - 1].isspace()
                for start, _ in spans[1:]
            ):
                return [], []
            rows.append([raw_line[start:end].strip() for start, end in spans])
        return headers, rows
    return [], []


def parse_evpn_multihoming_bonds(text: str) -> list[dict[str, object]]:
    """Parse local bond rows from ``nv show evpn multihoming esi``.

    A local EVPN multihoming bond is UP only when it has at least one remote
    VTEP and its flags contain the ordered health sequence ``lr*bsA``.  FRR
    may insert the designated-forwarder flag ``f`` between ``r`` and ``*``;
    consequently ``lrf*bsA`` is healthy as well.  Remote-only ESI rows and
    continuation rows for additional VTEPs are intentionally ignored.
    """
    lines = text.splitlines()
    header_index = next((
        index for index, line in enumerate(lines)
        if "ESInterface" in line and "RemoteVTEPs" in line and "Flags" in line
    ), None)
    if header_index is None:
        return []
    columns = _fixed_width_columns(
        lines[header_index],
        ("ESI", "ESInterface", "NHG", "RemoteVTEPs", "Flags"),
    )
    if not columns:
        return []

    records: list[dict[str, object]] = []
    current_local: Optional[dict[str, object]] = None
    for line in lines[header_index + 1:]:
        if not line.strip() or re.fullmatch(r"[-\s]+", line):
            continue
        esi = _fixed_width_value(line, columns, "ESI")
        interface = _fixed_width_value(line, columns, "ESInterface")
        remote_value = _fixed_width_value(line, columns, "RemoteVTEPs")
        remote_vteps = [
            value for value in re.split(r"[,\s]+", remote_value)
            if value and value not in {"-", "—"}
        ]
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){9}[0-9a-f]{2}", esi, re.IGNORECASE):
            if current_local is not None and not interface and remote_vteps:
                current_local["remote_vteps"].extend(remote_vteps)
            continue
        current_local = None
        if not interface.casefold().startswith("bond"):
            continue
        flags = _fixed_width_value(line, columns, "Flags")
        current_local = {
            "interface": interface,
            "remote_vteps": remote_vteps,
            "flags": flags,
        }
        records.append(current_local)
    required_flags = {"l", "r", "*", "b", "s", "A"}
    for record in records:
        record["up"] = bool(record["remote_vteps"]) and required_flags.issubset(
            set(str(record["flags"]))
        )
    return records


def parse_clag_bonds(text: str) -> list[dict[str, object]]:
    """Parse the ``CLAG Interfaces`` fixed-width table from ``clagctl``."""
    lines = text.splitlines()
    header_index = next((
        index for index, line in enumerate(lines)
        if "Our Interface" in line and "Peer Interface" in line and "CLAG Id" in line
    ), None)
    if header_index is None:
        return []
    labels = ("Our Interface", "Peer Interface", "CLAG Id", "Conflicts", "Proto-Down Reason")
    columns = _fixed_width_columns(lines[header_index], labels)
    if not columns:
        # Older clagctl versions can omit the two diagnostic columns.
        labels = ("Our Interface", "Peer Interface", "CLAG Id")
        columns = _fixed_width_columns(lines[header_index], labels)
    if not columns:
        return []

    records: list[dict[str, object]] = []
    invalid = {"", "-", "—", "none", "n/a"}
    for line in lines[header_index + 1:]:
        if not line.strip() or re.fullmatch(r"[-\s]+", line):
            continue
        interface = _fixed_width_value(line, columns, "Our Interface")
        if not interface.casefold().startswith("bond"):
            continue
        peer_interface = _fixed_width_value(line, columns, "Peer Interface")
        clag_id = _fixed_width_value(line, columns, "CLAG Id")
        peer_valid = peer_interface.casefold() not in invalid
        id_valid = clag_id.casefold() not in invalid
        records.append({
            "interface": interface,
            "peer_interface": peer_interface,
            "clag_id": clag_id,
            "conflicts": _fixed_width_value(line, columns, "Conflicts")
            if "Conflicts" in columns else "",
            "proto_down_reason": _fixed_width_value(line, columns, "Proto-Down Reason")
            if "Proto-Down Reason" in columns else "",
            "up": peer_valid and id_valid,
        })
    return records


def parse_nv_kv(text: str) -> dict[str, str]:
    """
    解析 'nv show' 输出的表格格式：
      - 键从列 0 开始，无前导空格
      - 键与值之间用 2 个以上空格分隔
      - 以空格或短横线开头的行（表头/分隔行）跳过
    实际格式示例：
      serial-number  VN052MJMFCBNV613602H
      asic-model     Spectrum-4
      system-type    SN5610
    """
    d: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line[0] in (" ", "\t"):  # 跳过表头（前导空格）
            continue
        s = line.rstrip()
        if re.match(r"^[-\s]+$", s):           # 跳过分隔行
            continue
        parts = re.split(r"\s{2,}", s, maxsplit=1)
        if len(parts) == 2:
            key = parts[0].strip().lower()
            val = parts[1].strip()
            if key and val:
                d[key] = val
    return d


def parse_temp_table_details(text: str) -> list[dict]:
    """
    解析温度表格，保留设备返回的 Max/Crit 阈值与 State。
    表格格式：
      Name                       Cur Temp (°C)  Crit Temp  Max Temp  Min Temp  State
      -------------------------  -------------  ...
      Asic-Temp-Sensor           64.0           120.0      ...
    """
    lines = text.splitlines()
    header_index = next(
        (
            idx for idx, raw in enumerate(lines)
            if "Cur Temp" in raw or ("Name" in raw and "State" in raw)
        ),
        None,
    )
    if header_index is None:
        return []

    def _cell_float(raw_cell: str) -> Optional[float]:
        cleaned = raw_cell.strip()
        if not cleaned or cleaned.casefold() in {"n/a", "na", "none", "-"}:
            return None
        try:
            return float(cleaned)
        except ValueError:
            return None

    dash_headers, dash_rows = _parse_dash_columns(lines[header_index:])
    if len(dash_headers) >= 2 and dash_rows:
        lower_hdrs = [h.casefold() for h in dash_headers]
        cur_col = next((i for i, h in enumerate(lower_hdrs) if "cur" in h), 1)
        crit_col = next((i for i, h in enumerate(lower_hdrs) if "crit" in h), 2 if len(dash_headers) > 2 else None)
        max_col = next((i for i, h in enumerate(lower_hdrs) if "max" in h), 3 if len(dash_headers) > 3 else None)
        min_col = next((i for i, h in enumerate(lower_hdrs) if "min" in h), 4 if len(dash_headers) > 4 else None)
        state_col = next((i for i, h in enumerate(lower_hdrs) if "state" in h), 5 if len(dash_headers) > 5 else None)
        dash_results: list[dict] = []
        valid_dash = True
        for cells in dash_rows:
            if not cells[0]:
                continue
            cur_val = _cell_float(cells[cur_col]) if cur_col < len(cells) else None
            if cur_val is None:
                valid_dash = False
                break
            dash_results.append({
                "name": cells[0],
                "current": cur_val,
                "critical": _cell_float(cells[crit_col]) if crit_col is not None and crit_col < len(cells) else None,
                "maximum": _cell_float(cells[max_col]) if max_col is not None and max_col < len(cells) else None,
                "minimum": _cell_float(cells[min_col]) if min_col is not None and min_col < len(cells) else None,
                "state": cells[state_col].strip().casefold() if state_col is not None and state_col < len(cells) else "",
            })
        if valid_dash:
            return dash_results

    results = []
    for line in lines[header_index + 1:]:
        s = line.strip()
        if not s or re.match(r"^[-\s]+$", s):
            continue
        parts = re.split(r"\s{2,}", s)
        if len(parts) < 2:
            continue
        current = _cell_float(parts[1])
        if current is None:
            continue
        results.append({
            "name": parts[0].strip(),
            "current": current,
            "critical": _cell_float(parts[2]) if len(parts) > 2 else None,
            "maximum": _cell_float(parts[3]) if len(parts) > 3 else None,
            "minimum": _cell_float(parts[4]) if len(parts) > 4 else None,
            "state": parts[5].strip().casefold() if len(parts) > 5 else "",
        })
    return results


def parse_temp_table(text: str) -> list:
    """Compatibility view returning ``(sensor_name, current_temp)`` tuples."""
    return [
        (sensor["name"], sensor["current"])
        for sensor in parse_temp_table_details(text)
    ]


def parse_firmware_versions(text: str) -> tuple[str, str, str]:
    """从每张表的 Actual FW 整列提取 BIOS、SSD 和 ASIC 版本。"""
    bios = ""
    ssd = ""
    asic = ""
    actual_start = None
    actual_end = None
    for line in text.splitlines():
        actual_header = re.search(r"\bActual\s+FW\b", line)
        part_header = re.search(r"\bPart\s+Number\b", line)
        if actual_header and part_header and actual_header.start() < part_header.start():
            actual_start, actual_end = actual_header.start(), part_header.start()
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        component = parts[0].upper()
        version = (line[actual_start:actual_end].strip()
                   if actual_start is not None else parts[1])
        if component == "BIOS":
            bios = "NA" if version.casefold() == "not specified" else version
        elif component == "SSD":
            ssd = version
        elif component == "ASIC" or component.startswith(("SPECTRUM", "QUANTUM")):
            asic = version
    return bios, ssd, asic


def parse_nvl_firmware_components(text: str) -> dict[str, object]:
    bmc, fpga, erot_slots, actual_span = "", "", [], None
    na_words = {"", "n/a", "na", "not specified", "-"}
    for line in text.splitlines():
        actual, part = re.search(r"\bActual\s+FW\b", line), re.search(r"\bPart\s+Number\b", line)
        if actual and part:
            actual_span = (actual.start(), part.start()) if actual.start() < part.start() else None
            continue
        if not line.strip() or re.fullmatch(r"[-\s]+", line):
            continue
        if actual_span is not None:
            comp_raw, ver_raw = line[:actual_span[0]].strip(), line[actual_span[0]:actual_span[1]].strip()
        else:
            parts = line.split()
            if len(parts) < 2:
                continue
            comp_raw, ver_raw = parts[0].strip(), parts[1].strip()
        comp_up = comp_raw.upper()
        if comp_up == "BMC":
            bmc = "" if ver_raw.casefold() in na_words else ver_raw
        elif re.fullmatch(r"FPGA\d*", comp_up):
            fpga = "" if ver_raw.casefold() in na_words else ver_raw
        elif comp_up == "EROT" or comp_up.startswith(("EROT-", "EROT_")):
            erot_slots.append({"name": comp_raw, "actual": ver_raw})
    distinct_erot = list(dict.fromkeys(s["actual"] for s in erot_slots if s["actual"].casefold() not in na_words))
    has_erot_na = any(s["actual"].casefold() in na_words for s in erot_slots)
    erot_diverged = bool(erot_slots and (len(distinct_erot) > 1 or (distinct_erot and has_erot_na)))
    erot_ver = distinct_erot[0] if (len(distinct_erot) == 1 and not has_erot_na) else " / ".join(distinct_erot)
    return {"bmc_version": bmc, "fpga_version": fpga, "erot_version": erot_ver, "erot_slots": erot_slots, "erot_diverged": erot_diverged}


def parse_ib_devices(text: str) -> list[dict[str, object]]:
    lines = text.splitlines()
    header_idx = next((i for i, raw in enumerate(lines) if re.search(r"\bDevice\b", raw) and re.search(r"\bLID\b", raw)), None)
    raw_rows: list[tuple[str, str, str, str, str]] = []
    if header_idx is not None:
        dash_hdrs, dash_rows = _parse_dash_columns(lines[header_idx:])
        lh = [h.casefold() for h in dash_hdrs]
        if "device" in lh and "lid" in lh and dash_rows:
            d_i, t_i, g_i, l_i = lh.index("device"), (lh.index("type") if "type" in lh else -1), (lh.index("guid") if "guid" in lh else -1), lh.index("lid")
            s_i = next((i for i, h in enumerate(lh) if "subnet" in h), -1)
            for c in dash_rows:
                raw_rows.append((c[d_i] if d_i < len(c) else "", c[t_i] if 0 <= t_i < len(c) else "", c[s_i] if 0 <= s_i < len(c) else "", c[g_i] if 0 <= g_i < len(c) else "", c[l_i] if l_i < len(c) else ""))
        else:
            cols = _fixed_width_columns(lines[header_idx], ("Device", "Type", "IB Subnet", "GUID", "LID"))
            if cols:
                raw_rows = [(_fixed_width_value(ln, cols, "Device"), _fixed_width_value(ln, cols, "Type"), _fixed_width_value(ln, cols, "IB Subnet"), _fixed_width_value(ln, cols, "GUID"), _fixed_width_value(ln, cols, "LID")) for ln in lines[header_idx + 1:] if ln.strip() and not re.fullmatch(r"[-\s]+", ln)]
    if not raw_rows:
        for line in lines[header_idx + 1 if header_idx is not None else 0:]:
            s = line.strip()
            if not s or re.fullmatch(r"[-\s]+", s):
                continue
            m_full = re.match(r"^(ASIC\d+)\s+(.+?)\s+(\S+)\s+([0-9A-Fa-f:]{11,}|0x[0-9A-Fa-f]+)(?:\s+(\S+))?$", s, re.IGNORECASE)
            if m_full:
                raw_rows.append((m_full.group(1), m_full.group(2).strip(), m_full.group(3), m_full.group(4), m_full.group(5) or ""))
            elif m_min := re.match(r"^(ASIC\d+)\s+(\S+)", s, re.IGNORECASE):
                raw_rows.append((m_min.group(1), m_min.group(2), "", "", ""))
    devices: list[tuple[int, dict[str, object]]] = []
    for dev, dtype, subnet, guid, lid_raw in raw_rows:
        m_asic = re.fullmatch(r"ASIC(\d+)", dev.strip(), re.IGNORECASE)
        if not m_asic:
            continue
        lid_clean = lid_raw.strip()
        lid_val: Optional[int | str] = None
        if lid_clean and lid_clean.casefold() not in {"n/a", "na", "-", "none"}:
            try:
                lid_val = int(lid_clean, 0)
            except ValueError:
                lid_val = lid_clean
        devices.append((int(m_asic.group(1)), {"device": f"ASIC{int(m_asic.group(1))}", "type": dtype.strip(), "subnet": subnet.strip(), "guid": guid.strip(), "lid": lid_val}))
    return [item[1] for item in sorted(devices, key=lambda item: item[0])]


def parse_system_health_reason(text: str) -> str:
    lines = text.splitlines()
    idx = next((i for i, raw in enumerate(lines) if re.match(r"^\s*Health\s+issues\b", raw, re.IGNORECASE)), None)
    if idx is None:
        return ""
    body = [ln.strip() for ln in lines[idx + 1:] if ln.strip() and not re.fullmatch(r"[=\-\s]+", ln)]
    if not body:
        return ""
    if body[0].casefold() == "no data":
        return "No Data"
    if re.match(r"^Component\s+Status\b", body[0], re.IGNORECASE):
        body = body[1:]
    return "; ".join(re.sub(r"\s{2,}", ": ", item) for item in body[:8])


def parse_leakage_sensors(text: Optional[str]) -> tuple[str, list[dict[str, str]]]:
    if text is None or not text.strip() or re.search(r"^(?:Error|Invalid)\b|is not one of", text.strip(), re.IGNORECASE | re.MULTILINE):
        return "uncollected", []
    if re.search(r"^\s*No\s+Data\s*$", text.strip(), re.IGNORECASE | re.MULTILINE):
        return "na", []
    lines = text.splitlines()
    hdr_idx = next((i for i, raw in enumerate(lines) if re.search(r"\bName\b", raw) and re.search(r"\bState\b", raw)), None)
    if hdr_idx is None:
        return "uncollected", []
    sensors: list[dict[str, str]] = []
    dash_hdrs, dash_rows = _parse_dash_columns(lines[hdr_idx:])
    lh = [h.casefold() for h in dash_hdrs]
    if "name" in lh and "state" in lh and dash_rows:
        n_i, s_i = lh.index("name"), lh.index("state")
        sensors = [{"name": c[n_i].strip(), "state": c[s_i].strip().casefold()} for c in dash_rows if n_i < len(c) and s_i < len(c) and c[n_i].strip() and c[s_i].strip()]
    else:
        for raw in lines[hdr_idx + 1:]:
            s = raw.strip()
            if not s or re.fullmatch(r"[-\s]+", s):
                continue
            parts = re.split(r"\s{2,}|\t+", s, maxsplit=1)
            parts = s.split(None, 1) if len(parts) < 2 else parts
            if len(parts) == 2 and parts[0].strip() and parts[1].strip():
                sensors.append({"name": parts[0].strip(), "state": parts[1].strip().casefold()})
    return (("leak" if any(item["state"] != "ok" for item in sensors) else "ok"), sensors) if sensors else ("na", [])


def parse_nmx_status(config_text: Optional[str], apps_text: Optional[str]) -> dict[str, object]:
    cluster_state: Optional[str] = None
    if config_text is not None and str(config_text).strip():
        if cmd_m := re.search(r"^\s*nv\s+set\s+cluster\s+state\s+(enabled|disabled)\b", config_text, re.IGNORECASE | re.MULTILINE):
            cluster_state = cmd_m.group(1).casefold()
        else:
            in_cluster, cluster_indent = False, 0
            for raw in config_text.splitlines():
                if not raw.strip() or raw.lstrip().startswith("#"):
                    continue
                if m_cl := re.match(r"^(\s*)cluster\s*:\s*$", raw):
                    in_cluster, cluster_indent = True, len(m_cl.group(1))
                elif in_cluster and len(raw) - len(raw.lstrip(" ")) <= cluster_indent:
                    in_cluster = False
                elif in_cluster and (m_st := re.match(r"^\s*state\s*:\s*(enabled|disabled)\b", raw, re.IGNORECASE)):
                    cluster_state = m_st.group(1).casefold()
                    break
            if cluster_state is None and re.search(r"(?:^\s*-\s*(?:header|set)\s*:|^\s*nv\s+set\s+)", config_text, re.MULTILINE):
                cluster_state = "unset"
    apps_state, app_notes, nmx_c_active, nmx_t_active = None, [], False, False
    if apps_text is not None and str(apps_text).strip() and not re.search(r"^(?:Error|Invalid)\b|is not one of", apps_text.strip(), re.IGNORECASE | re.MULTILINE):
        if re.search(r"^\s*No\s+Data\s*$", apps_text, re.IGNORECASE | re.MULTILINE):
            apps_state = "none"
        else:
            lines = apps_text.splitlines()
            hdr_idx = next((i for i, r in enumerate(lines) if re.search(r"\bName\b", r) and re.search(r"\bStatus\b", r)), None)
            if hdr_idx is not None:
                nmx_rows: list[tuple[str, str, str]] = []
                dash_hdrs, dash_rows = _parse_dash_columns(lines[hdr_idx:])
                lh = [h.casefold() for h in dash_hdrs]
                if "name" in lh and "status" in lh and dash_rows:
                    ni, si, ai = lh.index("name"), lh.index("status"), next((i for i, h in enumerate(lh) if "additional" in h or "info" in h), -1)
                    nmx_rows = [(c[ni].strip(), c[si].strip().casefold(), c[ai].strip() if 0 <= ai < len(c) else "") for c in dash_rows if ni < len(c) and si < len(c) and c[ni].strip().casefold().startswith("nmx")]
                else:
                    for raw in lines[hdr_idx + 1:]:
                        parts = raw.strip().split() if raw.strip() and not re.fullmatch(r"[-\s]+", raw.strip()) else []
                        if len(parts) >= 2 and parts[0].casefold().startswith("nmx"):
                            nmx_rows.append((parts[0], parts[1].casefold(), " ".join(parts[2:])))
                app_notes = [f"{n}={st}" + (f" ({ad})" if ad else "") for n, st, ad in nmx_rows]
                nmx_c_active = any(n.casefold() in {"nmx-controller", "nmx_controller", "nmx-c"} and st in {"ok", "running", "active"} and "control_plane_state_unconfigured" not in ad.casefold() for n, st, ad in nmx_rows)
                nmx_t_active = any(n.casefold() in {"nmx-telemetry", "nmx_telemetry", "nmx-t"} and st in {"ok", "running", "active"} for n, st, _ in nmx_rows)
                apps_state = "none" if not nmx_rows else ("running" if all(st in {"ok", "running", "active"} for _, st, _ in nmx_rows) else "degraded")
    ha_display = "nmx-c/nmx-t" if (nmx_c_active and nmx_t_active) else ("nmx-c" if nmx_c_active else ("nmx-t" if nmx_t_active else "-"))
    display = "Yes" if (cluster_state == "enabled" and apps_state == "running") else ("No" if (cluster_state in {"disabled", "unset"} and apps_state == "none") else "-")
    detail = f"cluster.state={cluster_state or 'missing'}; apps={', '.join(app_notes) if app_notes else (apps_state or 'missing')}"
    return {"display": display, "ha": ha_display, "nmx_c": nmx_c_active, "nmx_t": nmx_t_active, "cluster_state": cluster_state or "", "apps_state": apps_state or "", "detail": detail}


def parse_cpld_slots(text: str) -> list[dict[str, object]]:
    """逐槽读取固件表的 CPLD<n> 行（R-028 V3，只读旁路，不改 BIOS/SSD/ASIC 三元组）。

    只认同一行里 ``Actual FW`` 在 ``Part Number`` 之前的表头，按这段列宽取整列原值
    （多词值完整保留，N/A 原样保留）；没有这样的表头就不读，不按首个空格截取。
    升级器的严格入口（tools/ibsw_upgrade_contract.py）不受影响。
    """
    slots: list[dict[str, object]] = []
    columns = None
    for line in text.splitlines():
        actual = re.search(r"\bActual\s+FW\b", line)
        part = re.search(r"\bPart\s+Number\b", line)
        if actual and part:
            columns = (actual.start(), part.start()) if actual.start() < part.start() else None
            source = re.search(r"\bFW\s+Source\b", line)
            source_start = source.start() if source and part and source.start() > part.start() else None
            continue
        match = re.match(r"^(CPLD(\d+))\s", line)
        if columns is None or not match:
            continue
        slots.append({
            "slot": int(match.group(2)),
            "name": match.group(1),
            "actual": line[columns[0]:columns[1]].strip(),
            "part": line[columns[1]:source_start].strip() if source_start else line[columns[1]:].strip(),
            "source": line[source_start:].strip() if source_start else "",
        })
    return sorted(slots, key=lambda slot: int(slot["slot"]))


def cpld_slot_label(slot: dict) -> str:
    """一槽的短串段：型号去前导 0 _ 版本去 REV；N/A 写成 CPLD<n>=N/A；其它原值照写。"""
    actual = str(slot.get("actual") or "")
    if actual.casefold() in {"n/a", ""}:
        return f"CPLD{slot['slot']}={actual or 'N/A'}"
    match = re.fullmatch(r"CPLD(\d+)_REV(\S+)", actual, re.IGNORECASE)
    if not match:
        return actual
    return f"{int(match.group(1))}_{match.group(2)}"


def cpld_short_text(slots: list[dict]) -> str:
    """按槽序、首次出现位置用「/」连接；型号与版本都相同的槽只写一次。"""
    seen: list[str] = []
    for slot in slots:
        label = cpld_slot_label(slot)
        if label not in seen or label.startswith("CPLD"):
            seen.append(label)
    return "/".join(seen)


def cpld_full_text(slots: list[dict]) -> str:
    """可复制的完整逐槽串：每槽 CPLD<n>=<Actual FW 原值>，空格分隔。"""
    return " ".join(f"CPLD{slot['slot']}={slot['actual']}" for slot in slots)


def parse_ntp_sync(text: str) -> Optional[bool]:
    """从 timedatectl 解析系统时钟同步状态。"""
    match = re.search(
        r"^\s*System clock synchronized:\s*(yes|no)\s*$",
        text,
        re.IGNORECASE | re.MULTILINE,
    )
    if not match:
        return None
    return match.group(1).lower() == "yes"


def parse_cpu_use(text: str) -> Optional[float]:
    """解析 top 的 CPU idle；多帧输出取最后一帧。"""
    idle_values: list[float] = []
    for line in text.splitlines():
        match = re.search(r"([0-9]+(?:[.,][0-9]+)?)\s*%?\s*(?:id|idle)\b", line, re.IGNORECASE)
        if match and ("cpu" in line.lower() or "%cpu" in line.lower()):
            idle_values.append(float(match.group(1).replace(",", ".")))
    if not idle_values:
        return None
    return max(0.0, min(100.0, 100.0 - idle_values[-1]))


def parse_disk_use(text: str) -> Optional[int]:
    """解析单个 ``df -P <path>`` 输出中的 Use%。"""
    for line in reversed(text.splitlines()):
        matches = re.findall(r"(\d+)%", line)
        if matches:
            return int(matches[-1])
    return None


def parse_archive_time_utc(path: Path) -> Optional[datetime]:
    """从 YYYYMMDD-HHMM 归档名解析采集批次的 UTC 时间。"""
    match = re.match(
        r"^(\d{8})-(\d{4})(?:[-_](?:air|prod|production))?(?:\.tar\.gz)?$",
        path.name, re.IGNORECASE,
    )
    if not match:
        return None
    try:
        return datetime.strptime(
            match.group(1) + match.group(2), "%Y%m%d%H%M"
        ).replace(tzinfo=SOURCE_TZ)
    except ValueError:
        return None


def format_collection_batch_time(value: Optional[datetime]) -> str:
    """Format an archive batch timestamp in the project display timezone."""
    if value is None:
        return ""
    return value.astimezone(DISPLAY_TZ).strftime("%Y-%m-%d %H:%M:%S")


def parse_timedate_timezone(text: str):
    """从 timedatectl 输出读取设备配置的时区；无法识别时返回 None。"""
    match = re.search(r"^\s*Time zone:\s+(\S+)", text, re.MULTILINE)
    if not match:
        return None
    try:
        return ZoneInfo(match.group(1))
    except (KeyError, ValueError):
        # 精简系统可能缺少 zoneinfo 数据，继续尝试括号内的 +0800 偏移。
        offset_match = re.search(
            r"^\s*Time zone:.*\([^)]+,\s*([+-])(\d{2})(\d{2})\)",
            text,
            re.MULTILINE,
        )
        if not offset_match:
            return None
        minutes = int(offset_match.group(2)) * 60 + int(offset_match.group(3))
        if offset_match.group(1) == "-":
            minutes = -minutes
        return timezone(timedelta(minutes=minutes))


def convert_collect_time(
    value: str,
    expected_utc: Optional[datetime] = None,
    device_tz=None,
) -> str:
    """把设备写入的采集时间规范为页面时区。

    不同交换机可能把 ``date`` 输出为 UTC 或项目本地时间。若归档批次时间
    可用，则分别按 UTC 和 DISPLAY_TZ 解释原值，选择与批次时间最接近者，
    从而避免已经是 UTC+8 的 Ethernet 时间再次加八小时。
    """
    value = value.strip()
    try:
        naive_time = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return value
    if device_tz is not None:
        return naive_time.replace(tzinfo=device_tz).astimezone(DISPLAY_TZ).strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    utc_candidate = naive_time.replace(tzinfo=SOURCE_TZ)
    local_candidate = naive_time.replace(tzinfo=DISPLAY_TZ).astimezone(SOURCE_TZ)
    source_time = utc_candidate
    if expected_utc is not None:
        source_time = min(
            (utc_candidate, local_candidate),
            key=lambda candidate: abs((candidate - expected_utc).total_seconds()),
        )
    return source_time.astimezone(DISPLAY_TZ).strftime("%Y-%m-%d %H:%M:%S")


def parse_disk_filesystems(text: str) -> dict[str, int]:
    """解析 ``df -PT``，返回真实文件系统的 {挂载点: 使用率}。

    根文件系统始终保留；其他 tmpfs、proc、sysfs 等内存/虚拟文件系统不属于
    磁盘分区，因此不会进入 Switch Status。loop 设备通常是 snap、镜像或只读
    挂载，也不作为设备磁盘容量展示。
    """
    pseudo_types = {
        "tmpfs", "devtmpfs", "proc", "sysfs", "devpts", "cgroup",
        "cgroup2", "securityfs", "pstore", "debugfs", "tracefs",
        "configfs", "fusectl", "mqueue", "hugetlbfs", "ramfs",
        "efivarfs", "squashfs", "nsfs", "autofs",
    }
    # Cumulus Linux mounts internal system images below /mnt. They are not
    # operator-managed data partitions and only add noise to Disk Use.
    hidden_mountpoints = {"/mnt/cl-etc", "/mnt/cl-system-2"}
    result: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 7 or parts[0].lower() == "filesystem":
            continue
        device = parts[0]
        fs_type = parts[1].lower()
        mountpoint = parts[-1]
        use_match = re.fullmatch(r"(\d+)%", parts[-2])
        if not use_match:
            continue
        if device.startswith("/dev/loop"):
            continue
        if mountpoint in hidden_mountpoints:
            continue
        if mountpoint != "/" and fs_type in pseudo_types:
            continue
        result[mountpoint] = int(use_match.group(1))
    return result


def parse_memory_use(text: str) -> Optional[float]:
    """解析 ``free -b``/``free -h``，按 total-available 计算使用率。"""
    def memory_value(value: str) -> float:
        match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([KMGTPE]?)(?:i?B?)?", value, re.IGNORECASE)
        if not match:
            raise ValueError(value)
        scale = "KMGTPE".find(match.group(2).upper()) + 1 if match.group(2) else 0
        return float(match.group(1)) * (1024 ** scale)

    for line in text.splitlines():
        if not re.match(r"^\s*Mem:\s+", line, re.IGNORECASE):
            continue
        values = line.split()[1:]
        try:
            total = memory_value(values[0])
            used = total - memory_value(values[5]) if len(values) >= 6 else memory_value(values[1])
        except (ValueError, IndexError):
            return None
        if total <= 0:
            return None
        return max(0.0, min(100.0, used * 100.0 / total))
    return None


def parse_transceiver_temperatures(
    text: str,
) -> dict[str, tuple[float, Optional[float]]]:
    """解析模块当前温度及high alarm threshold，单位均为摄氏度。

    detail输出为缩进的YAML风格文本。顶层键是模块名（例如 ``sw72``
    或 ``swp1``），模块的 ``temperature`` 块内还有一个同名数值字段。
    一个模块可能服务多个breakout接口，因此这里只保存模块到温度的映射，
    接口展开由 ``transceiver_reading_for_interface`` 处理。
    """
    results: dict[str, tuple[float, Optional[float]]] = {}
    module = ""
    in_temperature = False
    current: Optional[float] = None
    high_threshold: Optional[float] = None

    def save_reading() -> None:
        if module and current is not None:
            results[module.lower()] = (current, high_threshold)

    for line in text.splitlines():
        top = re.match(r"^(\S+):\s*$", line)
        if top:
            save_reading()
            module = top.group(1)
            in_temperature = False
            current = None
            high_threshold = None
            continue
        if not module:
            continue
        if re.match(r"^\s{2}temperature\s*:\s*$", line, re.IGNORECASE):
            in_temperature = True
            continue
        if in_temperature:
            value = re.match(
                r"^\s{4,}temperature\s*:\s*([-+]?\d+(?:\.\d+)?)\s*(?:°?\s*C)?\s*$",
                line,
                re.IGNORECASE,
            )
            if value:
                current = float(value.group(1))
                continue
            high = re.match(
                r"^\s{4,}high-alarm-threshold\s*:\s*([-+]?\d+(?:\.\d+)?)\s*(?:°?\s*C)?\s*$",
                line,
                re.IGNORECASE,
            )
            if high:
                high_threshold = float(high.group(1))
                continue
            elif line.strip() and len(line) - len(line.lstrip()) <= 2:
                save_reading()
                in_temperature = False

    save_reading()
    return results


def transceiver_module_for_interface(interface: str) -> str:
    """把breakout接口名规范化为其共享的物理模块名。"""
    name = interface.strip().lower()
    for pattern in (r"^(swp\d+)s\d+$", r"^(sw\d+)p\d+$"):
        match = re.match(pattern, name)
        if match:
            return match.group(1)
    return name


def _resolve_host_dict_key(hostname: str, data_by_host: Mapping[str, object], what: str) -> str:
    if hostname in data_by_host:
        return hostname
    same = short_name_matches(hostname, data_by_host, what)
    if len(same) > 1:
        return ""
    if same:
        return same[0]
    target = "-" + hostname.lower()
    return next((c for c in data_by_host if c.lower().endswith(target)), "")


def transceiver_reading_for_interface(
    hostname: str,
    interface: str,
    temps_by_host: dict[str, dict[str, tuple[float, Optional[float]]]],
    *,
    resolved_host_key: Optional[str] = None,
) -> Optional[tuple[float, Optional[float]]]:
    """Look up transceiver temperature and high-alarm threshold for one switch port."""
    host_key = resolved_host_key if resolved_host_key is not None else _resolve_host_dict_key(hostname, temps_by_host, "temperature data")
    if not host_key:
        return None
    return temps_by_host[host_key].get(transceiver_module_for_interface(interface))


def _is_neg_inf_dbm(raw_val: str) -> bool:
    return bool(re.search(r"(?:/\s*)?-\s*inf\s*dBm\b", raw_val.strip(), re.IGNORECASE))


def _extract_dbm_value(raw_val: str) -> Optional[float]:
    m = re.search(r"(?:/\s*)?([-+]?(?:\d+(?:\.\d+)?|inf|nan))\s*dBm\b", raw_val.strip(), re.IGNORECASE)
    val = float(m.group(1)) if m else float("nan")
    return val if math.isfinite(val) else None


def _empty_lane() -> dict[str, object]:
    return {"rx_dbm": None, "rx_high": None, "rx_low": None, "tx_dbm": None, "tx_high": None, "tx_low": None, "rx_los": False, "rx_no_light": False, "tx_no_light": False}


def parse_transceiver_signals(text: str) -> dict[str, dict[str, object]]:
    modules: dict[str, dict[str, object]] = {}
    cur_mod: Optional[dict[str, object]] = None
    cur_ch: Optional[dict[str, object]] = None
    cur_dir, mod_defaults = "", {}

    def _finish_mod() -> None:
        if cur_mod is None:
            return
        chs: dict[int, dict[str, object]] = cur_mod["channels"]  # type: ignore[assignment]
        for ch_rec in chs.values():
            for key_name, dval in mod_defaults.items():
                if ch_rec.get(key_name) is None and dval is not None:
                    ch_rec[key_name] = dval
        st_fold, diag_fold, cable_fold = str(cur_mod.get("status") or "").casefold(), str(cur_mod.get("diagnostics_status") or "").casefold(), str(cur_mod.get("cable_type") or "").casefold()
        present = st_fold not in {"removed", "absent", "not present", "non present"} and "non present" not in diag_fold
        is_copper = bool(re.search(r"copper|passive|dac|backplane|cartridge|no separable", cable_fold))
        cur_mod["present"] = present
        cur_mod["optical"] = bool(present and not is_copper and (chs or "optical" in cable_fold or "aoc" in cable_fold))
        modules[str(cur_mod["module"])] = cur_mod

    for line in text.splitlines():
        top = re.match(r"^(?:Port\s+)?([A-Za-z0-9_.-]+)\s*:?\s*$", line)
        if top and not line.startswith(" ") and (line.rstrip().endswith(":") or line.lower().startswith("port ")):
            _finish_mod()
            cur_mod = {"module": top.group(1).lower(), "status": "", "diagnostics_status": "", "cable_type": "", "channels": {}}
            cur_ch, cur_dir, mod_defaults = None, "", {}
            continue
        if cur_mod is None or not line.strip():
            continue
        ind, s = len(line) - len(line.lstrip(" ")), line.strip()
        if m_ch := re.match(r"^channel-(\d+)\s*:\s*$", s, re.IGNORECASE):
            cur_ch, cur_dir = cur_mod["channels"].setdefault(int(m_ch.group(1)), _empty_lane()), ""  # type: ignore[index]
            continue
        if re.match(r"^(rx|tx)-power\s*:\s*$", s, re.IGNORECASE):
            cur_dir = s[:2].lower()
            cur_ch = cur_ch or cur_mod["channels"].setdefault(1, _empty_lane())  # type: ignore[index]
            continue
        if ind <= 4 and s.endswith(":"):
            cur_dir, cur_ch = "", (None if ind <= 2 else cur_ch)
            continue
        if ":" not in s:
            continue
        k, v = (p.strip() for p in s.split(":", 1))
        k = k.casefold()
        if ind <= 4 and cur_ch is None:
            if k in {"status", "diagnostics-status", "cable-type"}:
                cur_mod[k.replace("-", "_")] = v
            if m_fc := re.match(r"^ch(?:annel)?[-_]?(\d+)[-_](rx|tx)[-_]power$", k):
                lane = cur_mod["channels"].setdefault(int(m_fc.group(1)), _empty_lane())  # type: ignore[index]
                if (dbm := _extract_dbm_value(v)) is not None:
                    lane[f"{m_fc.group(2)}_dbm"] = dbm
                elif _is_neg_inf_dbm(v):
                    lane[f"{m_fc.group(2)}_no_light"] = True
            if (m_ft := re.match(r"^(rx|tx)[-_]power[-_](high|low)[-_](warn|alarm)[-_]thresh(?:old)?$", k)) and (dbm := _extract_dbm_value(v)) is not None:
                sk = f"{m_ft.group(1)}_{m_ft.group(2)}"
                if m_ft.group(3) == "warn" or mod_defaults.get(sk) is None:
                    mod_defaults[sk] = dbm
        elif cur_ch is not None:
            if k == "rx-los" and v.casefold() == "true":
                cur_ch["rx_los"] = True
            elif cur_dir in {"rx", "tx"} and k == "power" and _is_neg_inf_dbm(v):
                cur_ch[f"{cur_dir}_no_light"] = True
            elif cur_dir in {"rx", "tx"} and (dbm := _extract_dbm_value(v)) is not None:
                if k == "power":
                    cur_ch[f"{cur_dir}_dbm"] = dbm
                elif k.startswith(("high-warn-thresh", "high-alarm-thresh")) and (k.startswith("high-warn") or cur_ch[f"{cur_dir}_high"] is None):
                    cur_ch[f"{cur_dir}_high"] = dbm
                elif k.startswith(("low-warn-thresh", "low-alarm-thresh")) and (k.startswith("low-warn") or cur_ch[f"{cur_dir}_low"] is None):
                    cur_ch[f"{cur_dir}_low"] = dbm
    _finish_mod()
    return modules


def _select_interface_channels(interface: str, channels: dict[int, dict[str, object]], sibling_ports) -> list[tuple[int, dict[str, object]]]:
    ordered = sorted(channels.items(), key=lambda item: item[0])
    total, name = len(ordered), interface.strip().lower()
    if total <= 1:
        return ordered
    if m_nv := re.match(r"^(sw\d+)p(\d+)$", name):
        base, sub_1based = m_nv.group(1), int(m_nv.group(2))
        max_sub = max([sub_1based, *(int(m.group(1)) for p in sibling_ports if (m := re.match(rf"^{re.escape(base)}p(\d+)$", str(p).strip().lower())))])
        splits = 1 if max_sub <= 1 else (2 if max_sub <= 2 else (4 if max_sub <= 4 else 8))
        if splits > 1 and total >= splits and total % splits == 0:
            w = total // splits
            return ordered[(sub_1based - 1) * w:sub_1based * w] or ordered
    elif m_cum := re.match(r"^(swp\d+)s(\d+)$", name):
        base, sub_0based = m_cum.group(1), int(m_cum.group(2))
        sib_subs = [int(m.group(1)) for p in sibling_ports if (m := re.match(rf"^{re.escape(base)}s(\d+)$", str(p).strip().lower()))]
        needed = max([sub_0based, *sib_subs]) + 1
        splits = 1 if (needed <= 1 and not sib_subs) else (2 if needed <= 2 else (4 if needed <= 4 else 8))
        if splits > 1 and total >= splits and total % splits == 0:
            w = total // splits
            return ordered[sub_0based * w:(sub_0based + 1) * w] or ordered
    return ordered


def evaluate_interface_signal(
    hostname: str, interface: str, signals_by_host: Optional[dict[str, dict[str, dict[str, object]]]],
    *, raw_state: str = "up", alive: bool = True, sibling_ports=(), resolved_host_key: Optional[str] = None,
) -> tuple[str, str, str]:
    if not alive or not signals_by_host:
        return "-", "sig-na", ""
    host_key = resolved_host_key if resolved_host_key is not None else _resolve_host_dict_key(hostname, signals_by_host, "optical DOM")
    if not host_key:
        return "-", "sig-na", ""
    mod = signals_by_host.get(host_key, {}).get(transceiver_module_for_interface(interface))
    if not mod or not mod.get("present") or not mod.get("optical"):
        return "-", "sig-na", ""
    channels = mod.get("channels") if isinstance(mod.get("channels"), dict) else {}
    selected = _select_interface_channels(interface, channels, sibling_ports) if channels else []
    if not selected:
        return "?", "sig-unk", "Optical module missing channel DOM readings"
    def _fmt_dbm(v: object, zero_light: bool) -> str:
        if v is None:
            return "-inf" if zero_light else "n/a"
        fv = float(v)
        return f"{fv:.2f}" if math.isfinite(fv) else ("-inf" if fv < 0 else "n/a")

    tip_parts, has_high, has_low, incomplete = [], False, False, False
    connected = str(raw_state or "").strip().casefold() in {"up", "active", "linkup", "init", "armed"}
    for ch_num, ch in selected:
        rx_v, tx_v, rx_hi, rx_lo, tx_hi, tx_lo = ch.get("rx_dbm"), ch.get("tx_dbm"), ch.get("rx_high"), ch.get("rx_low"), ch.get("tx_high"), ch.get("tx_low")
        rx_zero = bool(ch.get("rx_no_light")) or (rx_v is not None and float(rx_v) == float("-inf"))
        tx_zero = bool(ch.get("tx_no_light")) or (tx_v is not None and float(tx_v) == float("-inf"))
        rx_fin = float(rx_v) if (rx_v is not None and math.isfinite(float(rx_v))) else None
        tx_fin = float(tx_v) if (tx_v is not None and math.isfinite(float(tx_v))) else None
        tip_parts.append(f"Ch{ch_num}: RX {_fmt_dbm(rx_fin, rx_zero)} / TX {_fmt_dbm(tx_fin, tx_zero)} dBm")
        if (rx_fin is None and not rx_zero) or (tx_fin is None and not tx_zero) or any(x is None for x in (rx_hi, rx_lo, tx_hi, tx_lo)):
            incomplete = True
            has_high = has_high or bool(rx_fin is not None and rx_hi is not None and rx_fin > float(rx_hi)) or bool(tx_fin is not None and tx_hi is not None and tx_fin > float(tx_hi))
        else:
            has_high = has_high or bool(rx_fin is not None and rx_fin > float(rx_hi)) or bool(tx_fin is not None and tx_fin > float(tx_hi))
            has_low = has_low or rx_zero or tx_zero or bool(rx_fin is not None and rx_fin < float(rx_lo)) or bool(tx_fin is not None and tx_fin < float(tx_lo))
    tooltip = "\n".join(tip_parts)
    if has_high and has_low and connected:
        return "H/L", "sig-bad", tooltip
    if has_high:
        return "H", "sig-bad", tooltip
    if not connected:
        return ("?", "sig-unk", tooltip) if incomplete else (("-", "sig-na", f"{tooltip}\n(Port {raw_state or 'down'} disconnected; low optical power ignored)") if has_low else ("N", "sig-ok", tooltip))
    return ("L", "sig-bad", tooltip) if has_low else (("?", "sig-unk", tooltip) if incomplete else ("N", "sig-ok", tooltip))


def parse_inventory(text: str, *, is_nvl: bool = False) -> dict:
    """
    解析 nv show platform inventory，提取 PSU 和 FAN 状态。
    表格格式：
      Component   HW Version  Model  Serial  State  Type
      PSU1        A3          ...    ...     ok     psu
      PSU1/FAN1   ...         ...    ...     ok     fan
      FAN1        ...         ...    ...     ok     fan
    """
    lines = text.splitlines()
    header_index = None
    header_kind = None
    for index, line in enumerate(lines):
        fields = line.split()
        explicit_component_header = False
        try:
            component_index = fields.index("Component")
            state_index = fields.index("State")
            type_index = fields.index("Type")
            explicit_component_header = component_index < state_index < type_index
        except ValueError:
            pass
        unnamed_component_header = (
            fields == ["HW", "Version", "Model", "Serial", "State", "Type"]
            and index + 1 < len(lines)
            and len(lines[index + 1].split()) == 6
            and all(
                re.fullmatch(r"-+", separator)
                for separator in lines[index + 1].split()
            )
        )
        if explicit_component_header or unnamed_component_header:
            header_index = index
            header_kind = "explicit" if explicit_component_header else "unnamed"
            break

    components = []
    component_metadata = []
    if header_index is not None:
        dash_headers, dash_rows = _parse_dash_columns(lines[header_index:])
        used_dash = False
        if len(dash_headers) >= 5 and dash_rows:
            lower_hdrs = [h.casefold() for h in dash_headers]
            model_col = lower_hdrs.index("model") if "model" in lower_hdrs else len(dash_headers) - 4
            serial_col = lower_hdrs.index("serial") if "serial" in lower_hdrs else len(dash_headers) - 3
            state_col = lower_hdrs.index("state") if "state" in lower_hdrs else len(dash_headers) - 2
            type_col = lower_hdrs.index("type") if "type" in lower_hdrs else len(dash_headers) - 1
            if all(cells[state_col] and cells[type_col] for cells in dash_rows):
                used_dash = True
                for cells in dash_rows:
                    name_val = cells[0]
                    state_val = re.sub(r"\s+", " ", cells[state_col]).strip().casefold()
                    type_val = cells[type_col].strip().casefold()
                    if not name_val or type_val not in {"psu", "fan"} or not state_val:
                        continue
                    model_val = (cells[model_col].strip().casefold() if 0 <= model_col < len(cells) else "") or "n/a"
                    serial_val = (cells[serial_col].strip().casefold() if 0 <= serial_col < len(cells) else "") or "n/a"
                    components.append({
                        "name": name_val,
                        "type": type_val,
                        "state": state_val,
                    })
                    component_metadata.append((model_val, serial_val))

        if not used_dash:
            for line in lines[header_index + 1:]:
                if not line.strip() or re.match(r"^[-\s]+$", line):
                    continue
                fields = line.split()
                if len(fields) < 6 or (header_kind == "unnamed" and len(fields) != 6):
                    continue
                type_value = fields[-1].casefold()
                if (
                    header_kind == "explicit"
                    and len(fields) >= 7
                    and fields[-3].casefold() == "not"
                    and fields[-2].casefold() == "ok"
                ):
                    state_value = "not ok"
                    model_value = fields[-5].casefold()
                    serial_value = fields[-4].casefold()
                else:
                    state_value = fields[-2].casefold()
                    model_value = fields[-4].casefold()
                    serial_value = fields[-3].casefold()
                if type_value not in {"psu", "fan"} or not state_value:
                    continue
                components.append({
                    "name": fields[0],
                    "type": type_value,
                    "state": state_value,
                })
                component_metadata.append((model_value, serial_value))

    identified_psu = any(
        component["type"] == "psu" and (model != "n/a" or serial != "n/a")
        for component, (model, serial) in zip(components, component_metadata)
    )
    if identified_psu:
        for component, (model, serial) in zip(components, component_metadata):
            if (
                component["type"] == "psu"
                and component["state"] == "ok"
                and model == "n/a"
                and serial == "n/a"
            ):
                component["state"] = "absent"

    if is_nvl:
        absent_states = {"n/a", "na", "absent", "not present", "not-present", "none", "-", "removed"}
        for kind_name in ("psu", "fan"):
            has_real = any(
                comp["type"] == kind_name and (m != "n/a" or s != "n/a" or comp["state"] == "ok")
                for comp, (m, s) in zip(components, component_metadata)
            )
            if not has_real:
                kept_pairs = [
                    (comp, meta)
                    for comp, meta in zip(components, component_metadata)
                    if not (comp["type"] == kind_name and comp["state"] in absent_states)
                ]
                components = [p[0] for p in kept_pairs]
                component_metadata = [p[1] for p in kept_pairs]

    counts = {"psu_ok": 0, "psu_fail": 0, "fan_ok": 0, "fan_fail": 0}
    for component in components:
        state_group = "ok" if component["state"] == "ok" else "fail"
        counts[f'{component["type"]}_{state_group}'] += 1
    return {"inventory_components": components, **counts}


def parse_info_file(
    hostname: str,
    content: str,
    expected_collect_utc: Optional[datetime] = None,
    *,
    family: str = "",
) -> dict:
    """解析单个 .info 文件（ETH 或 IB），返回结构化信息字典。

    ``family``（ETH/IB/NVL）是设备所在 CSV 列表的族；给出时接口口名规则按它选，
    不按采集头的 ``Switch Type``（R-027，v3.1.6 指导 8.13：CSV 是 ib、采集头写成
    NVLINK 的设备仍按 ``sw*`` 计口）。采集头原值留在 ``collected_sw_type``。
    """
    info: dict = {
        "hostname": hostname, "sw_type": "UNKNOWN", "system_type": "",
        "collect_time": "", "collection_attempt_time": "", "collection_error": "",
        "version": "", "health": "unknown", "system_health_reason": "",
        "temperature": [], "temperature_details": [], "temp_max": None,
        "transceiver_temps": {}, "transceiver_signals": {},
        "interfaces_up": 0, "interfaces_total": 0, "interfaces_down": [], "interfaces_down_count": 0,
        "bgp_established": 0, "bgp_total": 0,
        "evpn_bond_up": 0, "evpn_bond_total": 0, "evpn_bond_details": [],
        "mlag_bond_up": 0, "mlag_bond_total": 0, "mlag_bond_details": [],
        "ib_asic_count": 0, "ib_asic_type": "", "ib_devices": [], "ib_guids": [],
        "model": "", "serial": "", "asic": "",
        "bios_version": "", "ssd_version": "", "asic_version": "",
        "bmc_version": "", "fpga_version": "", "erot_version": "", "erot_slots": [], "erot_diverged": False,
        "leakage_status": "uncollected", "leakage_sensors": [],
        "nmx_status": "-", "nmx_ha": "", "nmx_c": None, "nmx_t": None, "nmx_detail": "",
        "asic_temperatures": [], "psu_temperatures": [],
        "asic_temperature_details": [], "psu_temperature_details": [],
        "cpu_use": None, "disk_use": {}, "mem_use": None, "ntp_sync": None, "uptime": "",
        "psu_ok": 0, "psu_fail": 0, "fan_ok": 0, "fan_fail": 0, "inventory_components": [],
    }

    # ── 文件头块 ──────────────────────────────────────────────────────────────
    m = re.search(r"Switch Type:\s+(\w+)\s*(?:\(([^)]+)\))?", content)
    if m:
        info["sw_type"]     = m.group(1)
        info["system_type"] = m.group(2) or ""
        # 兼容旧 .info 文件：MSN* 和 AIR VX 曾被采集器写成 UNKNOWN。
        # VX 是虚拟 Ethernet 交换机，接口/BGP/资源均按 ETH 规则解析；
        # health 则保留 nv show system health 的原始结果（包括 Not OK）。
        if info["sw_type"] == "UNKNOWN" and re.match(
            r"(?:MSN|VX$)", info["system_type"], re.IGNORECASE,
        ):
            info["sw_type"] = "ETH"
        # 规范化：sw-info.sh 写入 NVLINK，统一改为 NVL
        if info["sw_type"] == "NVLINK":
            info["sw_type"] = "NVL"
    if family:
        info["collected_sw_type"] = info["sw_type"]
        info["sw_type"] = family
    secs = split_sections(content)
    device_tz = parse_timedate_timezone(secs.get("timedatectl", ""))
    m = re.search(r"Collect Time:\s+(.+)", content)
    if m:
        info["collect_time"] = convert_collect_time(
            m.group(1), expected_collect_utc, device_tz
        )

    # ── nv show platform ──────────────────────────────────────────────────────
    # 实际格式（多空格分隔，键无前导空格）：
    #   serial-number  VN052MJMFCBNV613602H
    #   asic-model     Spectrum-4
    #   system-type    SN5610
    plat = parse_nv_kv(secs.get("nv show platform", ""))
    info["model"]  = plat.get("system-type") or info["system_type"] or ""
    info["serial"] = plat.get("serial-number", "")
    info["asic"]   = plat.get("asic-model", "")

    # ── nv show platform inventory ─────────────────────────────────────────
    sn2201_m_hw = is_sn2201_m_model(info)
    is_nvl_hw = info["sw_type"] == "NVL" or bool(re.search(r"_LD\b|^N5\d", info["model"], re.IGNORECASE))
    inv = parse_inventory(secs.get("nv show platform inventory", ""), is_nvl=is_nvl_hw)
    info["psu_ok"] = 0 if sn2201_m_hw else inv["psu_ok"]
    info["psu_fail"] = 0 if sn2201_m_hw else inv["psu_fail"]
    info["fan_ok"], info["fan_fail"] = inv["fan_ok"], inv["fan_fail"]
    info["inventory_components"] = [c for c in inv["inventory_components"] if str(c.get("type") or "").casefold() != "psu"] if sn2201_m_hw else inv["inventory_components"]

    # ── nv show system version ────────────────────────────────────────────────
    # 实际格式（多空格分隔）：
    #   product-release  5.16.5
    ver_kv = parse_nv_kv(secs.get("nv show system version", ""))
    info["version"] = ver_kv.get("product-release", "")

    # ── nv show platform firmware ────────────────────────────────────────────
    fw_sec = secs.get("nv show platform firmware", "")
    (
        info["bios_version"],
        info["ssd_version"],
        info["asic_version"],
    ) = parse_firmware_versions(fw_sec)
    # R-028 V3: every CPLD<n> slot's raw Actual FW, beside the unchanged triple.
    info["cpld_slots"] = parse_cpld_slots(fw_sec)
    info.update(parse_nvl_firmware_components(fw_sec))

    # fallback: nv show system image 的 description 字段
    if not info["version"]:
        for line in secs.get("nv show system image", "").splitlines():
            m2 = re.match(r"^\s+description\s+(.+)", line)
            if m2:
                info["version"] = m2.group(1).strip()
                break

    # ── Linux resource usage ─────────────────────────────────────────────────
    # 新采集命令使用稳定、可机器解析的格式；同时兼容尚未更新的旧归档。
    cpu_text = (
        secs.get("env LC_ALL=C top -bn2 -d 1", "")
        or secs.get("LC_ALL=C top -bn2 -d 1", "")
        or secs.get("top -bn2 -d 1", "")
    )
    info["cpu_use"] = parse_cpu_use(cpu_text)
    info["disk_use"] = parse_disk_filesystems(secs.get("df -PT", ""))
    if not info["disk_use"]:
        # 兼容旧采集归档中分别查询 / 和 /var 或使用 df -h 的格式。
        root_use = parse_disk_use(secs.get("df -P /", ""))
        var_use = parse_disk_use(secs.get("df -P /var", ""))
        if root_use is None:
            root_use = parse_disk_use(secs.get("df -h", ""))
        if root_use is not None:
            info["disk_use"]["/"] = root_use
        if var_use is not None:
            info["disk_use"]["/var"] = var_use
    info["mem_use"] = parse_memory_use(
        secs.get("free -b", "") or secs.get("free -h", "")
    )
    info["ntp_sync"] = parse_ntp_sync(secs.get("timedatectl", ""))
    info["uptime"] = secs.get("uptime -p", "").strip().splitlines()[0] \
        if secs.get("uptime -p", "").strip() else ""

    # ── nv show system health ─────────────────────────────────────────────────
    # 实际格式：status      OK
    health_sec = secs.get("nv show system health", "")
    health_kv = parse_nv_kv(health_sec)
    health = health_kv.get("status", "unknown").strip().lower()
    info["health"] = health if health in {"ok", "", "unknown", "n/a", "missing"} else "not ok"
    # R-027 V2：红桶 Health 悬停显示采集原值（如 FATAL）；只是旁路展示事实，
    # 不改上面 C4 的 health 语义，也不参与 switch-status 的 High 判断。
    info["health_raw"] = health_kv.get("status", "").strip()
    info["system_health_reason"] = parse_system_health_reason(health_sec)
    if info["sw_type"] == "NVL":
        info["leakage_status"], info["leakage_sensors"] = parse_leakage_sensors(secs.get("nv show platform environment leakage"))
        nmx = parse_nmx_status(secs.get("nv config show"), secs.get("nv show cluster apps running"))
        info.update({"nmx_status": str(nmx["ha"]), "nmx_ha": str(nmx["ha"]), "nmx_c": bool(nmx["nmx_c"]), "nmx_t": bool(nmx["nmx_t"]), "nmx_legacy_display": str(nmx["display"]), "nmx_detail": str(nmx["detail"])})

    # ── nv show platform environment temperature ──────────────────────────────
    temperature_details = parse_temp_table_details(secs.get("nv show platform environment temperature", ""))
    if sn2201_m_hw:
        temperature_details = [s for s in temperature_details if not re.search(r"\bPSU(?:\d+)?(?:[-_/ ]|$)", s["name"], re.IGNORECASE)]
    temps = [(sensor["name"], sensor["current"]) for sensor in temperature_details]
    info["temperature"], info["temperature_details"] = temps, temperature_details
    info["asic_temperatures"] = [v for name, v in temps if re.search(r"\bASIC", name, re.IGNORECASE)]
    info["psu_temperatures"] = [] if sn2201_m_hw else [v for name, v in temps if re.search(r"\bPSU(?:\d+)?(?:[-_/ ]|$)", name, re.IGNORECASE)]
    info["asic_temperature_details"] = [s for s in temperature_details if re.search(r"\bASIC", s["name"], re.IGNORECASE)]
    info["psu_temperature_details"] = [] if sn2201_m_hw else [s for s in temperature_details if re.search(r"\bPSU(?:\d+)?(?:[-_/ ]|$)", s["name"], re.IGNORECASE)]
    if temps:
        info["temp_max"] = max(v for _, v in temps)
    if sn2201_m_hw and info["health"] == "not ok" and info["fan_fail"] == 0 and _is_psu_only_health_reason(info) and not any(str(s.get("state") or "").strip().casefold() not in {"", "ok", "normal"} for s in info["asic_temperature_details"]):
        info["health"] = "ok"

    # ── nv show platform transceiver detail ──────────────────────────────────
    xcvr_sec = secs.get("nv show platform transceiver detail", "")
    info["transceiver_temps"] = parse_transceiver_temperatures(xcvr_sec)
    info["transceiver_signals"] = parse_transceiver_signals(xcvr_sec)

    # ── nv show interface ─────────────────────────────────────────────────────
    up = 0; total = 0; downs: list[str] = []

    if info["sw_type"] == "ETH":
        # ETH 格式：Interface  Admin Status  Oper Status  ...
        #   swp1s0  up  up  400G  9216  swp  ...
        for line in secs.get("nv show interface", "").splitlines():
            m2 = re.match(r"^(swp\S+)\s+(up|down)\s+(up|down|carrier|no-carrier)\b",
                          line.strip(), re.IGNORECASE)
            if m2:
                total += 1
                if m2.group(3).lower() == "up":
                    up += 1
                elif m2.group(2).lower() == "up":
                    # Only flag an operational fault.  Interfaces an
                    # administrator intentionally disabled remain part of the
                    # total denominator, but do not inflate the red counter.
                    downs.append(m2.group(1))
    else:
        # IB uses swNpN; only NVLink uses acpN. State and logical state both matter.
        port_pattern = r"^(acp\d+)\s+(up|down)\b" if info["sw_type"] == "NVL" else r"^(sw\d+p\d+)\s+(up|down)\b"
        for line in secs.get("nv show interface", "").splitlines():
            m2 = re.match(port_pattern, line.strip(), re.IGNORECASE)
            if m2:
                total += 1
                if m2.group(2).lower() == "up" and re.search(r"\bActive\b", line):
                    up += 1
                else:
                    downs.append(m2.group(1))

    info["interfaces_up"]    = up
    info["interfaces_total"] = total
    info["interfaces_down_count"] = len(downs)
    info["interfaces_down"]  = downs[:20]
    info["interfaces_down_all"] = downs[:256]

    if info["sw_type"] == "ETH":
        # ── nv show vrf default router bgp neighbor ────────────────────────────
        # 格式：swp64s0  Border01  4200081001  established  8 days, ...
        bgp_est = 0
        bgp_total = 0
        bgp_lines = secs.get("nv show vrf default router bgp neighbor", "").splitlines()
        bgp_header_idx = next(
            (
                idx for idx, raw in enumerate(bgp_lines)
                if re.search(r"\bNeighbor\b", raw)
                and re.search(r"\bAS\b", raw)
                and re.search(r"\bState\b", raw)
            ),
            None,
        )
        if bgp_header_idx is not None:
            dash_headers, dash_rows = _parse_dash_columns(bgp_lines[bgp_header_idx:])
            lower_hdrs = [h.casefold() for h in dash_headers]
            neighbor_col = next((i for i, h in enumerate(lower_hdrs) if h == "neighbor"), None)
            as_col = next((i for i, h in enumerate(lower_hdrs) if h == "as"), None)
            state_col = next((i for i, h in enumerate(lower_hdrs) if h == "state" or h.startswith("state/")), None)
            primary_rows = (
                [cells for cells in dash_rows if cells[neighbor_col].strip()]
                if neighbor_col is not None
                else []
            )
            if (
                neighbor_col is not None
                and as_col is not None
                and state_col is not None
                and primary_rows
                and all(cells[as_col].strip() and cells[state_col].strip() for cells in primary_rows)
            ):
                for cells in primary_rows:
                    neighbor_val = cells[neighbor_col].strip()
                    as_val = cells[as_col].strip()
                    state_val = cells[state_col].strip().casefold()
                    if neighbor_val and re.fullmatch(r"\d+(?:\.\d+)?", as_val) and state_val:
                        bgp_total += 1
                        if state_val == "established":
                            bgp_est += 1
            else:
                for line in bgp_lines[bgp_header_idx + 1:]:
                    s = line.strip()
                    if not s or re.match(r"^[-\s]+$", s):
                        continue
                    if re.match(r"^\S+\s+\S+\s+\d+\s+\w+", s):
                        bgp_total += 1
                        parts = re.split(r"\s+", s)
                        if len(parts) >= 4 and parts[3].lower() == "established":
                            bgp_est += 1
        info["bgp_established"] = bgp_est
        info["bgp_total"]       = bgp_total

        evpn_bonds = parse_evpn_multihoming_bonds(
            secs.get("nv show evpn multihoming esi", "")
        )
        mlag_bonds = parse_clag_bonds(secs.get("clagctl", ""))
        info["evpn_bond_total"] = len(evpn_bonds)
        info["evpn_bond_up"] = sum(bool(item["up"]) for item in evpn_bonds)
        info["evpn_bond_details"] = evpn_bonds
        info["mlag_bond_total"] = len(mlag_bonds)
        info["mlag_bond_up"] = sum(bool(item["up"]) for item in mlag_bonds)
        info["mlag_bond_details"] = mlag_bonds
    else:
        # ── nv show ib device（P7-2：列界解析，兼容多词 Type、无 LID SYSTEM 行及真实 LID=0）──
        ib_dev_sec = secs.get("nv show ib device", "")
        ib_devs = parse_ib_devices(ib_dev_sec)
        info["ib_devices"] = ib_devs
        info["ib_guids"] = extract_ib_switch_guids(ib_dev_sec, secs.get("ibstat", ""))
        info["ib_asic_count"] = len(ib_devs)
        info["ib_asic_type"] = str(ib_devs[0]["type"]) if ib_devs else ""

    return info


# ══════════════════════════════════════════════════════════════════════════════
# UFM-INFO 解析（infiniband/monitor/ufm-info.sh；列对照见 UFM-MONITOR.md 第 8 节）
# ══════════════════════════════════════════════════════════════════════════════

# 只统计承载业务地址的以太网口；容器网桥、带外 idrac 虚拟口不计入 Interfaces。
_UFM_HIDDEN_INTERFACES = re.compile(r"^(?:lo|docker\d*|br-\S+|veth\S+|virbr\S+|idrac|ib\d+|ipmi\d*|bmc\d*)$", re.IGNORECASE)


def _ufm_section(secs: dict[str, str], command: str) -> str:
    """Extract a single command section, stripping any trailing Collect complete footer."""
    return re.split(r"\n={10,}\n", secs.get(command, ""), maxsplit=1)[0].strip()


def _ufm_count_label(values: list[str]) -> str:
    """Collapse repeated identical values as `value xN`."""
    values = [value for value in values if value]
    distinct = list(dict.fromkeys(values))
    return " / ".join(
        f"{value} x{values.count(value)}" if values.count(value) > 1 else value
        for value in distinct
    )


def _ufm_sdr_rows(text: str) -> list[tuple[str, str, str, str]]:
    """``ipmitool sdr type …`` 行 → (名称, 状态, entity, 读数)。"""
    rows = []
    for line in text.splitlines():
        parts = [part.strip() for part in line.split("|")]
        if len(parts) == 5 and parts[0]:
            rows.append((parts[0], parts[2].casefold(), parts[3], parts[4]))
    return rows


def _ufm_ibstat(text: str) -> tuple[list[dict], list[dict]]:
    """解析 ibstat 的 HCA 与端口；smi* 是同一 HCA 的管理视图，不重复统计。"""
    hcas: list[dict] = []
    ports: list[dict] = []
    hca: Optional[dict] = None
    port: Optional[dict] = None
    for line in text.splitlines():
        match = re.match(r"^CA '([^']+)'", line)
        if match:
            name = match.group(1)
            hca = None if name.startswith("smi") else {"name": name, "type": "", "firmware": ""}
            if hca is not None:
                hcas.append(hca)
            port = None
            continue
        if hca is None:
            continue
        stripped = line.strip()
        match = re.match(r"^Port (\d+):$", stripped)
        if match:
            port = {"name": f'{hca["name"]}/{match.group(1)}', "state": "", "physical": "", "sm_lid": ""}
            ports.append(port)
            continue
        key, separator, value = stripped.partition(":")
        if not separator:
            continue
        value = value.strip()
        if port is None and key == "CA type":
            hca["type"] = value
        elif port is None and key == "Firmware version":
            hca["firmware"] = value
        elif port is not None and key == "State":
            port["state"] = value
        elif port is not None and key == "Physical state":
            port["physical"] = value
        elif port is not None and key == "SM lid":
            port["sm_lid"] = value
    return hcas, ports


def _ufm_disk_revisions(text: str) -> list[str]:
    """``lsblk -d -o NAME,MODEL,SERIAL,REV,SIZE,TYPE`` 中每块 disk 的固件 REV。

    MODEL 含空格，按表头 REV 的起始列取值（lsblk 文本列左对齐）。
    """
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or "REV" not in lines[0].split():
        return []
    column = re.search(r"(?<!\S)REV(?!\S)", lines[0]).start()
    revisions = []
    for line in lines[1:]:
        parts = line.split()
        if not parts or parts[-1] != "disk":
            continue
        starts_here = len(line) > column and not line[column].isspace() and (
            column == 0 or line[column - 1].isspace()
        )
        revisions.append(line[column:].split()[0] if starts_here else "")
    return revisions


def _ufm_with_hardware(info: dict, health: str) -> str:
    """电源/风扇故障把 OK 降为 WARNING。"""
    return "warning" if health == "ok" and (info["psu_fail"] or info["fan_fail"]) else health


def parse_ufm_ha_status(content: str) -> dict:
    """解析主机经 VIP 采集的 ``ufm_ha_cluster status`` 与 ``ufm_enterprise_sanity.sh``。"""
    secs = split_sections(content)
    text = _ufm_section(secs, "ufm_ha_cluster status")
    sanity = _ufm_section(secs, "ufm_enterprise_sanity.sh")

    def names(*labels: str) -> list[str]:
        for label in labels:
            match = re.search(rf"^[\s*]*{label}:\s*\[([^\]]*)\]", text, re.MULTILINE)
            if match:
                return match.group(1).split()
        return []

    status: dict = {
        "online": names("Online"), "offline": names("OFFLINE"),
        "masters": names("Masters", "Promoted"), "slaves": names("Slaves", "Unpromoted"),
        "nodes": 0, "dc": "", "quorum": None, "resources": [], "daemons": {}, "drbd": {},
        "sanity": None, "sanity_text": sanity,
    }
    configured = re.search(r"^[\s*]*(\d+) nodes? configured", text, re.MULTILINE)
    status["nodes"] = max(int(configured.group(1)) if configured else 0,
                          len(status["online"]) + len(status["offline"]))
    dc = re.search(r"^[\s*]*Current DC:\s*(\S+).*partition (with|WITHOUT) quorum", text, re.MULTILINE)
    if dc:
        status["dc"], status["quorum"] = dc.group(1), dc.group(2) == "with"
    for match in re.finditer(r"^\s+(?:\*\s+)?(\S+)\s+\(([^)]*)\):\s+(\S+)(?:\s+(\S+))?\s*$",
                             text, re.MULTILINE):
        status["resources"].append(
            {"name": match.group(1), "state": match.group(3), "node": match.group(4) or ""}
        )
    for match in re.finditer(r"^\s+(corosync|pacemaker|pcsd):\s+(\S+)", text, re.MULTILINE):
        status["daemons"][match.group(1)] = match.group(2)
    # Older UFM prints `DRBD_CONNECTIVITY: Connected` at the line start; the Pacemaker 2 release on
    # ufm01 (owner 2026-10-22) indents these lines and brackets the value: `  DRBD_CONNECTIVITY: [Connected]`.
    for match in re.finditer(
            r"^[ \t]*(DRBD_CONNECTIVITY|DISK_STATE|DRBD_ROLE|PEER_DISK_STATE|PEER_DRBD_ROLE|VIRTUAL_IP):"
            r"[ \t]*\[?[ \t]*([^\]\s]+)",
            text, re.MULTILINE):
        status["drbd"][match.group(1)] = match.group(2)
    if sanity:
        status["sanity"] = bool(re.search(r"Sanity tests completed successfully", sanity))
    return status


def apply_ufm_ha_status(servers: list[dict], content: str) -> None:
    """Assign HA role and health to each UFM server from VIP-collected cluster status."""
    status = parse_ufm_ha_status(content)
    online = {short_key(str(name)) for name in status["online"]}
    offline = {short_key(str(name)) for name in status["offline"]}
    masters = {short_key(str(name)) for name in status["masters"]}
    slaves = {short_key(str(name)) for name in status["slaves"]}
    drbd = status["drbd"]
    cluster_issues: list[str] = []
    primary_errors: list[str] = []
    if status["quorum"] is False:
        cluster_issues.append("Cluster has no quorum")
    if len(online) < status["nodes"]:
        cluster_issues.append(f'Online {len(online)}/{status["nodes"]}')
    for name, state in status["daemons"].items():
        if not state.startswith("active"):
            cluster_issues.append(f"{name} {state}")
    if drbd.get("DRBD_CONNECTIVITY", "Connected") != "Connected":
        cluster_issues.append(f'DRBD {drbd["DRBD_CONNECTIVITY"]}')
    for key, label in (("DISK_STATE", "primary"), ("PEER_DISK_STATE", "peer")):
        if drbd.get(key, "UpToDate") != "UpToDate":
            cluster_issues.append(f"DRBD {label} disk {drbd[key]}")
    for resource in status["resources"]:
        if resource["state"] != "Started":
            primary_errors.append(f'{resource["name"]} {resource["state"]}')
    sanity_note = {False: "Note: ufm_enterprise_sanity failed",
                   None: "Note: ufm_enterprise_sanity produced no output"}.get(status["sanity"], "")

    sanity_lines = status["sanity_text"].splitlines()
    details = [
        f'Current DC: {status["dc"] or "-"}'
        + {True: " (with quorum)", False: " (WITHOUT quorum)"}.get(status["quorum"], ""),
        f'Online: {" ".join(status["online"]) or "-"}'
        + (f'; OFFLINE: {" ".join(status["offline"])}' if status["offline"] else ""),
        f'Masters: {" ".join(status["masters"]) or "-"}; Slaves: {" ".join(status["slaves"]) or "-"}',
        *(f'{item["name"]}: {item["state"]} {item["node"]}'.rstrip() for item in status["resources"]),
        "Daemons: " + (", ".join(f"{name} {state}" for name, state in status["daemons"].items()) or "-"),
        "DRBD: " + (", ".join(f"{key}={value}" for key, value in drbd.items() if key != "VIRTUAL_IP") or "-"),
        f'VIRTUAL_IP: {drbd.get("VIRTUAL_IP", "-")}',
        f'sanity: {sanity_lines[-1] if sanity_lines else "-"}',
    ]
    for server in servers:
        if server.get("device_kind") != "ufm" or server.get("health") == "missing":
            continue
        node = short_key(str(server.get("os_hostname") or server["hostname"]))
        problems = list(cluster_issues)
        if node in offline:
            role, health = "Offline", "error"
        elif node in masters:
            role = "Primary"
            errors = list(primary_errors)
            for resource in status["resources"]:
                if (resource["name"] == "ufm-enterprise" and resource["state"] == "Started"
                        and short_key(str(resource["node"])) != node):
                    errors.append(f'ufm-enterprise running on {resource["node"]}')
            problems = errors + problems
            health = "error" if errors else ("warning" if problems else "ok")
        elif node in slaves:
            role, health = "Standby", "warning" if problems else "ok"
        elif node in online:
            role, health = "Online", "warning"
            problems.append("Online but neither DRBD primary nor standby")
        else:
            role, health = "Not in Cluster", "warning"
        server["ha_role"] = role.lower()
        server["ha_summary"] = f'{role} | Online {len(online)}/{status["nodes"]}'
        server["ha_ok"] = health == "ok"
        server["ha_detail"] = "\n".join(details + (["Issues: " + "; ".join(problems)] if problems else [])
                                        + ([sanity_note] if sanity_note and role == "Primary" else []))
        server["health"] = _ufm_with_hardware(server, health)


def parse_ufm_info_file(
    hostname: str,
    content: str,
    expected_collect_utc: Optional[datetime] = None,
) -> dict:
    """Parse one UFM `.info` snapshot into the shared Switch Status dictionary."""
    info = make_missing_switch(hostname, "UFM")
    info.update({
        "device_kind": "ufm", "health": "unknown", "collection_error": "",
        "collection_attempt_time": "", "inventory_components": [],
        "ha_summary": "Not Ready", "ufm_release": "",
    })
    secs = split_sections(content)
    device_tz = parse_timedate_timezone(_ufm_section(secs, "timedatectl"))
    match = re.search(r"Collect Time:\s+(.+)", content)
    if match:
        info["collect_time"] = convert_collect_time(match.group(1), expected_collect_utc, device_tz)

    manufacturer = _ufm_section(secs, "dmidecode -s system-manufacturer")
    product = _ufm_section(secs, "dmidecode -s system-product-name")
    info["system_type"] = product
    info["model"] = " ".join(value for value in (manufacturer, product) if value)
    info["serial"] = _ufm_section(secs, "dmidecode -s system-serial-number")
    info["bios_version"] = _ufm_section(secs, "dmidecode -s bios-version")
    release = _ufm_section(secs, "cat /etc/ufm-release")
    info["ufm_release"] = release
    release_kv = {
        key.strip(): val.strip().strip('"').strip("'")
        for key, val in (
            line.split("=", 1) for line in release.splitlines() if "=" in line
        )
    }
    info["version"] = release_kv.get("UFM_APPLIANCE") or release_kv.get("UFM_ENTERPRISE", "")
    # R-029 V4: only an UFM_APPLIANCE version takes part in the target comparison.
    info["version_source"] = (
        "UFM_APPLIANCE" if release_kv.get("UFM_APPLIANCE")
        else ("UFM_ENTERPRISE" if release_kv.get("UFM_ENTERPRISE") else "")
    )
    info["ssd_version"] = _ufm_count_label(
        _ufm_disk_revisions(_ufm_section(secs, "lsblk -d -o NAME,MODEL,SERIAL,REV,SIZE,TYPE"))
    )

    hcas, ports = _ufm_ibstat(_ufm_section(secs, "ibstat"))
    info["asic"] = hcas[0]["type"] if hcas else ""
    info["asic_version"] = _ufm_count_label(
        [f'{hca["type"]} {hca["firmware"]}'.strip() for hca in hcas]
    )
    info["ib_asic_count"] = len(hcas)
    info["ib_asic_type"] = info["asic"]

    # HCA 温度（mget_temp）列入 ASIC Temp；BMC 温度传感器只进卡片的 Temperature。
    for command in secs:
        match = re.fullmatch(r"mget_temp -d (mlx5_\d+)", command)
        reading = re.match(r"\s*(-?\d+(?:\.\d+)?)\s*$", _ufm_section(secs, command))
        if match and reading:
            sensor = {"name": match.group(1), "current": float(reading.group(1)),
                      "critical": None, "maximum": None, "state": ""}
            info["asic_temperature_details"].append(sensor)
            info["asic_temperatures"].append(sensor["current"])
    bmc_sensors = []
    for name, status, _entity, reading in _ufm_sdr_rows(
            _ufm_section(secs, "ipmitool sdr type Temperature")):
        value = re.match(r"(-?\d+(?:\.\d+)?) degrees C", reading)
        if value and status != "ns":
            bmc_sensors.append({"name": name, "current": float(value.group(1)),
                                "critical": None, "maximum": None, "state": status})
    info["psu_temperature_details"] = [
        sensor for sensor in bmc_sensors if re.search(r"\bPSU?\d*\b", sensor["name"], re.IGNORECASE)
    ]
    info["psu_temperatures"] = [sensor["current"] for sensor in info["psu_temperature_details"]]
    info["temperature_details"] = info["asic_temperature_details"] + bmc_sensors
    info["temperature"] = [(sensor["name"], sensor["current"]) for sensor in info["temperature_details"]]
    if info["temperature"]:
        info["temp_max"] = max(value for _name, value in info["temperature"])

    # entity 10.N 是第 N 个电源（Dell UFM 同一物理电源可能有多行 IPMI SDR 传感器，按 entity 去重聚合）；
    # Fan 只统计有转速读数的风扇（不含 Redundancy 汇总行）。
    psu_by_entity: dict[str, list[tuple[str, str]]] = {}
    for _name, status, entity, reading in _ufm_sdr_rows(
            _ufm_section(secs, "ipmitool sdr type 'Power Supply'")):
        if not entity.startswith("10."):
            continue
        psu_by_entity.setdefault(entity, []).append((status, reading))
    for entity, sensor_rows in psu_by_entity.items():
        fault_reason = ""
        failed = False
        for status, reading in sensor_rows:
            row_bad = status != "ok" or bool(re.search(r"fail|lost|error|absent", reading, re.IGNORECASE))
            if row_bad:
                failed = True
                if not fault_reason or re.search(r"fail|lost|error|absent", reading, re.IGNORECASE):
                    fault_reason = reading or status
        info["psu_fail" if failed else "psu_ok"] += 1
        info["inventory_components"].append({
            "type": "psu", "name": f'PSU{entity.split(".", 1)[1]}',
            "state": "ok" if not failed else fault_reason,
        })
    for name, status, _entity, reading in _ufm_sdr_rows(_ufm_section(secs, "ipmitool sdr type Fan")):
        if not reading.endswith("RPM"):
            continue
        info["fan_ok" if status == "ok" else "fan_fail"] += 1
        info["inventory_components"].append({"type": "fan", "name": name, "state": status})

    info["cpu_use"] = parse_cpu_use(_ufm_section(secs, "top -bn2 -d 1"))
    info["disk_use"] = {
        path: use for path, use in parse_disk_filesystems(_ufm_section(secs, "df -PT")).items()
        if not path.startswith(("/var/lib/docker/", "/run/"))
    }
    info["mem_use"] = parse_memory_use(_ufm_section(secs, "free -b"))
    info["ntp_sync"] = parse_ntp_sync(_ufm_section(secs, "timedatectl"))
    uptime = _ufm_section(secs, "uptime -p")
    info["uptime"] = uptime.splitlines()[0] if uptime else ""

    # Interfaces: physical ETH NICs (excluding virtual/BMC/IPoIB duplicates) + physical IB HCA ports.
    up = 0
    total = 0
    downs: list[str] = []
    if_details: list[str] = []
    addr_map: dict[str, tuple[str, list[str]]] = {}
    ipoib_ips: dict[str, list[str]] = {}
    for line in _ufm_section(secs, "ip -br addr").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        ifname = parts[0].split("@", 1)[0]
        v4s = [p for p in parts[2:] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+/\d+", p)]
        if re.fullmatch(r"ib\d+", ifname, re.IGNORECASE):
            ipoib_ips[ifname.lower()] = v4s
            continue
        if _UFM_HIDDEN_INTERFACES.match(ifname):
            continue
        addr_map[ifname] = (parts[1], v4s)
    link_order: list[tuple[str, str]] = []
    for line in _ufm_section(secs, "ip -br link").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            ifname = parts[0].split("@", 1)[0]
            if not _UFM_HIDDEN_INTERFACES.match(ifname) and ifname not in {k for k, _ in link_order}:
                link_order.append((ifname, parts[1]))
    if not link_order:
        link_order = [(ifname, st) for ifname, (st, v4s) in addr_map.items() if v4s]
    for ifname, link_st in link_order:
        st, v4s = addr_map.get(ifname, (link_st, []))
        total += 1
        if st in {"UP", "UNKNOWN"} and (v4s or link_st in {"UP", "UNKNOWN"}):
            if v4s:
                up += 1
                if_details.append(f"{ifname}: {st} ({', '.join(v4s)})")
            else:
                up += 1
                if_details.append(f"{ifname}: {st}")
        else:
            if v4s:
                downs.append(f"{ifname} ({st})")
                if_details.append(f"{ifname}: {st} ({', '.join(v4s)})")
            else:
                if_details.append(f"{ifname}: {st} (unconfigured)")
    for idx, port in enumerate(ports):
        total += 1
        ib_ip_note = f" [{', '.join(ipoib_ips[f'ib{idx}'])}]" if ipoib_ips.get(f"ib{idx}") else ""
        if port["state"] == "Active":
            up += 1
            if_details.append(f'{port["name"]}: Active / {port["physical"] or "LinkUp"}{ib_ip_note}')
        elif port["physical"] == "LinkUp":
            note = ", SM has not assigned LID" if port["sm_lid"] == "0" else ""
            downs.append(f'{port["name"]} ({port["state"]} / LinkUp{note})')
            if_details.append(f'{port["name"]}: {port["state"]} / LinkUp{note}{ib_ip_note}')
        elif port["physical"] != "Disabled":
            downs.append(f'{port["name"]} ({port["physical"] or port["state"]})')
            if_details.append(f'{port["name"]}: {port["state"]} / {port["physical"] or "-"}')
        else:
            if_details.append(f'{port["name"]}: {port["state"]} / Disabled')
    info["interfaces_up"] = up
    info["interfaces_total"] = total
    info["interfaces_down_count"] = len(downs)
    info["interfaces_down"] = downs[:20]
    info["ufm_interface_details"] = if_details

    hostname_lines = _ufm_section(secs, "hostname").splitlines()
    info["os_hostname"] = hostname_lines[0].strip() if hostname_lines else ""
    info["ha_summary"] = "Not Ready"
    info["ha_ok"] = False
    info["ha_detail"] = "VIP did not respond or HA status not collected (HA Not Ready)"
    service = _ufm_section(secs, "systemctl is-active ufm-enterprise").split()
    state = service[0].casefold() if service else ""
    info["health"] = _ufm_with_hardware(
        info, {"active": "ok", "failed": "error"}.get(state, "warning" if state else "unknown")
    )
    return info


def load_ufm_status(archive_dir: Path) -> tuple[list[dict], str]:
    """Read latest ufm-info archive and align with server_ufm rows in inventory."""
    if not archive_dir.is_dir():
        log(f"[UFM] Directory does not exist: {archive_dir}")
        return [], ""
    tar_path = find_latest_tar(archive_dir)
    if tar_path is None:
        log("[UFM] No tar.gz archive found")
        return [], ""
    log(f"[UFM] Reading latest archive: {tar_path.name}")
    archive_time_utc = parse_archive_time_utc(tar_path)
    attempt_time = format_collection_batch_time(archive_time_utc)
    servers = []
    for hostname, content in extract_info_files(tar_path).items():
        server = parse_ufm_info_file(hostname, content, archive_time_utc)
        server["collection_attempt_time"] = attempt_time
        servers.append(server)
    log(f"[UFM] Found {len(servers)} .info files")
    servers = align_with_inventory(
        servers, IB_LOG, {"server_ufm"}, "UFM", "UFM", attempt_time, device_kind="ufm",
    )
    for server in servers:
        if server["health"] == "missing":
            server["collection_error"] = "No UFM snapshot returned in current batch"
    for reporter, content in sorted(extract_info_files(tar_path, ".ha").items()):
        log(f"[UFM] HA 状态来自 {reporter}（经 VIP 采集）")
        apply_ufm_ha_status(servers, content)
    correlate_ufm_unhealthy_ports(load_ufm_obs_unhealthy_ports(tar_path), ufm_servers=servers)
    return servers, tar_path.name


_GUID_NULL_WORDS = frozenset({"", "0", "0x0", "na", "n/a", "none", "null", "unknown", "-"})
_SINGLE_PORT_IB_SW_RE = re.compile(r"(?:^|[^A-Za-z0-9])(?:M?QM87\d*|M?SB78\d*|M?SX60\d*|M?IS50\d*|CS[78]5\d*|1X[-_]?CAGE|SINGLE[-_]?CAGE)(?:[^A-Za-z0-9]|$)", re.IGNORECASE)
_QUAD_PORT_IB_SW_RE = re.compile(r"(?:4X[-_]?SPLIT|SPLIT[-_]?4|QUAD[-_]?CAGE|1TO4)", re.IGNORECASE)


def _loads_strict_json(raw: str) -> object:
    def _no_dup(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k}")
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=_no_dup, parse_constant=lambda tok: (_ for _ in ()).throw(ValueError(f"non-finite JSON constant: {tok}")))


def normalize_ib_guid(raw: object) -> str:
    """Normalize a 64-bit IB GUID to lowercase `0x%016x`; return `""` for null/invalid inputs."""
    text = str(raw or "").strip()
    if not text or text.casefold() in _GUID_NULL_WORDS:
        return ""
    if ":" in text:
        parts = text.split(":")
        if len(parts) == 8 and all(re.fullmatch(r"[0-9a-fA-F]{1,2}", p) for p in parts):
            hex_str = "".join(f"{int(p, 16):02x}" for p in parts)
        elif len(parts) == 4 and all(re.fullmatch(r"[0-9a-fA-F]{1,4}", p) for p in parts):
            hex_str = "".join(f"{int(p, 16):04x}" for p in parts)
        else:
            return ""
    elif m_ox := re.fullmatch(r"0[xX]([0-9a-fA-F]{1,16})", text):
        hex_str = m_ox.group(1)
    elif re.fullmatch(r"[0-9a-fA-F]{16}", text):
        hex_str = text
    else:
        return ""
    val = int(hex_str, 16)
    return f"0x{val:016x}" if 0 < val <= 0xFFFFFFFFFFFFFFFF else ""


def extract_ib_switch_guids(ib_dev_text: str, ibstat_text: str = "") -> list[str]:
    seen: dict[str, None] = {}
    for tok in re.findall(r"(?:0[xX][0-9a-fA-F]{1,16}|(?:[0-9a-fA-F]{1,2}:){7}[0-9a-fA-F]{1,2}|(?:[0-9a-fA-F]{1,4}:){3}[0-9a-fA-F]{1,4})", ib_dev_text or ""):
        if g := normalize_ib_guid(tok):
            seen.setdefault(g, None)
    for m in re.finditer(r"(?:Node|System\s+image|Port)\s+GUID:\s*(\S+)", ibstat_text or "", re.IGNORECASE):
        if g := normalize_ib_guid(m.group(1)):
            seen.setdefault(g, None)
    return list(seen)


def normalize_ufm_switch_port(
    raw_port: object, *, port_label: object = "", port_dname: object = "", port_number: object = None,
    switch_model: str = "", known_ports: Iterable[str] = (), iblinkinfo_port_map: Optional[Mapping[int, str]] = None,
) -> tuple[str, str]:
    """Return `(display_port, normalized_sw_port)` mapping UFM port labels/numbers to NVOS `swNpM`."""
    _clean = lambda v: "" if (s := str(v or "").strip()).casefold() in _GUID_NULL_WORDS else s

    def _try_sw(tok: str) -> str:
        s = tok.strip().strip("[]()")
        if not s:
            return ""
        if m_sw := re.fullmatch(r"sw([a-z]?\d+)p(\d+)(?:pl\d+)?", s, re.IGNORECASE):
            cr = m_sw.group(1)
            return f"sw{cr[0].upper() + str(int(cr[1:])) if cr[0].isalpha() else str(int(cr))}p{int(m_sw.group(2))}"
        if m4 := re.fullmatch(r"(\d+)\s*/\s*(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", s):
            cg, pn, sp = int(m4.group(2)), int(m4.group(3)), int(m4.group(4))
            return f"sw{cg}p{(pn - 1) * 2 + sp if sp > 1 else pn}"
        if m3 := re.fullmatch(r"(\d+)\s*/\s*(\d+)\s*/\s*(\d+)", s):
            return f"sw{int(m3.group(2))}p{int(m3.group(3))}"
        if m2 := re.fullmatch(r"(\d+)\s*/\s*(\d+)", s):
            return f"sw{int(m2.group(1))}p{int(m2.group(2))}"
        return _try_sw(m_br.group(1)) if (m_br := re.search(r"\[(sw[a-z]?\d+p\d+|\d+/\d+(?:/\d+){0,2})\]", s, re.IGNORECASE)) else ""

    lbl_s, raw_s, dn_s = _clean(port_label), _clean(raw_port), _clean(port_dname)
    disp = lbl_s or raw_s or dn_s
    if disp and re.fullmatch(r"sw[a-z]?\d+p\d+(?:pl\d+)?", disp, re.IGNORECASE):
        disp = _try_sw(disp) or disp
    for cand in (lbl_s, raw_s, dn_s):
        if sw_p := _try_sw(cand):
            return (disp or sw_p, sw_p)
    p_num = 0
    if port_number is not None and not isinstance(port_number, bool):
        try:
            p_num = int(str(port_number).strip())
        except ValueError:
            p_num = 0
    if p_num <= 0 and raw_s and (m_num := re.fullmatch(r"(?:port\s+)?(\d+)", raw_s, re.IGNORECASE)):
        p_num = int(m_num.group(1))
    if 0 < p_num <= 65535:
        if iblinkinfo_port_map and p_num in iblinkinfo_port_map:
            return (disp or str(p_num), iblinkinfo_port_map[p_num])
        kp_list = [str(x).strip().lower() for x in known_ports if str(x).strip()]
        k = 4 if (_QUAD_PORT_IB_SW_RE.search(switch_model or "") or any(re.search(r"p[34]$", x) for x in kp_list)) else (1 if (_SINGLE_PORT_IB_SW_RE.search(switch_model or "") or (kp_list and all(re.fullmatch(r"sw\d+p1", x) for x in kp_list))) else 2)
        return (disp or str(p_num), f"sw{(p_num - 1) // k + 1}p{(p_num - 1) % k + 1}")
    return (disp, "")


def _node_type_bucket(raw_type: object) -> str:
    folded = str(raw_type or "").strip().casefold()
    return "switch" if folded in {"switch", "sw"} else ("host" if folded in {"host", "hca", "ca", "server"} else "unknown")


def _normalize_obs_status(raw_status: object) -> str:
    s = str(raw_status or "").strip().casefold()
    for canon, words in (("complete", {"complete", "ok", "success"}), ("unavailable", {"unavailable", "uncollected", "not_configured", "disabled"}), ("incomplete", {"incomplete", "partial", "truncated"}), ("failed", {"failed", "error", "timeout"})):
        if s in words:
            return canon
    return ""


def load_ufm_obs_unhealthy_ports(ufm_source: Optional[Path]) -> dict[str, object]:
    """Load `ufm-obs/unhealthy_ports.json` (+ `obs-manifest.json`) from UFM archive or directory (`OBS-1` + `FB10-D1`)."""
    empty_legacy = {"present": False, "status": "legacy_absent", "records": [], "identity_sufficient": True, "error": ""}
    if ufm_source is None:
        return dict(empty_legacy)
    tar_path = find_latest_tar(ufm_source) if ufm_source.is_dir() else (ufm_source if ufm_source.is_file() else None)
    if tar_path is None:
        return dict(empty_legacy)
    raw_unh: Optional[str] = None
    raw_man: Optional[str] = None
    try:
        with tarfile.open(tar_path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                norm_name = member.name.lstrip("./")
                if norm_name == "ufm-obs/unhealthy_ports.json" or norm_name.endswith("/ufm-obs/unhealthy_ports.json"):
                    fh = tf.extractfile(member) if member.size <= 256 * 1024 * 1024 else None
                    raw_b = fh.read(256 * 1024 * 1024 + 1) if fh is not None else None
                    if raw_b is None or len(raw_b) > 256 * 1024 * 1024:
                        return {"present": True, "status": "incomplete", "records": [], "identity_sufficient": False, "error": "unhealthy_ports.json exceeds 256 MiB"}
                    raw_unh = raw_b.decode("utf-8")
                elif norm_name == "ufm-obs/obs-manifest.json" or norm_name.endswith("/ufm-obs/obs-manifest.json"):
                    if member.size <= 4 * 1024 * 1024:
                        fh = tf.extractfile(member)
                        raw_man = fh.read().decode("utf-8") if fh is not None else ""
    except (OSError, tarfile.TarError, UnicodeDecodeError) as exc:
        return {"present": True, "status": "failed", "records": [], "identity_sufficient": False, "error": str(exc)}
    if raw_unh is None and raw_man is None:
        return dict(empty_legacy)

    man_status, man_id_ok, man_err = "", True, ""
    if raw_man is not None:
        try:
            man_doc = _loads_strict_json(raw_man)
            if not isinstance(man_doc, dict):
                raise ValueError("obs-manifest root must be object")
            ep = ((man_doc.get("endpoints") or {}).get("unhealthy_ports") if isinstance(man_doc.get("endpoints"), dict) else None) or man_doc.get("unhealthy_ports")
            if isinstance(ep, dict):
                man_status = _normalize_obs_status(ep.get("status"))
                man_err = str(ep.get("error") or "")
                if ep.get("identity_sufficient") is False or str(ep.get("identity_mapping_status") or "").casefold() in {"insufficient", "failed", "incomplete", "conflict"}:
                    man_id_ok = False
        except ValueError as exc:
            return {"present": True, "status": "failed", "records": [], "identity_sufficient": False, "error": f"invalid obs-manifest.json: {exc}"}

    if raw_unh is None:
        eff = man_status or "incomplete"
        return {"present": True, "status": eff if eff != "complete" else "incomplete", "records": [], "identity_sufficient": False, "error": man_err or "missing unhealthy_ports.json"}

    try:
        parsed = _loads_strict_json(raw_unh)
    except ValueError as exc:
        return {"present": True, "status": "failed", "records": [], "identity_sufficient": False, "error": f"invalid unhealthy_ports.json: {exc}"}

    env_status, id_ok, err_msg = "", man_id_ok, man_err
    if isinstance(parsed, dict):
        if parsed.get("truncated") or parsed.get("has_more") or parsed.get("next_page"):
            return {"present": True, "status": "incomplete", "records": [], "identity_sufficient": False, "error": "paginated or truncated response"}
        env_status = _normalize_obs_status(parsed.get("status")) or "incomplete"
        if parsed.get("identity_sufficient") is False:
            id_ok = False
        err_msg = str(parsed.get("error") or err_msg)
        raw_list = parsed.get("records")
        if not isinstance(raw_list, list):
            return {"present": True, "status": env_status if env_status in {"failed", "unavailable"} else "incomplete", "records": [], "identity_sufficient": False, "error": err_msg or "missing records array"}
    elif isinstance(parsed, list):
        env_status = man_status or "complete"
        raw_list = parsed
    else:
        return {"present": True, "status": "failed", "records": [], "identity_sufficient": False, "error": "unsupported unhealthy_ports root"}

    if "failed" in {man_status, env_status}:
        final_status = "failed"
    elif "incomplete" in {man_status, env_status}:
        final_status = "incomplete"
    elif "unavailable" in {man_status, env_status}:
        final_status = "unavailable"
    else:
        final_status = "complete"
    if final_status != "complete":
        return {"present": True, "status": final_status, "records": [], "identity_sufficient": False, "error": err_msg}

    def _opt_pnum(v: object) -> Optional[int]:
        if v is None or v == "" or isinstance(v, bool):
            return None
        if isinstance(v, int) or (isinstance(v, str) and re.fullmatch(r"\d{1,5}", v.strip())):
            n = int(v)
            if 0 <= n <= 65535:
                return n
        raise ValueError(f"invalid port_number: {v!r}")

    records: list[dict[str, object]] = []
    try:
        for item in raw_list:
            if not isinstance(item, dict):
                raise ValueError("record is not an object")
            is_raw_shape = "UnhealthyGUID" in item or "UnhealthyNode" in item or "PeerGUID" in item
            if is_raw_shape and ("State" not in item and "state" not in item):
                raise ValueError("missing State in raw UFM record")
            u_guid_raw = str(item.get("unhealthy_guid") or item.get("local_guid") or item.get("UnhealthyGUID") or "")
            p_guid_raw = str(item.get("peer_guid") or item.get("PeerGUID") or "")
            u_guid, p_guid = normalize_ib_guid(u_guid_raw), normalize_ib_guid(p_guid_raw)
            u_node = str(item.get("unhealthy_node") or item.get("local_name") or item.get("UnhealthyNode") or item.get("UnhealthyPortNodeDesc") or "").strip()
            p_node = str(item.get("peer_node") or item.get("peer_name") or item.get("PeerNode") or item.get("UnhealthyPortPeerNodeDesc") or "").strip()
            u_type = str(item.get("unhealthy_node_type") if item.get("unhealthy_node_type") is not None else (item.get("UnhealthyNodeType") or "Unknown")).strip() or "Unknown"
            p_type = str(item.get("peer_node_type") if item.get("peer_node_type") is not None else (item.get("PeerNodeType") or "Unknown")).strip() or "Unknown"
            u_port = str(item.get("unhealthy_port") if item.get("unhealthy_port") is not None else (item.get("UnhealthyPort") or "")).strip()
            u_lbl = str(item.get("unhealthy_port_label") or item.get("UnhealthyPortLabel") or "").strip()
            u_dn = str(item.get("unhealthy_port_dname") or item.get("UnhealthyPortDname") or "").strip()
            u_num = _opt_pnum(item.get("unhealthy_port_number") if "unhealthy_port_number" in item else (item.get("local_port_number") if "local_port_number" in item else item.get("UnhealthyPortNumber")))
            p_port = str(item.get("peer_port") if item.get("peer_port") is not None else (item.get("PeerPort") or "")).strip()
            p_lbl = str(item.get("peer_port_label") or item.get("PeerPortLabel") or "").strip()
            p_dn = str(item.get("peer_port_dname") or item.get("PeerPortDname") or "").strip()
            p_num = _opt_pnum(item.get("peer_port_number") if "peer_port_number" in item else item.get("PeerPortNumber"))
            raw_conds = item.get("conditions") if "conditions" in item else item.get("Condition")
            if raw_conds is None:
                conds: list[str] = []
            elif isinstance(raw_conds, list) and all(isinstance(c, str) for c in raw_conds):
                conds = list(dict.fromkeys(c.strip() for c in raw_conds if c.strip()))
            elif isinstance(raw_conds, str) and not is_raw_shape:
                conds = [raw_conds.strip()] if raw_conds.strip() else []
            else:
                raise ValueError("invalid conditions field")
            state_val = str(item.get("state") or item.get("reported_state") or item.get("State") or "").strip()
            stime_val = str(item.get("status_time") or item.get("source_at") or item.get("StatusTime") or "").strip()
            id_st = str(item.get("identity_status") or "").strip()
            u_has_p = bool((u_num and u_num > 0) or (u_lbl and u_lbl.casefold() not in _GUID_NULL_WORDS) or (u_port and u_port.casefold() not in _GUID_NULL_WORDS))
            p_has_p = bool((p_num and p_num > 0) or (p_lbl and p_lbl.casefold() not in _GUID_NULL_WORDS) or (p_port and p_port.casefold() not in _GUID_NULL_WORDS))
            qualified = bool(u_guid and u_has_p and p_guid and p_has_p)
            records.append({
                "unhealthy_guid": u_guid, "unhealthy_guid_raw": u_guid_raw, "unhealthy_node": u_node,
                "unhealthy_node_type": u_type, "unhealthy_node_type_bucket": _node_type_bucket(u_type),
                "unhealthy_port": u_port, "unhealthy_port_label": u_lbl, "unhealthy_port_dname": u_dn, "unhealthy_port_number": u_num,
                "peer_guid": p_guid, "peer_guid_raw": p_guid_raw, "peer_node": p_node,
                "peer_node_type": p_type, "peer_node_type_bucket": _node_type_bucket(p_type),
                "peer_port": p_port, "peer_port_label": p_lbl, "peer_port_dname": p_dn, "peer_port_number": p_num,
                "conditions": conds, "state": state_val, "status_time": stime_val,
                "identity_status": id_st, "qualified": qualified,
            })
    except ValueError as exc:
        return {"present": True, "status": "incomplete", "records": [], "identity_sufficient": False, "error": str(exc)}
    return {"present": True, "status": "complete", "records": records, "identity_sufficient": id_ok, "error": err_msg}


def _ufm_node_host_candidates(raw_node: str) -> list[str]:
    txt = str(raw_node or "").strip()
    if not txt or txt.casefold() in _GUID_NULL_WORDS:
        return []
    cands: list[str] = []
    if m_mf := re.match(r"^MF0;([^:;]+)", txt, re.IGNORECASE):
        cands.append(m_mf.group(1).strip())
    head = re.split(r"[\s/:;]+", txt, maxsplit=1)[0].strip()
    if head:
        cands.append(head)
    cands.append(txt)
    return list(dict.fromkeys(c for c in cands if c))


def _load_iblinkinfo_guid_hints(iblinkinfo_dir: Optional[Path]) -> tuple[dict[str, str], dict[tuple[str, int], str]]:
    guid_desc: dict[str, str] = {}
    port_map: dict[tuple[str, int], str] = {}
    if iblinkinfo_dir is None or not iblinkinfo_dir.is_dir():
        return guid_desc, port_map
    logs = sorted(iblinkinfo_dir.glob("*_iblinkinfo.log"), key=lambda p: p.name, reverse=True)
    if not logs:
        return guid_desc, port_map
    cur_guid, cur_desc = "", ""
    try:
        for line in logs[0].read_text(encoding="utf-8", errors="replace").splitlines():
            if m_hdr := re.match(r"^Switch:\s+(0x[0-9a-fA-F]+)\s+(.+?):\s*$", line):
                cur_guid, cur_desc = normalize_ib_guid(m_hdr.group(1)), m_hdr.group(2).strip()
                if cur_guid and cur_desc:
                    guid_desc.setdefault(cur_guid, cur_desc)
            elif cur_guid and (m_p := re.match(r"^\s*\d+\s+(\d+)\[([^\]]*)\]", line)):
                _, sw_p = normalize_ufm_switch_port(m_p.group(1), port_label=m_p.group(2), port_number=int(m_p.group(1)), switch_model=cur_desc)
                if sw_p:
                    port_map.setdefault((cur_guid, int(m_p.group(1))), sw_p)
    except OSError:
        pass
    return guid_desc, port_map


def correlate_ufm_unhealthy_ports(
    obs_snapshot: Mapping[str, object], *, ufm_servers: Iterable[dict] = (),
    ib_switches: Iterable[dict] = (), iblinkinfo_dir: Optional[Path] = None,
) -> dict[str, object]:
    """Correlate `ufm-obs/unhealthy_ports` with UFM servers, IB switches, and IB Link ports (`OBS-1` + `FB10-D1`)."""
    ufm_list = list(ufm_servers or [])
    sw_list = [sw for sw in (ib_switches or []) if sw.get("device_kind") != "ufm"]
    present = bool(obs_snapshot.get("present"))
    status = str(obs_snapshot.get("status") or ("legacy_absent" if not present else "incomplete"))
    raw_records = list(obs_snapshot.get("records") or []) if status == "complete" else []
    guid_desc_hints, ibl_port_hints = _load_iblinkinfo_guid_hints(iblinkinfo_dir)

    sw_by_host: dict[str, dict] = {}
    exact_map: dict[str, list[str]] = {}
    skey_map: dict[str, list[str]] = {}
    guid_to_hosts: dict[str, list[str]] = {}
    sw_has_guids: dict[str, bool] = {}

    for sw in sw_list:
        host = str(sw.get("hostname") or "").strip()
        if not host:
            continue
        sw_by_host[host] = sw
        exact_map.setdefault(host.casefold(), []).append(host)
        if sk := short_key(host):
            if host not in skey_map.setdefault(sk, []):
                skey_map[sk].append(host)
        guids = set()
        for g_raw in list(sw.get("ib_guids") or []) + [d.get("guid") for d in (sw.get("ib_devices") or []) if isinstance(d, dict)] + [sw.get("node_guid"), sw.get("system_guid")]:
            if g := normalize_ib_guid(g_raw):
                guids.add(g)
        sw_has_guids[host] = bool(guids)
        for g in guids:
            if host not in guid_to_hosts.setdefault(g, []):
                guid_to_hosts[g].append(host)

    for g_hint, desc_hint in guid_desc_hints.items():
        if g_hint in guid_to_hosts:
            continue
        for cand in _ufm_node_host_candidates(desc_hint):
            hits = exact_map.get(cand.casefold()) or skey_map.get(short_key(cand), [])
            if len(hits) == 1:
                guid_to_hosts[g_hint] = [hits[0]]
                sw_has_guids[hits[0]] = True
                break

    inv_guid_conflicts = {g for g, hosts in guid_to_hosts.items() if len(hosts) > 1}
    conflict_hosts = {h for g in inv_guid_conflicts for h in guid_to_hosts[g]}
    id_sufficient = bool(status == "complete" and obs_snapshot.get("identity_sufficient", True) is not False and not inv_guid_conflicts)

    def _match_sw(guid_norm: str, node_raw: str) -> tuple[Optional[str], str]:
        g_hits = guid_to_hosts.get(guid_norm, []) if guid_norm else []
        if len(g_hits) > 1:
            return None, "guid_conflict"
        n_hits: list[str] = []
        for cand in _ufm_node_host_candidates(node_raw):
            eh = exact_map.get(cand.casefold(), [])
            if eh:
                n_hits = eh
                break
            sh = skey_map.get(short_key(cand), [])
            if sh:
                n_hits = sh
                break
        if len(n_hits) > 1:
            return None, "multi_host_match"
        if len(g_hits) == 1 and len(n_hits) == 1 and g_hits[0] != n_hits[0]:
            return None, "guid_conflict"
        if len(g_hits) == 1:
            return g_hits[0], "resolved"
        if len(n_hits) == 1:
            return n_hits[0], "resolved"
        return None, ("unresolved_guid" if not guid_norm else "unresolved")

    by_type = {"switch": 0, "host": 0, "unknown": 0}
    dedup_keys: set[str] = set()
    qualified_cnt = 0
    enriched_records: list[dict[str, object]] = []
    per_sw_hits: dict[str, dict[str, dict[str, object]]] = {h: {} for h in sw_by_host}
    link_by_host: dict[str, dict[str, dict[str, object]]] = {}
    has_unmatched_sw_guid = False

    for idx, rec in enumerate(raw_records):
        rcopy = dict(rec)
        ub = str(rcopy.get("unhealthy_node_type_bucket") or _node_type_bucket(rcopy.get("unhealthy_node_type")))
        pb = str(rcopy.get("peer_node_type_bucket") or _node_type_bucket(rcopy.get("peer_node_type")))
        by_type[ub if ub in by_type else "unknown"] += 1
        u_guid = normalize_ib_guid(rcopy.get("unhealthy_guid"))
        p_guid = normalize_ib_guid(rcopy.get("peer_guid"))
        u_disp, _ = normalize_ufm_switch_port(rcopy.get("unhealthy_port"), port_label=rcopy.get("unhealthy_port_label"), port_dname=rcopy.get("unhealthy_port_dname"), port_number=rcopy.get("unhealthy_port_number"))
        p_disp, _ = normalize_ufm_switch_port(rcopy.get("peer_port"), port_label=rcopy.get("peer_port_label"), port_dname=rcopy.get("peer_port_dname"), port_number=rcopy.get("peer_port_number"))
        rcopy["display_port"], rcopy["display_peer_port"] = u_disp or "-", p_disp or "-"
        if rcopy.get("qualified"):
            qualified_cnt += 1
            dedup_keys.add(f"{u_guid}:{u_disp or rcopy.get('unhealthy_port_number')}")
        else:
            dedup_keys.add(f"unq:{idx}:{u_guid}:{u_disp}")

        u_host, u_st = _match_sw(u_guid, str(rcopy.get("unhealthy_node") or "")) if (ub == "switch" or u_guid in guid_to_hosts) else (None, "")
        p_host, p_st = _match_sw(p_guid, str(rcopy.get("peer_node") or "")) if (pb == "switch" or p_guid in guid_to_hosts) else (None, "")
        if ub == "switch" and u_host is None and u_guid:
            has_unmatched_sw_guid = True

        up_id = str(rcopy.get("identity_status") or "").strip()
        if up_id in {"guid_conflict", "multi_host_match", "unresolved_guid", "unknown_type"}:
            fin_id = up_id
        elif "guid_conflict" in {u_st, p_st}:
            fin_id = "guid_conflict"
        elif "multi_host_match" in {u_st, p_st}:
            fin_id = "multi_host_match"
        elif ub == "unknown":
            fin_id = "unknown_type" if u_guid else "unresolved_guid"
        elif not rcopy.get("qualified") or u_st == "unresolved_guid":
            fin_id = "unresolved_guid"
        else:
            fin_id = "resolved"
        rcopy["identity_status"] = fin_id
        enriched_records.append(rcopy)

        conds = list(rcopy.get("conditions") or [])
        st_txt = str(rcopy.get("state") or "")
        tm_txt = str(rcopy.get("status_time") or "")

        for hit_host, side, raw_p, lbl_p, dn_p, num_p, hit_guid, other_node, other_type_b in (
            (u_host, "self", rcopy.get("unhealthy_port"), rcopy.get("unhealthy_port_label"), rcopy.get("unhealthy_port_dname"), rcopy.get("unhealthy_port_number"), u_guid, rcopy.get("peer_node"), pb),
            (p_host, "peer", rcopy.get("peer_port"), rcopy.get("peer_port_label"), rcopy.get("peer_port_dname"), rcopy.get("peer_port_number"), p_guid, rcopy.get("unhealthy_node"), ub),
        ):
            if not hit_host or hit_host not in sw_by_host:
                continue
            sw_obj = sw_by_host[hit_host]
            pmap_hint = {pn: sp for (gg, pn), sp in ibl_port_hints.items() if gg == hit_guid} if hit_guid else None
            d_port, norm_p = normalize_ufm_switch_port(raw_p, port_label=lbl_p, port_dname=dn_p, port_number=num_p, switch_model=str(sw_obj.get("model") or sw_obj.get("system_type") or ""), iblinkinfo_port_map=pmap_hint)
            slot = per_sw_hits[hit_host].setdefault(norm_p or d_port or f"rec-{idx}", {"display_port": d_port or norm_p or "-", "sw_port": norm_p, "has_self": False, "has_peer": False, "peer_buckets": [], "conditions": [], "states": [], "times": [], "peers": []})
            if d_port and "/" in d_port and "/" not in str(slot["display_port"]):
                slot["display_port"] = d_port
            targets = [slot]
            if norm_p:
                targets.append(link_by_host.setdefault(hit_host, {}).setdefault(norm_p.lower(), {"sw_port": norm_p, "display_port": d_port or norm_p, "has_self": False, "has_peer": False, "peer_buckets": [], "conditions": [], "state": st_txt, "status_time": tm_txt}))
            for tgt in targets:
                if side == "self":
                    tgt["has_self"] = True
                else:
                    tgt["has_peer"] = True
                    if other_type_b not in tgt["peer_buckets"]:
                        tgt["peer_buckets"].append(other_type_b)
                for c in conds:
                    if c not in tgt["conditions"]:
                        tgt["conditions"].append(c)
            if st_txt and st_txt not in slot["states"]:
                slot["states"].append(st_txt)
            if tm_txt and tm_txt not in slot["times"]:
                slot["times"].append(tm_txt)
            if other_node and str(other_node) not in slot["peers"]:
                slot["peers"].append(str(other_node))
            if norm_p:
                if st_txt:
                    targets[1]["state"] = st_txt
                if tm_txt:
                    targets[1]["status_time"] = tm_txt

    for h_map in link_by_host.values():
        for lslot in h_map.values():
            role = "self+peer" if (lslot["has_self"] and lslot["has_peer"]) else ("self" if lslot["has_self"] else f"peer-{lslot['peer_buckets'][0] if lslot['peer_buckets'] else 'unknown'}")
            lslot["role"] = role
            cond_str = ", ".join(lslot["conditions"]) or "UNHEALTHY"
            lslot["tooltip"] = f"UFM Unhealthy ({role}): Condition={cond_str}; State={lslot['state'] or '-'}; StatusTime={lslot['status_time'] or '-'}"

    resolved_link_ports = sum(len(m) for m in link_by_host.values())
    total_rec = len(enriched_records)
    ufm_summary = {
        "present": present, "status": status, "identity_sufficient": id_sufficient,
        "error": str(obs_snapshot.get("error") or ""),
        "total_records": total_rec, "by_node_type": by_type,
        "dedup_unhealthy_ports": len(dedup_keys),
        "qualified_records": qualified_cnt, "unresolved_records": max(0, total_rec - qualified_cnt),
        "resolved_link_ports": resolved_link_ports, "records": enriched_records,
    }
    for srv in ufm_list:
        srv["ufm_unhealthy_view"] = ufm_summary

    for host, sw in sw_by_host.items():
        sw_id_ok = id_sufficient and (host not in conflict_hosts) and not (has_unmatched_sw_guid and not sw_has_guids.get(host, False))
        hits = list(per_sw_hits.get(host, {}).values())
        self_hits = [h for h in hits if h["has_self"]]
        peer_only = [h for h in hits if not h["has_self"]]
        p_host_n = sum(1 for h in peer_only if "host" in h["peer_buckets"])
        p_unk_n = sum(1 for h in peer_only if "host" not in h["peer_buckets"] and "unknown" in h["peer_buckets"])
        p_sw_n = sum(1 for h in peer_only if "host" not in h["peer_buckets"] and "unknown" not in h["peer_buckets"])
        sw["ib_unhealthy_view"] = {
            "present": present, "status": status, "identity_sufficient": sw_id_ok,
            "error": str(obs_snapshot.get("error") or ""),
            "self_count": len(self_hits), "peer_host_count": p_host_n,
            "peer_unknown_count": p_unk_n, "peer_sw_count": p_sw_n,
            "hits": self_hits + peer_only,
        }
    return {**ufm_summary, "ib_link_unhealthy_by_host": link_by_host}


def render_bond_multihoming_summary(sw: dict, *, compact: bool = False) -> str:
    """Render unified HA column across UFM (Cluster HA), NVLink (NMX-C/T), and ETH (EVPN/MLAG Bond)."""
    if sw.get("device_kind") == "ufm":
        raw_sum = _ascii_ui(sw.get("ha_summary") or "Not Ready").strip() or "Not Ready"
        is_unready = raw_sum in {"Not Ready", "-"}
        css_class = "i-ok" if sw.get("ha_ok") else ("na" if is_unready else "i-warn")
        tip = _ascii_ui(sw.get("ha_detail") or "")
        return f'<span class="{css_class}" title="{escape(tip)}">{escape(raw_sum)}</span>'
    if sw.get("sw_type") == "NVL":
        ha_disp = _ascii_ui(_resolve_nvl_ha_text(sw)).strip() or "-"
        legacy_st = _ascii_ui(sw.get("nmx_legacy_display") or sw.get("nmx_status") or "").strip()
        detail = _ascii_ui(sw.get("nmx_detail") or "")
        tip_parts = ([f"NMX: {legacy_st}"] if legacy_st in {"Yes", "No"} else []) + ([detail] if detail else [])
        tip_attr = f' title="{escape(" | ".join(tip_parts), quote=True)}"' if tip_parts else ""
        return f'<span class="{"i-ok" if ha_disp != "-" else "na"}"{tip_attr}>{escape(ha_disp)}</span>'
    if sw.get("sw_type") != "ETH":
        return '<span class="na">N/A</span>'

    summaries: list[str] = []
    for prefix, label in (("evpn", "EVPN"), ("mlag", "MLAG")):
        total = int(sw.get(f"{prefix}_bond_total") or 0)
        if not total:
            continue
        up = int(sw.get(f"{prefix}_bond_up") or 0)
        detail_lines = []
        for item in sw.get(f"{prefix}_bond_details") or []:
            state = "UP" if item.get("up") else "DOWN"
            if prefix == "evpn":
                remote_vteps = item.get("remote_vteps") or []
                remote_text = ", ".join(str(value) for value in remote_vteps) \
                    if isinstance(remote_vteps, list) else str(remote_vteps)
                evidence = (
                    f"RemoteVTEPs={remote_text or '-'}, "
                    f"Flags={item.get('flags') or '-'}"
                )
            else:
                evidence = (
                    f"Peer Interface={item.get('peer_interface') or '-'}, "
                    f"CLAG Id={item.get('clag_id') or '-'}, "
                    f"Conflicts={item.get('conflicts') or '-'}, "
                    f"Proto-Down={item.get('proto_down_reason') or '-'}"
                )
            detail_lines.append(f"{item.get('interface')}: {state} ({evidence})")
        css_class = "i-ok" if up == total else "i-warn"
        suffix = "" if compact else " UP"
        summaries.append(
            f'<span class="{css_class}" title="{escape(chr(10).join(detail_lines))}">'
            f'{label} {up}/{total}{suffix}</span>'
        )
    return "<br>".join(summaries) if summaries else "-"


SWITCH_VIEWS: tuple[str, ...] = ("pie", "list")
SWITCH_HASH_KEYS: tuple[str, ...] = ("view", "q", "pie", "btn")
SWITCH_BUCKETS: tuple[str, ...] = ("ok", "notok", "offline")
SWITCH_GROUP_BUTTONS: tuple[str, ...] = (
    "all", "sw", "bios", "ssd", "cpld", "upgrade", "check",
)
SWITCH_BUCKET_LABELS = {"ok": "OK", "notok": "NOT OK", "offline": "Offline"}
SWITCH_FAMILIES: tuple[tuple[str, str, str], ...] = (
    ("eth", "Ethernet", "ETH"), ("ib", "InfiniBand", "IB"), ("nvl", "NVLink", "NVL"),
)
SWITCH_ENVIRONMENTS: tuple[tuple[str, str], ...] = (
    ("air", "AIR"), ("production", "Production"), ("unknown", "Unknown"),
)
_SWITCH_FAMILY_OF_TYPE = {"ETH": "eth", "IB": "ib", "UFM": "ib", "NVL": "nvl"}
_ETH_CATEGORIES: list[tuple[str, str]] = [
    ("oob2",  "OOBofOOB"),
    ("oob",   "OOB / Border"),
    ("tan",   "TAN"),
    ("spx",   "SPX"),
]

SWITCH_LIST_COLUMN_COUNT = 23
SWITCH_TABLE_MAX_COLSPAN = 27
COMMON_FIXED_SWITCH_COLUMNS: tuple[str, ...] = ("hostname", "serial", "model", "sw_version", "interfaces", "health", "collect")
_col = lambda k, lbl, fixed=False, default=True: {"key": k, "label": lbl, "fixed": fixed, "default": True if fixed else default}
_COL_HEAD7 = (_col("hostname", "Hostname", True), _col("serial", "SN", True), _col("model", "Model", True), _col("sw_version", "SW Version", True), _col("bios_version", "BIOS Version"), _col("ssd_version", "SSD Version"), _col("cpld_version", "CPLD Version"))
_COL_USE = (_col("cpu_use", "CPU Use"), _col("disk_use", "Disk Use"), _col("mem_use", "Mem Use"))
_COL_NET_BASE = (_col("ntp_sync", "NTP Sync"), _col("interfaces", "Interfaces (A/P/T)", True))
_COL_TAIL = (_col("upgrade", "Upgrade Needed"), _col("health", "Health", True), _col("uptime", "Uptime"), _col("collect", "Collection", True))
SWITCH_FAMILY_COLUMNS: dict[str, tuple[dict[str, object], ...]] = {
    "eth": (*_COL_HEAD7, _col("asic_version", "ASIC Version"), _col("asic_temp", "ASIC Temp"), _col("psu_temp", "PSU Temp"), _col("psu", "PSU"), _col("fan", "FAN"), *_COL_USE, *_COL_NET_BASE, _col("bgp", "BGP"), _col("bond", "HA"), *_COL_TAIL),
    "ib": (*_COL_HEAD7, _col("asic_version", "ASIC Version"), _col("asic_temp", "ASIC Temp"), _col("psu_temp", "PSU Temp"), _col("psu", "PSU"), _col("fan", "FAN"), *_COL_USE, _col("asic_lid", "ASIC LID"), *_COL_NET_BASE, _col("bond", "HA"), *_COL_TAIL),
    "nvl": (*_COL_HEAD7, _col("bmc_version", "BMC Version"), _col("fpga_version", "FPGA Version"), _col("erot_version", "ERoT Version"), _col("asic_version", "ASIC Version"), _col("asic_temp", "ASIC Temp"), _col("psu_temp", "PSU Temp", False, False), _col("psu", "PSU", False, False), _col("fan", "FAN", False, False), _col("leaking", "Leaking"), *_COL_USE, _col("asic_lid", "ASIC LID"), *_COL_NET_BASE, _col("bond", "HA"), *_COL_TAIL),
}
_SW_COL_TH_CLASS: dict[str, str] = {
    "hostname": "th-sw-id", "serial": "th-sw-id", "model": "th-sw-id",
    "sw_version": "th-sw-ver", "bios_version": "th-sw-ver", "ssd_version": "th-sw-ver", "cpld_version": "th-sw-ver",
    "bmc_version": "th-sw-ver", "fpga_version": "th-sw-ver", "erot_version": "th-sw-ver", "asic_version": "th-sw-ver",
    "asic_temp": "th-sw-env", "psu_temp": "th-sw-env", "psu": "th-sw-env", "fan": "th-sw-env", "leaking": "th-sw-env",
    "cpu_use": "th-sw-res", "disk_use": "th-sw-res", "mem_use": "th-sw-res",
    "asic_lid": "th-sw-net", "ntp_sync": "th-sw-net", "interfaces": "th-sw-net", "bgp": "th-sw-net", "bond": "th-sw-net",
    "upgrade": "th-sw-hlth", "health": "th-sw-hlth",
    "uptime": "th-sw-ops", "collect": "th-sw-ops",
}


def render_family_headers(family: str) -> str:
    specs = SWITCH_FAMILY_COLUMNS.get(family, SWITCH_FAMILY_COLUMNS["eth"])
    return "".join(
        f'<th data-col="{escape(str(c["key"]))}" class="{" ".join(x for x in (_SW_COL_TH_CLASS.get(str(c["key"]), ""), "sw-col-hidden" if (not c["fixed"] and not c["default"]) else "") if x)}">{escape(str(c["label"]))}</th>'
        for c in specs
    )


def render_switch_column_picker(family: str, group_id: str) -> str:
    specs = SWITCH_FAMILY_COLUMNS.get(family, SWITCH_FAMILY_COLUMNS["eth"])
    fam_esc, grp_esc = escape(family), escape(group_id)
    opts = [
        f'<label class="{"sw-col-opt sw-col-fixed" if c["fixed"] else "sw-col-opt"}">'
        f'<input type="checkbox" data-col="{escape(str(c["key"]))}"'
        f'{" checked" if (c["fixed"] or c["default"]) else ""}{" disabled" if c["fixed"] else ""} onchange="toggleSwitchColumn(this)">'
        f'<span>{escape(str(c["label"]))}</span></label>'
        for c in specs
    ]
    return (
        f'<details class="sw-col-picker" data-family="{fam_esc}" data-group="{grp_esc}"><summary class="sw-col-picker-btn">Columns v</summary>'
        f'<div class="sw-col-picker-menu"><div class="sw-col-picker-hdr"><span>Columns ({fam_esc.upper()})</span>'
        f'<button type="button" class="sw-col-reset" onclick="resetSwitchColumns(this)">Reset</button></div>{"".join(opts)}</div></details>'
    )

_IB_CATEGORIES: list[tuple[str, str]] = [
    ("ib-ufm", "UFM Servers"),
    ("ib-spine", "Spine"),
    ("ib-leaf",  "Leaf"),
]
_SWITCH_PIE_LABELS = {"ib-ufm": "UFM"}
_SWITCH_UNCOUNTED_LABEL = "Unbound / Unclassified Devices (Excluded from Pies)"


def extract_nvlink_pie_row_group(rack_label: str) -> str:
    """Extract parent Row or POD group name above Rack level for NVSwitch pie layout."""
    cleaned = str(rack_label or "").strip("-_.")
    m = re.match(r"^(.+?)[-_.]?(?:rack|rk|cab)[-_]?\d+[a-z]*$", cleaned, re.IGNORECASE)
    if m and m.group(1).strip("-_."):
        return m.group(1).strip("-_.")
    m2 = re.match(r"^(.+?)[-_.]r\d+[a-z]*$", cleaned, re.IGNORECASE)
    if m2 and "-" in m2.group(1) and m2.group(1).strip("-_."):
        return m2.group(1).strip("-_.")
    return ""


def extract_nvlink_group(hostname: str) -> Optional[tuple[str, str]]:
    """从 ``<组名>-nvswNN`` / ``<组名>-nvl-sw-NN`` / ``nvlsw-<组名>-swNN`` 主机名的短名（I-007 规则 8）提取稳定的 NVSwitch 组 key 和显示名。"""
    sname = short_name(hostname)
    match = re.match(
        r"^(.+?)[-_.]?(?:nvsw|nvl[-_]?sw)[-_]?\d+$",
        sname,
        re.IGNORECASE,
    )
    if not match:
        match = re.match(
            r"^(?:nvsw|nvl[-_]?sw)[-_.]?(.+?)(?:[-_.](?:sw[-_]?)?\d+|sw[-_]?\d+)$",
            sname,
            re.IGNORECASE,
        )
    if not match:
        return None
    label = match.group(1).strip("-_.")
    if not label:
        return None
    normalized = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
    return (f"nv-group-{normalized}", label)


def switch_status_bucket(sw: dict) -> str:
    """V2 三色：ok 绿；Offline 或未采集（missing）黄；漏液或其余已采得非 ok 值红。"""
    if str(sw.get("availability_state") or "") == "Offline":
        return "offline"
    health = str(sw.get("health") or "").casefold()
    if health == "missing":
        return "offline"
    if str(sw.get("leakage_status") or "").casefold() == "leak":
        return "notok"
    if (
        sw.get("sw_type") != "UFM"
        and is_sn2201_m_model(sw)
        and health == "not ok"
        and int(sw.get("fan_fail") or 0) == 0
        and _is_psu_only_health_reason(sw)
    ):
        return "ok"
    return "ok" if health == "ok" else "notok"


def is_reclassifiable_switch(sw: dict) -> bool:
    """P7-4: 仅已登记在 CSV 但未能自动归入子类的设备允许浏览器本地手工归类。"""
    if not isinstance(sw, dict) or sw.get("dynamic_dhcp"):
        return False
    sw_type = str(sw.get("sw_type") or "")
    if sw_type not in _SWITCH_FAMILY_OF_TYPE:
        return False
    return switch_status_placement(sw, _SWITCH_FAMILY_OF_TYPE[sw_type]) is None


def allowed_reclass_targets(family: str, devices: Iterable[dict] = ()) -> list[dict[str, str]]:
    if family == "eth":
        return [{"cat": k, "label": lbl} for k, lbl in _ETH_CATEGORIES]
    if family == "ib":
        return [{"cat": k, "label": lbl} for k, lbl in _IB_CATEGORIES if k != "ib-ufm"]
    if family == "nvl":
        cats = switch_status_categories("nvl", list(devices))
        if not cats:
            cats = [("nv-group-pod1", "Pod 1")]
        return [{"cat": k, "label": lbl} for k, lbl in cats]
    return []


def build_manual_reclass_metadata(eth_devices: dict, ib_devices: Iterable[dict], nv_devices: Iterable[dict]) -> dict[str, object]:
    eth_map = eth_devices or {}
    ib_list, nv_list = list(ib_devices or []), list(nv_devices or [])
    family_lists: list[tuple[str, str, list[dict]]] = [
        ("eth", env, list(eth_map.get(env) or [])) for env, _ in SWITCH_ENVIRONMENTS
    ] + [("ib", "production", ib_list), ("nvl", "production", nv_list)]
    eligible: dict[str, dict[str, str]] = {}
    allowed_subclasses: dict[str, list[dict[str, str]]] = {}
    for fam, env, devs in family_lists:
        grp = f"{env}-{fam}"
        allowed_subclasses[grp] = allowed_reclass_targets(fam, devs)
        for sw in devs:
            if is_reclassifiable_switch(sw):
                host = str(sw.get("hostname") or "").strip()
                if host:
                    eligible[host] = {"env": switch_environment(sw), "family": fam}
    return {"eligible_devices": eligible, "allowed_subclasses": allowed_subclasses}


def validate_manual_reclassification(hostname: str, target_group: str, target_cat: str, meta: Mapping[str, object]) -> bool:
    elig = meta.get("eligible_devices") if isinstance(meta.get("eligible_devices"), dict) else {}
    info = elig.get(str(hostname or "").strip())
    if not isinstance(info, dict):
        return False
    if target_group != f"{info.get('env')}-{info.get('family')}":
        return False
    allowed = meta.get("allowed_subclasses") if isinstance(meta.get("allowed_subclasses"), dict) else {}
    opts = allowed.get(target_group) if isinstance(allowed.get(target_group), list) else []
    return any(isinstance(o, dict) and o.get("cat") == target_cat for o in opts)


def switch_status_subclass(sw: dict, family: str = "") -> Optional[tuple[str, str]]:
    """按 CSV 口径返回 (子类 key, 标题)；不在 CSV 的动态设备或 CSV 归不了类时为 None。

    Ethernet 按 CSV template（spx 类型也归 SPX），InfiniBand 按主机名 Spine/Leaf，
    UFM 归 InfiniBand/UFM，NVLink 按主机名 POD；采集数据和健康值不参与（指导 8.13）。
    """
    if sw.get("dynamic_dhcp"):
        return None
    family = family or _SWITCH_FAMILY_OF_TYPE.get(str(sw.get("sw_type") or ""), "")
    hostname = str(sw.get("hostname") or "")
    if family == "ib":
        if sw.get("device_kind") == "ufm":
            return _IB_CATEGORIES[0]
        return {"Spine": _IB_CATEGORIES[1], "Leaf": _IB_CATEGORIES[2]}.get(
            infer_device_role(hostname)
        )
    if family == "nvl":
        return extract_nvlink_group(hostname)
    if family == "eth":
        template = str(sw.get("template") or "").strip().casefold()
        if "oobofoob" in template:
            return _ETH_CATEGORIES[0]
        if template.startswith(("oob", "border")):
            return _ETH_CATEGORIES[1]
        if template.startswith("tan"):
            return _ETH_CATEGORIES[2]
        if "spx" in template or str(sw.get("csv_type") or "").casefold() == "spx":
            return _ETH_CATEGORIES[3]
    return None


def switch_status_placement(sw: dict, family: str = "") -> Optional[dict[str, str]]:
    """一台设备在饼图/组按钮里的位置；None 表示只在列表的「不计入」段显示。"""
    family = family or _SWITCH_FAMILY_OF_TYPE.get(str(sw.get("sw_type") or ""), "")
    subclass = switch_status_subclass(sw, family)
    if subclass is None:
        return None
    environment = switch_environment(sw)
    return {
        "env": environment, "family": family, "group": f"{environment}-{family}",
        "cat": subclass[0], "cat_label": subclass[1],
    }


def switch_status_categories(family: str, devices: list[dict]) -> list[tuple[str, str]]:
    """本设备族子类的固定显示顺序（NVLink 的 POD 按名字自然序）。"""
    if family == "eth":
        return list(_ETH_CATEGORIES)
    if family == "ib":
        return list(_IB_CATEGORIES)
    groups = {
        group[0]: group[1] for group in
        (extract_nvlink_group(str(sw.get("hostname") or "")) for sw in devices) if group
    }
    return sorted(groups.items(), key=lambda item: _nat_key(item[1]))


def switch_status_groups(
    family_lists: list[tuple[str, str, list[dict]]],
) -> tuple[list[dict], dict[str, list[dict]]]:
    """把 (设备族, 列表所在环境, 设备) 按 环境×设备族 分组；返回 (组, 各环境不计入的设备)。"""
    groups: dict[str, dict] = {}
    uncounted: dict[str, list[dict]] = {env: [] for env, _ in SWITCH_ENVIRONMENTS}
    for family, environment, devices in family_lists:
        for sw in devices:
            placement = switch_status_placement(sw, family)
            if placement is None:
                uncounted.setdefault(environment, []).append(sw)
                continue
            group = groups.setdefault(placement["group"], {
                "id": placement["group"], "env": placement["env"],
                "family": family, "devices": [], "placements": [],
            })
            group["devices"].append(sw)
            group["placements"].append(placement)
    env_order = {env: index for index, (env, _) in enumerate(SWITCH_ENVIRONMENTS)}
    family_order = {family: index for index, (family, _, _) in enumerate(SWITCH_FAMILIES)}
    ordered = sorted(
        groups.values(),
        key=lambda group: (env_order.get(group["env"], 99), family_order[group["family"]]),
    )
    return ordered, uncounted


def render_switch_group_buttons(group_id: str, devices: list[dict],
                                comparisons: Optional[list[dict]] = None) -> str:
    """本组按钮：全部、SW/BIOS/SSD/CPLD 不一致、需升级、需检查；数字是本组总数。

    组件差异按设备并集计，一台设备最多算一次需升级；没有目标的组件按钮灰色不可点，
    全无目标时比较与需升级全灰，需检查照常（指导 8.16）。
    """
    comparisons = comparisons or [{"diff": [], "targets": {}} for _ in devices]
    buckets = [switch_status_bucket(sw) for sw in devices]
    nodata, notok = buckets.count("offline"), buckets.count("notok")
    check = nodata + notok
    upgrade = sum(bool(item["diff"]) for item in comparisons)
    enabled = {name: any(name in item["targets"] for item in comparisons)
               for name, _ in SWITCH_COMPONENTS}
    group = escape(group_id)

    def button(name: str, content: str, *, warn: bool, enabled: bool) -> str:
        state = "grp-off" if not enabled else ("grp-warn" if warn else "grp-ok")
        return (
            f'<button type="button" class="grp-btn {state}" data-group="{group}" '
            f'data-button="{name}" onclick="selectGroupButton(this)"'
            f'{"" if enabled else " disabled"}>{content}</button>'
        )

    parts = [button(
        "all", f'All <span class="grp-num">{len(devices)}</span>',
        warn=bool(upgrade or check), enabled=True,
    )]
    for name, label in SWITCH_COMPONENTS:
        count = sum(name in item["diff"] for item in comparisons)
        parts.append(button(
            name, f'{label} Diff <span class="grp-num">{count}</span>',
            warn=bool(count), enabled=enabled[name],
        ))
    parts.append(button(
        "upgrade", f'Upgrade Needed <span class="grp-num">{upgrade}</span>',
        warn=bool(upgrade), enabled=any(enabled.values()),
    ))
    parts.append(button(
        "check",
        f'Check Needed <span class="grp-num">{check}</span> (NO DATA '
        f'<span class="grp-nodata">{nodata}</span>, NOT OK '
        f'<span class="grp-notok">{notok}</span>)',
        warn=bool(check), enabled=True,
    ))
    return "".join(parts)


_PIE_RADIUS = 42
_PIE_CIRCUMFERENCE = 2 * 3.141592653589793 * _PIE_RADIUS


def render_switch_pie(group_id: str, prefix: str, cat: str, label: str,
                      devices: list[dict]) -> str:
    """Render one subcategory donut chart (inline SVG)."""
    buckets = [switch_status_bucket(sw) for sw in devices]
    counts = {bucket: buckets.count(bucket) for bucket in SWITCH_BUCKETS}
    total = len(devices)
    present = [bucket for bucket in SWITCH_BUCKETS if counts[bucket]]
    title = f"{prefix} | {label}"
    segments, offset = [], 0.0
    for bucket in present:
        attrs = (
            f'class="pie-seg pie-{bucket}" data-bucket="{bucket}" cx="60" cy="60" '
            f'r="{_PIE_RADIUS}" onclick="selectPieSlice(this)"'
        )
        if len(present) > 1:
            length = _PIE_CIRCUMFERENCE * counts[bucket] / total
            attrs += (
                f' stroke-dasharray="{length:.3f} {_PIE_CIRCUMFERENCE - length:.3f}"'
                f' stroke-dashoffset="{-offset:.3f}"'
            )
            offset += length
        segments.append(
            f'<circle {attrs}><title>{SWITCH_BUCKET_LABELS[bucket]} {counts[bucket]}</title></circle>'
        )
    numbers = "".join(
        f'<span class="pie-num pie-{bucket}" data-bucket="{bucket}" '
        f'onclick="selectPieSlice(this)">{counts[bucket]}</span>'
        for bucket in present
    )
    alert = " pie-alert" if counts["notok"] or counts["offline"] else ""
    return (
        f'<figure class="pie{alert}" data-group="{escape(group_id)}" data-cat="{escape(cat)}" '
        f'data-label="{escape(title)}" data-total="{total}" data-ok="{counts["ok"]}" '
        f'data-notok="{counts["notok"]}" data-offline="{counts["offline"]}">'
        f'<figcaption>{escape(title)} ({total})</figcaption>'
        f'<svg class="pie-svg" viewBox="0 0 120 120" role="img" aria-label="{escape(title)}">'
        f'<g transform="rotate(-90 60 60)">{"".join(segments)}</g>'
        f'<text x="60" y="66" text-anchor="middle" class="pie-total">{total}</text></svg>'
        f'<div class="pie-legend">{numbers}</div></figure>'
    )


def render_switch_status(
    eth_devices: dict, ib_devices, nv_devices, headers: str,
    targets: Optional[dict] = None, plans: Optional[dict] = None,
) -> dict[str, object]:
    """Render Switch Status pie and list views from the shared switch_status_groups partition."""
    family_lists: list[tuple[str, str, list[dict]]] = [
        ("eth", env, list(eth_devices.get(env) or [])) for env, _ in SWITCH_ENVIRONMENTS
    ]
    family_lists += [("ib", "production", list(ib_devices or [])),
                     ("nvl", "production", list(nv_devices or []))]
    groups, uncounted = switch_status_groups(family_lists)
    unbound_count = 0
    for env, _ in SWITCH_ENVIRONMENTS:
        unbound = list(eth_devices.get(f"unbound_{env}") or [])
        unbound_count += len(unbound)
        uncounted[env].extend(unbound)
    unclassified = [
        str(sw.get("hostname") or "")
        for env, _ in SWITCH_ENVIRONMENTS for sw in uncounted[env]
        if not sw.get("dynamic_dhcp")
        and str(sw.get("sw_type") or "") in _SWITCH_FAMILY_OF_TYPE
    ]
    family_info = {family: (label, prefix) for family, label, prefix in SWITCH_FAMILIES}

    pies = ""
    if unclassified:
        pies += (
            '<div class="pie-unclassified" role="alert">Unclassified devices in 02-devices_config.csv '
            '(excluded from pies; update CSV template/hostname):'
            + "".join(f'<span class="pie-unclassified-host">{escape(name)}</span>'
                      for name in unclassified)
            + '</div>'
        )
    rows = ""
    for env, env_label in SWITCH_ENVIRONMENTS:
        env_groups = [group for group in groups if group["env"] == env]
        env_total = sum(len(group["devices"]) for group in env_groups) + len(uncounted[env])
        rows += (
            f'<tr class="lst-env" data-environment="{env}" role="button" tabindex="0" '
            f'aria-expanded="true" onclick="toggleListEnvironment(this)" '
            f'onkeydown="handleListEnvironmentKey(event, this)">'
            f'<td colspan="{SWITCH_TABLE_MAX_COLSPAN}">{env_label} ({env_total})</td></tr>'
        )
        if env_groups:
            pies += (f'<section class="pie-env" data-environment="{env}">'
                     f'<div class="pie-env-title">{env_label}</div>')
        for group in env_groups:
            family_label, prefix = family_info[group["family"]]
            group_id = escape(group["id"])
            title = f"{env_label} / {family_label} ({len(group['devices'])})"
            cat_entries = [
                (cat, label, [sw for sw, pl in zip(group["devices"], group["placements"]) if pl["cat"] == cat])
                for cat, label in switch_status_categories(group["family"], group["devices"])
            ]
            cat_entries = [item for item in cat_entries if item[2]]
            if group["family"] == "nvl" and any(extract_nvlink_pie_row_group(lbl) for _, lbl, _ in cat_entries):
                by_row: dict[str, list[str]] = {}
                for cat, label, members in cat_entries:
                    rg = extract_nvlink_pie_row_group(label) or label
                    by_row.setdefault(rg, []).append(render_switch_pie(group["id"], prefix, cat, _SWITCH_PIE_LABELS.get(cat, label), members))
                row_blocks = "".join(
                    f'<div class="pie-row-group" data-row-group="{escape(rg)}">'
                    f'<div class="pie-row-title">{escape(rg)}</div>'
                    f'<div class="pie-grid">{"".join(figs)}</div></div>'
                    for rg, figs in sorted(by_row.items(), key=lambda kv: _nat_key(kv[0]))
                )
                pies += f'<div class="pie-group" data-group="{group_id}"><div class="pie-group-title">{escape(title)}</div>{row_blocks}</div>'
            else:
                figures = "".join(
                    render_switch_pie(group["id"], prefix, cat, _SWITCH_PIE_LABELS.get(cat, label), members)
                    for cat, label, members in cat_entries
                )
                pies += (f'<div class="pie-group" data-group="{group_id}">'
                         f'<div class="pie-group-title">{escape(title)}</div>'
                         f'<div class="pie-grid">{figures}</div></div>')
            fam_hdrs = render_family_headers(group["family"])
            col_picker = render_switch_column_picker(group["family"], group["id"])
            rows += (
                f'<tr class="lst-sec lst-grp lst-sec-{group["family"]}" data-group="{group_id}" '
                f'data-family="{group["family"]}" role="button" tabindex="0" aria-expanded="true" '
                f'onclick="toggleListSwitchType(this)" onkeydown="handleListSwitchTypeKey(event, this)">'
                f'<td colspan="{SWITCH_TABLE_MAX_COLSPAN}">{escape(title)}</td></tr>'
                f'<tr class="lst-btns" data-group="{group_id}"><td colspan="{SWITCH_TABLE_MAX_COLSPAN}">'
                f'{render_switch_group_buttons(group["id"], group["devices"], [compare_switch_versions(sw, group["family"], targets) for sw in group["devices"]])}'
                f'<button type="button" class="sw-cat-collapse-btn" data-group="{group_id}" onclick="toggleGroupLeafCategories(this)">Collapse All</button>'
                f'{col_picker}</td></tr>'
                f'<tr class="lst-repeat-head" data-group="{group_id}" data-family="{group["family"]}">{fam_hdrs}</tr>'
                + build_switch_list_html(
                    group["devices"], switch_status_categories(group["family"], group["devices"]),
                    {"eth": "ETH", "ib": "IB", "nvl": "NVL"}[group["family"]], targets, plans,
                )
            )
        if env_groups:
            pies += '</section>'
        if uncounted[env]:
            ordered = sorted(uncounted[env], key=lambda sw: air_first_hostname_key(sw["hostname"]))
            rows += (
                f'<tr class="lst-sec lst-uncounted" role="button" tabindex="0" '
                f'aria-expanded="true" onclick="toggleListSwitchType(this)" '
                f'onkeydown="handleListSwitchTypeKey(event, this)">'
                f'<td colspan="{SWITCH_TABLE_MAX_COLSPAN}">{_SWITCH_UNCOUNTED_LABEL} ({len(ordered)})</td></tr>'
                f'<tr class="lst-repeat-head" data-family="eth">{render_family_headers("eth")}</tr>'
                + "".join(render_sw_list_row(sw, "", targets, plans) for sw in ordered)
            )
    if not groups:
        pies += '<p class="pie-empty">No countable devices available.</p>'
    return {"pies": pies, "rows": rows, "unbound_count": unbound_count}


def _nat_key(s: str) -> list:
    return [int(c) if c.isdigit() else c.lower() for c in re.split(r"(\d+)", s)]


def is_air_hostname(value: object) -> bool:
    return str(value or "").strip().casefold().startswith("air-")


def switch_environment(switch: dict) -> str:
    """Return the switch environment, preferring its collection source.

    Collection provenance is authoritative because AIR and Production can
    reuse management IPs.  Hostname is only a fallback for non-collector data
    that has no explicit environment field.
    """
    explicit = str(switch.get("environment") or "").strip().casefold()
    if explicit == "prod":
        return "production"
    if explicit in {"air", "production", "unknown"}:
        return explicit
    return "air" if is_air_hostname(switch.get("hostname")) else "production"


def air_first_hostname_key(value: object) -> tuple:
    text = str(value or "")
    return (0 if is_air_hostname(text) else 1, _nat_key(text))


def air_first_row_key(
    row: list[object],
    headers: Optional[list[str]] = None,
) -> tuple:
    values = [str(value or "") for value in row]
    is_air = any(is_air_hostname(value) for value in values)
    col_keys = tuple(
        tuple(
            (0, int(part)) if part.isdigit() else (1, part.casefold())
            for part in re.split(r"(\d+)", value)
            if part != ""
        )
        for value in values
    )
    if headers is not None:
        su_pod_idx = next(
            (idx for idx, hdr in enumerate(headers) if str(hdr or "").strip().casefold() == "su/pod"),
            None,
        )
        if su_pod_idx is None:
            return ((0 if is_air else 1, 2, 0, ""), 0, col_keys)
        loc_text = values[su_pod_idx] if su_pod_idx < len(values) else ""
    else:
        loc_text = values[0] if values else ""
    return (
        natural_location_sort_key(loc_text, is_air=is_air),
        1 if not loc_text.strip() else 0,
        col_keys,
    )


def format_temperature_values(values: list[float]) -> str:
    """Round homogeneous sensor temperatures to integers and join with slashes."""
    if not values:
        return "-"
    return "/".join(f"{value:.0f}C" for value in values)


def _positive_temperature_threshold(value: object) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(str(value).strip()) if isinstance(value, str) else float(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0.0 else None


def temperature_status_class(sensor: dict) -> str:
    """Color one sensor using the device-reported Max/Crit thresholds."""
    current = float(sensor.get("current", 0))
    state = str(sensor.get("state") or "").strip().casefold()
    raw_critical = sensor.get("critical")
    raw_maximum = sensor.get("maximum")
    critical = _positive_temperature_threshold(raw_critical)
    maximum = _positive_temperature_threshold(raw_maximum)
    if state and state not in {"ok", "normal"}:
        return "t-crit"
    if critical is not None and current >= critical:
        return "t-crit"
    if maximum is not None and current >= maximum:
        return "t-warn"
    if critical is not None or maximum is not None:
        return "t-ok"
    if state in {"ok", "normal"} and (raw_critical is not None or raw_maximum is not None):
        return "t-ok"
    # Compatibility for old archives that did not retain threshold columns.
    if current >= 85:
        return "t-crit"
    if current >= 70:
        return "t-warn"
    return "t-ok"


def temperature_sensor_title(sensor: dict) -> str:
    fields = [f'{_ascii_ui(sensor.get("name") or "Sensor")}: {float(sensor["current"]):.1f}C']
    maximum = _positive_temperature_threshold(sensor.get("maximum"))
    critical = _positive_temperature_threshold(sensor.get("critical"))
    if maximum is not None:
        fields.append(f"Max {maximum:.1f}C")
    if critical is not None:
        fields.append(f"Crit {critical:.1f}C")
    if sensor.get("state"):
        fields.append(f'State {_ascii_ui(sensor["state"])}')
    return " | ".join(fields)


def render_temperature_values(details: list[dict], values: list[float]) -> str:
    """Render each ASIC/PSU sensor with its own device-provided thresholds."""
    sensors = details or [
        {"name": "Sensor", "current": value, "critical": None,
         "maximum": None, "state": ""}
        for value in values
    ]
    if not sensors:
        return "-"
    return "/".join(
        f'<span class="{temperature_status_class(sensor)}" '
        f'title="{escape(temperature_sensor_title(sensor))}">'
        f'{float(sensor["current"]):.0f}C</span>'
        for sensor in sensors
    )


USE_PERCENT_THRESHOLDS = {
    "cpu": (31, 75),
    "memory": (45, 75),
    "disk": (45, 75),
}


def use_percent_display(
    value: float | int,
    *,
    warn: int,
    crit: int = 75,
) -> tuple[str, str]:
    """Return the displayed percentage and its configured utilization class."""
    text = f"{float(value):.0f}%"
    displayed = int(text[:-1])
    if displayed >= crit:
        return text, "use-crit"
    if displayed >= warn:
        return text, "use-warn"
    return text, "use-ok"


def render_use_percent(value: Optional[float | int], *, metric: str) -> str:
    """Render utilization using the threshold policy for one known metric."""
    if value is None:
        return "-"
    try:
        warn, crit = USE_PERCENT_THRESHOLDS[metric]
    except KeyError as exc:
        raise ValueError(f"unknown utilization metric: {metric!r}") from exc
    text, css_class = use_percent_display(value, warn=warn, crit=crit)
    return f'<span class="{css_class}">{text}</span>'


def render_failed_inventory_components(sw: dict, component_type: str) -> str:
    """Render retained failed component names without trusting archive HTML."""
    failures = []
    components = sw.get("inventory_components", [])
    if not isinstance(components, list):
        return ""
    for component in components:
        if not isinstance(component, dict):
            continue
        kind = str(component.get("type", "")).casefold()
        state = str(component.get("state", "")).casefold()
        if kind != component_type or not state or state == "ok":
            continue
        name = str(component.get("name", ""))
        if not name:
            continue
        failures.append(f"{escape(name)} ({escape(state)})")
    if not failures:
        return ""
    return '<span class="component-failures">' + " / ".join(failures) + "</span>"


# ── 版本目标与组件比较（R-029 V4，指导 8.16） ───────────────────────────────
# 只读当前项目 01-global.yaml 的点名字段，是显示用投影，不是升级许可；不调用
# tools/project_contract.py 的完整升级验证器，也不扫描包或设备。
SWITCH_COMPONENTS: tuple[tuple[str, str], ...] = (
    ("sw", "SW"), ("bios", "BIOS"), ("ssd", "SSD"), ("cpld", "CPLD"),
)
_CPLD_TARGET_SEGMENT = re.compile(r"(CPLD\d+)_(REV[0-9A-Za-z]+)")


def _global_family_entries(value: object) -> dict[str, dict]:
    """``switches``/``servers`` 是单键族映射的列表；族缺失、重复或格式不对时只丢该族。"""
    if not isinstance(value, list):
        return {}
    seen: dict[str, list[object]] = {}
    for item in value:
        if isinstance(item, dict) and len(item) == 1:
            name, body = next(iter(item.items()))
            seen.setdefault(str(name), []).append(body)
    return {name: bodies[0] for name, bodies in seen.items()
            if len(bodies) == 1 and isinstance(bodies[0], dict)}


def _target_text(value: object) -> str:
    return str(value).strip() if isinstance(value, (str, int, float)) and str(value).strip() else ""


def load_version_targets(path: Optional[Path] = None) -> dict[str, dict[str, object]]:
    """各族各组件的目标版本：{"eth"|"ib"|"nvl"|"ufm": {"sw"|"bios"|"ssd"|"cpld": 值}}。"""
    path = path or GLOBAL_FILE
    try:
        import yaml
    except ImportError:
        log("[VERSION-TARGET] 没有 PyYAML，不读版本目标")
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        log(f"[VERSION-TARGET] 读不到 {path.name}: {exc}")
        return {}
    if not isinstance(data, dict):
        return {}
    switches = _global_family_entries(data.get("switches"))
    servers = _global_family_entries(data.get("servers"))
    targets: dict[str, dict[str, object]] = {}
    for family in ("eth", "ib", "nvl"):
        version = _target_text(switches.get(family, {}).get("version"))
        if version:
            targets.setdefault(family, {})["sw"] = version
    ufm_version = _target_text(servers.get("ufm", {}).get("version"))
    if ufm_version:
        targets["ufm"] = {"sw": ufm_version}
    upgrade = switches.get("ib", {}).get("upgrade")
    packages = upgrade.get("packages") if isinstance(upgrade, dict) else None
    if isinstance(packages, dict):
        for component in ("bios", "ssd"):
            entry = packages.get(component)
            version = _target_text(entry.get("version")) if isinstance(entry, dict) else ""
            if version:
                targets.setdefault("ib", {})[component] = version
        cpld = packages.get("cpld")
        burn = cpld.get("burn") if isinstance(cpld, dict) else None
        name = _target_text(burn.get("file")) if isinstance(burn, dict) else ""
        segments = [f"{model}_{rev}" for model, rev in _CPLD_TARGET_SEGMENT.findall(name)]
        if segments:
            targets.setdefault("ib", {})["cpld"] = segments
    return targets


def _os_version_key(value: str) -> str:
    """NVOS 三段版本按 L 的 _ibsw_version 规整（25-02-8008 与 25.02.8008 相同）。"""
    from project_contract import _ibsw_version

    return _ibsw_version(value)


def compare_switch_versions(sw: dict, family: str, targets: Optional[dict]) -> dict[str, object]:
    """一台设备各组件的比较：same / diff / unknown / mismatch；没有目标的组件不出现。

    当前值缺失或不可解析（含部分 CPLD 槽 N/A）是 unknown，不计需升级、不算一致
    （Q-080）；CPLD 槽数或任一槽型号与包不对应是 mismatch，只注明、不计（指导 8.16）。
    """
    targets = targets or {}
    if not targets:
        return {"available": False, "states": {}, "targets": {}, "diff": [], "unknown": []}
    is_ufm = sw.get("device_kind") == "ufm" or sw.get("sw_type") == "UFM"
    own = dict(targets.get("ufm" if is_ufm else family) or {})
    if is_ufm or family != "ib":
        own = {"sw": own["sw"]} if "sw" in own else {}
    states: dict[str, str] = {}
    if str(sw.get("health") or "") == "missing":
        return {"available": True, "missing": True, "states": {}, "targets": own,
                "diff": [], "unknown": []}
    if "sw" in own:
        current = str(sw.get("version") or "").strip()
        target = str(own["sw"])
        if is_ufm and sw.get("version_source") != "UFM_APPLIANCE":
            states["sw"] = "unknown"
        elif not current:
            states["sw"] = "unknown"
        elif family in {"ib", "nvl"} and not is_ufm:
            try:
                states["sw"] = "same" if _os_version_key(current) == _os_version_key(target) else "diff"
            except ValueError:
                states["sw"] = "unknown"
        else:
            states["sw"] = "same" if current == target else "diff"
    for component, field in (("bios", "bios_version"), ("ssd", "ssd_version")):
        if component in own:
            current = str(sw.get(field) or "").strip()
            if not current or current.casefold() in {"na", "n/a", "not specified"}:
                states[component] = "unknown"
            else:
                states[component] = "same" if current == str(own[component]) else "diff"
    if "cpld" in own:
        expected = list(own["cpld"])
        slots = list(sw.get("cpld_slots") or [])
        parsed = [re.fullmatch(r"(CPLD\d+)_(REV\S+)", str(slot.get("actual") or ""), re.IGNORECASE)
                  for slot in slots]
        if not slots:
            states["cpld"] = "unknown"
        elif len(slots) != len(expected) or any(
                match and match.group(1).casefold() != target.split("_", 1)[0].casefold()
                for match, target in zip(parsed, expected)):
            states["cpld"] = "mismatch"
        elif not all(parsed):
            states["cpld"] = "unknown"
        else:
            states["cpld"] = "same" if all(
                str(slot["actual"]).casefold() == target.casefold()
                for slot, target in zip(slots, expected)) else "diff"
    return {
        "available": True, "missing": False, "states": states, "targets": own,
        "diff": [name for name, _ in SWITCH_COMPONENTS if states.get(name) == "diff"],
        "unknown": [name for name, _ in SWITCH_COMPONENTS if states.get(name) == "unknown"],
    }


def render_upgrade_cell(comparison: dict) -> str:
    """Render Upgrade Needed cell: orange component tags / Unknown / green NA / -."""
    if not comparison.get("available"):
        return "-"
    if comparison.get("missing"):
        return '<span class="upg-tag upg-warn">Unknown</span>' if comparison.get("targets") else "-"
    labels = dict(SWITCH_COMPONENTS)
    tags = [f'<span class="upg-tag upg-warn">{labels[name]}</span>' for name in comparison["diff"]]
    tags += [f'<span class="upg-tag upg-warn">{labels[name]} Unknown</span>'
             for name in comparison["unknown"]]
    if tags:
        return " ".join(tags)
    if any(state == "same" for state in comparison["states"].values()):
        return '<span class="upg-tag upg-ok">NA</span>'
    return "-"


_PLAN_PORT_PATTERNS = {"eth": re.compile(r"swp\S+"), "ib": re.compile(r"sw\d+p\d+")}
_DOT_LINK = re.compile(r'^\s*"([^"]+)":"([^"]+)"\s*--\s*"([^"]+)":"([^"]+)"')
PLAN_UNCLASSIFIED_REASON = "Device unclassified in 01-inventory"


def planned_port_sets(endpoints: list[tuple[str, str]], family: str) -> dict[str, set[str]]:
    """Return `{short_key(device): set_of_lowercase_ports}` for all planned business ports."""
    pattern = _PLAN_PORT_PATTERNS[family]
    ports: dict[str, set[str]] = {}
    for device, port in endpoints:
        key = short_key(str(device))
        if not key:
            continue
        found = ports.setdefault(key, set())
        port_text = str(port).strip()
        if pattern.fullmatch(port_text):
            found.add(port_text.casefold())
    return ports


def planned_port_counts(
    endpoints: list[tuple[str, str]], family: str,
) -> dict[str, Optional[int]]:
    """Return planned port count per device short_key (None when present with 0 valid ports)."""
    return {key: (len(values) if values else None) for key, values in planned_port_sets(endpoints, family).items()}


def _cvt_endpoints(path: Path) -> list[tuple[str, str]]:
    """Extract both endpoints from CVT `Links` sheet (`Protocol=unknown` leaves port blank)."""
    rows = read_xlsx_tables(path, only_sheets={"Links"}).get("Links") or []
    endpoints: list[tuple[str, str]] = []
    for row in rows[1:]:
        values = [str(value or "").strip() for value in row] + [""] * 8
        if values[0].casefold() == "unknown":
            for device in (values[1], values[6]):
                if device:
                    endpoints.append((device, ""))
            continue
        endpoints += [(values[1], values[2]), (values[6], values[7])]
    return [(device, port) for device, port in endpoints if device]


def _dot_endpoints(path: Path) -> list[tuple[str, str]]:
    endpoints: list[tuple[str, str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _DOT_LINK.match(line)
        if match:
            endpoints += [(match.group(1), match.group(2)), (match.group(3), match.group(4))]
    return endpoints


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_ufm_planned_ports() -> dict[str, object]:
    """Compute planned physical interface count for each server_ufm from 01-global.yaml + 02-devices_config.csv."""
    ufm_rows = [
        r for r in _read_full_inventory_rows(IB_LOG if IB_LOG.is_file() else DEVICES_CSV)
        if str(r.get("type") or "").strip().casefold() == "server_ufm"
    ]
    if not ufm_rows:
        return {"counts": {}, "reason": "No server_ufm in inventory"}
    alias_map: dict[str, str] = {}
    pri_ifaces: dict[str, object] = {}
    sec_ifaces: dict[str, object] = {}
    if GLOBAL_FILE.is_file():
        try:
            import yaml
            gdoc = yaml.safe_load(GLOBAL_FILE.read_text(encoding="utf-8")) or {}
            ufm_cfg = _global_family_entries(gdoc.get("servers")).get("ufm") or {}
            ifaces = ufm_cfg.get("interfaces") if isinstance(ufm_cfg.get("interfaces"), dict) else {}
            raw_alias = ifaces.get("alias") if isinstance(ifaces.get("alias"), dict) else {}
            alias_map = {str(k).strip().casefold(): str(v).strip().casefold() for k, v in raw_alias.items() if str(k).strip() and str(v).strip()}
            pri_ifaces = ifaces.get("primary") if isinstance(ifaces.get("primary"), dict) else {}
            sec_ifaces = ifaces.get("secondary") if isinstance(ifaces.get("secondary"), dict) else {}
        except Exception:
            pass
    counts: dict[str, Optional[int]] = {}
    skip_keys = {"ipmi", "idrac", "bmc", "lo"}
    for idx, row in enumerate(ufm_rows):
        sk = short_key(str(row.get("hostname") or ""))
        if not sk:
            continue
        planned_ifs: set[str] = set()
        if str(row.get("eth0_ip") or row.get("eth0_mac") or "").strip():
            planned_ifs.add(alias_map.get("eth0", "eth0"))
        if str(row.get("eth1_ip") or row.get("eth1_mac") or "").strip():
            planned_ifs.add(alias_map.get("eth1", "eth1"))
        role_map = sec_ifaces if (idx == 1 and sec_ifaces) else pri_ifaces
        for k, val in role_map.items():
            k_low = str(k).strip().casefold()
            if k_low and k_low not in skip_keys and val:
                planned_ifs.add(alias_map.get(k_low, k_low))
        counts[sk] = len(planned_ifs) if planned_ifs else None
    return {"counts": counts, "reason": "01-global.yaml + 02-devices_config.csv"}


def load_planned_ports(directory: Optional[Path] = None, p2p_input: Optional[Path] = None) -> dict[str, dict[str, object]]:
    """Return `{"ib"|"eth"|"ufm": {"counts": ..., "ports": ..., "reason": ...}}`."""
    directory, p2p_input = directory or P2P_OUTPUT_DIR, p2p_input or P2P_INPUT_LINK
    result: dict[str, dict[str, object]] = {"ufm": _load_ufm_planned_ports()}
    try:
        current_p2p = p2p_input.resolve(strict=True) if p2p_input.is_file() else None
    except OSError:
        current_p2p = None
    stem = current_p2p.stem if current_p2p is not None else ""

    cvt = directory / f"{stem}-cvt.xlsx" if stem else None
    if current_p2p is None:
        result["ib"] = {"counts": None, "ports": None, "reason": "No p2p.xlsx in active project"}
    elif cvt is None or not cvt.is_file():
        result["ib"] = {"counts": None, "ports": None, "reason": "CVT (*-cvt.xlsx) not found for current P2P"}
    else:
        try:
            from ztp.tools.ib_topology_provenance import ProvenanceError, read_cvt_provenance
        except ImportError as exc:
            module = exc.name or "ztp.tools.ib_topology_provenance"
            result["ib"] = {"counts": None, "ports": None, "reason": f"CVT provenance verifier unavailable: {module}"}
        else:
            try:
                if directory.is_symlink():
                    from project_pointer import active_project_dir
                    project = active_project_dir(HTTP_ROOT)
                    if directory != P2P_OUTPUT_DIR or project is None:
                        raise ProvenanceError("CVT output directory is not bound to active project")
                    expected = project / "99-output-p2p"
                    if (expected.resolve(strict=True) != expected or directory.resolve(strict=True) != expected
                            or (project / "p2p.xlsx").resolve(strict=True) != current_p2p):
                        raise ProvenanceError("CVT output directory or workbook does not belong to active project")
                    cvt = expected / cvt.name
                record = read_cvt_provenance(cvt)
                source = record["sources"]["p2p"]["resolved_path"]
                if Path(source) != current_p2p:
                    raise ProvenanceError("CVT provenance belongs to a different P2P workbook")
                ib_eps = _cvt_endpoints(cvt)
                ib_psets = planned_port_sets(ib_eps, "ib")
                ib_raw_p: dict[str, set[str]] = {}
                for d_n, p_n in ib_eps:
                    if dk := str(d_n or "").strip().rstrip(".").casefold():
                        s_set = ib_raw_p.setdefault(dk, set())
                        if _PLAN_PORT_PATTERNS["ib"].fullmatch(str(p_n).strip()):
                            s_set.add(str(p_n).strip().casefold())
                result["ib"] = {
                    "counts": planned_port_counts(ib_eps, "ib"),
                    "ports": {k: (sorted(v) if v is not None else None) for k, v in ib_psets.items()},
                    "raw_ports": {k: sorted(v) for k, v in ib_raw_p.items()},
                    "reason": f"CVT {cvt.name}",
                }
            except (ProvenanceError, OSError, ValueError, KeyError, zipfile.BadZipFile,
                    ET.ParseError) as exc:
                result["ib"] = {"counts": None, "ports": None, "reason": f"CVT stale or provenance invalid: {exc}"}

    dot = directory / f"{stem}-lldpq.dot" if stem else None
    if current_p2p is None:
        result["eth"] = {"counts": None, "ports": None, "reason": "No p2p.xlsx in active project"}
    elif dot is None or not dot.is_file():
        result["eth"] = {"counts": None, "ports": None, "reason": "DOT (*-lldpq.dot) not found for current P2P"}
    else:
        try:
            _eth_plan_matches(directory, current_p2p)
            eth_eps = _dot_endpoints(dot)
            eth_psets = planned_port_sets(eth_eps, "eth")
            eth_raw_p: dict[str, set[str]] = {}
            for d_n, p_n in eth_eps:
                if dk := str(d_n or "").strip().rstrip(".").casefold():
                    s_set = eth_raw_p.setdefault(dk, set())
                    if _PLAN_PORT_PATTERNS["eth"].fullmatch(str(p_n).strip()):
                        s_set.add(str(p_n).strip().casefold())
            result["eth"] = {
                "counts": planned_port_counts(eth_eps, "eth"),
                "ports": {k: (sorted(v) if v is not None else None) for k, v in eth_psets.items()},
                "raw_ports": {k: sorted(v) for k, v in eth_raw_p.items()},
                "reason": f"DOT {dot.name}",
            }
        except (OSError, UnicodeError, ValueError, AttributeError) as exc:
            result["eth"] = {"counts": None, "ports": None, "reason": f"DOT stale or sidecar invalid: {exc}"}
    return result


def _eth_plan_matches(directory, book):
    project = directory.resolve(strict=True).parent
    from project_pointer import bound_project_workbook
    bound_project_workbook(project)
    if (project / "p2p.xlsx").resolve(strict=True) != book:
        raise ValueError("P2P 与 DOT 不属于同一项目")
    rules = project / "p2p-rules"
    dot = directory / (book.stem+"-lldpq.dot")
    leaf = directory / (book.stem+"-splitter-profiles.json")
    paths = [dot,leaf,rules/"01-inventory.log",rules/"02-port-mapping.log"]
    for path in paths:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("不是普通单链接文件："+path.name)
    if rules.resolve(strict=True) != rules:
        raise ValueError("规则目录不属于所选项目")
    record = json.loads(leaf.read_text(encoding="utf-8"))
    if (not isinstance(record,dict) or set(record) != {
            "schema_version","source_workbook","profiles","lldpq_sha256","workbook_sha256",
            "inventory_sha256","port_mapping_sha256"} or type(record["schema_version"]) is not int
            or record["schema_version"] != 1 or record["source_workbook"] != book.name
            or not isinstance(record["profiles"],list)):
        raise ValueError("DOT 与伴随文件身份不对应")
    for key,source in zip(("lldpq","workbook","inventory","port_mapping"),(dot,book,*paths[2:])):
        if record[key+"_sha256"] != _file_sha256(source):
            raise ValueError("DOT 与当前输入不对应："+key)


@contextmanager
def _page_conversion_lock():
    """Use LOAD's existing lock; the page never creates deployment state."""
    from deployment_lock import DeploymentLockError, acquire_lock_descriptor, release_lock_descriptor

    try:
        descriptor = acquire_lock_descriptor(HTTP_ROOT, exclusive=True, create=False)
    except DeploymentLockError as exc:
        if isinstance(exc.__cause__, BlockingIOError):
            raise DeploymentLockError(f"load/setup/unload 等部署操作进行中，本次不生成：{exc}") from exc
        if isinstance(exc.__cause__, FileNotFoundError):
            raise DeploymentLockError("部署锁不存在（本项目尚未 load），本次不生成") from exc
        if isinstance(exc.__cause__, PermissionError):
            raise DeploymentLockError("无权取得部署锁，本次不生成") from exc
        raise DeploymentLockError(f"部署锁异常：{exc}") from exc
    try:
        yield
    finally:
        release_lock_descriptor(descriptor)


def _generate_page_lldpq(scope, eth_devices):
    """Repair this active project's Ethernet triplet, independent of IB availability."""
    from contextlib import redirect_stdout, redirect_stderr
    from importlib.util import module_from_spec, spec_from_file_location
    eth = HTTP_ROOT / "ztp/config/cumulus/template/P2P"
    nvos = HTTP_ROOT / "ztp/config/nvos/template/P2P"
    if (not any(eth_devices.get(env) for env in selected_ztp_environments(scope))
            or P2P_INPUT_LINK != eth / "p2p.xlsx"
            or P2P_OUTPUT_DIR != HTTP_ROOT / "monitor/99-output-p2p"):
        return
    if "HTTP_DEPLOYMENT_LOCK_FD" in os.environ:
        return "部署父进程持锁中，本次不生成"

    def fresh(book):
        try:
            _eth_plan_matches(P2P_OUTPUT_DIR,book)
            intent = P2P_OUTPUT_DIR/(book.stem+"-description-intent.json")
            st = intent.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return False
            doc = json.loads(intent.read_text(encoding="utf-8"))
            return (doc["lldpq_sha256"] == _file_sha256(P2P_OUTPUT_DIR/(book.stem+"-lldpq.dot"))
                    and doc["source_workbook"] == "p2p.xlsx")
        except (OSError,ValueError,KeyError,TypeError):
            return False

    try:
        if not P2P_INPUT_LINK.is_file() or not P2P_OUTPUT_DIR.is_dir():
            return
        from project_pointer import active_project_dir, bound_project_workbook

        def binding():
            project = active_project_dir(HTTP_ROOT)
            if project is None:
                raise ValueError("没有活动项目")
            book = (project / "p2p.xlsx").resolve(strict=True)
            output = project / "99-output-p2p"
            if (output.resolve(strict=True) != output or not output.is_dir()
                    or not P2P_OUTPUT_DIR.is_symlink() or P2P_OUTPUT_DIR.resolve(strict=True) != output):
                raise ValueError("页面输出未绑定活动项目")
            for runtime in (eth,nvos):
                for leaf,expected in (("p2p.xlsx",book),("output-p2p",output)):
                    path = runtime / leaf
                    if not path.is_symlink() or path.resolve(strict=True) != expected:
                        raise ValueError("转换器未绑定活动项目")
            st = output.stat()
            return project,book,output,(st.st_dev,st.st_ino),bound_project_workbook(project)

        original = binding()
        if fresh(original[1]):
            return
        with _page_conversion_lock():
            if binding() != original:
                raise ValueError("活动项目或输入已变")
            project,book,output = original[:3]
            if fresh(book):
                return
            source = eth / "b-xlsx_to_dot.py"
            if source.resolve(strict=True) != source:
                raise ValueError("ETH converter path changed")
            name = "_http_v5_eth_converter"
            module = sys.modules.get(name)
            if module is None:
                spec = spec_from_file_location(name,source)
                if spec is None or spec.loader is None:
                    raise ImportError("ETH converter unavailable")
                module = module_from_spec(spec)
                previous = sys.path[:]
                sys.modules[name] = module
                try:
                    spec.loader.exec_module(module)
                except BaseException:
                    sys.modules.pop(name,None)
                    raise
                finally:
                    sys.path[:] = previous
            if Path(module.__file__) != source:
                raise ValueError("ETH converter has different origin")
            from tools.p2p_project_rules import read_project_port_map
            port_map = read_project_port_map(HTTP_ROOT)
            if port_map.project != project:
                raise ValueError("活动项目已变")
            policy = module.project_air_topology_policy(project)
            paths = module.required_input_paths(project_map=port_map,air_link_policy=policy)
            for path in map(Path, paths[1:]):
                if path.resolve(strict=True) != path or not path.is_file():
                    raise ValueError("ETH 页面所需文件未绑定项目："+path.name)
            with open(os.devnull,"w") as sink, redirect_stdout(sink), redirect_stderr(sink):
                parsed = module.load_air_topology_policy(
                    policy, project_root=project, require_mini_sampling=False,
                ) if policy else None
                analysis = module.analyze_p2p_workbook(paths,port_map,original[4],update_hints=False)
                xlsx,inventory,mapping,_,template,_ = paths[:6]
                dot,intent,_endpoints,count = module.render_lldpq_products(
                    analysis,air_topology_policy=parsed,stem=book.stem,dot_template=template,xlsx_path=xlsx)
                target = output/(book.stem+"-lldpq.dot")
                intent_bytes = module._write_description_intent(target,intent,bytes_only=True)
                split_bytes = module._write_splitter_profiles(target,analysis[4],xlsx,inventory,mapping,
                                           expected_hashes=analysis[-1],dot_bytes=dot)
                def unchanged():
                    if (binding() != original or read_project_port_map(HTTP_ROOT) != port_map or
                            module._splitter_source_hashes(xlsx,inventory,mapping) != analysis[-1]):
                        raise ValueError("P2P splitter profile inputs changed during generation; rerun P2P")
                module.publish_lldpq_products(target,(dot,intent_bytes,split_bytes),unchanged)
            log(f"[ETH-DOT] 已生成 {target.name} 与两份伴随文件；{count} 条链路")
    except (Exception,SystemExit) as exc:
        log(f"[ETH-DOT] 未生成：{exc}")
        return str(exc)
    return None


def plan_publication_owner(cvt_path: Path, out_dir: Path, *, euid=None) -> tuple[int, int, int]:
    """Preserve the replaced IB artifact's identity; new private artifacts belong to the output owner."""
    if cvt_path.parent != out_dir:
        raise ValueError("CVT 发布目标不在项目输出目录")
    parent = out_dir.lstat()
    if not stat.S_ISDIR(parent.st_mode):
        raise ValueError("CVT 输出位置不是项目目录")
    try:
        old = cvt_path.lstat()
    except FileNotFoundError:
        uid, gid, mode = parent.st_uid, parent.st_gid, 0o600
    else:
        if not stat.S_ISREG(old.st_mode) or old.st_nlink != 1:
            raise ValueError(f"不安全的 CVT 发布目标：{cvt_path.name}")
        uid, gid, mode = old.st_uid, old.st_gid, stat.S_IMODE(old.st_mode)
    effective = os.geteuid() if euid is None else euid
    if effective not in (0, uid):
        raise PermissionError("无法以当前身份保留 CVT 产物属主，请重新 load")
    return uid, gid, mode


def _generate_missing_page_cvt(scope: str, *, owner_euid=None) -> Optional[str]:
    """Publish missing IB products or rebuild a bound CVT whose supported inputs have drifted."""
    from contextlib import redirect_stdout, redirect_stderr
    from importlib.util import module_from_spec, spec_from_file_location

    nvos = HTTP_ROOT / "ztp/config/nvos/template/P2P"
    eth = HTTP_ROOT / "ztp/config/cumulus/template/P2P"
    if (scope == "air"
            or P2P_INPUT_LINK != eth / "p2p.xlsx" or P2P_OUTPUT_DIR != HTTP_ROOT / "monitor/99-output-p2p"):
        return
    if "HTTP_DEPLOYMENT_LOCK_FD" in os.environ:
        return "部署父进程持锁中，本次不生成"

    def missing(cvt):
        return not any(os.path.lexists(entry) for entry in (cvt, Path(f"{cvt}.provenance.json"),
                                                            Path(f"{cvt}.bak")))

    def needs_build(cvt, project, book):
        if missing(cvt):
            return True
        from ztp.tools.ib_topology_provenance import page_cvt_inputs_changed
        return page_cvt_inputs_changed(cvt, project, book, HTTP_ROOT)

    try:
        if not P2P_INPUT_LINK.is_file() or not P2P_OUTPUT_DIR.is_dir():
            return
        if not any(row["type"].strip().casefold() == "ib" for row in load_ztp_inventory(IB_LOG).values()):
            return
        from project_pointer import active_project_dir, bound_project_workbook

        def binding():
            project = active_project_dir(HTTP_ROOT)
            if project is None:
                raise ValueError("no active project")
            book = (project / "p2p.xlsx").resolve(strict=True)
            output = project / "99-output-p2p"
            if (project not in book.parents or output.resolve(strict=True) != output or not output.is_dir()
                    or not P2P_OUTPUT_DIR.is_symlink() or P2P_OUTPUT_DIR.resolve(strict=True) != output):
                raise ValueError("P2P input/output is not owned by the active project")
            for runtime in (eth, nvos):
                for leaf, expected in (("p2p.xlsx", book), ("output-p2p", output)):
                    path = runtime / leaf
                    if not path.is_symlink() or path.resolve(strict=True) != expected:
                        raise ValueError("P2P runtime link disagrees with the active project")
            st = output.stat()
            return project, book, output, (st.st_dev, st.st_ino), bound_project_workbook(project)

        project, book, output = binding()[:3]
        if not needs_build(output / f"{book.stem}-cvt.xlsx", project, book):
            return
        with _page_conversion_lock():
            original = binding()
            project, book, output = original[:3]
            cvt = output / f"{book.stem}-cvt.xlsx"
            if not needs_build(cvt, project, book):
                return
            initially_missing = missing(cvt)

            def owner(target, parent):
                return plan_publication_owner(target, parent, euid=owner_euid)

            owner(cvt, output)

            def unchanged():
                if binding() != original:
                    raise ValueError("active project or input changed during page conversion")

            source = nvos / "p2p-to-validation.py"
            if source.resolve(strict=True) != source:
                raise ValueError("unexpected IB converter location")
            name = "_http_v5_ib_converter"
            module = sys.modules.get(name)
            if module is None:
                spec = spec_from_file_location(name, source)
                if spec is None or spec.loader is None:
                    raise ImportError("IB converter is unavailable")
                module = module_from_spec(spec)
                sys.modules[name] = module
                previous = list(sys.path)
                try:
                    spec.loader.exec_module(module)
                except BaseException:
                    sys.modules.pop(name, None)
                    raise
                finally:
                    sys.path[:] = previous
            if Path(module.__file__) != source:
                raise ValueError("IB converter module belongs to a different checkout")
            with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
                digest = _file_sha256(book)
                build = module.build_cvt(argparse.Namespace(project=str(project), output=None, fabric_id="",
                                                            expect_p2p_sha256=digest,
                                                            report_only_inventory_hints=True))
                if build.path != cvt or build.expected["p2p"]["sha256"] != digest:
                    raise ValueError("IB converter selected a different input or output")
                if initially_missing:
                    module.publish_cvt_build(build, missing_pair_guard=unchanged, publication_owner=owner)
                else:
                    module.publish_cvt_build(build, page_guard=unchanged, publication_owner=owner)
            log(f"[IB-CVT] 已生成并验证来源：{cvt.name}；未分类 {build.summary[0]}，不完整 {build.summary[1]}")
    except (Exception, SystemExit) as exc:
        log(f"[IB-CVT] 未生成：{exc}")
        return str(exc)
    return None


def planned_ports_for(sw: dict, family: str, plans: Optional[dict]) -> tuple[Optional[int], str]:
    """Return `(planned_count, reason)` for one switch or UFM server."""
    key = short_key(str(sw.get("hostname") or ""))
    if sw.get("device_kind") == "ufm" or sw.get("sw_type") == "UFM":
        ufm_plan = (plans or {}).get("ufm")
        ufm_counts = ufm_plan.get("counts") if isinstance(ufm_plan, dict) else None
        if isinstance(ufm_counts, dict) and key in ufm_counts and ufm_counts[key] is not None:
            return int(ufm_counts[key]), str(ufm_plan.get("reason") or "")
        return None, "UFM planned interfaces unavailable (check 01-global.yaml / 02-devices_config.csv)"
    if family == "nvl":
        return None, "NVLink has no P2P port table"
    plan = (plans or {}).get(family)
    if not plan or plan.get("counts") is None:
        return None, _ascii_ui((plan or {}).get("reason") or "No P2P conversion result")
    counts = plan["counts"]
    if key not in counts:
        return None, "Device is absent from P2P"
    if counts[key] is None:
        return None, PLAN_UNCLASSIFIED_REASON
    return int(counts[key]), _ascii_ui(plan.get("reason") or "")


def render_cpld_cell(sw: dict, comparison: Optional[dict] = None) -> str:
    """Render CPLD summary cell with expandable per-slot details."""
    slots = list(sw.get("cpld_slots") or [])
    if not slots:
        return '<td class="lst-num">-</td>'
    comparison = comparison or {}
    state = comparison.get("states", {}).get("cpld", "")
    expected = list(comparison.get("targets", {}).get("cpld") or [])
    rows = []
    for index, slot in enumerate(slots):
        actual = _ascii_ui(slot["actual"])
        if state in {"same", "diff", "unknown"} and index < len(expected):
            target = _ascii_ui(expected[index])
            if state == "unknown" and not re.fullmatch(r"CPLD\d+_REV\S+", actual, re.IGNORECASE):
                match = "unknown"
            else:
                match = "same" if actual.casefold() == target.casefold() else "diff"
        else:
            target, match = "-", ("mismatch" if state == "mismatch" else "-")
        match_label = {"same": "Match", "diff": "Diff", "unknown": "Unknown",
                       "mismatch": "Model/Package Mismatch"}.get(match, "-")
        rows.append(
            f'<div class="cpld-slot" data-slot="CPLD{slot["slot"]}" data-actual="{escape(actual)}" '
            f'data-target="{escape(target)}" data-match="{match}">CPLD{slot["slot"]}: {escape(actual)}'
            f' | Target {escape(target)} | {match_label}</div>'
        )
    details = "".join(rows)
    short_class = "cpld-short"
    short_title = ""
    if state == "diff":
        short_class += " ver-diff"
        short_title = f' title="Target: {escape(cpld_short_text([{"slot": i + 1, "actual": value} for i, value in enumerate(expected)]))}"'
    note = '<span class="cpld-note">Model/Package Mismatch</span>' if state == "mismatch" else ""
    return (
        f'<td class="lst-num cpld-cell" data-cpld-full="{escape(_ascii_ui(cpld_full_text(slots)))}">'
        f'<button type="button" class="cpld-toggle" onclick="toggleCpldDetail(this)">'
        f'<span class="{short_class}"{short_title}>{escape(_ascii_ui(cpld_short_text(slots)))}</span></button>{note}'
        f'<div class="cpld-detail" hidden>{details}'
        f'<button type="button" class="cpld-copy" onclick="copyCpld(this)">Copy Full String</button></div></td>'
    )


def render_asic_lid_cell(sw: dict) -> str:
    """Render IB/NVL ASIC LID summary cell with expandable GUID/Subnet/Type details."""
    if sw.get("device_kind") == "ufm" or sw.get("sw_type") == "UFM":
        return '<td class="lst-num"><span class="na">N/A</span></td>'
    devs = list(sw.get("ib_devices") or [])
    if not devs:
        return '<td class="lst-num">-</td>'
    summary = " / ".join(
        str(d["lid"]) if d.get("lid") is not None else "-"
        for d in devs
    )
    detail_rows = "".join(
        f'<div class="cpld-slot asic-lid-slot" data-asic="{escape(_ascii_ui(d.get("device") or ""))}">'
        f'{escape(_ascii_ui(d.get("device") or ""))}: LID {escape(str(d["lid"]) if d.get("lid") is not None else "-")}'
        f' | GUID {escape(_ascii_ui(d.get("guid") or "-"))}'
        f' | Subnet {escape(_ascii_ui(d.get("subnet") or "-"))}'
        f' | {escape(_ascii_ui(d.get("type") or "-"))}</div>'
        for d in devs
    )
    return (
        f'<td class="lst-num asic-lid-cell">'
        f'<button type="button" class="cpld-toggle asic-lid-toggle" onclick="toggleCpldDetail(this)">'
        f'<span>{escape(summary)}</span></button>'
        f'<div class="cpld-detail asic-lid-detail" hidden>{detail_rows}</div></td>'
    )


def render_erot_cell(sw: dict) -> str:
    """Render NVL ERoT Version cell (auto-expanded when diverged)."""
    slots = list(sw.get("erot_slots") or [])
    ver = _ascii_ui(sw.get("erot_version") or "").strip()
    if not slots and not ver:
        return '<td class="lst-num">-</td>'
    diverged = bool(sw.get("erot_diverged"))
    if not slots:
        return f'<td class="lst-num">{escape(ver)}</td>'
    detail_rows = "".join(
        f'<div class="cpld-slot erot-slot" data-component="{escape(_ascii_ui(s.get("name") or ""))}" '
        f'data-actual="{escape(_ascii_ui(s.get("actual") or ""))}">'
        f'{escape(_ascii_ui(s.get("name") or ""))}: {escape(_ascii_ui(s.get("actual") or "N/A"))}</div>'
        for s in slots
    )
    summary_txt = f"Diverged ({len(slots)})" if diverged else (ver or "-")
    summary_cls = "i-warn" if diverged else "erot-short"
    hidden_attr = "" if diverged else " hidden"
    return (
        f'<td class="lst-num erot-cell">'
        f'<button type="button" class="cpld-toggle erot-toggle" onclick="toggleCpldDetail(this)">'
        f'<span class="{summary_cls}">{escape(summary_txt)}</span></button>'
        f'<div class="cpld-detail erot-detail"{hidden_attr}>{detail_rows}</div></td>'
    )


def render_leakage_cell(sw: dict) -> str:
    """Render NVL Leaking cell: green NO / red YES / N/A / Uncollected."""
    st = str(sw.get("leakage_status") or "uncollected").casefold()
    sensors = list(sw.get("leakage_sensors") or [])
    tip = " | ".join(f"{_ascii_ui(s.get('name'))}: {_ascii_ui(s.get('state'))}" for s in sensors if isinstance(s, dict))
    tip_attr = f' title="{escape(tip, quote=True)}"' if tip else ""
    if st == "ok":
        return f'<td class="lst-num"{tip_attr}><span class="leak-no">NO</span></td>'
    if st == "leak":
        return f'<td class="lst-num"{tip_attr}><span class="h-badge h-err leak-yes">YES</span></td>'
    if st == "na":
        return '<td class="lst-num"><span class="na">N/A</span></td>'
    return '<td class="lst-num"><span class="na">Uncollected</span></td>'


def render_sw_list_row(sw: dict, family: str = "", targets: Optional[dict] = None,
                       plans: Optional[dict] = None) -> str:
    """Render a single Switch Status list-view `<tr>`."""
    hostname  = escape(_ascii_ui(sw["hostname"]))
    placement = switch_status_placement(sw, family)
    bucket    = switch_status_bucket(sw)
    avail     = str(sw.get("availability_state") or ("MISSING" if str(sw.get("health") or "").casefold() == "missing" else "Online"))
    eff_col_family = (
        (family.lower() if family else ("eth" if placement is None else _SWITCH_FAMILY_OF_TYPE.get(str(sw.get("sw_type") or ""), "eth")))
        or "eth"
    )
    if placement is None and not family and str(sw.get("sw_type") or "") in {"IB", "UFM", "NVL"}:
        eff_col_family = _SWITCH_FAMILY_OF_TYPE[str(sw.get("sw_type"))]
        if eff_col_family in {"ib", "nvl"} and not family:
            eff_col_family = "eth"
    row_attrs = (
        f'data-hn="{hostname.lower()}" data-hostname="{hostname}" '
        f'data-availability="{escape(avail)}"'
    )
    if placement is not None:
        row_attrs += (
            f' data-env="{escape(placement["env"])}" data-family="{placement["family"]}"'
            f' data-group="{escape(placement["group"])}" data-cat="{escape(placement["cat"])}"'
        )
    elif is_reclassifiable_switch(sw):
        orig_fam = _SWITCH_FAMILY_OF_TYPE[str(sw.get("sw_type"))]
        row_attrs += f' data-reclass-eligible="1" data-orig-env="{escape(switch_environment(sw))}" data-orig-family="{orig_fam}"'
    comparison = compare_switch_versions(
        sw, family or _SWITCH_FAMILY_OF_TYPE.get(str(sw.get("sw_type") or ""), ""), targets,
    )
    upgrade = bool(comparison["diff"])
    problem = upgrade or bucket != "ok"
    row_attrs += (
        f' data-bucket="{bucket}" data-diff="{" ".join(comparison["diff"])}"'
        f' data-upgrade="{int(upgrade)}" data-problem="{int(problem)}"'
    )
    hn_class = " hn-problem" if problem else ""
    upgrade_cell = f'<td class="lst-num upg-cell">{render_upgrade_cell(comparison)}</td>'
    serial    = escape(_ascii_ui(sw.get("serial") or "-"))
    model     = escape(_ascii_ui(sw["model"] or sw["system_type"] or "-"))
    version   = escape(_ascii_ui(sw["version"] or "-"))
    bios_ver  = escape(_ascii_ui(sw.get("bios_version") or "-"))
    ssd_ver   = escape(_ascii_ui(sw.get("ssd_version") or "-"))
    differing = set(comparison["diff"])
    own_targets = comparison.get("targets", {})
    if "sw" in differing:
        version = f'<span class="ver-diff" title="Target: {escape(_ascii_ui(own_targets["sw"]))}">{version}</span>'
    if "bios" in differing:
        bios_ver = f'<span class="ver-diff" title="Target: {escape(_ascii_ui(own_targets["bios"]))}">{bios_ver}</span>'
    if "ssd" in differing:
        ssd_ver = f'<span class="ver-diff" title="Target: {escape(_ascii_ui(own_targets["ssd"]))}">{ssd_ver}</span>'
    asic_ver  = escape(_ascii_ui(sw.get("asic_version") or "-"))
    cpld_cell = render_cpld_cell(sw, comparison)
    sn2201_m = sw.get("sw_type") != "UFM" and is_sn2201_m_model(sw)
    asic_temp = render_temperature_values(
        sw.get("asic_temperature_details", []),
        sw.get("asic_temperatures", []),
    )
    psu_temp = "-" if sn2201_m else render_temperature_values(
        sw.get("psu_temperature_details", []),
        sw.get("psu_temperatures", []),
    )
    c_time    = escape(
        _ascii_ui(sw.get("collect_time") or sw.get("collection_attempt_time") or "-")
    )
    cpu_use   = sw.get("cpu_use")
    mem_use   = sw.get("mem_use")
    cpu_html  = render_use_percent(cpu_use, metric="cpu")
    mem_html  = render_use_percent(mem_use, metric="memory")
    disk_use  = sw.get("disk_use", {})
    disk_paths = sorted(
        disk_use,
        key=lambda path: (path != "/", path.count("/"), _nat_key(path)),
    )
    disk_parts = []
    for path in disk_paths:
        use_html = render_use_percent(disk_use[path], metric="disk")
        disk_parts.append(
            f'<span class="disk-use-item">'
            f'{{ {escape(_ascii_ui(path))}: {use_html} }}</span>'
        )
    disk_html = "  ".join(disk_parts) if disk_parts else "-"
    ntp_sync = sw.get("ntp_sync")
    if ntp_sync is True:
        ntp_html = '<span class="i-ok">Yes</span>'
    elif ntp_sync is False:
        ntp_html = '<span class="i-warn">No</span>'
    else:
        ntp_html = "-"
    uptime = escape(_ascii_ui(sw.get("uptime") or "-"))

    h = "ok" if (sn2201_m and bucket == "ok" and sw["health"].lower() == "not ok") else sw["health"].lower()
    leak_fault = str(sw.get("leakage_status") or "").casefold() == "leak"
    if avail == "Offline":
        h_cls = "h-miss h-offline"
        h_lbl = "Offline"
    elif leak_fault and h != "missing":
        h_cls = "h-err"
        h_lbl = "NOT OK"
    else:
        h_cls = {"ok": "h-ok", "not ok": "h-err", "error": "h-err", "warning": "h-warn", "missing": "h-miss"}.get(h, "h-unk")
        if sw["sw_type"] == "UFM":
            h_lbl = "MISSING" if h == "missing" else (h.upper() if h else "N/A")
        else:
            h_lbl = "OK" if h == "ok" else "NOT OK"
    health_title = ""
    if avail == "Offline":
        last_disp = _ascii_ui(sw.get("last_success_display") or sw.get("collect_time") or "-")
        health_title = f' title="Not collected in current round; last OK: {escape(last_disp)} (cached)"'
    elif bucket == "notok" and sw["sw_type"] != "UFM":
        raw_health = _ascii_ui(sw.get("health_raw") or sw.get("health") or "(empty)")
        sys_reason = _ascii_ui(sw.get("system_health_reason") or "").strip()
        tip_segs = [f"Raw status: {raw_health}" + (f" (Reason: {sys_reason})" if sys_reason else "")]
        if leak_fault:
            bad_lk = [f"{_ascii_ui(s.get('name'))}={_ascii_ui(s.get('state'))}" for s in (sw.get("leakage_sensors") or []) if isinstance(s, dict) and str(s.get("state") or "").casefold() != "ok"]
            tip_segs.append("Leakage alarm: " + (", ".join(bad_lk) if bad_lk else "YES"))
        health_title = f' title="{escape("; ".join(tip_segs))}"'

    col_specs = SWITCH_FAMILY_COLUMNS.get(eff_col_family, SWITCH_FAMILY_COLUMNS["eth"])
    default_vis_count = sum(1 for c in col_specs if c["fixed"] or c["default"])
    if h == "missing" and avail != "Offline":
        reason = escape(_ascii_ui(sw.get("collection_error") or "No snapshot returned in current batch"))
        attempted = bool(sw.get("collection_attempted", True))
        collection_label = "Failed" if attempted else "Not Started"
        collection_class = "collect-fail" if attempted else "collect-pending"
        missing_summary = (
            "No data collected (MISSING | No successful snapshot in retention window)"
            if attempted else "Collection not started - awaiting identity binding or manual identification (MISSING)"
        )
        collection_html = (
            f'<span class="collect-result {collection_class}">{collection_label} | {c_time}</span>'
            f'<span class="collect-reason">{reason}</span>'
        )
        miss_span = max(1, default_vis_count - 6)
        return (
            f'<tr class="lst-row lst-row-miss" {row_attrs}>'
            f'<td class="lst-hn{hn_class}">{hostname}</td>'
            f'<td class="lst-num">{serial}</td>'
            f'<td class="lst-miss-summary" colspan="{miss_span}" style="color:#9b2335;font-style:italic">{missing_summary}</td>'
            f'{upgrade_cell}'
            f'<td><span class="h-badge {h_cls}">{h_lbl}</span></td>'
            f'<td class="lst-num">{uptime}</td>'
            f'<td class="collect-cell">{collection_html}</td>'
            f'</tr>\n'
        )

    planned, plan_reason = planned_ports_for(
        sw, family or _SWITCH_FAMILY_OF_TYPE.get(str(sw.get("sw_type") or ""), ""), plans,
    )
    eff_fam_key = family or _SWITCH_FAMILY_OF_TYPE.get(str(sw.get("sw_type") or ""), "")
    plan_ports_map = ((plans or {}).get(eff_fam_key) or {}).get("ports") if eff_fam_key in {"eth", "ib"} else None
    raw_dev_plan = plan_ports_map.get(short_key(str(sw.get("hostname") or ""))) if isinstance(plan_ports_map, dict) else None
    dev_plan_set = set(raw_dev_plan) if raw_dev_plan else None
    if sw["interfaces_total"]:
        up, total = sw["interfaces_up"], sw["interfaces_total"]
        full_downs_src = sw.get("interfaces_down_all") if sw.get("interfaces_down_all") is not None else sw["interfaces_down"]
        raw_downs = [_ascii_ui(x) for x in full_downs_src]
        raw_down_cnt = int(sw.get("interfaces_down_count", len(raw_downs)) or 0)
        if dev_plan_set and planned is not None and len(raw_downs) == raw_down_cnt:
            downs = [p for p in raw_downs if p.split()[0].strip().casefold() in dev_plan_set]
            down_count = len(downs)
        elif dev_plan_set and planned is not None:
            downs = [p for p in raw_downs if p.split()[0].strip().casefold() in dev_plan_set]
            down_count = max(len(downs), max(0, int(planned) - int(up)))
        else:
            downs = raw_downs
            down_count = raw_down_cnt
        if down_count:
            i_cls = "i-warn"
        elif planned is not None:
            i_cls = "i-ok" if up == planned else "i-mid"
        else:
            i_cls = "i-ok"
        planned_text = "-" if planned is None else str(planned)
        i_title = f"Active {up}, Planned {planned_text}, Total {total}"
        if planned is None and plan_reason:
            i_title += f"\nPlan: {_ascii_ui(plan_reason)}"
        if sw.get("ufm_interface_details"):
            i_title += "\n" + "\n".join(_ascii_ui(line) for line in sw["ufm_interface_details"])
        i_html = (f'<span class="if-a {i_cls}">{up}</span>'
                  f'<span class="if-pt">/{planned_text}/{total}</span>')
        if down_count:
            title = "Planned down ports" if (dev_plan_set and planned is not None) else ("Down ports" if sw["sw_type"] in {"IB", "NVL"} else "Admin up / Oper down")
            shown_downs = downs[:20]
            down_detail = title + (":\n" + "\n".join(shown_downs) if shown_downs else "")
            if down_count > len(shown_downs):
                down_detail += f"\n... plus {down_count - len(shown_downs)} more"
            i_html += (f' <span class="i-down" title="{escape(down_detail)}">'
                       f'({down_count} down)</span>')
    else:
        i_html = "-"
        i_title = ""
    i_title_attr = f' title="{escape(i_title)}"' if i_title else ""

    psu_ok    = sw.get("psu_ok", 0)
    psu_fail  = sw.get("psu_fail", 0)
    psu_total = 0 if sn2201_m else (psu_ok + psu_fail)
    if psu_total:
        psu_cls  = "i-warn" if psu_fail else "i-ok"
        psu_html = f'<span class="{psu_cls}">{psu_ok}/{psu_total}</span>'
        if psu_fail:
            psu_html += f' <span class="i-down">({psu_fail} down)</span>'
            failed_psus = render_failed_inventory_components(sw, "psu")
            if failed_psus:
                psu_html += f" {failed_psus}"
    else:
        psu_html = "-"

    fan_ok    = sw.get("fan_ok", 0)
    fan_fail  = sw.get("fan_fail", 0)
    fan_total = fan_ok + fan_fail
    if fan_total:
        fan_cls  = "i-warn" if fan_fail else "i-ok"
        fan_html = f'<span class="{fan_cls}">{fan_ok}/{fan_total}</span>'
        if fan_fail:
            fan_html += f' <span class="i-down">({fan_fail} down)</span>'
            failed_fans = render_failed_inventory_components(sw, "fan")
            if failed_fans:
                fan_html += f" {failed_fans}"
    else:
        fan_html = "-"

    if sw["sw_type"] == "ETH":
        if sw["bgp_total"]:
            bgp_down = max(0, sw["bgp_total"] - sw["bgp_established"])
            bgp_cls  = "i-ok" if not bgp_down else "i-warn"
            bgp_html = f'<span class="{bgp_cls}">{sw["bgp_established"]}/{sw["bgp_total"]}</span>'
            if bgp_down:
                bgp_html += f' <span class="i-down">({bgp_down} down)</span>'
        else:
            bgp_html = "-"
    else:
        bgp_html = '<span class="na">N/A</span>'
    bond_html = render_bond_multihoming_summary(sw, compact=True)

    if avail == "Offline":
        last_disp = escape(_ascii_ui(sw.get("last_success_display") or sw.get("collect_time") or "-"))
        elapsed_raw = _ascii_ui(sw.get("offline_elapsed_text") or "").strip()
        elapsed_part = f" ({escape(elapsed_raw)} ago)" if elapsed_raw else ""
        attempt_disp = _ascii_ui(sw.get("collection_attempt_time") or "").strip()
        attempt_prefix = f"{escape(attempt_disp)} " if attempt_disp else ""
        reason_disp = escape(_ascii_ui(sw.get("collection_error") or "No snapshot returned in current round"))
        collect_td = (
            f'<td class="collect-cell">'
            f'<span class="collect-result collect-fail">Offline | Last OK {last_disp}{elapsed_part}</span>'
            f'<span class="collect-reason">Cached (missed {attempt_prefix}round: {reason_disp})</span>'
            f'</td>'
        )
        row_cls_str = "lst-row lst-row-offline"
    else:
        collect_td = f'<td class="collect-cell"><span class="collect-result collect-ok">OK | {c_time}</span></td>'
        row_cls_str = "lst-row"

    bmc_ver = escape(_ascii_ui(sw.get("bmc_version") or "-"))
    fpga_ver = escape(_ascii_ui(sw.get("fpga_version") or "-"))
    nvl_opt_cls = " sw-col-hidden" if eff_col_family == "nvl" else ""
    cells_by_key = {
        "hostname": f'<td class="lst-hn{hn_class}">{hostname}</td>',
        "serial": f'<td class="lst-num">{serial}</td>',
        "model": f'<td class="lst-model">{model}</td>',
        "sw_version": f'<td class="lst-num">{version}</td>',
        "bios_version": f'<td class="lst-num">{bios_ver}</td>',
        "ssd_version": f'<td class="lst-num">{ssd_ver}</td>',
        "cpld_version": cpld_cell,
        "bmc_version": f'<td class="lst-num">{bmc_ver}</td>',
        "fpga_version": f'<td class="lst-num">{fpga_ver}</td>',
        "erot_version": render_erot_cell(sw),
        "asic_version": f'<td class="lst-num">{asic_ver}</td>',
        "asic_lid": render_asic_lid_cell(sw),
        "asic_temp": f'<td class="lst-num">{asic_temp}</td>',
        "psu_temp": f'<td class="lst-num{nvl_opt_cls}">{psu_temp}</td>',
        "psu": f'<td class="lst-num{nvl_opt_cls}">{psu_html}</td>',
        "fan": f'<td class="lst-num{nvl_opt_cls}">{fan_html}</td>',
        "leaking": render_leakage_cell(sw),
        "cpu_use": f'<td class="lst-num">{cpu_html}</td>',
        "disk_use": f'<td class="lst-num">{disk_html}</td>',
        "mem_use": f'<td class="lst-num">{mem_html}</td>',
        "ntp_sync": f'<td class="lst-num">{ntp_html}</td>',
        "interfaces": f'<td class="lst-num if-cell"{i_title_attr}>{i_html}</td>',
        "bgp": f'<td class="lst-num">{bgp_html}</td>',
        "bond": f'<td class="lst-num">{bond_html}</td>',
        "upgrade": upgrade_cell,
        "health": f'<td class="lst-num"{health_title}><span class="h-badge {h_cls}">{h_lbl}</span></td>',
        "uptime": f'<td class="lst-num">{uptime}</td>',
        "collect": collect_td,
    }
    ordered_cells = "".join(cells_by_key[str(c["key"])] for c in col_specs)
    return f'<tr class="{row_cls_str}" {row_attrs}>{ordered_cells}</tr>\n'


_NVSW_COMPOUND_ROW_RACK_RE = re.compile(r"^(?:row|r)(\d+[a-z]*)[-_]?(?:rack|rk|cab)(\d+[a-z]*)$", re.IGNORECASE)
_NVSW_HALL_RE = re.compile(r"^(?:dh|datahall|data[-_]?hall|hall)(\d+[a-z]*)$", re.IGNORECASE)
_NVSW_POD_SU_RE = re.compile(r"^(pod|su)(\d+[a-z]*)$", re.IGNORECASE)
_NVSW_ROW_RE = re.compile(r"^(?:row|r)(\d+[a-z]*)$", re.IGNORECASE)
_NVSW_RACK_RE = re.compile(r"^(?:rack|rk|cab)(\d+[a-z]*)$", re.IGNORECASE)


def _loc_sort_key(raw_label: str) -> tuple:
    return tuple((0, int(p)) if p.isdigit() else (1, p.casefold()) for p in re.split(r"(\d+)", raw_label) if p)


def parse_nvsw_location(sw: dict) -> list[tuple[str, str, tuple]]:
    """P8: 提取 NVSW 的 `Data Hall -> Pod/SU -> Row -> Rack` 实际层级（缺层级直接跳过）。"""
    dh = str(sw.get("data_hall") or "").strip()
    pod_su = str(sw.get("pod_su") or sw.get("pod") or sw.get("su") or "").strip()
    row_v = str(sw.get("row") or "").strip()
    rack_v = str(sw.get("rack") or "").strip()

    sname = short_name(str(sw.get("hostname") or ""))
    grp = extract_nvlink_group(sname)
    core_str = grp[1] if grp else sname
    tokens = [t for t in re.split(r"[-_.]+", core_str) if t]
    for idx, tok in enumerate(tokens):
        m_comp = _NVSW_COMPOUND_ROW_RACK_RE.fullmatch(tok)
        if m_comp:
            if not row_v:
                row_v = f"Row {m_comp.group(1)}"
            if not rack_v:
                rack_v = f"Rack {m_comp.group(2)}"
            continue
        m_dh = _NVSW_HALL_RE.fullmatch(tok)
        if m_dh and not dh:
            dh = f"Data Hall {m_dh.group(1)}"
            continue
        m_ps = _NVSW_POD_SU_RE.fullmatch(tok)
        if m_ps and not pod_su:
            pod_su = tok if len(tokens) == 1 else f"{m_ps.group(1).upper() if m_ps.group(1).lower() == 'su' else 'Pod'} {m_ps.group(2)}"
            continue
        m_row = _NVSW_ROW_RE.fullmatch(tok)
        if m_row and not row_v:
            row_v = f"Row {m_row.group(1)}"
            continue
        m_rk = _NVSW_RACK_RE.fullmatch(tok)
        if m_rk and not rack_v:
            rack_v = f"Rack {m_rk.group(1)}"
            continue
        if tok.isdigit() and not dh and any(
            _NVSW_COMPOUND_ROW_RACK_RE.fullmatch(later) or _NVSW_ROW_RE.fullmatch(later) or _NVSW_RACK_RE.fullmatch(later)
            for later in tokens[idx + 1:]
        ):
            dh = f"Data Hall {tok}"

    levels: list[tuple[str, str, tuple]] = []
    for key_name, val in (("data_hall", dh), ("pod_su", pod_su), ("row", row_v), ("rack", rack_v)):
        if val:
            levels.append((key_name, val, _loc_sort_key(val)))
    return levels


def _build_nvlink_location_html(
    switches: list[dict],
    targets: Optional[dict],
    plans: Optional[dict],
) -> str:
    """P8: 按 `Data Hall -> Pod/SU -> Row -> Rack` 自然排序递归分组渲染，无法定位的留普通行。"""
    def _new_node() -> dict[str, object]:
        return {"children": {}, "switches": [], "cat_keys": set()}

    root = _new_node()
    unlocatable: list[dict] = []
    group_id = "production-nvl"
    for sw in switches:
        pl = switch_status_placement(sw, "nvl")
        if pl is not None:
            group_id = pl["group"]
        path = parse_nvsw_location(sw)
        if not path:
            unlocatable.append(sw)
            continue
        cur = root
        for lvl_key, lvl_label, lvl_sort in path:
            node_key = (lvl_key, lvl_label.casefold())
            children: dict = cur["children"]  # type: ignore[assignment]
            if node_key not in children:
                children[node_key] = {
                    "level": lvl_key, "label": lvl_label, "sort_key": lvl_sort,
                    "children": {}, "switches": [], "cat_keys": set(),
                }
            cur = children[node_key]
            if pl is not None:
                cur["cat_keys"].add(pl["cat"])  # type: ignore[union-attr]
        cur["switches"].append(sw)  # type: ignore[union-attr]

    def _count_descendants(node: dict) -> int:
        return len(node["switches"]) + sum(_count_descendants(ch) for ch in node["children"].values())

    def _render_node(node: dict, depth: int) -> str:
        out = ""
        ordered_children = sorted(node["children"].values(), key=lambda c: c["sort_key"])
        for ch in ordered_children:
            cnt = _count_descendants(ch)
            cat_set = ch["cat_keys"]
            cat_attr = f' data-cat="{escape(next(iter(cat_set)))}"' if len(cat_set) == 1 else ""
            loc_cls = " lst-nv-loc" if depth > 0 or ch["children"] else ""
            out += (
                f'<tr class="lst-cat{loc_cls}" data-group="{escape(group_id)}"{cat_attr} '
                f'data-loc-level="{escape(ch["level"])}" data-loc-depth="{depth}" onclick="toggleCat(this)">'
                f'<td colspan="{SWITCH_TABLE_MAX_COLSPAN}">{escape(_ascii_ui(ch["label"]))} ({cnt})</td></tr>\n'
            )
            if ch["switches"]:
                for sw_item in sorted(ch["switches"], key=lambda s: air_first_hostname_key(s["hostname"])):
                    out += render_sw_list_row(sw_item, "nvl", targets, plans)
            if ch["children"]:
                out += _render_node(ch, depth + 1)
        return out

    rendered = _render_node(root, 0)
    for sw_unloc in sorted(unlocatable, key=lambda s: air_first_hostname_key(s["hostname"])):
        rendered += render_sw_list_row(sw_unloc, "nvl", targets, plans)
    return rendered


def build_switch_list_html(
    switches: list[dict],
    categories: list[tuple[str, str]],
    sw_type: str = "ETH",
    targets: Optional[dict] = None,
    plans: Optional[dict] = None,
) -> str:
    """一个设备族的子类小标题（只写台数）与设备行；NVL 按 P8 物理位置层级分组并自然排序。"""
    family = _SWITCH_FAMILY_OF_TYPE.get(sw_type, "")
    if family == "nvl":
        return _build_nvlink_location_html(list(switches), targets, plans)
    members: dict[str, list[tuple[dict, dict]]] = {}
    for sw in switches:
        placement = switch_status_placement(sw, family)
        if placement is not None:
            members.setdefault(placement["cat"], []).append((sw, placement))
    html = ""
    for cat_key, cat_label in categories:
        items = sorted(members.get(cat_key, []),
                       key=lambda item: air_first_hostname_key(item[0]["hostname"]))
        if not items:
            continue
        html += (
            f'<tr class="lst-cat" data-group="{escape(items[0][1]["group"])}" '
            f'data-cat="{escape(cat_key)}" onclick="toggleCat(this)">'
            f'<td colspan="{SWITCH_TABLE_MAX_COLSPAN}">{escape(_ascii_ui(cat_label))} ({len(items)})</td></tr>\n'
        )
        html += "".join(render_sw_list_row(sw, family, targets, plans) for sw, _ in items)
    return html


# ── Switch Status 5 态同源消费（.17 E4）+ XLSX 导出载荷（.17 E2）+ Bringup 只读看板（.20 BU2） ──

_HISTORY_SCHEMA = "switch-device-history-v1"
_STATUS_KIND_META = {
    "eth": {"network": "ethernet", "sw_type": "ETH", "prod_types": {"eth", "eth_spx", "spx"}, "air_types": {"air"}},
    "ib":  {"network": "infiniband", "sw_type": "IB", "prod_types": {"ib"}, "air_types": set()},
    "ufm": {"network": "infiniband", "sw_type": "UFM", "prod_types": {"server_ufm"}, "air_types": set()},
    "nvl": {"network": "nvlink", "sw_type": "NVL", "prod_types": {"nvl"}, "air_types": set()},
}
_SERIAL_PLACEHOLDERS = frozenset({
    "", "na", "n/a", "none", "null", "tbd", "-", "unknown",
    "not specified", "unspecified", "to be filled by o.e.m.", "default string",
})
_NON_AUTH_MACS = frozenset({"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})


def _norm_serial(value: object) -> str:
    text = str(value or "").strip()
    return "" if text.casefold() in _SERIAL_PLACEHOLDERS else text


def _norm_mgmt_mac(value: object) -> str:
    try:
        normalized = normalize_mac(str(value or ""))
    except ValueError:
        return ""
    return "" if normalized in _NON_AUTH_MACS else normalized


def _effective_status_dir(kind: str) -> Optional[Path]:
    raw_map = {
        "eth": (ETH_STATUS_DIR, ETH_INFO_DIR, "eth-status"),
        "ib":  (IB_STATUS_DIR,  IB_INFO_DIR,  "ib-status"),
        "ufm": (UFM_STATUS_DIR, UFM_INFO_DIR, "ufm-status"),
        "nvl": (NV_STATUS_DIR,  NV_INFO_DIR,  "nvsw-status"),
    }
    if kind not in raw_map:
        raise ValueError(f"unsupported status kind: {kind!r}")
    configured, info_dir, subname = raw_map[kind]
    if configured != _DEFAULT_STATUS_DIRS[kind]:
        return configured
    if isinstance(info_dir, Path):
        return info_dir.parent / subname
    return None


def _parse_iso_utc(raw: object) -> Optional[datetime]:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt.replace(tzinfo=SOURCE_TZ) if dt.tzinfo is None else dt).astimezone(SOURCE_TZ)


def _format_iso_display_time(raw: object) -> str:
    dt = _parse_iso_utc(raw)
    return dt.astimezone(DISPLAY_TZ).strftime("%Y-%m-%d %H:%M:%S") if dt is not None else str(raw or "").strip()


def _format_elapsed_between(start_raw: object, end_raw: object) -> str:
    start_dt, end_dt = _parse_iso_utc(start_raw), _parse_iso_utc(end_raw)
    if start_dt is None or end_dt is None or end_dt < start_dt:
        return ""
    days, rem_min = divmod(int((end_dt - start_dt).total_seconds() // 60), 1440)
    hours, minutes = divmod(rem_min, 60)
    if days > 0:
        return f"{days}d{hours}h" if hours else f"{days}d"
    return (f"{hours}h{minutes}m" if minutes else f"{hours}h") if hours > 0 else f"{minutes}m"


def _read_full_inventory_rows(path: Path) -> list[dict[str, str]]:
    selected_inventory = committed_mini_inventory(path)
    effective = selected_inventory.effective_path if selected_inventory is not None else path
    if not effective.is_file():
        return []
    ztp_enriched = load_ztp_inventory(path)
    rows: list[dict[str, str]] = []
    with effective.open(newline="", encoding="utf-8-sig", errors="replace") as stream:
        for raw_row in csv.DictReader(stream):
            lowered = {str(k or "").strip().lower(): str(v or "").strip() for k, v in raw_row.items()}
            host = lowered.get("hostname", "")
            if not host or host.startswith("#"):
                continue
            rtype = lowered.get("type", "").casefold()
            if selected_inventory is not None and rtype == "air" and not _in_selected_air_targets(host, selected_inventory):
                continue
            enriched = ztp_enriched.get(host.casefold(), {})
            if enriched.get("template") and (not lowered.get("template") or (rtype == "air" and "oobofoob" in str(enriched.get("template")).casefold())):
                lowered["template"] = enriched["template"]
            rows.append(lowered)
    if selected_inventory is not None:
        recheck_release_inventory(selected_inventory.source_path.parent, selected_inventory.binding)
    return rows


def _expected_project_name_for_inventory(path: Path) -> str:
    try:
        parent = path.resolve(strict=True).parent
    except OSError:
        return ""
    if parent.name.startswith(".load-inventory-"):
        parent = parent.parent
    return "" if parent.name in {"monitor", "infiniband", "ethernet", "nvlink"} else parent.name


def validate_switch_status_document(document: object, *, kind: str, environment: str, expected_project: str = "") -> dict:
    if not isinstance(document, dict) or document.get("schema") != _HISTORY_SCHEMA:
        raise ValueError(f"unsupported status schema: {(document.get('schema') if isinstance(document, dict) else type(document).__name__)!r}")
    spec, expected_env = _STATUS_KIND_META[kind], ("air" if environment == "air" else "prod")
    if document.get("network") != spec["network"] or document.get("device_type") != kind or document.get("environment") != expected_env:
        raise ValueError("status document metadata (network/device_type/environment) mismatch")
    if expected_project and document.get("project") != expected_project:
        raise ValueError(f"status project {document.get('project')!r} != {expected_project!r}")
    if not isinstance(document.get("devices"), list) or not isinstance(document.get("source"), dict):
        raise ValueError("status document missing devices list or source object")
    return document


def _hydrate_snapshot_dict(raw_snap: dict, *, hostname: str, sw_type: str, is_ufm: bool) -> dict:
    base = make_missing_switch(hostname, sw_type)
    if is_ufm:
        base.update({"device_kind": "ufm", "ha_summary": "Not Ready", "ufm_release": ""})
    base.update(raw_snap)
    base["hostname"], base["sw_type"] = hostname, sw_type
    if is_ufm:
        base["device_kind"] = "ufm"
    raw_tt = base.get("transceiver_temps")
    if isinstance(raw_tt, dict):
        norm_tt: dict[str, tuple[float, Optional[float]]] = {}
        for mod_name, pair in raw_tt.items():
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] is not None:
                try:
                    norm_tt[str(mod_name).lower()] = (float(pair[0]), float(pair[1]) if pair[1] is not None else None)
                except (TypeError, ValueError):
                    continue
        base["transceiver_temps"] = norm_tt
    raw_ts = base.get("transceiver_signals")
    if isinstance(raw_ts, dict):
        norm_ts: dict[str, dict[str, object]] = {}
        for mod_name, mod_rec in raw_ts.items():
            if not isinstance(mod_rec, dict):
                continue
            mcopy = dict(mod_rec)
            raw_chs = mcopy.get("channels")
            if isinstance(raw_chs, dict):
                norm_chs: dict[int, dict[str, object]] = {}
                for ch_k, ch_v in raw_chs.items():
                    if isinstance(ch_v, dict):
                        try:
                            norm_chs[int(ch_k)] = dict(ch_v)
                        except (TypeError, ValueError):
                            continue
                mcopy["channels"] = norm_chs
            norm_ts[str(mod_name).lower()] = mcopy
        base["transceiver_signals"] = norm_ts
    return base


def project_status_document_devices(
    status_doc: Optional[dict], inventory_rows: list[dict], *, kind: str, environment: str = "production",
) -> list[dict]:
    """Project `*-device-status.json` onto current inventory via the shared 5-state table."""
    spec, is_ufm = _STATUS_KIND_META[kind], (kind == "ufm")
    sw_type, env_norm = str(spec["sw_type"]), ("air" if environment == "air" else "production")
    allowed_types = spec["air_types"] if env_norm == "air" else spec["prod_types"]
    scoped_rows, seen_hosts, short_counts = [], set(), {}
    for row in inventory_rows:
        host, rtype = str(row.get("hostname") or "").strip(), str(row.get("type") or "").strip().casefold()
        if host and rtype in allowed_types and host.casefold() not in seen_hosts:
            seen_hosts.add(host.casefold())
            scoped_rows.append(row)
            sk = short_key(host)
            if sk:
                short_counts[sk] = short_counts.get(sk, 0) + 1

    rec_by_exact: dict[str, list[dict]] = {}
    rec_by_short: dict[str, list[dict]] = {}
    for item in ((status_doc.get("devices") or []) if isinstance(status_doc, dict) else []):
        if isinstance(item, dict) and str(item.get("hostname") or "").strip():
            rhost = str(item["hostname"]).strip()
            rec_by_exact.setdefault(rhost.casefold(), []).append(item)
            rsk = str(item.get("short_key") or short_key(rhost))
            if rsk:
                rec_by_short.setdefault(rsk, []).append(item)

    generated_at = status_doc.get("generated_at") if isinstance(status_doc, dict) else None
    projected: list[dict] = []
    for entry in scoped_rows:
        host, folded, sk = entry["hostname"], entry["hostname"].casefold(), short_key(entry["hostname"])
        exact_hits, short_hits = rec_by_exact.get(folded, []), rec_by_short.get(sk, [])
        rec = exact_hits[0] if len(exact_hits) == 1 else (short_hits[0] if short_counts.get(sk, 0) == 1 and len(short_hits) == 1 else None)
        inv_sn = _norm_serial(entry.get("serial") or entry.get("sn") or "")
        inv_mac = _norm_mgmt_mac(entry.get("eth0_mac") or entry.get("mac") or "")
        if rec is not None:
            pid = rec.get("physical_identity") if isinstance(rec.get("physical_identity"), dict) else {}
            prev_sn, prev_mac = _norm_serial(pid.get("serial")), _norm_mgmt_mac(pid.get("mgmt_mac"))
            if (inv_sn and prev_sn and inv_sn.casefold() != prev_sn.casefold()) or (inv_mac and prev_mac and inv_mac != prev_mac):
                rec = None

        attempt = (rec.get("current_attempt") or {}) if isinstance(rec, dict) and isinstance(rec.get("current_attempt"), dict) else {}
        selected_now = bool(rec is not None and not rec.get("carried") and str(attempt.get("status") or "") != "skipped_unplanned")
        last_success_at = rec.get("last_success_at") if isinstance(rec, dict) else None
        raw_snap = rec.get("last_known_snapshot") if isinstance(rec, dict) and isinstance(rec.get("last_known_snapshot"), dict) else None
        has_prior_history = bool(last_success_at and raw_snap is not None)
        collected_ok = bool(rec is not None and rec.get("collected") is True and raw_snap is not None)
        prior_avail = str(rec.get("availability_state") or "") if isinstance(rec, dict) else ""

        if not selected_now:
            if has_prior_history:
                preserved_state = "Offline" if prior_avail == "Offline" else "Online"
                sw = _hydrate_snapshot_dict(raw_snap, hostname=host, sw_type=sw_type, is_ufm=is_ufm)
                sw["availability_state"] = preserved_state
                last_disp = _format_iso_display_time(last_success_at)
                if not sw.get("collect_time") and last_disp:
                    sw["collect_time"] = last_disp
                if preserved_state == "Offline":
                    sw.update({
                        "last_success_at": last_success_at, "last_success_display": last_disp,
                        "offline_elapsed_text": _format_elapsed_between(last_success_at, attempt.get("timestamp") or generated_at),
                        "collection_attempt_time": _format_iso_display_time(attempt.get("timestamp")),
                        "collection_error": _ascii_ui(attempt.get("failure_reason") or "Not selected in current round; keeping last offline state"),
                    })
            else:
                sw = make_missing_switch(host, sw_type)
                if is_ufm:
                    sw["device_kind"] = "ufm"
                sw.update({
                    "availability_state": "MISSING", "collection_attempted": False,
                    "collection_attempt_time": _format_iso_display_time(attempt.get("timestamp") or generated_at),
                    "collection_error": "Not selected in current round; no prior successful snapshot",
                })
                if inv_sn:
                    sw["serial"] = inv_sn
        elif collected_ok:
            sw = _hydrate_snapshot_dict(raw_snap, hostname=host, sw_type=sw_type, is_ufm=is_ufm)
            sw["availability_state"] = "Online"
            last_disp = _format_iso_display_time(last_success_at)
            if not sw.get("collect_time") and last_disp:
                sw["collect_time"] = last_disp
            sw["collection_attempt_time"] = _format_iso_display_time(attempt.get("timestamp"))
        elif has_prior_history:
            sw = _hydrate_snapshot_dict(raw_snap, hostname=host, sw_type=sw_type, is_ufm=is_ufm)
            sw.update({
                "availability_state": "Offline", "last_success_at": last_success_at,
                "last_success_display": _format_iso_display_time(last_success_at),
                "offline_elapsed_text": _format_elapsed_between(last_success_at, attempt.get("timestamp") or generated_at),
                "collection_attempt_time": _format_iso_display_time(attempt.get("timestamp")),
                "collection_error": _ascii_ui(attempt.get("failure_reason") or "No snapshot returned in current round"),
            })
        else:
            sw = make_missing_switch(host, sw_type)
            if is_ufm:
                sw["device_kind"] = "ufm"
            sw.update({
                "availability_state": "MISSING", "collection_attempted": True,
                "collection_attempt_time": _format_iso_display_time(attempt.get("timestamp") or generated_at),
                "collection_error": _ascii_ui(attempt.get("failure_reason") or ("No UFM snapshot returned in current batch" if is_ufm else "No snapshot returned in current batch")),
            })
            if inv_sn:
                sw["serial"] = inv_sn
        sw.update({"environment": env_norm, "template": str(entry.get("template") or ""), "csv_type": str(entry.get("type") or "")})
        projected.append(sw)
    projected.sort(key=lambda item: air_first_hostname_key(item["hostname"]))
    return projected


def build_switch_xlsx_payload(
    eth_devices: dict,
    ib_devices,
    nv_devices,
    *,
    scope: str = "all",
    gen_time_slug: str = "",
    plans: Optional[dict] = None,
) -> dict[str, object]:
    """Build structured 22-column Switch Status XLSX payload reusing the 5-state device lists."""
    eth_map = eth_devices or {}
    family_lists: list[tuple[str, str, list[dict]]] = [
        ("eth", env, list(eth_map.get(env) or [])) for env, _ in SWITCH_ENVIRONMENTS
    ] + [("ib", "production", list(ib_devices or [])), ("nvl", "production", list(nv_devices or []))]
    groups, uncounted = switch_status_groups(family_lists)
    for env, _ in SWITCH_ENVIRONMENTS:
        uncounted[env].extend(list(eth_map.get(f"unbound_{env}") or []))
    family_info = {family: label for family, label, _prefix in SWITCH_FAMILIES}
    rows: list[list[str]] = []
    for env, env_label in SWITCH_ENVIRONMENTS:
        for group in (g for g in groups if g["env"] == env):
            fam, fam_label = group["family"], family_info[group["family"]]
            by_cat: dict[str, list[dict]] = {}
            for sw, placement in zip(group["devices"], group["placements"]):
                by_cat.setdefault(placement["cat"], []).append(sw)
            for cat_key, cat_label in switch_status_categories(fam, group["devices"]):
                full_cat = f"{env_label} / {fam_label} / {cat_label}"
                for sw in sorted(by_cat.get(cat_key, []), key=lambda s: air_first_hostname_key(s["hostname"])):
                    rows.append(format_switch_xlsx_row(sw, category_label=full_cat, family=fam, plans=plans, planned_ports_fn=planned_ports_for))
        if uncounted[env]:
            uncounted_cat = f"{env_label} / {_SWITCH_UNCOUNTED_LABEL}"
            for sw in sorted(uncounted[env], key=lambda s: air_first_hostname_key(s["hostname"])):
                eff_fam = _SWITCH_FAMILY_OF_TYPE.get(str(sw.get("sw_type") or ""), "")
                rows.append(format_switch_xlsx_row(sw, category_label=uncounted_cat, family=eff_fam, plans=plans, planned_ports_fn=planned_ports_for))
    return {"filename": build_switch_xlsx_filename(scope, gen_time_slug), "headers": list(DEFAULT_XLSX_HEADERS), "rows": rows}


_BRINGUP_STAGE_LABELS = {
    "initial_setup": "Initial Setup", "os": "OS Upgrade", "bios": "BIOS Upgrade", "cpld": "CPLD Upgrade",
    "config": "UFM Config", "upgrade": "UFM Upgrade", "ha": "UFM HA", "collect": "Info Collection",
}
_BRINGUP_RUN_STATE_LABELS = {
    "running": ("running", "Running"), "manual_required": ("warning", "Manual Required"),
    "completed": ("success", "Completed"), "paused": ("pending", "Paused / Resumable"), "idle": ("pending", "Idle"),
}


def _resolve_active_project_for_bringup() -> Optional[Path]:
    candidates: list[Path] = []
    try:
        if os.path.lexists(DEVICES_CSV):
            parent = DEVICES_CSV.resolve(strict=True).parent
            if parent.name.startswith(".load-inventory-"):
                parent = parent.parent
            if parent != BASE_DIR:
                candidates.append(parent)
    except OSError:
        pass
    if BASE_DIR == HTTP_ROOT / "monitor":
        try:
            from project_contract import active_project_dir
            active = active_project_dir(HTTP_ROOT)
            if active is not None:
                candidates.append(active)
        except (ImportError, ValueError, OSError):
            pass
    return next((c for c in candidates if (c / "99-output-bringup" / "device-state.json").is_file()), candidates[0] if candidates else None)


def load_sanitized_bringup_progress(project_dir: Optional[Path] = None, *, scope: str = "all") -> Optional[dict[str, object]]:
    """Read-only, strictly sanitized projection of `99-output-bringup/device-state.json` (BU2)."""
    if scope == "air" or _bringup_state_mod is None:
        return None
    target_project = project_dir if project_dir is not None else _resolve_active_project_for_bringup()
    if target_project is None:
        return None
    try:
        doc = _bringup_state_mod.load_device_state(target_project)
        if doc is None:
            return None
        running = _bringup_state_mod.is_bringup_running(target_project)
        raw_summary = _bringup_state_mod.summarize_device_state(doc, running=running)
    except (ValueError, OSError) as exc:
        log(f"[BRINGUP] 跳过无效或不可读的 device-state.json: {exc}")
        return None
    raw_families = raw_summary.get("families") if isinstance(raw_summary.get("families"), dict) else {}
    sanitized_families: dict[str, dict[str, object]] = {}
    total_all = completed_all = manual_all = 0
    for fam_key, stage_order in (("ib", ("initial_setup", "os", "bios", "cpld", "collect")), ("ufm", ("config", "upgrade", "ha", "collect"))):
        fam_src = raw_families.get(fam_key) if isinstance(raw_families.get(fam_key), dict) else {}
        stages_src = fam_src.get("stages") if isinstance(fam_src.get("stages"), dict) else {}
        stage_out = {
            sname: {k: int((stages_src.get(sname) or {}).get(k, 0)) for k in ("total", "finished", "in_progress", "manual", "ready", "not_ready")}
            for sname in stage_order
        }
        tot_dev, comp_dev = int(fam_src.get("total_devices", 0)), int(fam_src.get("completed_devices", 0))
        inp_dev, man_dev = int(fam_src.get("in_progress_devices", 0)), int(fam_src.get("manual_devices", 0))
        total_all += tot_dev; completed_all += comp_dev; manual_all += man_dev
        sanitized_families[fam_key] = {
            "total_devices": tot_dev, "completed_devices": comp_dev, "in_progress_devices": inp_dev,
            "manual_devices": man_dev, "pending_devices": int(fam_src.get("pending_devices", max(0, tot_dev - comp_dev - man_dev))),
            "stages": stage_out,
        }
    run_state = "running" if running else ("manual_required" if manual_all > 0 else ("completed" if total_all > 0 and completed_all == total_all else ("idle" if total_all == 0 else "paused")))
    cluster_raw = raw_summary.get("ufm_cluster") if isinstance(raw_summary.get("ufm_cluster"), dict) else {}
    return {
        "available": True, "schema_version": int(raw_summary.get("schema_version", 1)), "running": bool(running),
        "run_state": run_state, "updated_at": format_ztp_write_time(raw_summary.get("updated_at")),
        "config_mode": str(raw_summary.get("config_mode") or "patch"), "ufm_cluster_mode": str(cluster_raw.get("mode") or "none"),
        "families": sanitized_families,
    }


def render_bringup_progress_board(progress: Optional[dict]) -> str:
    """Render read-only Bringup Progress summary section (zero write buttons / zero secrets)."""
    if not isinstance(progress, dict) or not progress.get("available"):
        return ""
    run_state = str(progress.get("run_state") or "idle")
    badge_cls, state_label = _BRINGUP_RUN_STATE_LABELS.get(run_state, ("pending", run_state))
    families = progress.get("families") if isinstance(progress.get("families"), dict) else {}
    family_cards: list[str] = []
    for fam_key, fam_title, stage_order in (("ib", "IB Switches", ("initial_setup", "os", "bios", "cpld", "collect")), ("ufm", "UFM Servers", ("config", "upgrade", "ha", "collect"))):
        fam = families.get(fam_key) if isinstance(families.get(fam_key), dict) else {}
        tot, comp, inp, man = int(fam.get("total_devices", 0)), int(fam.get("completed_devices", 0)), int(fam.get("in_progress_devices", 0)), int(fam.get("manual_devices", 0))
        stages = fam.get("stages") if isinstance(fam.get("stages"), dict) else {}
        pills = []
        for sname in stage_order:
            sc = stages.get(sname) if isinstance(stages.get(sname), dict) else {}
            fin_c, inp_c, man_c, tot_c = int(sc.get("finished", 0)), int(sc.get("in_progress", 0)), int(sc.get("manual", 0)), int(sc.get("total", tot))
            pill_cls = "bu-stage-manual" if man_c else ("bu-stage-active" if inp_c else ("bu-stage-done" if tot_c and fin_c == tot_c else ""))
            pills.append(
                f'<div class="bu-stage {pill_cls}" data-family="{fam_key}" data-stage="{sname}">'
                f'<span class="bu-stage-name">{escape(_BRINGUP_STAGE_LABELS.get(sname, sname))}</span>'
                f'<span class="bu-stage-nums">Done <strong>{fin_c}</strong>/{tot_c} | Running <strong>{inp_c}</strong> | Manual <strong>{man_c}</strong></span></div>'
            )
        family_cards.append(
            f'<div class="bu-family" data-family="{fam_key}"><div class="bu-family-hdr"><strong>{fam_title}</strong>'
            f'<span>Total {tot} | Done {comp} | Running {inp} | Manual {man}</span></div>'
            f'<div class="bu-stage-grid">{"".join(pills)}</div></div>'
        )
    return (
        f'<section id="bringup-progress-board" class="bringup-board" aria-label="Bringup Progress (Read-Only)">'
        f'<div class="bu-header"><strong>Bringup Progress (Read-Only)</strong>'
        f'<span class="ztp-state ztp-{badge_cls}">{escape(state_label)}</span>'
        f'<span class="bu-meta">Mode: <strong>{escape(_ascii_ui(progress.get("config_mode") or "patch"))}</strong> | '
        f'UFM Cluster: <strong>{escape(_ascii_ui(progress.get("ufm_cluster_mode") or "none"))}</strong> | '
        f'Updated: <strong>{escape(_ascii_ui(progress.get("updated_at") or "-"))}</strong></span></div>'
        f'<div class="bu-body">{"".join(family_cards)}</div></section>'
    )


BAD_BER_THRESHOLD = Decimal("15E-255")
FLAPPING_MIN_EVENTS = 2
FLAPPING_BURST_EVENTS = 3
FLAPPING_FALLBACK_BURST_EVENTS = 5
FLAPPING_SEVERE_TOTAL_EVENTS = 50
FLAPPING_UPTIME_MIN_EVENTS = 10
FLAPPING_UPTIME_DAILY_RATE = 3.0
FLAPPING_WINDOW = timedelta(hours=24)

FLAPPING_EVENT_MULTIPLIERS: dict[str, int] = {
    "spx": 2,
    "ibl": 1,
    "nvl": 1,
}
FLAPPING_COUNTER_HEADERS: dict[str, str] = {
    "spx": "Carrier-Transitions",
    "ibl": "Carrier-Down-Count",
    "nvl": "Link-Downed",
}
LINK_PROBLEM_CATEGORIES: dict[str, tuple[tuple[str, str], ...]] = {
    "spx": (("down", "Down"), ("ber", "High BER"), ("signal", "Bad Signal"), ("flap", "Flapping"), ("temp", "High Temp")),
    "ibl": (("down", "Down"), ("ber", "High BER"), ("signal", "Bad Signal"), ("flap", "Flapping"), ("temp", "High Temp"), ("unhealthy", "Unhealthy")),
    "nvl": (("down", "Down"), ("ber", "High BER"), ("signal", "Bad Signal"), ("flap", "Flapping")),
}
_SIGNAL_SORT_RANK = {"H/L": 0, "H": 1, "L": 2, "?": 3, "N": 4}
_RENDERED_LINK_META_CACHE: dict[tuple[str, str], dict] = {}


def parse_snap_ts(stem: str) -> Optional[datetime]:
    m = re.match(r"^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})$", stem)
    if not m:
        return None
    utc_time = datetime(
        int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]),
        tzinfo=timezone.utc,
    )
    return utc_time.astimezone(DISPLAY_TZ).replace(tzinfo=None)


def format_link_value(header: str, value: str) -> str:
    """格式化Link Monitor显示值；Time列去掉小数秒。"""
    if header == "Time":
        match = re.fullmatch(r"(\d{2}:\d{2}:\d{2})(?:\.\d+)?", value)
        if match:
            return match.group(1)
    return value


def valid_link_interface(value: str) -> bool:
    """判断CSV第二列是否为三类Link Monitor支持的真实接口名。"""
    return bool(re.fullmatch(r"(?:swp\d+(?:s\d+)?|sw\d+p\d+|acp\d+)", value, re.IGNORECASE))


def _looks_like_ber(value: str) -> bool:
    return bool(re.fullmatch(r"[-+]?\d+(?:\.\d+)?E[-+]?\d+", value, re.IGNORECASE))


def _looks_numeric(value: str) -> bool:
    if value == "":
        return True
    try:
        float(value)
        return True
    except ValueError:
        return False


def _valid_link_state_word(value: str, *, allow_empty: bool = True) -> bool:
    cleaned = str(value or "").strip()
    if cleaned == "":
        return allow_empty
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z_-]*", cleaned))


def is_down_link_state(raw_state: object, *, alive: bool = True) -> bool:
    """Down Interfaces: any non-'up' state (case-insensitive), blank state, or disappeared port."""
    if not alive:
        return True
    return str(raw_state or "").strip().casefold() != "up"


def load_ber_threshold(path: Optional[Path] = None) -> Decimal:
    """Load `common.switch.ber-threshold` from `01-global.yaml` via `normalize_ber_threshold` (default `1.5e-12`)."""
    target, doc = path or GLOBAL_FILE, None
    if target is not None and target.is_file():
        try:
            import yaml
            doc = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        except ImportError:
            try:
                m = re.search(r"(?m)^\s*ber-threshold\s*:\s*['\"]?([^\s#'\"]+)", target.read_text(encoding="utf-8"))
                doc = {"ber-threshold": m.group(1)} if m else {}
            except OSError:
                doc = {}
        except Exception as exc:
            log(f"[BER-THRESHOLD] Failed to parse {target}: {exc}; using default {DEFAULT_BER_THRESHOLD}")
            doc = {}
    try:
        return Decimal(str(normalize_ber_threshold(doc)))
    except ValueError as exc:
        log(f"[BER-THRESHOLD] Invalid ber-threshold in {target}: {exc}; using default {DEFAULT_BER_THRESHOLD}")
        return Decimal(str(DEFAULT_BER_THRESHOLD))


def _coerce_ber_threshold_decimal(ber_threshold: object = None) -> Decimal:
    if ber_threshold is None:
        return load_ber_threshold(GLOBAL_FILE)
    return ber_threshold if isinstance(ber_threshold, Decimal) else Decimal(str(normalize_ber_threshold({"ber-threshold": ber_threshold})))


def _parse_finite_decimal(raw_value: object) -> Optional[Decimal]:
    text = str(raw_value or "").strip()
    if not text:
        return None
    try:
        val = Decimal(text)
    except InvalidOperation:
        return None
    return val if val.is_finite() else None


def classify_ber_value(raw_value: object, ber_threshold: object = None) -> str:
    """Classify `Effective-BER` into `'bad'` (`>= ber_threshold`), `'warn'` (`> 15e-255`), or `'ok'` (`#14`)."""
    val = _parse_finite_decimal(raw_value)
    if val is None:
        return "ok"
    return "bad" if val >= _coerce_ber_threshold_decimal(ber_threshold) else ("warn" if val > BAD_BER_THRESHOLD else "ok")


def is_nonzero_effective_error(raw_value: object) -> bool:
    """Return True when numeric `Effective-Error` is finite and `!= 0` (`#12`)."""
    val = _parse_finite_decimal(raw_value)
    return val is not None and val != 0


def is_bad_ber(raw_value: object) -> bool:
    """Bad BER: numeric Effective-BER strictly > 15E-255 (exact Decimal, zero float underflow)."""
    val = _parse_finite_decimal(raw_value)
    return val is not None and val > BAD_BER_THRESHOLD


def compute_flapping_events(cur_raw: object, old_raw: object, *, multiplier: int = 1) -> int:
    """Compute link down/transition events from 24h earliest baseline (counter reset -> cur_val)."""
    if multiplier <= 0:
        return 0
    cur_text = str(cur_raw or "").strip()
    old_text = str(old_raw or "").strip()
    if not cur_text or not old_text:
        return 0
    try:
        cur_val = Decimal(cur_text)
        old_val = Decimal(old_text)
    except InvalidOperation:
        return 0
    if not cur_val.is_finite() or not old_val.is_finite() or cur_val < 0 or old_val < 0:
        return 0
    delta = cur_val if cur_val < old_val else (cur_val - old_val)
    return int(delta // Decimal(multiplier))


def _format_flap_span(span: Optional[timedelta]) -> str:
    if span is None:
        return ""
    total_minutes = max(0, int(span.total_seconds() // 60))
    hours, minutes = divmod(total_minutes, 60)
    return f"{hours}h{minutes}m" if (hours and minutes) else (f"{hours}h" if hours else f"{minutes}m")


def parse_uptime_days(raw_uptime: object) -> Optional[float]:
    """Parse Linux/NVOS/Cumulus uptime strings into fractional days (`> 0`), failing closed on unknown units."""
    txt = str(raw_uptime or "").strip().lower()
    if not txt or txt in {"-", "n/a", "na"}:
        return None
    total_days, matched = 0.0, False
    unit_scales = {
        "year": 365.0, "years": 365.0, "yr": 365.0, "yrs": 365.0,
        "month": 30.0, "months": 30.0, "mon": 30.0, "mons": 30.0,
        "week": 7.0, "weeks": 7.0, "wk": 7.0, "wks": 7.0,
        "day": 1.0, "days": 1.0, "d": 1.0,
        "hour": 1.0 / 24.0, "hours": 1.0 / 24.0, "hr": 1.0 / 24.0, "hrs": 1.0 / 24.0, "h": 1.0 / 24.0,
        "minute": 1.0 / 1440.0, "minutes": 1.0 / 1440.0, "min": 1.0 / 1440.0, "mins": 1.0 / 1440.0, "m": 1.0 / 1440.0,
        "second": 1.0 / 86400.0, "seconds": 1.0 / 86400.0, "sec": 1.0 / 86400.0, "secs": 1.0 / 86400.0, "s": 1.0 / 86400.0,
    }
    for num_s, unit in re.findall(r"(\d+)\s*([a-z]+)\b", txt):
        if unit in {"load", "average", "user", "users"}:
            continue
        if unit not in unit_scales:
            return None
        matched = True
        total_days += float(num_s) * unit_scales[unit]
    if hm := re.search(r"(?:^|,\s*|\s|up\s+)(\d{1,2}):(\d{2})(?::\d{2})?(?:\s|,|$)", txt):
        matched = True
        total_days += int(hm.group(1)) / 24.0 + int(hm.group(2)) / 1440.0
    return total_days if (matched and total_days > 0.0) else None


def evaluate_port_flapping(
    key: tuple,
    cur_raw: object,
    *,
    flap_idx: int,
    multiplier: int,
    latest_ts: Optional[datetime],
    in_24h: list[tuple[datetime, object, dict]],
    prior_valid: list[tuple[datetime, object, dict]],
    uptime_days: Optional[float] = None,
) -> tuple[bool, str]:
    """Unified 3-rule Flapping detector across SPX, IB, and NVLink with per-port window filtering."""
    if multiplier <= 0:
        return False, ""
    cur_text = str(cur_raw or "").strip()
    if not cur_text:
        return False, ""
    try:
        cur_val = Decimal(cur_text)
    except InvalidOperation:
        return False, ""
    if not cur_val.is_finite() or cur_val < 0:
        return False, ""
    total_downs = int(cur_val // Decimal(multiplier))

    def _port_pts(snaps_seq: list[tuple[datetime, object, dict]]) -> list[tuple[datetime, str, Decimal]]:
        pts: list[tuple[datetime, str, Decimal]] = []
        for s_ts, _, s_map in snaps_seq:
            row = s_map.get(key)
            if row is None or flap_idx >= len(row):
                continue
            vt = str(row[flap_idx] or "").strip()
            if not vt:
                continue
            try:
                vd = Decimal(vt)
            except InvalidOperation:
                continue
            if vd.is_finite() and vd >= 0:
                pts.append((s_ts, vt, vd))
        return pts

    all_prior_pts = _port_pts(prior_valid) if prior_valid else _port_pts(in_24h)
    port_in_24h = [pt for pt in all_prior_pts if latest_ts is None or pt[0] >= latest_ts - FLAPPING_WINDOW]
    port_older = [pt for pt in all_prior_pts if latest_ts is not None and pt[0] < latest_ts - FLAPPING_WINDOW]

    if port_in_24h:
        chron = list(reversed(port_in_24h)) + [(latest_ts or port_in_24h[0][0], cur_text, cur_val)]
        osc_intervals = sum(1 for a, b in zip(chron, chron[1:]) if compute_flapping_events(b[1], a[1], multiplier=multiplier) >= 1)
        raw_steps = [(b[2] - a[2] if b[2] >= a[2] else b[2]) for a, b in zip(chron, chron[1:])]
        raw_active = sum(1 for rs in raw_steps if rs >= 1)
        if osc_intervals >= FLAPPING_MIN_EVENTS or (
            multiplier > 1 and raw_active >= FLAPPING_MIN_EVENTS and int(sum(raw_steps, Decimal(0)) // Decimal(multiplier)) >= FLAPPING_MIN_EVENTS
        ):
            eff_n = max(osc_intervals, raw_active)
            return True, f"Flapping: oscillated in {eff_n} intervals within 24h (total {total_downs})"
        win_delta = compute_flapping_events(cur_text, port_in_24h[-1][1], multiplier=multiplier)
        if win_delta >= FLAPPING_BURST_EVENTS:
            span_s = _format_flap_span(latest_ts - port_in_24h[-1][0]) if latest_ts is not None else "24h"
            return True, f"Flapping: +{win_delta} down events in {span_s} (total {total_downs})"
    elif port_older and latest_ts is not None:
        p_ts, p_txt, _ = port_older[0]
        span = latest_ts - p_ts
        gap_days = max(1.0, span.total_seconds() / 86400.0)
        win_delta = compute_flapping_events(cur_text, p_txt, multiplier=multiplier)
        if win_delta >= FLAPPING_FALLBACK_BURST_EVENTS or (win_delta >= FLAPPING_BURST_EVENTS and win_delta / gap_days >= 2.0):
            return True, f"Flapping: +{win_delta} down events over {_format_flap_span(span)} (total {total_downs})"

    if uptime_days is not None and uptime_days > 0 and total_downs >= FLAPPING_UPTIME_MIN_EVENTS:
        daily_rate = total_downs / max(uptime_days, 1.0)
        if daily_rate >= FLAPPING_UPTIME_DAILY_RATE:
            return True, f"Flapping: {total_downs} down events over {uptime_days:.1f}d uptime ({daily_rate:.1f}/d)"
    if total_downs >= FLAPPING_SEVERE_TOTAL_EVENTS:
        return True, f"Flapping: severe cumulative {total_downs} down events"
    return False, ""


def normalize_link_row(headers: list[str], row: list[str]) -> Optional[list[str]]:
    """校验并按表头恢复旧采集器产生的短行，拒绝拼接超长行与列错乱码。"""
    if len(row) < 3 or len(row) > len(headers):
        return None
    if not valid_link_interface(row[1]):
        return None

    header_keys = [h.casefold() for h in headers]
    header_set = set(header_keys)

    # SPX数据包含日期、时间和peer，字段缺失后无法可靠判断错位位置；
    # 新旧有效快照本身均为完整列数，允许普通字母/-/_状态词及空状态，拒绝数字/乱码。
    if "oper-status" in header_set:
        status_index = header_keys.index("oper-status")
        return row if (
            len(row) == len(headers)
            and _valid_link_state_word(row[status_index], allow_empty=True)
        ) else None

    if not _valid_link_state_word(row[-1], allow_empty=(len(row) == len(headers))):
        return None

    middle = row[2:-1]

    if "carrier-down-count" in header_set:  # InfiniBand
        values = ["", "", "", "", ""]
        if middle and _looks_like_ber(middle[0]):
            values[0] = middle.pop(0)
            if middle:
                values[1] = middle.pop(0)
        elif len(middle) >= 2 and middle[0] == "0":
            # BER缺失但Effective-Error仍存在。
            values[1] = middle.pop(0)

        if middle:
            values[2] = middle.pop(0)  # Carrier-Down-Count
        if middle:
            values[3] = middle.pop(0)  # QP1-Drops-Receive
        if middle:
            values[4] = middle.pop(0)  # QP1-Drops-Transmit
        if middle:
            return None
        if any(not _looks_numeric(value) for value in values[1:]):
            return None
        return row[:2] + values + [row[-1]]

    if "link-downed" in header_set:  # NVLink
        values = ["", "", "", ""]
        if middle and _looks_like_ber(middle[0]):
            values[0] = middle.pop(0)
            if middle:
                values[1] = middle.pop(0)
        elif len(middle) >= 3 and middle[0] == "0":
            values[1] = middle.pop(0)

        if middle:
            values[2] = middle.pop(0)  # Link-Downed
        if middle:
            values[3] = middle.pop(0)  # QP1-Drops
        if middle:
            return None
        if any(not _looks_numeric(value) for value in values[1:]):
            return None
        return row[:2] + values + [row[-1]]

    return row if len(row) == len(headers) else None


def split_concatenated_link_row(headers: list[str], row: list[str]) -> list[list[str]]:
    """从超长损坏行中提取仍可识别的 ``Hostname,Interface,...`` 片段。"""
    if len(row) <= len(headers):
        return [row]
    starts = [
        i for i in range(len(row) - 1)
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]*", row[i])
        and valid_link_interface(row[i + 1])
    ]
    return [row[start:end] for start, end in zip(starts, starts[1:] + [len(row)])]


def load_csv_snap(path: Path) -> tuple[list[str], dict[tuple, list[str]]]:
    headers: list[str] = []
    data: dict[tuple, list[str]] = {}
    first = True
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        # 部分采集文件包含NUL或多个设备输出拼接产生的残缺行。清除NUL，
        # 再由接口名校验过滤错位字段，避免它们被渲染成表格顶部的设备组。
        for row in csv.reader((line.replace("\0", "") for line in f)):
            row = [c.strip() for c in row]
            if not row or all(c == "" for c in row) or row[0].startswith("#"):
                continue
            if first:
                headers = row
                first = False
                continue
            key_cols = SPX_KEY_COLS  # always 2 for both SPX and IB
            candidates = split_concatenated_link_row(headers, row) if headers else []
            for candidate in candidates:
                normalized = normalize_link_row(headers, candidate)
                if normalized is None:
                    continue
                row_is_air = is_air_hostname(normalized[0] if normalized else "")
                if ENVIRONMENT_SCOPE == "air" and not row_is_air:
                    continue
                if ENVIRONMENT_SCOPE == "prod" and row_is_air:
                    continue
                key = tuple(normalized[:key_cols])
                previous = data.get(key)
                # 损坏快照可能重复同一端口；保留字段最完整的一条，避免后续
                # 残缺行覆盖前面已经取得的BER和计数器数据。
                if previous is None or sum(bool(v) for v in normalized[2:]) > sum(
                    bool(v) for v in previous[2:]
                ):
                    data[key] = normalized
    return headers, data


def _diff_window_tolerance(hours: int | float) -> timedelta:
    return max(timedelta(minutes=45), min(timedelta(hours=float(hours) * 0.25), timedelta(hours=6)))


def find_closest(snaps, target: datetime, tol: timedelta = timedelta(minutes=45), *, latest_ts: Optional[datetime] = None):
    best_ts, best_data, best_d = None, None, tol + timedelta(seconds=1)
    for ts, _, data in snaps:
        if not data or ts is None or (latest_ts is not None and ts >= latest_ts):
            continue
        if (d := abs(ts - target)) < best_d:
            best_d, best_ts, best_data = d, ts, data
    return best_ts, best_data


def get_inc(old, cur, col_idx, *, numeric: bool = False):
    if old is None or cur is None:
        return None
    ov = old[col_idx] if col_idx < len(old) else ""
    nv = cur[col_idx] if col_idx < len(cur) else ""
    os_t = "" if ov is None or isinstance(ov, bool) else str(ov).strip()
    ns_t = "" if nv is None or isinstance(nv, bool) else str(nv).strip()
    o_miss, n_miss = os_t.casefold() in {"", "-", "na", "n/a"}, ns_t.casefold() in {"", "-", "na", "n/a"}
    if (o_miss and n_miss) or (numeric and (o_miss or n_miss)):
        return None
    if re.fullmatch(r"[+-]?\d+", os_t) and re.fullmatch(r"[+-]?\d+", ns_t):
        return int(ns_t) - int(os_t)
    def _num(s: str) -> tuple[Optional[float], bool]:
        try:
            return (v, False) if math.isfinite(v := float(s)) else (None, True)
        except (ValueError, TypeError):
            return None, False
    (o_f, o_nf), (n_f, n_nf) = _num(os_t), _num(ns_t)
    if o_nf or n_nf or (o_miss and n_f is not None) or (n_miss and o_f is not None):
        return None
    if o_f is not None and n_f is not None:
        return (n_f - o_f) if math.isfinite(n_f - o_f) else None
    return None if numeric else (f"{_ascii_ui(os_t)}->{_ascii_ui(ns_t)}" if os_t != ns_t else 0)


def nat_key(k: tuple) -> list:
    return [natural_text_key(part) for part in k]


def _infer_link_domain(headers: list[str], show_transceiver_temp: bool) -> str:
    lowered = {h.casefold() for h in headers}
    if "oper-status" in lowered:
        return "spx"
    if "carrier-down-count" in lowered:
        return "ibl"
    if "link-downed" in lowered:
        return "nvl"
    return "spx" if show_transceiver_temp else "nvl"


def export_link_csv_text(link_meta: dict, *, problems_only: bool = False) -> str:
    """Serialize Link Monitor rows in fixed generation order (1 header per data column)."""
    headers = list(link_meta.get("export_headers") or [])
    if not headers:
        return ""
    rows = sorted(
        list(link_meta.get("export_rows") or []),
        key=lambda item: int(item.get("orig_idx", 0)),
    )

    def _quote_line(cells: list[object]) -> str:
        return ",".join(
            '"' + str(c).replace("\r\n", " ").replace("\n", " ").replace('"', '""').strip() + '"'
            for c in cells
        )

    lines = [_quote_line(headers)]
    for item in rows:
        if problems_only and not item.get("has_problem"):
            continue
        lines.append(_quote_line(list(item.get("cells") or [])))
    return "\r\n".join(lines)


def build_link_content(
    snaps, headers, latest, latest_ts, diff_hours, watch_fields,
    transceiver_temps=None, show_transceiver_temp=True, *,
    transceiver_signals=None, unhealthy_ports_by_host=None, domain: str = "", meta_out: Optional[dict] = None,
    planned_port_map: Optional[Mapping[str, set[str]]] = None,
    switch_uptimes: Optional[Mapping[str, object]] = None,
    ber_threshold: object = None,
):
    """Build `(thead_html, tbody_html, stats, hist)` for SPX / IB / NVL Link Monitor."""
    transceiver_temps = transceiver_temps or {}
    transceiver_signals = transceiver_signals or {}
    unhealthy_ports_by_host = unhealthy_ports_by_host or {}
    eff_domain = domain or _infer_link_domain(headers, show_transceiver_temp)
    eff_ber_threshold = _coerce_ber_threshold_decimal(ber_threshold)
    if len(headers) < 2:
        empty_tbody = '<tr><td colspan="1" style="padding:20px;text-align:center;color:#6c757d">Latest snapshot is empty; unable to parse headers.</td></tr>'
        return "<tr><th>(Empty Snapshot)</th></tr>", empty_tbody, {"changed": 0, "new": 0, "removed": 0, "same": 0}, []
    key_cols = 2

    valid_snaps = sorted([(ts, p, d) for ts, p, d in snaps if ts is not None and d], key=lambda item: item[0], reverse=True)
    prior_valid = [(ts, p, d) for ts, p, d in valid_snaps if latest_ts is not None and ts < latest_ts]
    prev_snap_data = prior_valid[0][2] if prior_valid else None
    in_24h = [(ts, p, d) for ts, p, d in prior_valid if latest_ts is not None and ts >= latest_ts - FLAPPING_WINDOW]
    flap_base_ts = in_24h[-1][0] if in_24h else (prior_valid[0][0] if prior_valid else None)
    flap_span_text = _format_flap_span(latest_ts - flap_base_ts) if (latest_ts is not None and flap_base_ts is not None) else ""

    plan_exact: dict[str, set[str]] = {}
    plan_skey_entries: dict[str, list[tuple[str, set[str]]]] = {}
    if isinstance(planned_port_map, Mapping):
        for dev_k, pset in planned_port_map.items():
            dk = str(dev_k or "").strip().rstrip(".").casefold()
            norm_ps = {str(p).strip().casefold() for p in (pset or ()) if str(p).strip()}
            if dk and norm_ps:
                plan_exact[dk] = norm_ps
                if sk := short_key(dk):
                    plan_skey_entries.setdefault(sk, []).append((dk, norm_ps))

    def _lookup_planned_ports(dev_name: str) -> Optional[set[str]]:
        dn = dev_name.strip().rstrip(".").casefold()
        if dn in plan_exact:
            return plan_exact[dn]
        sk = short_key(dn)
        cands = plan_skey_entries.get(sk, []) if sk else []
        if len(cands) != 1:
            return None
        cand_name, cand_ports = cands[0]
        if "." in dn and "." in cand_name and dn != cand_name:
            return None
        return cand_ports

    uptime_exact: dict[str, float] = {}
    uptime_skey_entries: dict[str, list[tuple[str, float]]] = {}
    if isinstance(switch_uptimes, Mapping):
        for dev_k, up_raw in switch_uptimes.items():
            dk = str(dev_k or "").strip().rstrip(".").casefold()
            up_d = up_raw if isinstance(up_raw, (int, float)) and not isinstance(up_raw, bool) else parse_uptime_days(up_raw)
            if dk and up_d and up_d > 0:
                uptime_exact[dk] = float(up_d)
                if sk := short_key(dk):
                    uptime_skey_entries.setdefault(sk, []).append((dk, float(up_d)))

    def _lookup_uptime_days(dev_name: str) -> Optional[float]:
        dn = dev_name.strip().rstrip(".").casefold()
        if dn in uptime_exact:
            return uptime_exact[dn]
        sk = short_key(dn)
        cands = uptime_skey_entries.get(sk, []) if sk else []
        if len(cands) != 1:
            return None
        cand_name, cand_up = cands[0]
        if "." in dn and "." in cand_name and dn != cand_name:
            return None
        return cand_up

    hist = [(h, *(find_closest(valid_snaps, latest_ts - timedelta(hours=h), tol=_diff_window_tolerance(h), latest_ts=latest_ts) if latest_ts is not None else (None, None))) for h in diff_hours]

    all_keys: set[tuple] = set(latest.keys())
    for _, _, d in valid_snaps:
        all_keys.update(d.keys())
    sorted_keys = sorted(all_keys, key=lambda key: (0 if is_air_hostname(key[0]) else 1, nat_key(key)))

    header_fold_map = {h.casefold(): idx for idx, h in enumerate(headers)}
    wf_present = [f for f in watch_fields if f in headers]
    wf_idx = {f: headers.index(f) for f in wf_present}
    n_wf = len(wf_present)
    state_idx = next((header_fold_map[name] for name in ("oper-status", "state") if name in header_fold_map), None)
    ber_idx = header_fold_map.get("effective-ber")
    eff_err_idx = header_fold_map.get("effective-error")
    flap_hdr_name = FLAPPING_COUNTER_HEADERS.get(eff_domain, "").casefold()
    flap_idx = header_fold_map.get(flap_hdr_name)
    flap_multiplier = int(FLAPPING_EVENT_MULTIPLIERS.get(eff_domain, 1))

    claimed_raw: set[int] = {0, 1}
    def _claim_raw(names: tuple[str, ...]) -> list[int]:
        out: list[int] = []
        for nm in names:
            idx = header_fold_map.get(nm)
            if idx is not None and idx not in claimed_raw:
                claimed_raw.add(idx)
                out.append(idx)
        return out

    g1_raw = _claim_raw(("oper-status", "state"))
    g2_raw = _claim_raw(("peer", "peer-interface"))
    g3_raw = _claim_raw(("effective-ber", "effective-error", "carrier-transitions", "carrier-down-count", "link-downed", "rx-physical-errors", "tx-physical-errors"))
    g5_raw = _claim_raw(("ecn-marked", "pfc-receive", "pfc-send", "qp1-drops-receive", "qp1-drops-transmit", "qp1-drops"))
    g4_raw = _claim_raw(("date", "time")) + [i for i in range(key_cols, len(headers)) if i not in claimed_raw]

    front_cols: list[tuple[str, Optional[int], str, str]] = [
        ("host", 0, _ascii_ui(headers[0]), "th-lm-basic"),
        *([("temp", None, "Transceiver Temp", "th-lm-basic")] if show_transceiver_temp else []),
        ("port", 1, _ascii_ui(headers[1]), "th-lm-basic"),
        *[("data", i, _ascii_ui(headers[i]), "th-lm-basic") for i in g1_raw],
        *[("data", i, _ascii_ui(headers[i]), "th-lm-peer") for i in g2_raw],
        ("sig", None, "Signal", "th-lm-ber"),
        *[("data", i, _ascii_ui(headers[i]), "th-lm-ber") for i in g3_raw],
        *[("data", i, _ascii_ui(headers[i]), "th-lm-time") for i in g4_raw],
        *[("data", i, _ascii_ui(headers[i]), "th-lm-qos") for i in g5_raw],
    ]
    front_ths_parts: list[str] = []
    for col_pos, (ckind, r_idx, clbl, gcls) in enumerate(front_cols):
        if ckind == "host":
            front_ths_parts.append(f'<th rowspan="2" class="sc {gcls}" data-sort-kind="text" aria-sort="none" onclick="srt(this,{col_pos})" title="Sort device groups within environment">{escape(clbl)}</th>')
        elif ckind == "temp":
            front_ths_parts.append(f'<th rowspan="2" class="sc {gcls}" data-sort-kind="number" aria-sort="none" onclick="srt(this,{col_pos})" title="Sort within each device">Transceiver Temp</th>')
        elif ckind == "port":
            front_ths_parts.append(f'<th rowspan="2" class="sc {gcls}" data-sort-kind="text" aria-sort="none" onclick="srt(this,{col_pos})" title="Sort within each device">{escape(clbl)}</th>')
        elif ckind == "sig":
            front_ths_parts.append(f'<th rowspan="2" class="sc {gcls}" data-sort-kind="status" aria-sort="none" onclick="srt(this,{col_pos})" title="Optical channel RX/TX DOM status (H/N/L)">Signal</th>')
        else:
            raw_h = headers[r_idx]  # type: ignore[index]
            wf_c = " wf-th" if raw_h in watch_fields else ""
            front_ths_parts.append(f'<th rowspan="2" class="sc {gcls}{wf_c}" data-sort-kind="{link_sort_kind(raw_h)}" aria-sort="none" onclick="srt(this,{col_pos})" title="Sort within each device">{escape(clbl)}</th>')
    front_ths = "".join(front_ths_parts)
    time_ths = "".join(
        f'<th class="diff-th th-lm-hist" colspan="{n_wf}">{_diff_label(h)}:&nbsp;<small>{"From " + ts.strftime("%Y/%m/%d %H:%M:%S") if ts else "From n/a"}</small></th>'
        for h, ts, _ in hist
    )
    short = {
        "Effective-Error": "Eff-Err", "Carrier-Transitions": "Carrier", "ECN-Marked": "ECN",
        "PFC-Receive": "PFC-Rx", "PFC-Send": "PFC-Tx", "Carrier-Down-Count": "Carrier-Dn",
        "Link-Downed": "Link-Dn", "QP1-Drops": "QP1", "QP1-Drops-Receive": "QP1-Rx", "QP1-Drops-Transmit": "QP1-Tx",
    }
    sub_grp_map = {
        "effective-error": "th-lm-ber", "carrier-transitions": "th-lm-ber", "carrier-down-count": "th-lm-ber",
        "link-downed": "th-lm-ber", "rx-physical-errors": "th-lm-ber", "tx-physical-errors": "th-lm-ber",
        "ecn-marked": "th-lm-qos", "pfc-receive": "th-lm-qos", "pfc-send": "th-lm-qos",
        "qp1-drops-receive": "th-lm-qos", "qp1-drops-transmit": "th-lm-qos", "qp1-drops": "th-lm-qos",
    }
    sub_ths = "".join(
        f'<th class="diff-sub{" " + sg if (sg := sub_grp_map.get(wf.casefold(), "")) else ""}" title="{escape(_ascii_ui(wf))}">{escape(short.get(wf, _ascii_ui(wf)))}</th>'
        for _ in hist for wf in wf_present
    )
    thead_html = f"<tr>{front_ths}{time_ths}</tr><tr>{sub_ths}</tr>"

    export_headers = [
        *(clbl for _, _, clbl, _ in front_cols),
        *(["UFM_Unhealthy", "UFM_Condition"] if eff_domain == "ibl" else []),
        *(f"{_diff_label(h)} {short.get(wf, _ascii_ui(wf))}" for h, _, _ in hist for wf in wf_present),
    ]
    unh_exact = {str(h).casefold(): pmap for h, pmap in unhealthy_ports_by_host.items() if isinstance(pmap, dict)} if eff_domain == "ibl" else {}
    unh_skey: dict[str, list[dict]] = {}
    for h_raw, pmap in (unhealthy_ports_by_host.items() if eff_domain == "ibl" else ()):
        if isinstance(pmap, dict) and (sk := short_key(str(h_raw))):
            unh_skey.setdefault(sk, []).append(pmap)
    allowed_probs = [k for k, _ in LINK_PROBLEM_CATEGORIES.get(eff_domain, LINK_PROBLEM_CATEGORIES["nvl"])]
    problem_counts: dict[str, int] = {k: 0 for k in allowed_probs}
    problem_union_count = 0
    unused_count = 0
    dev_non_unused_counts: dict[str, int] = {}
    dev_prob_counts: dict[str, int] = {}
    export_rows: list[dict[str, object]] = []

    dev_alive_counts: dict[str, int] = {}
    ports_by_dev: dict[str, list[str]] = {}
    for k in sorted_keys:
        if k[0] not in dev_alive_counts:
            dev_alive_counts[k[0]] = 0
        ports_by_dev.setdefault(k[0], []).append(k[1])
        if latest.get(k) is not None:
            dev_alive_counts[k[0]] += 1

    rows: list[str] = []
    stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
    prev_dev = None
    prev_environment = None
    environment_device_counts = {
        env: len({key[0] for key in sorted_keys if ("air" if is_air_hostname(key[0]) else "production") == env})
        for env in ("air", "production")
    }
    environment_colspan = len(front_cols) + len(diff_hours) * n_wf
    if environment_device_counts["air"] == 0:
        rows.append(f'<tr class="link-env" data-environment="air"><td colspan="{environment_colspan}">AIR (0 devices)</td></tr>')

    temp_host_cache: dict[str, str] = {}
    sig_host_cache: dict[str, str] = {}

    for orig_idx, key in enumerate(sorted_keys):
        cur   = latest.get(key)
        alive = cur is not None
        dev, port = key[0], key[1]
        dev_skey = short_key(dev)
        environment = "air" if is_air_hostname(dev) else "production"

        is_unused = False
        dev_plan_ports = _lookup_planned_ports(dev)
        if dev_plan_ports:
            p_low = port.strip().casefold()
            p_alt = normalize_ufm_switch_port(port)[1].casefold() if eff_domain == "ibl" else ""
            if p_low not in dev_plan_ports and (not p_alt or p_alt not in dev_plan_ports):
                is_unused = True
                unused_count += 1

        if environment != prev_environment:
            rows.append(
                f'<tr class="link-env" data-environment="{environment}">'
                f'<td colspan="{environment_colspan}">'
                f'{"AIR" if environment == "air" else "Production"}'
                f' ({environment_device_counts[environment]} devices)</td></tr>'
            )
            prev_environment = environment
            prev_dev = None

        if dev != prev_dev:
            alive_n = dev_alive_counts.get(dev, 0)
            rows.append(
                f'<tr class="grp" data-environment="{environment}" '
                f'data-dev="{escape(_ascii_ui(dev))}" data-port-count="{alive_n}" '
                f'data-sort-value="{escape(_ascii_ui(dev), quote=True)}">'
                f'<td colspan="{environment_colspan}"><span class="grp-title">{escape(_ascii_ui(dev))}</span>'
                f'<span class="grp-no-issue-badge hidden">No problem ports ({alive_n} ports)</span></td></tr>'
            )
            prev_dev = dev

        temp_td = ""
        temp_plain = ""
        reading = None
        if show_transceiver_temp:
            if dev not in temp_host_cache:
                temp_host_cache[dev] = _resolve_host_dict_key(dev, transceiver_temps, "temperature data") if transceiver_temps else ""
            reading = transceiver_reading_for_interface(dev, port, transceiver_temps, resolved_host_key=temp_host_cache[dev])
            if reading is None:
                temp_plain = "-"
                temp_td = '<td class="c-temp temp-na" data-sort-kind="number" data-sort-value="" data-sort-missing="true">-</td>'
            else:
                module_temp, high_threshold = reading
                temp_text = temp_plain = f"{module_temp:.0f}C"
                temp_sort = _sort_attributes("number", module_temp)
                if high_threshold is None:
                    temp_td = f'<td class="c-temp temp-no-threshold" {temp_sort} title="High alarm threshold unavailable">{temp_text}</td>'
                else:
                    temp_class = "temp-alarm" if module_temp >= high_threshold else "temp-ok"
                    temp_td = f'<td class="c-temp {temp_class}" {temp_sort} title="High alarm threshold: {high_threshold:.0f}C">{temp_text}</td>'
        raw_state_val = cur[state_idx].strip() if (alive and state_idx is not None and state_idx < len(cur)) else ""
        if dev not in sig_host_cache:
            sig_host_cache[dev] = _resolve_host_dict_key(dev, transceiver_signals, "optical DOM") if transceiver_signals else ""
        sig_label, sig_cls, sig_tip = evaluate_interface_signal(
            dev, port, transceiver_signals,
            raw_state=raw_state_val, alive=alive, sibling_ports=ports_by_dev.get(dev, ()),
            resolved_host_key=sig_host_cache[dev],
        )
        sig_plain = sig_label
        sig_rank = _SIGNAL_SORT_RANK.get(sig_label)
        sig_sort = _sort_attributes("status", sig_rank if sig_rank is not None else "", missing=sig_rank is None)
        sig_tip_attr = f' title="{escape(sig_tip, quote=True)}"' if sig_tip else ""
        sig_td = f'<td class="c-sig {sig_cls}" {sig_sort}{sig_tip_attr}>{escape(sig_label)}</td>'

        unh_hit: Optional[dict] = None
        if eff_domain == "ibl" and (unh_exact or unh_skey):
            dev_pmap = unh_exact.get(dev.casefold())
            if dev_pmap is None and dev_skey:
                sk_hits = unh_skey.get(dev_skey, [])
                if len(sk_hits) == 1:
                    dev_pmap = sk_hits[0]
            if dev_pmap is not None:
                _, p_norm = normalize_ufm_switch_port(port)
                unh_hit = dev_pmap.get((p_norm or port).lower()) or dev_pmap.get(port.lower())
        unh_badge_html = ""
        if unh_hit is not None:
            u_cls = "unh-link-self" if unh_hit.get("has_self") else "unh-link-peer"
            u_tip = escape(_ascii_ui(unh_hit.get("tooltip") or "UFM Unhealthy"), quote=True)
            unh_badge_html = f' <span class="ufm-unhealthy-tag {u_cls}" title="{u_tip}">UFM-Unhealthy</span>'
        is_down = is_down_link_state(raw_state_val, alive=alive)
        unused_up = bool(alive and is_unused and not is_down)
        unused_tag_cls = "unused-port-tag cell-warn" if unused_up else "unused-port-tag"
        unused_badge_html = f' <span class="{unused_tag_cls}" title="Port is absent from P2P topology table">Unused</span>' if is_unused else ""
        ber_level = (
            classify_ber_value(cur[ber_idx], eff_ber_threshold)
            if (alive and ber_idx is not None and ber_idx < len(cur))
            else "ok"
        )
        is_high_ber = ber_level == "bad"
        is_warn_ber = ber_level == "warn"
        is_flap, flap_reason = (False, "")
        if alive and flap_idx is not None and flap_idx < len(cur):
            is_flap, flap_reason = evaluate_port_flapping(
                key, cur[flap_idx],
                flap_idx=flap_idx, multiplier=flap_multiplier,
                latest_ts=latest_ts, in_24h=in_24h, prior_valid=prior_valid,
                uptime_days=_lookup_uptime_days(dev),
            )

        port_badge_tail = (unh_badge_html if (unh_badge_html and state_idx is None) else "") + unused_badge_html
        front_td_parts: list[str] = []
        front_plain: list[str] = []
        for ckind, r_idx, _, _ in front_cols:
            if ckind == "host":
                front_td_parts.append(f'<td class="c-dev" {_link_sort_attributes(headers[0], dev)}>{escape(_ascii_ui(dev))}</td>')
                front_plain.append(_ascii_ui(dev))
            elif ckind == "temp":
                front_td_parts.append(temp_td)
                front_plain.append(temp_plain)
            elif ckind == "port":
                front_td_parts.append(f'<td class="c-port" {_link_sort_attributes(headers[1], port)}>{escape(_ascii_ui(port))}{port_badge_tail}</td>')
                front_plain.append(_ascii_ui(port))
            elif ckind == "sig":
                front_td_parts.append(sig_td)
                front_plain.append(sig_plain)
            elif alive:
                i = r_idx  # type: ignore[assignment]
                raw_cell = cur[i] if i < len(cur) else ""
                val = _ascii_ui(format_link_value(headers[i], raw_cell))
                front_plain.append(val)
                alert_cls = tip_attr = ""
                if i == state_idx and is_down and not is_unused:
                    alert_cls = ' class="sig-bad"'
                elif i == state_idx and unused_up:
                    alert_cls = ' class="cell-warn"'
                elif i == ber_idx and is_high_ber:
                    alert_cls = ' class="sig-bad"'
                elif i == ber_idx and is_warn_ber:
                    alert_cls = ' class="cell-warn"'
                elif i == flap_idx and is_flap:
                    alert_cls = ' class="sig-bad"'
                    tip_attr = f' title="{escape(flap_reason, quote=True)}"'
                elif i == eff_err_idx and is_nonzero_effective_error(raw_cell):
                    alert_cls = ' class="cell-warn"'
                front_td_parts.append(f'<td{alert_cls} {_link_sort_attributes(headers[i], raw_cell)}{tip_attr}>{escape(val)}{unh_badge_html if i == state_idx else ""}</td>')
            else:
                i = r_idx  # type: ignore[assignment]
                front_plain.append("-")
                front_td_parts.append(f'<td class="{"sig-bad" if (i == state_idx and not is_unused) else "na"}" {_sort_attributes(link_sort_kind(headers[i]), "", missing=True)}>-{unh_badge_html if i == state_idx else ""}</td>')
        front_tds = "".join(front_td_parts)

        diff_tds: list[str] = []
        diff_plain: list[str] = []
        row_changed = False

        for h, h_ts, h_data in hist:
            old = h_data.get(key) if h_data is not None else None
            for wf in wf_present:
                if h_data is None:
                    diff_tds.append('<td class="inc-na">n/a</td>')
                    diff_plain.append("n/a")
                    continue
                if not alive:
                    if old is not None:
                        diff_tds.append('<td class="inc-rm">DEL</td>')
                        diff_plain.append("DEL")
                        row_changed = True
                    else:
                        diff_tds.append('<td class="inc-zero">-</td>')
                        diff_plain.append("-")
                    continue
                if old is None:
                    diff_tds.append('<td class="inc-new">NEW</td>')
                    diff_plain.append("NEW")
                    row_changed = True
                    continue
                inc = get_inc(old, cur, wf_idx[wf], numeric=(link_sort_kind(wf) == "number"))
                if inc is None:
                    diff_tds.append('<td class="inc-zero">-</td>')
                    diff_plain.append("-")
                elif inc == 0:
                    diff_tds.append('<td class="inc-zero">0</td>')
                    diff_plain.append("0")
                elif isinstance(inc, str):
                    diff_tds.append(f'<td class="inc-txt">{escape(inc)}</td>')
                    diff_plain.append(inc)
                    row_changed = True
                elif inc > 0:
                    disp = f"+{int(inc)}" if inc == int(inc) else f"+{inc:.4g}"
                    diff_tds.append(f'<td class="inc-pos">{disp}</td>')
                    diff_plain.append(disp)
                    row_changed = True
                else:
                    disp = f"{int(inc)}" if inc == int(inc) else f"{inc:.4g}"
                    diff_tds.append(f'<td class="inc-neg">{disp}</td>')
                    diff_plain.append(disp)
                    row_changed = True

        row_probs: list[str] = []
        if not is_unused:
            if "down" in problem_counts and is_down:
                row_probs.append("down")
                problem_counts["down"] += 1
            if "ber" in problem_counts and is_high_ber:
                row_probs.append("ber")
                problem_counts["ber"] += 1
            if "signal" in problem_counts and alive and sig_label in {"H", "L", "H/L"}:
                row_probs.append("signal")
                problem_counts["signal"] += 1
            if "flap" in problem_counts and is_flap:
                row_probs.append("flap")
                problem_counts["flap"] += 1
            if "temp" in problem_counts and alive and show_transceiver_temp and reading is not None and reading[1] is not None and reading[0] >= reading[1]:
                row_probs.append("temp")
                problem_counts["temp"] += 1
            if "unhealthy" in problem_counts and unh_hit is not None:
                row_probs.append("unhealthy")
                problem_counts["unhealthy"] += 1

        has_prob = bool(row_probs)
        if has_prob:
            problem_union_count += 1
        if not is_unused:
            dev_non_unused_counts[dev] = dev_non_unused_counts.get(dev, 0) + 1
            if has_prob:
                dev_prob_counts[dev] = dev_prob_counts.get(dev, 0) + 1

        is_new_port = bool(alive and prev_snap_data is not None and key not in prev_snap_data)
        if not alive:
            row_cls = "r-rm"
            stats["removed"] += 1
        elif is_new_port:
            row_cls = "r-new"
            stats["new"] += 1
        elif row_changed:
            row_cls = "r-chg"
            stats["changed"] += 1
        else:
            row_cls = ""
            stats["same"] += 1

        unh_csv_pair = (["1", "; ".join(_ascii_ui(c) for c in (unh_hit.get("conditions") or []))] if unh_hit is not None else ["0", ""]) if eff_domain == "ibl" else []
        export_cells = [*front_plain, *unh_csv_pair, *diff_plain]
        export_rows.append({"orig_idx": orig_idx, "has_problem": has_prob, "problems": row_probs, "cells": export_cells})
        unh_row_attr = ' data-unhealthy="1"' if unh_hit is not None else ""
        unused_row_attr = ' data-unused="1"' if is_unused else ""

        rows.append(
            f'<tr class="{row_cls}" data-environment="{environment}" '
            f'data-orig-idx="{orig_idx}" data-problems="{" ".join(row_probs)}" '
            f'data-has-problem="{1 if has_prob else 0}"{unh_row_attr}{unused_row_attr} '
            f'data-dev="{escape(_ascii_ui(dev))}" data-port="{escape(_ascii_ui(port))}" '
            f'data-state="{escape(_ascii_ui(raw_state_val).lower())}">'
            f"{front_tds}{''.join(diff_tds)}</tr>"
        )

    if environment_device_counts["production"] == 0:
        rows.append(
            f'<tr class="link-env" data-environment="production">'
            f'<td colspan="{environment_colspan}">Production (0 devices)</td></tr>'
        )

    good_device_count = sum(1 for dev_k, cnt in dev_non_unused_counts.items() if cnt > 0 and dev_prob_counts.get(dev_k, 0) == 0)
    tbody_html = "".join(rows)
    computed_meta = {"domain": eff_domain, "export_headers": export_headers, "export_rows": export_rows, "problem_counts": problem_counts, "problem_union_count": problem_union_count, "unused_count": unused_count, "good_device_count": good_device_count, "total_ports": len(sorted_keys), "flap_span_text": flap_span_text}
    if meta_out is not None:
        meta_out.clear()
        meta_out.update(computed_meta)
    if len(_RENDERED_LINK_META_CACHE) >= 16:
        _RENDERED_LINK_META_CACHE.pop(next(iter(_RENDERED_LINK_META_CACHE)))
    _RENDERED_LINK_META_CACHE[(thead_html, tbody_html)] = computed_meta
    return thead_html, tbody_html, stats, hist


MONITOR_TEMPLATE_FILES = ("monitor_styles.css", "monitor_app.js", "monitor_shell.html")
_JS_PLACEHOLDER_KEYS = ("__TPL_ZTP_SORT_STATUS_RANK__", "__TPL_MANUAL_ZTP_SCOPE_PROJECT__", "__TPL_PAGE_SOURCE_TIME_ZONE__", "__TPL_MIN_CONT_INTERVAL_MINUTES__", "__TPL_MIN_CONT_BACKUP_INTERVAL_MINUTES__", "__TPL_ZTP_HASH_KEYS__", "__TPL_ZTP_FILTER_STATUSES__", "__SWITCH_HASH_KEYS__", "__SWITCH_VIEWS__", "__SWITCH_GROUP_BUTTONS__", "__SWITCH_BUCKETS__", "__SWITCH_BUCKET_LABELS__", "__SWITCH_FAMILY_COLUMNS__", "__SWITCH_RECLASS_META__", "__MONITOR_LINK_META__", "__SWITCH_XLSX_PAYLOAD__", "__BRINGUP_PROGRESS__")
_JS_PLACEHOLDER_RE = re.compile("|".join(re.escape(key) for key in _JS_PLACEHOLDER_KEYS))
_SHELL_PLACEHOLDER_KEYS = ("{{MONITOR_STYLES}}", "{{MONITOR_APP_JS}}", "{{GEN_TIME}}", "{{ETH_COUNT}}", "{{IB_COUNT}}", "{{NV_COUNT}}", "{{UNBOUND_COUNT}}", "{{ETH_SOURCE_ESCAPED}}", "{{MIN_CONT_INTERVAL_MINUTES}}", "{{MAX_CONT_INTERVAL_MINUTES}}", "{{MIN_CONT_BACKUP_INTERVAL_MINUTES}}", "{{MAX_CONT_BACKUP_INTERVAL_MINUTES}}", "{{AUTO_REFRESH_ETH}}", "{{EXPORT_XLSX_DISABLED}}", "{{BRINGUP_PROGRESS_BOARD}}", "{{SWITCH_NOTICES_BLOCK}}", "{{SWITCH_PIES}}", "{{SWITCH_ROWS}}", "{{SPX_TS_STR}}", "{{SPX_SNAP_COUNT}}", "{{SPX_STATS_CHANGED}}", "{{SPX_STATS_NEW}}", "{{SPX_STATS_REMOVED}}", "{{SPX_STATS_SAME}}", "{{AUTO_REFRESH_SPX}}", "{{SPX_PROBLEM_BUTTONS}}", "{{SPX_SNAP_NOTE}}", "{{SPX_THEAD}}", "{{SPX_TBODY}}", "{{IBL_TS_STR}}", "{{IBL_SNAP_COUNT}}", "{{IBL_STATS_CHANGED}}", "{{IBL_STATS_NEW}}", "{{IBL_STATS_REMOVED}}", "{{IBL_STATS_SAME}}", "{{AUTO_REFRESH_IBL}}", "{{IBL_PROBLEM_BUTTONS}}", "{{IBL_SNAP_NOTE}}", "{{IBL_THEAD}}", "{{IBL_TBODY}}", "{{NVL_TS_STR}}", "{{NVL_SNAP_COUNT}}", "{{NVL_STATS_CHANGED}}", "{{NVL_STATS_NEW}}", "{{NVL_STATS_REMOVED}}", "{{NVL_STATS_SAME}}", "{{AUTO_REFRESH_NVL}}", "{{NVL_PROBLEM_BUTTONS}}", "{{NVL_SNAP_NOTE}}", "{{NVL_THEAD}}", "{{NVL_TBODY}}", "{{ZTP_PROJECT_ESCAPED}}", "{{ZTP_RELEASE_ID_ESCAPED}}", "{{ZTP_RELEASE_TIME_ESCAPED}}", "{{ZTP_UPDATE_SUMMARY_ESCAPED}}", "{{ZTP_SUMMARY}}", "{{AUTO_REFRESH_ZTP}}", "{{ZTP_WATCH_BANNER}}", "{{ZTP_ROWS}}", "{{ZTP_RUNTIME_DIAGNOSTICS}}", "{{ETHERNET_TOPOLOGY_PANEL}}", "{{INFINIBAND_TOPOLOGY_PANEL}}", "{{ETHERNET_DIAGRAM_PANEL}}", "{{AIR_DIAGRAM_PANEL}}")
_SHELL_PLACEHOLDER_RE = re.compile("|".join(re.escape(key) for key in _SHELL_PLACEHOLDER_KEYS))


def _sanitize_script_json(obj: object) -> object:
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _sanitize_script_json(v) for k, v in obj.items()}
    return [_sanitize_script_json(v) for v in obj] if isinstance(obj, (list, tuple)) else obj


def _defer_large_tbody(raw_tbody: str, *, threshold: int = 1000) -> str:
    if raw_tbody.count("<tr") < threshold:
        return raw_tbody
    safe = raw_tbody.replace("</script", "<\\/script").replace("</SCRIPT", "<\\/SCRIPT")
    return f'<script type="text/template" class="deferred-rows">{safe}</script>'


def _json_for_script(value: object) -> str:
    """Serialize *value* as pure-ASCII HTML-entity-safe RFC-8259 JSON for `<script>` embedding."""
    raw = json.dumps(_sanitize_script_json(value), ensure_ascii=True, allow_nan=False)
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _default_empty_link_meta(domain: str) -> dict[str, object]:
    cats = LINK_PROBLEM_CATEGORIES.get(domain, LINK_PROBLEM_CATEGORIES["nvl"])
    return {"domain": domain, "export_headers": [], "export_rows": [], "problem_counts": {k: 0 for k, _ in cats}, "problem_union_count": 0, "unused_count": 0, "good_device_count": 0, "total_ports": 0, "flap_span_text": ""}


def _render_link_problem_buttons(domain: str, meta: dict[str, object]) -> str:
    cats = LINK_PROBLEM_CATEGORIES.get(domain, LINK_PROBLEM_CATEGORIES["nvl"])
    counts = meta.get("problem_counts") if isinstance(meta.get("problem_counts"), dict) else {}
    union_cnt, unused_cnt, good_cnt = int(meta.get("problem_union_count", 0)), int(meta.get("unused_count", 0)), int(meta.get("good_device_count", 0))
    buttons = [
        f'<button id="{domain}-good-dev-btn" type="button" class="good-dev-btn" data-good-count="{good_cnt}" aria-pressed="false" title="Show or hide healthy 0-problem device summary rows (hidden by default)" onclick="{domain}.toggleGoodDevices()">Show Good ({good_cnt})</button>',
        *(f'<button id="{domain}-prob-{k}" type="button" class="down-btn prob-btn active" data-prob="{k}" aria-pressed="true" onclick="{domain}.toggleProblem(\'{k}\')">{escape(lbl)} ({int(counts.get(k, 0))})</button>' for k, lbl in cats),
    ]
    if domain in {"spx", "ibl"}:
        buttons.append(f'<button id="{domain}-unused-btn" type="button" class="unused-btn" aria-pressed="false" title="Toggle switch ports absent from P2P topology table (hidden by default)" onclick="{domain}.toggleUnused()">Unused ({unused_cnt})</button>')
    buttons.append(f'<span id="{domain}-zero-issues-badge" class="link-zero-issues-badge{"" if union_cnt == 0 else " hidden"}">No Problem Ports (0)</span>')
    buttons.append(f'<button id="{domain}-collapse-dev-btn" type="button" class="link-collapse-btn" aria-pressed="false" title="Collapse or expand port rows for all currently visible devices" onclick="{domain}.toggleCollapseDevices()">Collapse Devices</button>')
    return "".join(buttons)


def _render_link_snap_note(ts_str: str, snap_count: int, meta: dict[str, object]) -> str:
    span_text = str(meta.get("flap_span_text") or "").strip()
    flap_note = f" | Flapping span {escape(span_text)}" if span_text else ""
    return (
        f'Snapshot: <strong>{escape(_ascii_ui(ts_str))}</strong> ({snap_count} total{flap_note})'
    )


def _read_template_triplet(template_dir: Path) -> tuple[str, str, str]:
    if not template_dir.is_dir():
        raise FileNotFoundError(f"monitor templates directory is missing: {template_dir}")
    loaded: list[str] = []
    for filename in MONITOR_TEMPLATE_FILES:
        path = template_dir / filename
        if not path.is_file():
            raise FileNotFoundError(f"monitor template file is missing: {path}")
        text = path.read_text(encoding="utf-8")
        if not text.strip():
            raise ValueError(f"monitor template is empty: {path}")
        loaded.append(text[:-1] if text.endswith("\n") else text)
    return loaded[0], loaded[1], loaded[2]


def _load_monitor_templates() -> tuple[str, str, str]:
    """Load static CSS, JS, and HTML shell templates strictly from monitor/templates/."""
    template_dir = Path(__file__).resolve().parent / "templates"
    return _read_template_triplet(template_dir)


def switch_status_script() -> str:
    """Return the Switch Status page script with the Python constants embedded."""
    _styles, app_js, _shell = _load_monitor_templates()
    start_marker = "\n// -- Tab1: Switch Status pie / list, group buttons, pie tags & URL hash --"
    end_marker = "\n// -- Tab2/3/4: Shared Link Monitor Controller Factory --"
    if start_marker in app_js and end_marker in app_js:
        script = app_js[app_js.index(start_marker) : app_js.index(end_marker)]
    else:
        script = app_js
    for name, value in (
        ("SWITCH_HASH_KEYS", list(SWITCH_HASH_KEYS)),
        ("SWITCH_VIEWS", list(SWITCH_VIEWS)),
        ("SWITCH_GROUP_BUTTONS", list(SWITCH_GROUP_BUTTONS)),
        ("SWITCH_BUCKETS", list(SWITCH_BUCKETS)),
        ("SWITCH_BUCKET_LABELS", SWITCH_BUCKET_LABELS),
        ("SWITCH_FAMILY_COLUMNS", {k: list(v) for k, v in SWITCH_FAMILY_COLUMNS.items()}),
        ("SWITCH_RECLASS_META", {"eligible_devices": {}, "allowed_subclasses": {}}),
        ("TPL_MANUAL_ZTP_SCOPE_PROJECT", f"{ENVIRONMENT_SCOPE}|"),
    ):
        script = script.replace(f"__{name}__", json.dumps(value, ensure_ascii=True))
    return script


def build_html(
    eth_summary: dict, eth_source: str, eth_count: int, ib_notice: str, ib_source: str, ib_count: int,
    eth_devices: dict, ib_devices, spx_thead: str, spx_tbody: str, spx_stats: dict, spx_latest_ts: Optional[datetime],
    spx_snap_count: int, ibl_thead: str, ibl_tbody: str, ibl_stats: dict, ibl_latest_ts: Optional[datetime],
    ibl_snap_count: int, nv_notice: str, nv_source: str, nv_count: int, nv_devices, nvl_thead: str, nvl_tbody: str,
    nvl_stats: dict, nvl_latest_ts: Optional[datetime], nvl_snap_count: int, ethernet_topology: dict,
    infiniband_topology: dict, ethernet_diagram: dict, air_diagram: dict, ztp_status: dict, *,
    version_targets: Optional[dict] = None, planned_ports: Optional[dict] = None,
    link_meta: Optional[dict] = None, bringup_progress: Optional[dict] = None,
) -> str:
    now_local = datetime.now(DISPLAY_TZ)
    gen_time, gen_slug = now_local.strftime("%Y-%m-%d %H:%M:%S"), now_local.strftime("%Y%m%d-%H%M")
    spx_ts_str = spx_latest_ts.strftime("%Y-%m-%d %H:%M") if spx_latest_ts else "-"
    ibl_ts_str = ibl_latest_ts.strftime("%Y-%m-%d %H:%M") if ibl_latest_ts else "-"
    nvl_ts_str = nvl_latest_ts.strftime("%Y-%m-%d %H:%M") if nvl_latest_ts else "-"
    ethernet_topology_panel = render_topology_panel(ethernet_topology, "etop", "Ethernet", hidden_headers=("B Oper", "B Remote Host", "B Remote Port"))
    infiniband_topology_panel = render_topology_panel(infiniband_topology, "itop", "InfiniBand")
    ethernet_diagram_panel = render_diagram_panel(ethernet_diagram, "p2p", "Latest Ethernet Topology", "*-lldpq.html")
    air_diagram_panel = render_diagram_panel(air_diagram, "air", "Latest AIR Topology", "*-air.html")
    ztp_rows = render_ztp_status_rows(ztp_status)
    ztp_runtime_diagnostics = render_runtime_inventory_diagnostics(ztp_status)
    ztp_counts = ztp_status.get("counts", {})
    ztp_summary = " | ".join(f"{label} {ztp_counts.get(name, 0)}" for name, label in (("success", "Success"), ("running", "Running"), ("warning", "Warning"), ("failed", "Failed"), ("pending", "Pending")))
    ztp_update_summary = " | ".join(f"{label}: {format_ztp_write_time(ztp_status.get('environment_updates', {}).get(environment))}" for environment, label in ZTP_ENVIRONMENTS)
    ztp_release_id = _ascii_ui(ztp_status.get("release_id") or "-")
    ztp_release_time = format_ztp_write_time(ztp_status.get("release_generated_at"))
    ztp_watch_banner = ""
    watch_state = ztp_status.get("watch_state")
    if isinstance(watch_state, dict) and watch_state.get("state") == "unhealthy":
        category = escape(_ascii_ui(watch_state.get("category") or "unknown"))
        message = escape(_ascii_ui(watch_state.get("message") or "Unknown error"))
        failures = escape(str(watch_state.get("consecutive_failures") or 0))
        ztp_watch_banner = (
            '<div id="ztp-watch-unhealthy-banner" class="ztp-watch-unhealthy-banner" role="alert">'
            '<strong>ZTP Monitor Refresh Warning: showing last successful snapshot (may be stale).</strong> '
            f'Category: {category}; Consecutive failures: {failures}; Detail: {message}</div>'
        )
    switch_list_headers = render_family_headers("eth")
    switch_view = render_switch_status(eth_devices or {}, ib_devices or [], nv_devices or [], switch_list_headers, version_targets, planned_ports)
    xlsx_payload = build_switch_xlsx_payload(eth_devices or {}, ib_devices or [], nv_devices or [], scope=ENVIRONMENT_SCOPE, gen_time_slug=gen_slug, plans=planned_ports)
    export_xlsx_disabled = "" if xlsx_payload["rows"] else " disabled"
    bringup_board_html = render_bringup_progress_board(bringup_progress)
    resolved_link_meta = {
        pfx: dict(((link_meta or {}).get(pfx) if isinstance(link_meta, dict) else None) or _RENDERED_LINK_META_CACHE.get((th_html, tb_html)) or _default_empty_link_meta(pfx))
        for pfx, th_html, tb_html in (("spx", spx_thead, spx_tbody), ("ibl", ibl_thead, ibl_tbody), ("nvl", nvl_thead, nvl_tbody))
    }
    switch_notices = "".join(_ascii_ui(n) for n in ((eth_summary or {}).get("error", ""), (eth_summary or {}).get("notice", ""), ib_notice or "", nv_notice or "") if n)
    unbound_count = int(switch_view["unbound_count"])

    def auto_refresh_control(tab: str) -> str:
        if tab in {"spx", "ibl", "nvl"}:
            return (
                f'<label class="auto-refresh" data-refresh-tab="{tab}" title="Per-tab auto-refresh for this Link Monitor view (1-60 min)">'
                '<input class="auto-refresh-toggle" type="checkbox" checked><span>Auto-Refresh</span>'
                '<input class="auto-refresh-minutes" type="number" min="1" max="60" step="1" value="10" aria-label="Auto-refresh interval (minutes)">'
                '<span>min</span><span class="auto-refresh-countdown" aria-live="polite"></span></label>'
            )
        return (
            f'<label class="auto-refresh" data-refresh-tab="{tab}" title="Per-tab auto-refresh for this view">'
            '<input class="auto-refresh-toggle" type="checkbox"><span>Auto-Refresh</span>'
            '<input class="auto-refresh-seconds" type="number" min="2" max="3600" step="1" value="15" aria-label="Auto-refresh interval (seconds)">'
            '<span>s</span><span class="auto-refresh-countdown" aria-live="polite"></span></label>'
        )

    styles_css, app_js, shell_html = _load_monitor_templates()
    js_replacements = {
        "__TPL_ZTP_SORT_STATUS_RANK__": _json_for_script(dict(sorted(ZTP_SORT_STATUS_RANK.items()))),
        "__TPL_MANUAL_ZTP_SCOPE_PROJECT__": _json_for_script(f"{ENVIRONMENT_SCOPE}|{ztp_status.get('project', '')}"),
        "__TPL_PAGE_SOURCE_TIME_ZONE__": _json_for_script(getattr(DISPLAY_TZ, "key", str(DISPLAY_TZ))),
        "__TPL_MIN_CONT_INTERVAL_MINUTES__": str(MIN_CONTINUOUS_INTERVAL_MINUTES),
        "__TPL_MIN_CONT_BACKUP_INTERVAL_MINUTES__": str(MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES),
        "__TPL_ZTP_HASH_KEYS__": _json_for_script(list(ZTP_HASH_KEYS)),
        "__TPL_ZTP_FILTER_STATUSES__": _json_for_script(list(ZTP_FILTER_STATUSES)),
        "__SWITCH_HASH_KEYS__": _json_for_script(list(SWITCH_HASH_KEYS)), "__SWITCH_VIEWS__": _json_for_script(list(SWITCH_VIEWS)),
        "__SWITCH_GROUP_BUTTONS__": _json_for_script(list(SWITCH_GROUP_BUTTONS)), "__SWITCH_BUCKETS__": _json_for_script(list(SWITCH_BUCKETS)),
        "__SWITCH_BUCKET_LABELS__": _json_for_script(SWITCH_BUCKET_LABELS),
        "__SWITCH_FAMILY_COLUMNS__": _json_for_script({k: list(v) for k, v in SWITCH_FAMILY_COLUMNS.items()}),
        "__SWITCH_RECLASS_META__": _json_for_script(build_manual_reclass_metadata(eth_devices or {}, ib_devices or [], nv_devices or [])),
        "__MONITOR_LINK_META__": _json_for_script(resolved_link_meta),
        "__SWITCH_XLSX_PAYLOAD__": _json_for_script(xlsx_payload),
        "__BRINGUP_PROGRESS__": _json_for_script(bringup_progress if bringup_progress else {"available": False}),
    }
    rendered_js = _JS_PLACEHOLDER_RE.sub(lambda match: js_replacements[match.group(0)], app_js)
    html_replacements = {
        "{{MONITOR_STYLES}}": styles_css, "{{MONITOR_APP_JS}}": rendered_js, "{{GEN_TIME}}": gen_time,
        "{{ETH_COUNT}}": str(eth_count), "{{IB_COUNT}}": str(ib_count), "{{NV_COUNT}}": str(nv_count),
        "{{UNBOUND_COUNT}}": str(unbound_count), "{{ETH_SOURCE_ESCAPED}}": escape(_ascii_ui(eth_source)),
        "{{MIN_CONT_INTERVAL_MINUTES}}": str(MIN_CONTINUOUS_INTERVAL_MINUTES),
        "{{MAX_CONT_INTERVAL_MINUTES}}": str(MAX_CONTINUOUS_INTERVAL_MINUTES),
        "{{MIN_CONT_BACKUP_INTERVAL_MINUTES}}": str(MIN_CONTINUOUS_BACKUP_INTERVAL_MINUTES),
        "{{MAX_CONT_BACKUP_INTERVAL_MINUTES}}": str(MAX_CONTINUOUS_BACKUP_INTERVAL_MINUTES),
        "{{AUTO_REFRESH_ETH}}": auto_refresh_control("eth"), "{{EXPORT_XLSX_DISABLED}}": export_xlsx_disabled,
        "{{BRINGUP_PROGRESS_BOARD}}": bringup_board_html,
        "{{SWITCH_NOTICES_BLOCK}}": f'<div class="switch-notices">{switch_notices}</div>' if switch_notices else "",
        "{{SWITCH_PIES}}": str(switch_view["pies"]), "{{SWITCH_ROWS}}": str(switch_view["rows"]),
        "{{SPX_TS_STR}}": spx_ts_str, "{{SPX_SNAP_COUNT}}": str(spx_snap_count),
        "{{SPX_STATS_CHANGED}}": str(spx_stats["changed"]), "{{SPX_STATS_NEW}}": str(spx_stats["new"]),
        "{{SPX_STATS_REMOVED}}": str(spx_stats["removed"]), "{{SPX_STATS_SAME}}": str(spx_stats["same"]),
        "{{AUTO_REFRESH_SPX}}": auto_refresh_control("spx"),
        "{{SPX_PROBLEM_BUTTONS}}": _render_link_problem_buttons("spx", resolved_link_meta["spx"]),
        "{{SPX_SNAP_NOTE}}": _render_link_snap_note(spx_ts_str, spx_snap_count, resolved_link_meta["spx"]),
        "{{SPX_THEAD}}": _ascii_ui(spx_thead), "{{SPX_TBODY}}": _defer_large_tbody(_ascii_ui(spx_tbody)),
        "{{IBL_TS_STR}}": ibl_ts_str, "{{IBL_SNAP_COUNT}}": str(ibl_snap_count),
        "{{IBL_STATS_CHANGED}}": str(ibl_stats["changed"]), "{{IBL_STATS_NEW}}": str(ibl_stats["new"]),
        "{{IBL_STATS_REMOVED}}": str(ibl_stats["removed"]), "{{IBL_STATS_SAME}}": str(ibl_stats["same"]),
        "{{AUTO_REFRESH_IBL}}": auto_refresh_control("ibl"),
        "{{IBL_PROBLEM_BUTTONS}}": _render_link_problem_buttons("ibl", resolved_link_meta["ibl"]),
        "{{IBL_SNAP_NOTE}}": _render_link_snap_note(ibl_ts_str, ibl_snap_count, resolved_link_meta["ibl"]),
        "{{IBL_THEAD}}": _ascii_ui(ibl_thead), "{{IBL_TBODY}}": _defer_large_tbody(_ascii_ui(ibl_tbody)),
        "{{NVL_TS_STR}}": nvl_ts_str, "{{NVL_SNAP_COUNT}}": str(nvl_snap_count),
        "{{NVL_STATS_CHANGED}}": str(nvl_stats["changed"]), "{{NVL_STATS_NEW}}": str(nvl_stats["new"]),
        "{{NVL_STATS_REMOVED}}": str(nvl_stats["removed"]), "{{NVL_STATS_SAME}}": str(nvl_stats["same"]),
        "{{AUTO_REFRESH_NVL}}": auto_refresh_control("nvl"),
        "{{NVL_PROBLEM_BUTTONS}}": _render_link_problem_buttons("nvl", resolved_link_meta["nvl"]),
        "{{NVL_SNAP_NOTE}}": _render_link_snap_note(nvl_ts_str, nvl_snap_count, resolved_link_meta["nvl"]),
        "{{NVL_THEAD}}": _ascii_ui(nvl_thead), "{{NVL_TBODY}}": _defer_large_tbody(_ascii_ui(nvl_tbody)),
        "{{ZTP_PROJECT_ESCAPED}}": escape(_ascii_ui(ztp_status.get("project", "-"))),
        "{{ZTP_RELEASE_ID_ESCAPED}}": escape(ztp_release_id), "{{ZTP_RELEASE_TIME_ESCAPED}}": escape(ztp_release_time),
        "{{ZTP_UPDATE_SUMMARY_ESCAPED}}": escape(ztp_update_summary), "{{ZTP_SUMMARY}}": ztp_summary,
        "{{AUTO_REFRESH_ZTP}}": auto_refresh_control("ztp"), "{{ZTP_WATCH_BANNER}}": ztp_watch_banner,
        "{{ZTP_ROWS}}": ztp_rows, "{{ZTP_RUNTIME_DIAGNOSTICS}}": ztp_runtime_diagnostics,
        "{{ETHERNET_TOPOLOGY_PANEL}}": ethernet_topology_panel, "{{INFINIBAND_TOPOLOGY_PANEL}}": infiniband_topology_panel,
        "{{ETHERNET_DIAGRAM_PANEL}}": ethernet_diagram_panel, "{{AIR_DIAGRAM_PANEL}}": air_diagram_panel,
    }
    return _SHELL_PLACEHOLDER_RE.sub(lambda match: html_replacements[match.group(0)], shell_html)


def _verify_paired_status_generation(
    status_file: Path, valid_doc: Optional[dict], *, kind: str, environment: str, log_tag: str,
) -> str:
    if environment == "air":
        return ""
    issue_file = status_file.parent.parent / "issue-tracker" / f"{kind}-switch-status.json"
    hist_gen = (valid_doc.get("bundle_generation") or valid_doc.get("generation")) if isinstance(valid_doc, dict) else None
    hist_rb = bool(isinstance(valid_doc, dict) and (valid_doc.get("rollback_error") or valid_doc.get("bundle_rollback_error")))
    sidecar_rb = any(os.path.lexists(p / f".{kind}-rollback-error") or os.path.lexists(p / ".rollback-error") for p in (status_file.parent, issue_file.parent))
    issue_exists = os.path.lexists(issue_file)
    if not issue_exists and hist_gen is None and not hist_rb and not sidecar_rb:
        return ""
    issue_gen, issue_rb, read_err = None, False, ""
    if issue_exists:
        try:
            issue_doc = _loads_strict_json(issue_file.read_text(encoding="utf-8"))
            if not isinstance(issue_doc, dict):
                read_err = "root is not JSON object"
            else:
                issue_gen = issue_doc.get("bundle_generation") or issue_doc.get("generation")
                issue_rb = bool(issue_doc.get("rollback_error") or issue_doc.get("bundle_rollback_error"))
        except (OSError, UnicodeError, ValueError) as exc:
            read_err = str(exc)
    if not read_err and valid_doc is not None and issue_exists and not hist_rb and not issue_rb and not sidecar_rb and hist_gen == issue_gen:
        return ""
    detail = read_err or f"{status_file.name}(generation={hist_gen or 'missing'}) != {issue_file.name}(generation={issue_gen or 'missing'})"
    if hist_rb or issue_rb or sidecar_rb:
        detail += " [ROLLBACK-ERROR]"
    log(f"[{log_tag}][FB10-N6] Device history and issue-tracker generation out of sync: {detail}")
    return (
        f'<div class="status-desync-banner" role="alert">'
        f'<strong>Status Generation Out of Sync - Recompute Required</strong>: '
        f'detected {escape(_ascii_ui(detail))}; device view and Collect Now remain available above. '
        f'Run <code>python3 tools/topology_refresh.py</code> or '
        f'<code>python3 monitor/issue-tracker/switch-status.py --device-type {escape(kind)}</code> to restore coherent state.</div>'
    )


def _load_status_slice(
    status_file: Path, *, kind: str, environment: str, inventory_path: Path,
    log_tag: str, status_dir_label: str, require_when_missing: bool = False,
) -> tuple[list[dict], str, str]:
    """Load and validate one `*-device-status.json` slice; return `(items, source_label, error_html)`."""
    inv_rows = _read_full_inventory_rows(inventory_path)
    expected_proj = _expected_project_name_for_inventory(inventory_path)
    if os.path.lexists(status_file):
        try:
            raw_doc = json.loads(status_file.read_text(encoding="utf-8"))
            valid_doc = validate_switch_status_document(
                raw_doc, kind=kind, environment=environment, expected_project=expected_proj
            )
            desync_err = _verify_paired_status_generation(status_file, valid_doc, kind=kind, environment=environment, log_tag=log_tag)
            items = project_status_document_devices(valid_doc, inv_rows, kind=kind, environment=environment)
            src = str((valid_doc.get("source") or {}).get("archive") or status_file.name)
            if desync_err:
                return items, f"{status_file.name} (generation out of sync)", desync_err
            log(f"[{log_tag}] Loaded status slice: {status_file.name} ({len(items)} devices)")
            return items, src, ""
        except (OSError, UnicodeError, ValueError) as exc:
            log(f"[{log_tag}] Invalid status file {status_file.name}: {exc}")
            err = f'<p style="padding:12px 20px;color:#c0392b">Failed to read {escape(status_file.name)}: {escape(_ascii_ui(exc))}</p>'
            items = project_status_document_devices(None, inv_rows, kind=kind, environment=environment)
            for m_sw in items:
                m_sw["collection_attempted"] = True
                m_sw["collection_error"] = f"Status file {status_file.name} is corrupt or invalid"
            return items, status_file.name, err
    desync_missing = _verify_paired_status_generation(status_file, None, kind=kind, environment=environment, log_tag=log_tag)
    if desync_missing:
        items = project_status_document_devices(None, inv_rows, kind=kind, environment=environment)
        for m_sw in items:
            m_sw["collection_attempted"] = True
            m_sw["collection_error"] = f"Missing paired status file {status_file.name}"
        return items, status_file.name, desync_missing
    if require_when_missing:
        log(f"[{log_tag}] {status_dir_label} missing {status_file.name}")
        err = f'<p style="padding:12px 20px;color:#c0392b">{escape(status_dir_label)} directory is missing {escape(status_file.name)}</p>'
        items = project_status_document_devices(None, inv_rows, kind=kind, environment=environment)
        for m_sw in items:
            m_sw["collection_attempted"] = True
            m_sw["collection_error"] = f"Missing {status_file.name}"
        return items, "", err
    return [], "", ""


def _load_link_domain_section(
    link_dir: Path, *, domain: str, log_tag: str, empty_dir_label: str,
    max_snaps: int, diff_hours: list[int], watch_fields: list[str],
    transceiver_temps: Optional[dict] = None, transceiver_signals: Optional[dict] = None,
    unhealthy_ports_by_host: Optional[dict] = None, show_transceiver_temp: bool = True,
    planned_port_map: Optional[Mapping[str, set[str]]] = None,
    switch_uptimes: Optional[Mapping[str, object]] = None,
    expected_inventory_hosts: Iterable[str] = (),
    ber_threshold: object = None,
) -> tuple[str, str, dict, Optional[datetime], int, Optional[dict]]:
    """Load 8-day CSV snapshots (last 7d) for one Link Monitor tab and build rendered HTML + structured meta."""
    thead = "<tr><th>(No Data)</th></tr>"
    tbody = f'<tr><td colspan="1" style="padding:20px;text-align:center;color:#6c757d">No CSV snapshots found under {empty_dir_label}.</td></tr>'
    stats = {"changed": 0, "new": 0, "removed": 0, "same": 0}
    if not link_dir.is_dir():
        log(f"[{log_tag}] Directory does not exist: {link_dir}")
        return thead, tbody, stats, None, 0, None
    dated = [(ts, p) for p in link_dir.glob("*.csv") if (ts := parse_snap_ts(p.stem)) is not None]
    max_ts = max((ts for ts, _ in dated), default=None)
    cutoff = (max_ts - timedelta(days=8)) if max_ts is not None else None
    eligible = [
        (ts, p) for ts, p in sorted(dated, key=lambda item: item[1].name, reverse=True)
        if cutoff is not None and ts >= cutoff
    ]
    if len(eligible) > max_snaps and max_ts is not None:
        anchored: set[Path] = set()
        for h in diff_hours:
            target = max_ts - timedelta(hours=h)
            tol = timedelta(minutes=max(45.0, min(15.0 * h, 360.0)))
            candidates = sorted(
                ((abs(ts - target), p) for ts, p in eligible if ts < max_ts and abs(ts - target) <= tol),
                key=lambda item: item[0],
            )
            for _, cand_p in candidates[:2]:
                anchored.add(cand_p)
        recent_budget = max(1, max_snaps - len(anchored))
        selected_set = {p for _, p in eligible[:recent_budget]} | anchored
        csv_paths = [p for _, p in eligible if p in selected_set]
    else:
        csv_paths = [p for _, p in eligible[:max_snaps]]
    log(f"[{log_tag}] Found {len(csv_paths)} 7-day CSV snapshots")
    snap_count = len(csv_paths)
    if not csv_paths:
        return thead, tbody, stats, None, snap_count, None
    snaps = []
    for p in csv_paths:
        ts = parse_snap_ts(p.stem)
        if ts is None:
            continue
        try:
            _hdrs, data = load_csv_snap(p)
            snaps.append((ts, p, data))
        except Exception as exc:
            log(f"[{log_tag}] Failed to load {p.name}: {exc}")
    if not snaps:
        log(f"[{log_tag}] No valid snapshots")
        return thead, tbody, stats, None, snap_count, None
    snaps.sort(key=lambda item: item[0], reverse=True)
    valid_snaps = [(ts, p, d) for ts, p, d in snaps if d]
    if not valid_snaps:
        log(f"[{log_tag}] All snapshots are empty; skipping")
        return thead, tbody, stats, None, snap_count, None
    latest_ts, latest_path, latest_data = valid_snaps[0]
    headers, _ = load_csv_snap(latest_path)
    log(f"[{log_tag}] Latest snapshot: {latest_path.name} ({len(latest_data)} rows)")
    eff_ber_thresh = _coerce_ber_threshold_decimal(ber_threshold)
    meta: dict[str, object] = {}
    thead, tbody, stats, _ = build_link_content(
        snaps, headers, latest_data, latest_ts, diff_hours, watch_fields,
        transceiver_temps, show_transceiver_temp=show_transceiver_temp,
        transceiver_signals=transceiver_signals, unhealthy_ports_by_host=unhealthy_ports_by_host,
        domain=domain, meta_out=meta, planned_port_map=planned_port_map, switch_uptimes=switch_uptimes,
        ber_threshold=eff_ber_thresh,
    )
    inv_hosts = [str(h).strip() for h in expected_inventory_hosts if str(h or "").strip()]
    if inv_hosts:
        inv_exact = {h.rstrip(".").casefold() for h in inv_hosts}
        inv_skeys = {short_key(h) for h in inv_hosts if short_key(h)}
        csv_devs = sorted({str(k[0]) for k in latest_data.keys() if k and str(k[0]).strip()})
        matched_csv = [d for d in csv_devs if d.rstrip(".").casefold() in inv_exact or ( "." not in d and short_key(d) in inv_skeys) or (short_key(d) in inv_skeys and not any("." in ih and ih.rstrip(".").casefold() != d.rstrip(".").casefold() and short_key(ih) == short_key(d) for ih in inv_hosts))]
        unmatched_csv = [d for d in csv_devs if d not in matched_csv]
        meta["inventory_match"] = {
            "planned_devices": len(inv_hosts),
            "matched_csv_devices": len(matched_csv),
            "unmatched_csv_devices": len(unmatched_csv),
            "verified": len(matched_csv) > 0,
        }
        if len(matched_csv) == 0 and csv_devs:
            warn_row = (
                f'<tr class="link-scope-warn"><td colspan="{len(meta.get("export_headers") or headers)}" '
                f'style="padding:10px 14px;background:#fff8e1;color:#8a5300;font-weight:600;border-bottom:2px solid #f0ad4e">'
                f'Unverified Scope: 0/{len(inv_hosts)} planned inventory devices matched in {escape(_ascii_ui(latest_path.name))} '
                f'({len(unmatched_csv)} unmatched CSV device(s)) - pending identity verification; do not treat 0 problems as healthy production status.'
                f'</td></tr>'
            )
            tbody = warn_row + tbody
    return thead, tbody, stats, latest_ts, snap_count, meta


def _is_host_in_planned_list(hostname: str, planned_list: list[str], *, unique_short_key: bool) -> bool:
    if hostname.casefold() in {item.casefold() for item in planned_list}:
        return True
    skey = short_key(hostname) if unique_short_key else ""
    return bool(skey and any("." not in item and short_key(item) == skey for item in planned_list))


def _resolve_subset_archive_missing_device(
    hostname: str, *, sw_type: str, network: str, environment: str, latest_tar: Path,
    prior_tars: list[Path], latest_meta: dict[str, object], expected_hostnames: list[str], aliases=None,
) -> Optional[dict]:
    if not latest_meta.get("subset"):
        return None
    planned_list = list(latest_meta.get("planned_devices") or [])  # type: ignore[arg-type]
    failed_reasons: dict[str, str] = latest_meta.get("failed_reasons") or {}  # type: ignore[assignment]
    skey = short_key(hostname)
    short_unique = sum(1 for h in expected_hostnames if short_key(h) == skey) <= 1 if skey else False
    selected_now = _is_host_in_planned_list(hostname, planned_list, unique_short_key=short_unique)
    latest_attempt_str = format_collection_batch_time(parse_archive_time_utc(latest_tar))
    fail_reason = _ascii_ui(failed_reasons.get(hostname.casefold()) or (failed_reasons.get(skey) if skey else None) or "No snapshot returned in current batch")

    def _find_in_tar(tar_file: Path) -> Optional[tuple[dict, Optional[datetime]]]:
        try:
            raw_files = extract_info_files(tar_file)
        except Exception:
            return None
        t_utc = parse_archive_time_utc(tar_file)
        candidates = [dict(parse_info_file(hn, txt, t_utc, family=sw_type), sw_type=sw_type, environment=environment) for hn, txt in raw_files.items()]
        aligned, matched = _align_snapshots_to_expected(candidates, expected_hostnames, network=network, label=f"MERGE-{sw_type}", aliases=aliases)
        hit = next((d for d in aligned if d["hostname"] == hostname), None) if hostname in matched else None
        return (hit, t_utc) if hit is not None else None

    def _mk_offline(sw_d: dict, p_utc: Optional[datetime], att_str: str, err: str) -> dict:
        sw_d.update({"hostname": hostname, "sw_type": sw_type, "environment": environment, "availability_state": "Offline", "last_success_display": sw_d.get("collect_time") or format_collection_batch_time(p_utc), "collection_attempt_time": att_str, "collection_error": err})
        return sw_d

    def _mk_miss(attempted: bool, att_str: str, err: str) -> dict:
        m = make_missing_switch(hostname, sw_type)
        m.update({"environment": environment, "availability_state": "MISSING", "collection_attempted": attempted, "collection_attempt_time": att_str, "collection_error": err})
        return m

    if selected_now:
        for p_tar in prior_tars:
            if (found := _find_in_tar(p_tar)) is not None:
                return _mk_offline(found[0], found[1], latest_attempt_str, fail_reason)
        return _mk_miss(True, latest_attempt_str, fail_reason)

    for idx, p_tar in enumerate(prior_tars):
        if (found := _find_in_tar(p_tar)) is not None:
            prior_sw, p_utc = found
            p_disp = format_collection_batch_time(p_utc)
            prior_sw.update({"hostname": hostname, "sw_type": sw_type, "environment": environment, "availability_state": "Online", "collection_attempt_time": p_disp, "collect_time": prior_sw.get("collect_time") or p_disp})
            return prior_sw
        p_meta = read_archive_collection_meta(p_tar)
        if (not p_meta.get("subset")) or _is_host_in_planned_list(hostname, list(p_meta.get("planned_devices") or []), unique_short_key=short_unique):  # type: ignore[arg-type]
            p_att = format_collection_batch_time(parse_archive_time_utc(p_tar))
            p_rsn: dict[str, str] = p_meta.get("failed_reasons") or {}  # type: ignore[assignment]
            p_err = _ascii_ui(p_rsn.get(hostname.casefold()) or (p_rsn.get(skey) if skey else None) or "No snapshot returned in current batch")
            for older_tar in prior_tars[idx + 1:]:
                if (older_found := _find_in_tar(older_tar)) is not None:
                    return _mk_offline(older_found[0], older_found[1], p_att, p_err)
            return _mk_miss(True, p_att, p_err)
    return _mk_miss(False, latest_attempt_str, "Not selected in current round; no prior successful snapshot")


# ══════════════════════════════════════════════════════════════════════════════
# 主函数
# ══════════════════════════════════════════════════════════════════════════════

def _generate_monitor_html(scope: str = "all", *, convert_p2p: bool = True) -> None:
    global ENVIRONMENT_SCOPE
    ENVIRONMENT_SCOPE = scope
    selected_inventory = committed_mini_inventory(DEVICES_CSV)
    _NAME_WARNINGS.clear()
    rotate_own_log()
    log("=== generate-monitor-html start ===")
    log(f"[ENV] 页面数据范围: {scope}")

    excluded_monitor_hostnames = ztp_report_excluded_hostnames(DEVICES_CSV)
    ztp_status = load_ztp_status(scope=scope)
    if isinstance(ztp_status, dict):
        ztp_status = dict(ztp_status)
        ztp_status["devices"] = ztp_report_devices(
            ztp_status.get("devices", []), excluded_monitor_hostnames,
        )
    if ztp_status.get("available"):
        log(f"[ZTP] 读取最新报告: {ztp_status['source']}")
    else:
        log(f"[ZTP] 无可用报告: {ztp_status.get('error', ZTP_STATUS_DIR)}")

    eth_summary: dict[str, str] = {}
    eth_devices: dict[str, list[dict]] = {"air": [], "production": [], "unknown": [], "unbound_air": [], "unbound_production": [], "unbound_unknown": []}
    rendered_eth_names = {"air": set(), "production": set(), "unknown": set()}
    rendered_eth_skeys = {"air": set(), "production": set(), "unknown": set()}
    eth_source, eth_count = "(No Data)", 0
    eth_transceiver_temps: dict[str, dict[str, tuple[float, Optional[float]]]] = {}
    eth_transceiver_signals: dict[str, dict[str, dict[str, object]]] = {}
    dynamic_air_inventory = [d for d in (load_dynamic_air_inventory(ETH_LOG) if "air" in selected_environments(scope) else []) if str(d.get("hostname") or "").strip().casefold() not in excluded_monitor_hostnames]
    dynamic_air_metadata = {str(d.get("hostname") or "").casefold(): d for d in dynamic_air_inventory if str(d.get("hostname") or "").strip()}
    runtime_cumulus_inventory = [
        d for d in ztp_status.get("devices", [])
        if isinstance(d, dict) and bool(d.get("unbound_identity")) and bool(d.get("managed_ztp"))
        and str(d.get("platform_family") or "").casefold() == "cumulus" and ztp_environment(d) in selected_ztp_environments(scope)
    ]
    runtime_cumulus_metadata = {str(d.get("hostname") or "").casefold(): d for d in runtime_cumulus_inventory if str(d.get("hostname") or "").strip()}
    runtime_unclassified_inventory = [
        d for d in ztp_status.get("devices", [])
        if isinstance(d, dict) and bool(d.get("unbound_identity")) and str(d.get("platform_family") or "").casefold() != "cumulus"
        and ztp_environment(d) in selected_ztp_environments(scope) and str(d.get("hostname") or "").strip()
    ]
    if dynamic_air_inventory:
        resolved_count = sum(bool(d.get("ip")) for d in dynamic_air_inventory)
        log(f"[ETH-AIR] Dynamic devices: {len(dynamic_air_inventory)} (resolved {resolved_count}, unresolved {len(dynamic_air_inventory) - resolved_count})")

    eth_status_dir = _effective_status_dir("eth")
    eth_status_files = ({"air": eth_status_dir / "eth-air-device-status.json", "production": eth_status_dir / "eth-device-status.json"} if eth_status_dir is not None else {})
    eth_point_b = (eth_status_dir / "latest-b.json") if eth_status_dir is not None else None
    if eth_point_b is not None and eth_point_b.is_file():
        try:
            b_doc = json.loads(eth_point_b.read_text(encoding="utf-8"))
            if isinstance(b_doc, dict) and b_doc.get("verified_state") == "unverified":
                reason_txt = _ascii_ui(b_doc.get("unverified_reason") or "Topology check failed or expected DOT is missing")
                eth_summary["notice"] = f'<p style="padding:10px 20px;color:#b9600b;background:#fff8e1">ETH topology unverified in current round: {escape(reason_txt)} (device status updated normally)</p>'
        except (OSError, UnicodeError, ValueError):
            pass

    any_eth_status_mode = eth_status_dir is not None and (
        any(os.path.lexists(eth_status_files[env]) for env in selected_environments(scope))
        or ("production" in selected_environments(scope) and os.path.lexists(eth_status_dir.parent / "issue-tracker/eth-switch-status.json"))
        or (eth_point_b is not None and eth_point_b.is_file())
    )

    if any_eth_status_mode:
        status_sources, eth_errors = [], []
        for environment in selected_environments(scope):
            env_title = "AIR" if environment == "air" else "Production"
            items, src_arch, err_html = _load_status_slice(
                eth_status_files[environment], kind="eth", environment=environment, inventory_path=ETH_LOG,
                log_tag=f"ETH-{environment.upper()}", status_dir_label="eth-status",
                require_when_missing=(eth_point_b.is_file() and environment == "production"),
            )
            if src_arch and not err_html:
                status_sources.append(f"{env_title}: {src_arch}")
            if err_html:
                eth_errors.append(err_html)
            for sw in items:
                if sw.get("availability_state") == "Online":
                    if sw.get("transceiver_temps"):
                        eth_transceiver_temps[sw["hostname"]] = sw["transceiver_temps"]
                    if sw.get("transceiver_signals"):
                        eth_transceiver_signals[sw["hostname"]] = sw["transceiver_signals"]
            rendered_eth_names[environment] = {str(item.get("hostname") or "").casefold() for item in items}
            rendered_eth_skeys[environment] = {short_key(str(item.get("hostname") or "")) for item in items if short_key(str(item.get("hostname") or ""))}
            eth_devices[environment] = items
        eth_source = "; ".join(status_sources) or "(No Data)"
        eth_count = sum(len(eth_devices.get(env, [])) for env in selected_environments(scope))
        if eth_errors:
            eth_summary["error"] = "".join(eth_errors)
    elif ETH_INFO_DIR.is_dir():
        env_tar_lists = find_eth_tars_by_env(ETH_INFO_DIR)
        tar_paths = {env: items[0] for env, items in env_tar_lists.items() if items}
        if tar_paths:
            switch_infos, source_labels, latest_eth_metas = [], [], {}
            try:
                for environment in selected_environments(scope):
                    tar_path = tar_paths.get(environment)
                    if tar_path is None:
                        continue
                    latest_eth_metas[environment] = read_archive_collection_meta(tar_path)
                    info_files = extract_info_files(tar_path)
                    log(f"[ETH-{environment.upper()}] Reading latest archive: {tar_path.name} ({len(info_files)} .info files)")
                    source_labels.append(f"{'AIR' if environment == 'air' else 'Production'}: {tar_path.name}")
                    archive_time_utc = parse_archive_time_utc(tar_path)
                    batch_ts = format_collection_batch_time(archive_time_utc)
                    parsed_switches = [
                        dict(parse_info_file(hostname, content, archive_time_utc, family="ETH"), sw_type="ETH", collection_attempt_time=batch_ts, environment=environment)
                        for hostname, content in info_files.items()
                    ]
                    switch_infos.extend(parsed_switches)
                eth_source = "; ".join(source_labels) or "(No Data)"
                eth_count = len(switch_infos)
                eth_transceiver_temps = {sw["hostname"]: sw["transceiver_temps"] for sw in switch_infos if sw["transceiver_temps"]}
                inventory = load_ztp_inventory(ETH_LOG)
                for hostname, device in dynamic_air_metadata.items():
                    inventory.setdefault(hostname, {"hostname": str(device.get("hostname") or hostname), "type": "air", "template": str(device.get("template") or "")})
                for hostname, device in runtime_cumulus_metadata.items():
                    inventory.setdefault(hostname, {
                        "hostname": str(device.get("hostname") or hostname), "type": "pending_eth",
                        "template": str(device.get("template") or "default"), "eth0_ip": str(device.get("ip") or ""),
                        "eth0_mac": str(device.get("mac") or ""), "dynamic_dhcp": "true",
                    })
                env_inventory_by_environment = {
                    "air": {h: v for h, v in inventory.items() if str(v.get("type") or "").strip().casefold() in {"air", "pending_eth"}},
                    "production": {h: v for h, v in inventory.items() if str(v.get("type") or "").strip().casefold() in {"eth", "eth_spx", "spx", "pending_eth"}},
                }
                eth_aliases = _load_optional_device_aliases(ETH_LOG)
                runtime_cumulus_by_skey = {short_key(n): d for n, d in runtime_cumulus_metadata.items() if short_key(n)}
                dynamic_air_by_skey = {short_key(n): d for n, d in dynamic_air_metadata.items() if short_key(n)}
                current_switch_infos = []
                for environment in ("air", "production"):
                    env_switches = [sw for sw in switch_infos if switch_environment(sw) == environment]
                    if not env_switches:
                        continue
                    env_inv = env_inventory_by_environment[environment]
                    kept_env, _ = _align_snapshots_to_expected(
                        env_switches, [str(val.get("hostname") or key) for key, val in env_inv.items()],
                        network="eth", label=f"ETH-{environment.upper()}", aliases=eth_aliases,
                    )
                    current_switch_infos.extend(kept_env)
                for sw in switch_infos:
                    if switch_environment(sw) not in {"air", "production"}:
                        log(f"[ETH-{switch_environment(sw).upper()}] Ignored unscheduled archive device: {sw.get('hostname', '')}")
                switch_infos = current_switch_infos
                for switch in switch_infos:
                    environment = switch_environment(switch)
                    current = match_inventory_metadata(switch["hostname"], env_inventory_by_environment.get(environment, {}))
                    switch["template"], switch["csv_type"] = current.get("template", ""), current.get("type", "")
                    hn_fold, hn_skey = str(switch.get("hostname") or "").casefold(), short_key(str(switch.get("hostname") or ""))
                    if (runtime_device := (runtime_cumulus_metadata.get(hn_fold) or runtime_cumulus_by_skey.get(hn_skey))) is not None:
                        switch["dynamic_dhcp"] = True
                        switch["management_ip"] = str(runtime_device.get("ip") or "")
                expected_sources = {"air": (ETH_LOG, {"air"}), "production": (ETH_LOG, {"eth", "eth_spx", "spx"})}
                for environment, (inventory_path, device_types) in expected_sources.items():
                    if environment not in selected_environments(scope):
                        continue
                    archive_path = tar_paths.get(environment)
                    expected_hostnames = read_host_csv(inventory_path, device_types) if archive_path is not None else []
                    if environment == "air" and (
                        scope == "air" or archive_path is not None or bool(read_host_csv(ETH_LOG, {"air"}))
                        or any(bool(d.get("ip")) for d in dynamic_air_inventory)
                        or ("AIR" in (ztp_status.get("environment_updates") or {}))
                        or not bool(read_host_csv(ETH_LOG, {"eth", "eth_spx", "spx", "ib", "nvl"}))
                    ):
                        expected_hostnames.extend(str(d.get("hostname") or "") for d in dynamic_air_inventory if str(d.get("hostname") or "").strip())
                    expected_hostnames.extend(str(d.get("hostname") or "") for d in runtime_cumulus_inventory if ztp_environment(d) == environment and str(d.get("hostname") or "").strip())
                    if not expected_hostnames:
                        continue
                    found_names = {sw["hostname"] for sw in switch_infos if switch_environment(sw) == environment}
                    env_inv = env_inventory_by_environment.get(environment, {})
                    seen_expected: set[str] = set()
                    for hostname in expected_hostnames:
                        hostname_key, hostname_skey = hostname.casefold(), short_key(hostname)
                        dedup_token = hostname_skey or hostname_key
                        if dedup_token in seen_expected:
                            continue
                        seen_expected.add(dedup_token)
                        if host_matched(hostname, found_names):
                            continue
                        subset_merged = (
                            _resolve_subset_archive_missing_device(
                                hostname, sw_type="ETH", network="eth", environment=environment,
                                latest_tar=archive_path, prior_tars=env_tar_lists.get(environment, [])[1:],
                                latest_meta=latest_eth_metas.get(environment, {}), expected_hostnames=expected_hostnames, aliases=eth_aliases,
                            ) if archive_path is not None else None
                        )
                        if subset_merged is not None:
                            matched_meta = env_inv.get(hostname_key) or match_inventory_metadata(hostname, env_inv)
                            subset_merged["template"], subset_merged["csv_type"] = matched_meta.get("template", ""), matched_meta.get("type", "")
                            switch_infos.append(subset_merged)
                            continue
                        log(f"[ETH-{environment.upper()}] Missing device: {hostname}")
                        dynamic_device = (
                            (dynamic_air_metadata.get(hostname_key) or dynamic_air_by_skey.get(hostname_skey))
                            if environment == "air" and (hostname_key in dynamic_air_metadata or hostname_skey in dynamic_air_by_skey)
                            else (runtime_cumulus_metadata.get(hostname_key) or runtime_cumulus_by_skey.get(hostname_skey))
                        )
                        if archive_path is None and dynamic_device is not None:
                            missing = runtime_switch_placeholder(dynamic_device, platform_group="cumulus")
                            if environment == "air" and (hostname_key in dynamic_air_metadata or hostname_skey in dynamic_air_by_skey):
                                missing["collection_error"] = "AIR-only Cumulus identity bound via AIR JSON/baseline; no Switch Status archive available yet"
                        else:
                            missing = make_missing_switch(hostname, "ETH")
                        missing["environment"] = environment
                        if archive_path is not None:
                            missing["collection_attempt_time"] = format_collection_batch_time(parse_archive_time_utc(archive_path))
                        matched_meta = env_inv.get(hostname_key) or match_inventory_metadata(hostname, env_inv)
                        missing["template"], missing["csv_type"] = matched_meta.get("template", ""), matched_meta.get("type", "")
                        if dynamic_device is not None:
                            missing["dynamic_dhcp"], missing["management_ip"] = True, str(dynamic_device.get("ip") or "")
                            if not dynamic_device.get("ip"):
                                if archive_path is None:
                                    missing["collection_error"] += "; dynamic DHCP address unresolved"
                                else:
                                    missing["collection_error"] = "Dynamic DHCP address unresolved; no snapshot returned in current batch"
                        switch_infos.append(missing)
                switch_infos.sort(key=lambda s: air_first_hostname_key(s["hostname"]))
                eth_transceiver_temps = {sw["hostname"]: sw["transceiver_temps"] for sw in switch_infos if sw.get("availability_state", "Online") == "Online" and sw.get("transceiver_temps")}
                eth_transceiver_signals = {sw["hostname"]: sw["transceiver_signals"] for sw in switch_infos if sw.get("availability_state", "Online") == "Online" and sw.get("transceiver_signals")}
                eth_count = len(switch_infos)
                for environment in ("air", "production"):
                    items = [sw for sw in switch_infos if switch_environment(sw) == environment]
                    rendered_eth_names[environment] = {str(item.get("hostname") or "").casefold() for item in items}
                    rendered_eth_skeys[environment] = {short_key(str(item.get("hostname") or "")) for item in items if short_key(str(item.get("hostname") or ""))}
                    eth_devices[environment] = items
            except Exception as e:
                log(f"[ETH] Parse error: {e}")
                eth_summary["error"] = f'<p style="padding:20px;color:#c0392b">Failed to parse eth-info: {escape(_ascii_ui(e))}</p>'
        else:
            log("[ETH] No AIR or Production tar.gz archives found")
    else:
        log(f"[ETH] Directory does not exist: {ETH_INFO_DIR}")

    # Populate planned ETH inventory placeholders when an environment has no collected archive/status slice yet
    if not any_eth_status_mode and ETH_LOG.is_file():
        inv_rows_eth = _read_full_inventory_rows(ETH_LOG)
        for environment in selected_environments(scope):
            if eth_devices.get(environment) or (environment == "air" and scope != "air"):
                continue
            allowed_eth_t = {"air"} if environment == "air" else {"eth", "eth_spx", "spx"}
            uncollected_eth: list[dict] = []
            for r in inv_rows_eth:
                hn = str(r.get("hostname") or "").strip()
                rt = str(r.get("type") or "").strip().casefold()
                if not hn or rt not in allowed_eth_t or hn.casefold() in excluded_monitor_hostnames:
                    continue
                m_sw = make_missing_switch(hn, "ETH")
                m_sw.update({
                    "environment": environment, "availability_state": "MISSING",
                    "collection_attempted": False, "collection_error": "No Switch Status archive collected yet",
                    "template": str(r.get("template") or ""), "csv_type": str(r.get("type") or ""),
                    "serial": _norm_serial(r.get("serial") or r.get("sn") or ""),
                })
                uncollected_eth.append(m_sw)
            if uncollected_eth:
                uncollected_eth.sort(key=lambda s: air_first_hostname_key(s["hostname"]))
                eth_devices[environment] = uncollected_eth
                rendered_eth_names[environment] = {s["hostname"].casefold() for s in uncollected_eth}
                rendered_eth_skeys[environment] = {short_key(s["hostname"]) for s in uncollected_eth if short_key(s["hostname"])}
                eth_count += len(uncollected_eth)

    has_static_air = bool(ETH_LOG.is_file() and read_host_csv(ETH_LOG, {"air"}))
    has_prod_switches = bool(ETH_LOG.is_file() and read_host_csv(ETH_LOG, {"eth", "eth_spx", "spx", "ib", "nvl"}))
    air_env_active = (
        scope == "air"
        or bool(eth_devices.get("air"))
        or has_static_air
        or any(bool(d.get("ip")) for d in dynamic_air_inventory)
        or any(ztp_environment(d) == "air" for d in runtime_cumulus_inventory)
        or ("AIR" in (ztp_status.get("environment_updates") or {}))
        or not has_prod_switches
    )
    runtime_eth_candidates: list[tuple[dict, bool]] = (
        [(d, False) for d in runtime_cumulus_inventory]
        + ([(d, True) for d in dynamic_air_inventory] if air_env_active else [])
    )
    for environment in selected_ztp_environments(scope):
        extra_switches = []
        for device, is_air_baseline in runtime_eth_candidates:
            if ztp_environment(device) != environment:
                continue
            hostname = str(device.get("hostname") or "").strip()
            hostname_key, hostname_skey = hostname.casefold(), short_key(hostname)
            if not hostname or hostname_key in rendered_eth_names[environment] or (hostname_skey and hostname_skey in rendered_eth_skeys[environment]):
                continue
            if is_air_baseline and environment == "air" and not device.get("ip") and (
                hostname_key in rendered_eth_names["production"] or (hostname_skey and hostname_skey in rendered_eth_skeys["production"])
            ):
                continue
            missing = runtime_switch_placeholder(device, platform_group="cumulus")
            if is_air_baseline:
                missing["collection_error"] = "AIR-only Cumulus identity bound via AIR JSON/baseline; no Switch Status archive available yet"
            extra_switches.append(missing)
            rendered_eth_names[environment].add(hostname_key)
            if hostname_skey:
                rendered_eth_skeys[environment].add(hostname_skey)
            log(f"[ETH-{environment.upper()}] Dynamic placeholder: {hostname}")
        if extra_switches:
            extra_switches.sort(key=lambda item: air_first_hostname_key(item["hostname"]))
            eth_devices[environment] = eth_devices[environment] + extra_switches
            eth_count += len(extra_switches)

    for environment in selected_ztp_environments(scope):
        placeholders = sorted(
            (runtime_switch_placeholder(d, platform_group="unclassified") for d in runtime_unclassified_inventory if ztp_environment(d) == environment),
            key=lambda item: air_first_hostname_key(item["hostname"]),
        )
        eth_devices[f"unbound_{environment}"] = placeholders

    ib_notice, ib_devices, ib_source, ib_count, ib_error, ib_parsed = "", [], "(No Data)", 0, "", False
    ib_switch_infos: list[dict] = []
    ib_transceiver_temps: dict[str, dict[str, tuple[float, Optional[float]]]] = {}
    ib_transceiver_signals: dict[str, dict[str, dict[str, object]]] = {}

    if scope != "air":
        ib_status_dir = _effective_status_dir("ib")
        ib_status_file = (ib_status_dir / "ib-device-status.json") if ib_status_dir is not None else None
        ib_point_b = (ib_status_dir / "latest-b.json") if ib_status_dir is not None else None
        if ib_status_dir is not None and (os.path.lexists(ib_status_file) or os.path.lexists(ib_status_dir.parent / "issue-tracker/ib-switch-status.json") or ib_point_b.is_file()):
            ib_switch_infos, src_ib, ib_error = _load_status_slice(
                ib_status_file, kind="ib", environment="production", inventory_path=IB_LOG,
                log_tag="IB", status_dir_label="ib-status", require_when_missing=ib_point_b.is_file(),
            )
            if src_ib and not ib_error:
                ib_source = src_ib
            ib_transceiver_temps = {sw["hostname"]: sw["transceiver_temps"] for sw in ib_switch_infos if sw.get("availability_state") == "Online" and sw.get("transceiver_temps")}
            ib_transceiver_signals = {sw["hostname"]: sw["transceiver_signals"] for sw in ib_switch_infos if sw.get("availability_state") == "Online" and sw.get("transceiver_signals")}
            ib_parsed = True if not ib_error else bool(ib_switch_infos)
        elif IB_INFO_DIR.is_dir():
            ib_tars = find_all_tars(IB_INFO_DIR)
            tar_path = ib_tars[0] if ib_tars else None
            if tar_path:
                log(f"[IB] Reading latest archive: {tar_path.name}")
                ib_source = tar_path.name
                try:
                    info_files = extract_info_files(tar_path)
                    ib_count = len(info_files)
                    archive_time_utc = parse_archive_time_utc(tar_path)
                    batch_ts = format_collection_batch_time(archive_time_utc)
                    switch_infos = [dict(parse_info_file(hn, content, archive_time_utc, family="IB"), collection_attempt_time=batch_ts) for hn, content in info_files.items()]
                    switch_infos = align_with_inventory(switch_infos, IB_LOG, {"ib"}, "IB", "IB", batch_ts, latest_tar=tar_path, prior_tars=ib_tars[1:])
                    ib_transceiver_temps = {sw["hostname"]: sw["transceiver_temps"] for sw in switch_infos if sw.get("availability_state", "Online") == "Online" and sw.get("transceiver_temps")}
                    ib_transceiver_signals = {sw["hostname"]: sw["transceiver_signals"] for sw in switch_infos if sw.get("availability_state", "Online") == "Online" and sw.get("transceiver_signals")}
                    ib_switch_infos, ib_parsed = switch_infos, True
                except Exception as e:
                    log(f"[IB] Parse error: {e}")
                    ib_error = f'<p style="padding:20px;color:#c0392b">Failed to parse ib-info: {escape(_ascii_ui(e))}</p>'

    ib_link_unhealthy_by_host: dict[str, dict[str, dict[str, object]]] = {}
    if scope != "air":
        ufm_status_dir = _effective_status_dir("ufm")
        ufm_status_file = (ufm_status_dir / "ufm-device-status.json") if ufm_status_dir is not None else None
        if ufm_status_dir is not None and (os.path.lexists(ufm_status_file) or os.path.lexists(ufm_status_dir.parent / "issue-tracker/ufm-switch-status.json")):
            ufm_infos, ufm_source, ufm_err = _load_status_slice(ufm_status_file, kind="ufm", environment="production", inventory_path=IB_LOG, log_tag="UFM", status_dir_label="ufm-status")
            ib_error += ufm_err
        else:
            try:
                ufm_infos, ufm_source = load_ufm_status(UFM_INFO_DIR)
            except Exception as e:
                log(f"[UFM] Parse error: {e}")
                ufm_infos, ufm_source = [], ""
                ib_error += f'<p style="padding:20px;color:#c0392b">Failed to parse ufm-info: {escape(_ascii_ui(e))}</p>'
        ufm_obs_snap = load_ufm_obs_unhealthy_ports(UFM_INFO_DIR)
        if not ufm_obs_snap.get("present"):
            pre_sum = next((u.get("ufm_unhealthy_summary") for u in ufm_infos if isinstance(u.get("ufm_unhealthy_summary"), dict)), None)
            if isinstance(pre_sum, dict) and pre_sum.get("status"):
                ufm_obs_snap = {"present": True, **pre_sum}
        obs_corr = correlate_ufm_unhealthy_ports(ufm_obs_snap, ufm_servers=ufm_infos, ib_switches=ib_switch_infos, iblinkinfo_dir=IB_MON_DIR / "ufm-ibdiagnet")
        ib_link_unhealthy_by_host = obs_corr["ib_link_unhealthy_by_host"]  # type: ignore[assignment]
        if ufm_source:
            ib_source = f"{ib_source}; UFM: {ufm_source}" if ib_parsed or ib_error else ufm_source
        if ib_parsed or ufm_infos:
            ib_devices = sorted(ufm_infos + ib_switch_infos, key=lambda s: air_first_hostname_key(s["hostname"]))
            ib_count = len(ib_devices)
    ib_notice = ib_error

    nv_notice, nv_devices, nv_source, nv_count = "", [], "(No Data)", 0
    nv_transceiver_signals: dict[str, dict[str, dict[str, object]]] = {}
    if scope != "air":
        nv_status_dir = _effective_status_dir("nvl")
        nv_status_file = (nv_status_dir / "nvl-device-status.json") if nv_status_dir is not None else None
        nv_point_b = (nv_status_dir / "latest-b.json") if nv_status_dir is not None else None
        if nv_status_dir is not None and (os.path.lexists(nv_status_file) or os.path.lexists(nv_status_dir.parent / "issue-tracker/nvl-switch-status.json") or nv_point_b.is_file()):
            nv_devices, src_nv, nv_notice = _load_status_slice(nv_status_file, kind="nvl", environment="production", inventory_path=NV_LOG, log_tag="NV", status_dir_label="nvsw-status", require_when_missing=nv_point_b.is_file())
            if src_nv and not nv_notice:
                nv_source = src_nv
            nv_count = len(nv_devices)
            nv_transceiver_signals = {sw["hostname"]: sw["transceiver_signals"] for sw in nv_devices if sw.get("availability_state") == "Online" and sw.get("transceiver_signals")}
        elif NV_INFO_DIR.is_dir():
            nv_tars = find_all_tars(NV_INFO_DIR)
            tar_path = nv_tars[0] if nv_tars else None
            if tar_path:
                nv_source = tar_path.name
                try:
                    info_files = extract_info_files(tar_path)
                    archive_time_utc = parse_archive_time_utc(tar_path)
                    batch_ts = format_collection_batch_time(archive_time_utc)
                    switch_infos = [dict(parse_info_file(hn, content, archive_time_utc, family="NVL"), collection_attempt_time=batch_ts) for hn, content in info_files.items()]
                    switch_infos = align_with_inventory(switch_infos, NV_LOG, {"nvl"}, "NVL", "NV", batch_ts, latest_tar=tar_path, prior_tars=nv_tars[1:])
                    nv_devices = sorted(switch_infos, key=lambda s: air_first_hostname_key(s["hostname"]))
                    nv_count = len(nv_devices)
                    nv_transceiver_signals = {sw["hostname"]: sw["transceiver_signals"] for sw in nv_devices if sw.get("availability_state", "Online") == "Online" and sw.get("transceiver_signals")}
                except Exception as e:
                    log(f"[NV] Parse error: {e}")
                    nv_notice = f'<p style="padding:20px;color:#c0392b">Failed to parse nvsw-info: {escape(_ascii_ui(e))}</p>'

    eth_generation_reason = _generate_page_lldpq(scope, eth_devices) if convert_p2p else None
    ib_generation_reason = _generate_missing_page_cvt(scope) if convert_p2p else None
    version_targets = load_version_targets(GLOBAL_FILE)
    ber_threshold = load_ber_threshold(GLOBAL_FILE)
    planned_ports = load_planned_ports(P2P_OUTPUT_DIR, P2P_INPUT_LINK)
    if eth_generation_reason and planned_ports["eth"]["counts"] is None:
        planned_ports["eth"]["reason"] += f"; skipped conversion: {_ascii_ui(eth_generation_reason)}"
    if ib_generation_reason and planned_ports["ib"]["counts"] is None:
        planned_ports["ib"]["reason"] += f"; skipped conversion: {_ascii_ui(ib_generation_reason)}"
    for network, plan in planned_ports.items():
        if network in {"eth", "ib"} and not convert_p2p and plan["counts"] is None:
            plan["reason"] += "; skipped conversion (--no-p2p-convert)"
        log(f"[PLAN-{network.upper()}] {plan['reason']}")

    eth_uptimes = {sw["hostname"]: sw.get("uptime") for env_list in eth_devices.values() for sw in (env_list or []) if isinstance(sw, dict) and sw.get("uptime")}
    ib_uptimes = {sw["hostname"]: sw.get("uptime") for sw in ib_switch_infos if isinstance(sw, dict) and sw.get("uptime")}
    nv_uptimes = {sw["hostname"]: sw.get("uptime") for sw in nv_devices if isinstance(sw, dict) and sw.get("uptime")}

    eth_p_map = (planned_ports.get("eth") or {}).get("raw_ports") or (planned_ports.get("eth") or {}).get("ports")
    ib_p_map = (planned_ports.get("ib") or {}).get("raw_ports") or (planned_ports.get("ib") or {}).get("ports")
    spx_inv_hosts = read_host_csv(ETH_LOG, {"eth_spx", "spx"}) if ETH_LOG.is_file() else []
    ib_inv_hosts = read_host_csv(IB_LOG, {"ib"}) if IB_LOG.is_file() else []
    nvl_inv_hosts = read_host_csv(NV_LOG, {"nvl"}) if NV_LOG.is_file() else []

    link_meta_bundle: dict[str, dict[str, object]] = {}
    spx_thead, spx_tbody, spx_stats, spx_latest_ts, spx_snap_count, spx_m = _load_link_domain_section(
        SPX_LINK_DIR, domain="spx", log_tag="SPX", empty_dir_label="spx-link/",
        max_snaps=SPX_MAX_SNAPS, diff_hours=SPX_DIFF_HOURS, watch_fields=SPX_WATCH_FIELDS,
        transceiver_temps=eth_transceiver_temps, transceiver_signals=eth_transceiver_signals,
        show_transceiver_temp=True, planned_port_map=eth_p_map,  # type: ignore[arg-type]
        switch_uptimes=eth_uptimes, expected_inventory_hosts=spx_inv_hosts,
        ber_threshold=ber_threshold,
    )
    if spx_m is not None:
        link_meta_bundle["spx"] = spx_m

    ibl_thead = "<tr><th>(No Data)</th></tr>"
    ibl_tbody = '<tr><td colspan="1" style="padding:20px;text-align:center;color:#6c757d">No CSV snapshots found under ib-link/.</td></tr>'
    ibl_stats, ibl_latest_ts, ibl_snap_count = {"changed": 0, "new": 0, "removed": 0, "same": 0}, None, 0
    if scope != "air":
        ibl_thead, ibl_tbody, ibl_stats, ibl_latest_ts, ibl_snap_count, ibl_m = _load_link_domain_section(
            IBL_LINK_DIR, domain="ibl", log_tag="IB-LINK", empty_dir_label="ib-link/",
            max_snaps=IBL_MAX_SNAPS, diff_hours=IBL_DIFF_HOURS, watch_fields=IBL_WATCH_FIELDS,
            transceiver_temps=ib_transceiver_temps, transceiver_signals=ib_transceiver_signals,
            unhealthy_ports_by_host=ib_link_unhealthy_by_host, show_transceiver_temp=True,
            planned_port_map=ib_p_map,  # type: ignore[arg-type]
            switch_uptimes=ib_uptimes, expected_inventory_hosts=ib_inv_hosts,
            ber_threshold=ber_threshold,
        )
        if ibl_m is not None:
            link_meta_bundle["ibl"] = ibl_m

    nvl_thead = "<tr><th>(No Data)</th></tr>"
    nvl_tbody = '<tr><td colspan="1" style="padding:20px;text-align:center;color:#6c757d">No CSV snapshots found under nvsw-link/.</td></tr>'
    nvl_stats, nvl_latest_ts, nvl_snap_count = {"changed": 0, "new": 0, "removed": 0, "same": 0}, None, 0
    if scope != "air":
        nvl_thead, nvl_tbody, nvl_stats, nvl_latest_ts, nvl_snap_count, nvl_m = _load_link_domain_section(
            NVL_LINK_DIR, domain="nvl", log_tag="NVL-LINK", empty_dir_label="nvsw-link/",
            max_snaps=NVL_MAX_SNAPS, diff_hours=NVL_DIFF_HOURS, watch_fields=NVL_WATCH_FIELDS,
            transceiver_signals=nv_transceiver_signals, show_transceiver_temp=False,
            switch_uptimes=nv_uptimes, expected_inventory_hosts=nvl_inv_hosts,
            ber_threshold=ber_threshold,
        )
        if nvl_m is not None:
            link_meta_bundle["nvl"] = nvl_m

    topology_reports = {}
    for network in ("ethernet", "infiniband"):
        try:
            report = load_topology_validation(P2P_OUTPUT_DIR, network, scope=scope)
            topology_reports[network] = report
            log(f"[TOPOLOGY-{network.upper()}] {report['source'] if report.get('path') else 'No validation report found'}")
        except (OSError, ValueError, KeyError, zipfile.BadZipFile, ET.ParseError) as exc:
            log(f"[TOPOLOGY-{network.upper()}] Read error: {exc}")
            topology_reports[network] = {"path": None, "source": "(Read Error)", "generated": "-", "result": "ERROR", "summary": {}, "sections": [], "counts": {}}

    diagram_stem = preferred_p2p_stem()
    try:
        ethernet_diagram, diagram_generated = ensure_latest_diagram(P2P_OUTPUT_DIR, "*-lldpq.dot", "*-lldpq.html", diagram_stem)
        if ethernet_diagram.get("path"):
            log(f"[ETHERNET-DIAGRAM] {'Generated' if diagram_generated else 'Reused'}: {ethernet_diagram['source']}")
    except (OSError, UnicodeError, ValueError) as exc:
        log(f"[ETHERNET-DIAGRAM] Error: {exc}")
        ethernet_diagram = {"path": None, "source": "(Read Error)", "href": "", "modified": "-"}

    try:
        air_diagram, air_diagram_generated = ensure_latest_diagram(P2P_OUTPUT_DIR, "*-air.dot", "*-air.html", diagram_stem)
        if air_diagram.get("path"):
            log(f"[AIR-DIAGRAM] {'Generated' if air_diagram_generated else 'Reused'}: {air_diagram['source']}")
    except (OSError, UnicodeError, ValueError) as exc:
        log(f"[AIR-DIAGRAM] Error: {exc}")
        air_diagram = {"path": None, "source": "(Read Error)", "href": "", "modified": "-"}

    empty_diagram = {"path": None, "source": "(Not Selected)", "href": "", "modified": "-"}
    if scope == "air":
        ib_notice = nv_notice = ""
        ib_devices, nv_devices, ib_count, nv_count = [], [], 0, 0
        ibl_thead = nvl_thead = "<tr><th>(Not Selected)</th></tr>"
        ibl_tbody = nvl_tbody = "<tr><td>Production data not selected.</td></tr>"
        topology_reports["infiniband"] = {"path": None, "source": "(Not Selected)", "generated": "-", "result": "NO DATA", "summary": {}, "sections": [], "counts": {}, "sources": {}, "downloads": []}
    elif scope == "prod":
        eth_devices["air"] = []
        air_diagram = empty_diagram
    eth_count = sum(len(eth_devices.get(env, [])) for env in selected_environments(scope))
    bringup_progress = load_sanitized_bringup_progress(scope=scope)

    html = build_html(
        eth_summary, eth_source, eth_count, ib_notice, ib_source, ib_count, eth_devices, ib_devices,
        spx_thead, spx_tbody, spx_stats, spx_latest_ts, spx_snap_count,
        ibl_thead, ibl_tbody, ibl_stats, ibl_latest_ts, ibl_snap_count,
        nv_notice, nv_source, nv_count, nv_devices,
        nvl_thead, nvl_tbody, nvl_stats, nvl_latest_ts, nvl_snap_count,
        topology_reports["ethernet"], topology_reports["infiniband"], ethernet_diagram, air_diagram, ztp_status,
        version_targets=version_targets, planned_ports=planned_ports, link_meta=link_meta_bundle, bringup_progress=bringup_progress,
    )
    if selected_inventory is not None:
        recheck_release_inventory(selected_inventory.source_path.parent, selected_inventory.binding)
    atomic_write_text(OUTPUT, html)
    log(f"Done -> {OUTPUT} ({len(html):,} bytes)")
    log("=== generate-monitor-html end ===")


def main(scope: str = "all", *, convert_p2p: bool = True) -> None:
    """Build and atomically publish one coherent monitor page."""
    try:
        import exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            sys.argv[1:],
            http_root=HTTP_ROOT,
        )
    except Exception:
        pass
    with generation_lock():
        if convert_p2p:
            _generate_monitor_html(scope)
        else:
            _generate_monitor_html(scope, convert_p2p=False)


def parse_args(argv=None) -> argparse.Namespace:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    desc = "汇总 ZTP、Ethernet、InfiniBand 和 NVLink 采集数据并生成 monitor.html。"
    if _cli_args_mod is not None:
        parser = _cli_args_mod.create_parser(description=desc)
        scope_help = _cli_args_mod.format_param_help(
            _cli_args_mod.CLI_PARAMETER_SPECS["scope"],
            choices=("all", "prod", "air"),
            default="all",
        )
    else:
        if "-h" not in effective_argv and "--help" not in effective_argv:
            for retired in ("-v", "--verbose"):
                if retired in effective_argv:
                    sys.stderr.write(f"generate-monitor-html.py: error: 参数 {retired} 已退役\n")
                    raise SystemExit(2)
        parser = argparse.ArgumentParser(description=desc, allow_abbrev=False)
        scope_help = "指定监控页面汇总的数据环境范围。可选值：all；prod；air。默认值：all。约束：与 --air/--prod 互斥。"
    environment = parser.add_mutually_exclusive_group()
    environment.add_argument("--scope", choices=("all", "prod", "air"), dest="scope", help=scope_help)
    environment.add_argument("--type", choices=("all", "prod", "air"), dest="scope", help=argparse.SUPPRESS)
    environment.add_argument(
        "--air", action="store_const", const="air", dest="scope",
        help="仅汇总 AIR 仿真环境数据。取值格式：布尔开关。默认关闭。约束：等价于 --scope air，与 --scope/--prod 互斥。",
    )
    environment.add_argument(
        "--prod", action="store_const", const="prod", dest="scope",
        help="仅汇总 Production 生产环境数据。取值格式：布尔开关。默认关闭。约束：等价于 --scope prod，与 --scope/--air 互斥。",
    )
    parser.add_argument(
        "--no-p2p-convert", action="store_false", dest="convert_p2p",
        help="手工提权刷新时仅消费已存在的有效 P2P 转换产物，不自动补跑转换器。取值格式：布尔开关。默认允许按需生成缺失产物。约束：不影响读取已有 CVT/DOT。",
    )
    parser.set_defaults(scope="all")
    return parser.parse_args(effective_argv)


if __name__ == "__main__":
    args = parse_args()
    main(args.scope, convert_p2p=args.convert_p2p)
