#!/usr/bin/env python3
"""Correlate DHCP, Apache and switch-side logs into a per-device ZTP report."""

from __future__ import annotations

import argparse
import copy
import concurrent.futures
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any, Optional
from zoneinfo import ZoneInfo

import yaml


HERE = Path(__file__).resolve().parent
HTTP_ROOT = HERE.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))
TOOLS_DIR = HTTP_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from ztp.tools.dynamic_air_inventory import (
    dynamic_air_devices,
    static_air_lease_fallbacks,
)
from ztp.tools.dhcp_runtime_inventory import unknown_dhcp_devices
from monitor.tools.switch_collection_gate import (
    CollectionGate,
    CollectionGateError,
    DEFAULT_STATUS_DIR as SWITCH_COLLECTION_STATUS_DIR,
)
from ztp_service_runtime import (  # noqa: E402
    RUNTIME_BACKEND_ENV,
    RuntimeContractError,
    ServiceRuntimeBackend,
    monitor_pid_lock,
    runtime_backend_from_environment,
    write_monitor_pid_record_locked,
)
from project_contract import (resolve_device_config_method, safe_load_global_yaml,
                              MacStringSafeLoader, GlobalSafeLoader,
                              active_project_dir, pointer_link_target,
                              recheck_release_inventory,
                              topology_qualified_runtime_air_device,
                              verify_committed_global_yaml_equivalence,
                              verify_pure_monitor_devices_csv_equivalence)
from mini_inventory_scope import committed_mini_inventory
from operator_identity import ROOT_PARENT_MARKER, ROOT_PARENT_MARKER_VALUE
from ztp.tools.nvue_normalizer import deep_merge_nvue, normalize_nvue_selectors
from ztp.tools import config_sync_authority
from ztp.tools import ztp_event_timeline
import operator_identity  # noqa: E402
import tools.cli_args as cli_args  # noqa: E402
import tools.device_identity as device_identity  # noqa: E402
import tools.devices_csv as devices_csv  # noqa: E402
import tools.hostname_ranges as hostname_ranges  # noqa: E402
import tools.project_loader as project_loader  # noqa: E402


ZTP_STATUS_DIR = HTTP_ROOT / "ztp" / "status"
ZTP_CONTROL_FILE = ZTP_STATUS_DIR / "ztp-monitor.control"
SETUP_MANIFEST = HTTP_ROOT / "ztp" / ".setup_manifest"
ACTIVE_INVENTORY = HTTP_ROOT / "ztp/config/isc-dhcp-server/02-devices_config.csv"
DEFAULT_HTML_SCRIPT = HERE.parent / "monitor" / "generate-monitor-html.py"
DEFAULT_APACHE_LOG = Path("/var/log/apache2/access.log")
DEFAULT_DHCP_LEASES = Path("/var/lib/dhcp/dhcpd.leases")
ACTIVE_AIR_JSON = HTTP_ROOT / "ztp/config/isc-dhcp-server/p2p-air.json"
COLLECTOR_SCRIPTS = {
    "spx": HERE.parent / "spectrumX" / "monitor" / "cron.sh",
    "ethernet": HERE.parent / "ethernet" / "monitor" / "cron.sh",
    "infiniband": HERE.parent / "infiniband" / "monitor" / "cron.sh",
    "nvlink": HERE.parent / "nvlink" / "monitor" / "cron.sh",
}
STAGE_NAMES = (
    "dhcp",
    "bootstrap",
    "config_http",
    "ssh",
    "network",
    "version",
    "config_apply",
    "ssh_keys",
    "complete",
)
STATUS_TEXT = {
    "pending": "等待",
    "running": "进行中",
    "success": "成功",
    "warning": "警告",
    "failed": "失败",
    "unknown": "未知",
    "not_applicable": "不适用",
    "skipped": "跳过",
}

_KNOWN_HOSTS_LOCK = threading.Lock()
SNAPSHOT_RETENTION = 3
HANDOFF_STATE_SCHEMA = 2
HANDOFF_STATE_NAME = ".ztp-completion-handoff.json"
HANDOFF_RETRY_MIN_SECONDS = 120
COMPLETION_HANDOFF_GROUP_TYPES = {
    "air-ethernet": frozenset({"air", "pending_air"}),
    "prod-ethernet": frozenset({"eth", "eth_spx", "pending_eth"}),
    "prod-spx": frozenset({"spx", "spx_leaf", "spx_spine"}),
    "prod-infiniband": frozenset({"ib", "pending_ib"}),
    "prod-nvlink": frozenset({"nvl", "pending_nvl"}),
}
COMPLETION_HANDOFF_KEYS = tuple(COMPLETION_HANDOFF_GROUP_TYPES)
# Rows that are never ZTP targets and must never be SSHed as cumulus@/admin@:
# server_mgmt is the new spelling of server; server_ufm is a UFM appliance that
# fills only the first seven columns (owner 2026-10-19..22).
SERVER_TYPES = frozenset({"server", "server_mgmt", "server_ufm", "server_bcm", "server_minerva"})
_SNAPSHOT_NAME_RE = re.compile(r"^\d{8}_\d{6}(?:_\d+)?$")
_ZTP_LOG_LINE_RE = re.compile(
    r"^\[\d{4}-\d{2}-\d{2}(?:T|\s)[^\]\r\n]+\]\s.*$"
)
MAX_RUNTIME_METADATA_BYTES = 4 * 1024 * 1024
# AIR topology is a generated input, not small runtime metadata.  Keep a
# separate operational I/O budget; this is not a topology-validity limit.
MAX_ACTIVE_AIR_JSON_BYTES = 64 * 1024 * 1024
DEFAULT_STALL_WARNING_MINUTES = 60
WATCH_STATE_NAME = ".ztp-monitor-watch-state.json"
WATCH_STATE_SCHEMA = 1
WATCH_FAILURE_LIMIT = 5
WATCH_FAILURE_SUMMARY_SECONDS = 300.0
WATCH_MESSAGE_MAX_BYTES = 1024
COLLECTION_ATTRIBUTION_STATE_NAME = ".collection-attribution.json"
COLLECTION_ATTRIBUTION_STATE_SCHEMA = 1
COLLECTION_ATTRIBUTION_SOURCE_KINDS = frozenset({
    "local_observation", "device_reported", "third_party_provider",
})
COLLECTION_ATTRIBUTION_RELATIONSHIPS = frozenset({
    "unknown", "local", "external", "mixed",
})
MAX_COLLECTION_ATTRIBUTION_BYTES = 4 * 1024 * 1024
MAX_CROSS_SCOPE_ATTRIBUTION_PROBES = 32

RUNTIME_REPUBLISH_GUIDANCE = (
    "若修复会更新项目清单、配置或 release 输入，则属于 source write："
    "Native/systemd 执行 DAY0-Prepare/11-load.py；Docker/Supervisor 执行 "
    "infra/docker/deploy.sh deploy，或对与 live 来源身份链匹配且经验证的镜像执行 "
    "infra/docker/deploy.sh deploy-preloaded <IMAGE_ID>；source write 后不得 load。"
    "仅在没有 source write 且已有运行中的 inactive 控制容器时，Docker/Supervisor "
    "才可执行 infra/docker/deploy.sh load。"
)

ISSUE_REMEDIATIONS = {
    "AIR_BASELINE_CONFIG_USED": (
        "将设备纳入正式项目清单并生成专属业务配置。" + RUNTIME_REPUBLISH_GUIDANCE
    ),
    "CONSOLE_INITIAL_PASSWORD_REQUIRED": "通过设备控制台完成首次密码设置，再确认 SSH 登录。",
    "DEFAULT_CONFIG_USED": (
        "核对设备 MAC 与发布链接并生成专属 YAML。" + RUNTIME_REPUBLISH_GUIDANCE
    ),
    "DHCP_LEASE_NOT_ACTIVE": "核对 DHCP listener、租约和设备 eth0 MAC 后重新触发 DHCP。",
    "DHCP_PLATFORM_UNKNOWN": "核对设备 type、vendor/client/user class 与 DHCP 平台匹配规则。",
    "DHCP_TRANSITION_IP_CONFLICT": "清理冲突租约并确认同一 IP 只有一个当前 MAC holder。",
    "HOSTNAME_TRANSITION": "等待本轮专属配置完成；若长期不变，核对 MAC YAML 发布。",
    "MAC_CONFIG_NOT_FOUND": (
        "核对 MAC 软链接与 current release。" + RUNTIME_REPUBLISH_GUIDANCE
    ),
    "MANAGEMENT_VIA_ZTP_TRANSIT": "确认过渡地址的 DHCP holder，等待管理地址切换完成。",
    "SSH_HOST_KEY_CHANGED": "仅在控制台核对新指纹后执行报告列出的精确刷新命令。",
    "STALE_ZTP_LOG_AFTER_REBOOT": "等待本次启动产生新的 latest-log，不要复用上一轮完成证据。",
    "STATIC_PROMOTION_PENDING": (
        "完成静态清单发布，随后确认旧动态租约退役。" + RUNTIME_REPUBLISH_GUIDANCE
    ),
    "YAML_APPLY_FAILED": (
        "检查报告中的 retained YAML 与 NVUE/ifreload 诊断并修正。"
        + RUNTIME_REPUBLISH_GUIDANCE
    ),
    "ZTP_LOG_NOT_FOUND": "确认设备本轮已启动 ZTP，并检查持久 latest-log 发布。",
    "ZTP_LOG_POINTER_INVALID": "修复设备端 latest-log 的安全相对链接后重新采集。",
    "dynamic_address_conflict": "核对 AIR MAC 与活动租约，消除重复地址归属后重新采集。",
    "HOSTNAME_NOT_OBTAINED": "从控制台核对设备身份与 hostname 命令可用性。",
    "HOSTNAME_MISMATCH": "核对连接 IP、项目清单 hostname 与实际设备是否属于同一台设备。",
    "MANAGEMENT_MAC_MISMATCH": "核对远端管理接口 MAC 与项目/DHCP 权威 MAC。",
    "IDENTITY_MISMATCH": "核对交换机实测硬件序列号（SN）与 eth0 MAC 是否在 02-devices_config.csv 中对应同一台设备，修复后重跑 11-load.py。",
    "ZTP_TRANSIT_HOLDER_MAC_MISMATCH": "核对 transit IP 当前租约 holder 与远端接口 MAC。",
    "NETWORK_ERROR": "核对管理网络连通性和设备 SSH 服务后重试采集。",
    "SSH_TIMEOUT": "核对路由、防火墙和设备负载，再按报告地址重试 SSH。",
    "SSH_UNREACHABLE": "核对设备地址、DHCP 租约与管理网络可达性。",
    "SSH_AUTH_FAILED": "核对项目公钥发布、设备 authorized_keys 与管理端 identity。",
    "ZTP_MANAGED_IDENTITY_PENDING": (
        "核对设备型号与 MAC 后，将设备加入项目清单。" + RUNTIME_REPUBLISH_GUIDANCE
    ),
    "UNMANAGED_DHCP_DEVICE": (
        "核对设备型号与 MAC；如决定把它加入当前项目清单，"
        + RUNTIME_REPUBLISH_GUIDANCE
    ),
    "SSH_DISABLED": (
        "先把设备身份绑定到受支持平台和项目清单，再启用 SSH 采集。"
        + RUNTIME_REPUBLISH_GUIDANCE
    ),
    "SSH_FAILED": "查看报告中的各候选地址错误，核对路由、租约和 SSH 服务后重试。",
    "AUTHENTICATION_FAILED": "核对项目公钥发布、设备 authorized_keys 与管理端 identity。",
    "UNREACHABLE": "核对设备地址、DHCP 租约、路由和防火墙后重试采集。",
    "COLLECTOR_ERROR": "查看采集器错误详情并修复本机依赖；不要据此自动判定设备失败。",
    "PROGRESS_STALLED": "检查最后证据之后的 DHCP、HTTP 和设备 ZTP 日志，再决定是否重触发。",
}


def issue_remediation(code: str) -> str:
    return ISSUE_REMEDIATIONS.get(
        str(code),
        "查看该设备的 stage 时间戳、采集日志与 current release 后再采取操作。",
    )


class TailRead:
    """A bounded log snapshot with explicit evidence-loss metadata.

    Iteration preserves the historic ``text, error = result`` call pattern;
    named fields make a shortened evidence window visible to report writers.
    """

    __slots__ = (
        "text", "error", "source", "source_bytes", "read_bytes",
        "dropped_bytes", "truncated",
    )

    def __init__(
        self, text: str, error: str, source: str, source_bytes: int = 0,
        read_bytes: int = 0, dropped_bytes: int = 0,
        truncated: bool = False,
    ) -> None:
        self.text = text
        self.error = error
        self.source = source
        self.source_bytes = source_bytes
        self.read_bytes = read_bytes
        self.dropped_bytes = dropped_bytes
        self.truncated = truncated

    def __iter__(self):
        yield self.text
        yield self.error

    def metadata(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "source_bytes": self.source_bytes,
            "read_bytes": self.read_bytes,
            "dropped_bytes": self.dropped_bytes,
            "truncated": self.truncated,
        }


class MonitorTransientCycleError(Exception):
    """A failure at one explicitly retryable monitor-cycle boundary."""

    def __init__(self, category: str, message: str) -> None:
        self.category = str(category)
        self.message = str(message)
        super().__init__(self.message)


def _bounded_watch_message(message: object) -> str:
    """Return one credential-free, valid UTF-8 watch-state message."""
    rendered = str(message or "").splitlines()[0] if str(message or "") else ""
    rendered = re.sub(
        r"(?i)\bauthorization\s*:\s*(?:bearer|basic)\s+\S+",
        "Authorization: [redacted]",
        rendered,
    )
    rendered = re.sub(
        r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@",
        r"\1[redacted]@",
        rendered,
    )
    rendered = re.sub(
        r"(?i)\b(?:password|passwd|secret|token)\s*[:=]\s*\S+",
        "[redacted]",
        rendered,
    )
    raw = rendered.encode("utf-8")[:WATCH_MESSAGE_MAX_BYTES]
    while raw:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raw = raw[:-1]
    return ""


class WatchFailureLogLimiter:
    """Bound repeated failure logs within this process only."""

    def __init__(self, watch_seconds: int) -> None:
        self.watch_seconds = max(int(watch_seconds), 1)
        self.summary_seconds = max(
            WATCH_FAILURE_SUMMARY_SECONDS,
            10.0 * max(self.watch_seconds, 5),
        )
        self._fingerprint: tuple[str, str] | None = None
        self._last_emitted = 0.0
        self._suppressed = 0
        self._failed = False

    def record_failure(
        self, category: str, message: object, *, now: float,
    ) -> str | None:
        safe = _bounded_watch_message(message)
        fingerprint = (str(category), safe)
        self._failed = True
        if fingerprint != self._fingerprint:
            self._fingerprint = fingerprint
            self._last_emitted = now
            self._suppressed = 0
            return f"watch cycle failure category={category}: {safe}"
        if now - self._last_emitted < self.summary_seconds:
            self._suppressed += 1
            return None
        summary = (
            f"watch cycle failure category={category}: {safe}; "
            f"suppressed_count={self._suppressed}"
        )
        self._last_emitted = now
        self._suppressed = 0
        return summary

    def record_recovery(self, *, now: float) -> str | None:
        del now
        if not self._failed:
            return None
        self._failed = False
        self._fingerprint = None
        self._suppressed = 0
        return "watch cycle recovered"


def now_local() -> dt.datetime:
    return dt.datetime.now().astimezone()


def ztp_log_evidence(text: str) -> tuple[str, bool]:
    """Return a clock-independent digest and completion flag for ZTP log lines."""
    lines = [
        line.rstrip("\r")
        for line in str(text or "").splitlines()
        if _ZTP_LOG_LINE_RE.fullmatch(line.rstrip("\r"))
    ]
    if not lines:
        return "", False
    rendered = "\n".join(lines) + "\n"
    complete = bool(
        any("provision complete" in line for line in lines)
        and any("ZTP FINISH" in line for line in lines)
    )
    return hashlib.sha256(rendered.encode("utf-8")).hexdigest(), complete


def project_timezone(project: Path) -> dt.tzinfo:
    """Return the switch timezone declared by the active project's global YAML."""
    path = project / "01-global.yaml"
    try:
        match = re.search(
            r"(?m)^\s*timezone\s*:\s*['\"]?([^\s#'\"]+)",
            path.read_text(encoding="utf-8"),
        )
        if match:
            return ZoneInfo(match.group(1))
    except (OSError, UnicodeError, ValueError, KeyError):
        pass
    return dt.timezone.utc


_JSON_OUTPUT_MODE = False


def log(message: str = "", *, file=None) -> None:
    """Write timestamped monitor output suitable for foreground and file logs."""
    stream = file or (sys.stderr if _JSON_OUTPUT_MODE else sys.stdout)
    stamp = now_local().isoformat(timespec="seconds")
    lines = str(message).splitlines() or [""]
    for line in lines:
        print(f"[{stamp}] {line}", file=stream, flush=True)


def _network_domain(device_type: str) -> str:
    cleaned = str(device_type or "").strip().casefold()
    if cleaned == "air":
        return "air"
    try:
        return device_identity.device_network_from_type(cleaned)
    except ValueError:
        return cleaned


def normalize_mac(value: str) -> str:
    try:
        return device_identity.normalize_mac(str(value or "")).replace(":", "")
    except ValueError:
        return ""


def select_monitored_devices(
    devices: list[dict[str, Any]], selector_text: str,
    *, option: str = "--devices",
) -> list[dict[str, Any]]:
    try:
        parsed = hostname_ranges.parse_selector(selector_text, option=option)
        matched_names = set(
            hostname_ranges.select(
                parsed, [str(device.get("hostname") or "") for device in devices],
            )
        )
    except hostname_ranges.SelectorError as exc:
        raise ValueError(str(exc)) from exc
    return [
        device for device in devices
        if str(device.get("hostname") or "") in matched_names
    ]


def stage(
    status: str = "pending", detail: str = "", timestamp: str = "",
    success_index: int = 0,
) -> dict[str, Any]:
    return {
        "status": status, "detail": detail, "timestamp": timestamp,
        "success_index": max(0, int(success_index or 0)),
    }


def read_devices(
    csv_path: Path,
    scope: str = "all",
    *,
    air_json: Optional[Path] = None,
    dhcp_leases: Optional[Path] = Path("/var/lib/dhcp/dhcpd.leases"),
    devices_selector: Optional[str] = None,
) -> list[dict[str, Any]]:
    selected_inventory = committed_mini_inventory(csv_path)
    if selected_inventory is not None:
        csv_path = selected_inventory.effective_path
    # csv.DictReader cannot preserve repeated column names.  This inventory has
    # repeated SVI/EVPN field groups, so retain the positional row as well as the
    # conventional last-value mapping.
    # Validate extensible columns (`config_method`, `sn`, etc.) via `tools/devices_csv.py` (`REQ25` + `REQ24`).
    sn_by_scoped_key: dict[tuple[str, str], str] = {}
    has_identity_by_scoped_key: dict[tuple[str, str], bool] = {}
    id_mode_by_scoped_key: dict[tuple[str, str], str] = {}
    try:
        ext_rows = devices_csv.read_columns(
            selected_inventory.effective_payload if selected_inventory is not None else csv_path,
            strict_config_method=False,
        )
        for erow in ext_rows:
            edom = _network_domain(erow.type)
            eskey = (edom, device_identity.short_key(erow.hostname))
            sn_by_scoped_key[eskey] = erow.sn
            has_identity_by_scoped_key[eskey] = erow.has_ztp_identity
            id_mode_by_scoped_key[eskey] = erow.identity_mode
    except ValueError as exc:
        # Preserve row-by-row diagnostics below when custom test headers are used;
        # re-raise strict SN / duplicate / source-metadata errors from `devices_csv`.
        msg = str(exc)
        if any(tok in msg for tok in ("sn", "全局唯一性冲突", "source metadata", "扩展列", "未知列")):
            raise

    merged_rows: dict[tuple[str, str], tuple[dict[str, str], list[str], list[str]]] = {}
    configuration_methods: dict[tuple[str, str], str] = {}
    seen_full_hostnames: dict[str, tuple[int, str]] = {}
    seen_scoped_rows: dict[tuple[str, str], tuple[int, str]] = {}
    seen_sns: dict[str, tuple[int, str]] = {}
    csv_stream_ctx = (
        io.StringIO(selected_inventory.effective_payload.decode("utf-8-sig", errors="strict"))
        if selected_inventory is not None
        else csv_path.open(newline="", encoding="utf-8-sig")
    )
    with csv_stream_ctx as handle:
        reader = csv.reader(handle)
        headers = next(reader, [])
        method_columns = [
            index for index, name in enumerate(headers)
            if name.strip().casefold() == "config_method"
        ]
        if len(method_columns) > 1:
            raise ValueError("devices_config.csv config_method 列重复")
        method_index = method_columns[0] if method_columns else None
        sn_columns = [
            index for index, name in enumerate(headers)
            if name.strip().casefold() == "sn"
        ]
        if len(sn_columns) > 1:
            raise ValueError("devices_config.csv sn 列重复")
        sn_index = sn_columns[0] if sn_columns else None
        for lineno, values in enumerate(reader, 2):
            padded = values + [""] * max(0, len(headers) - len(values))
            row = dict(zip(headers, padded))
            raw_hostname = (row.get("hostname") or "").strip()
            if raw_hostname:
                kind = (row.get("type") or "").strip().casefold()
                domain = _network_domain(kind)
                skey = device_identity.short_key(raw_hostname)
                if not skey:
                    raise ValueError(
                        f"devices_config.csv 第 {lineno} 行 hostname={raw_hostname!r} 无效"
                    )
                full_key = raw_hostname.casefold()
                if full_key in seen_full_hostnames:
                    prev_lineno, prev_hostname = seen_full_hostnames[full_key]
                    raise ValueError(
                        f"devices_config.csv 第 {lineno} 行 hostname {raw_hostname!r} "
                        f"与第 {prev_lineno} 行 {prev_hostname!r} 重复"
                    )
                seen_full_hostnames[full_key] = (lineno, raw_hostname)
                scoped_key = (domain, skey)
                if scoped_key in seen_scoped_rows:
                    prev_lineno, prev_hostname = seen_scoped_rows[scoped_key]
                    raise ValueError(
                        f"devices_config.csv 第 {lineno} 行 hostname {raw_hostname!r} "
                        f"与第 {prev_lineno} 行 {prev_hostname!r} 在 {domain} 网络域短名冲突"
                    )
                seen_scoped_rows[scoped_key] = (lineno, raw_hostname)
                if sn_index is not None:
                    norm_sn = device_identity.normalize_sn(padded[sn_index], allow_empty=True)
                    if norm_sn:
                        if norm_sn in seen_sns:
                            prev_ln, prev_h = seen_sns[norm_sn]
                            raise ValueError(
                                f"devices_config.csv 第 {lineno} 行 {raw_hostname!r} sn={norm_sn!r} "
                                f"与第 {prev_ln} 行 {prev_h!r} 重复"
                            )
                        seen_sns[norm_sn] = (lineno, raw_hostname)
                    sn_by_scoped_key.setdefault(scoped_key, norm_sn)
                # server_ufm (like eth_jump) has no configuration executor here.
                if kind not in {"eth_jump", "server_ufm", "server_bcm", "server_minerva"}:
                    declared = padded[method_index] if method_index is not None else None
                    try:
                        configuration_methods[scoped_key] = resolve_device_config_method(kind, declared)
                    except ValueError as exc:
                        raise ValueError(
                            f"devices_config.csv 第 {lineno} 行 {row.get('hostname')!s} {exc}"
                        ) from exc
                merged_rows[scoped_key] = (row, headers, padded)

    devices: list[dict[str, Any]] = []
    for scoped_key, (row, headers, values) in merged_rows.items():
        hostname = (row.get("hostname") or "").strip()
        device_type = (row.get("type") or "").strip().lower()
        if not hostname or device_type in SERVER_TYPES or device_type == "eth_jump":
            continue
        ip = (row.get("eth0_ip") or "").strip()
        eth1_ip = (row.get("eth1_ip") or "").strip()
        raw_eth0_mac = (row.get("eth0_mac") or "").strip()
        raw_eth1_mac = (row.get("eth1_mac") or "").strip()
        try:
            mac_display = device_identity.normalize_mac(raw_eth0_mac)
        except ValueError as exc:
            raise ValueError(
                f"devices_config.csv {hostname} eth0_mac={raw_eth0_mac!r} 无效"
            ) from exc
        try:
            eth1_mac_display = device_identity.normalize_mac(raw_eth1_mac)
        except ValueError as exc:
            raise ValueError(
                f"devices_config.csv {hostname} eth1_mac={raw_eth1_mac!r} 无效"
            ) from exc
        eth0_mac_plain = mac_display.replace(":", "")
        eth1_mac_plain = eth1_mac_display.replace(":", "")
        identity_macs = ({"eth0": eth0_mac_plain} if eth0_mac_plain else {})
        if device_type in {"ib", "nvl"} and eth1_mac_plain:
            identity_macs["eth1"] = eth1_mac_plain
        alternate_ssh_ips: list[str] = []
        alternate_ssh_interfaces: dict[str, str] = {}
        template = (row.get("template") or "").strip()
        eth0_index = headers.index("eth0_ip") if "eth0_ip" in headers else -1
        eth0_prefix = (
            values[eth0_index + 1].strip()
            if eth0_index >= 0 and eth0_index + 1 < len(headers)
            and headers[eth0_index + 1] == "netmask" else ""
        )
        try:
            eth0_network = ipaddress.ip_interface(f"{ip}/{eth0_prefix}").network
        except ValueError:
            eth0_network = None
        if eth0_network is not None:
            for svi_index, name in enumerate(headers):
                if name != "svi_ip":
                    continue
                svi_ip = values[svi_index].strip() if svi_index < len(values) else ""
                svi_prefix = (
                    values[svi_index + 1].strip()
                    if svi_index + 1 < len(headers) and headers[svi_index + 1] == "netmask"
                    else ""
                )
                if not svi_ip or svi_ip.casefold() in {"na", "none"}:
                    continue
                try:
                    svi_address = ipaddress.ip_interface(f"{svi_ip}/{svi_prefix}").ip
                except ValueError:
                    continue
                if svi_address in eth0_network and str(svi_address) != ip:
                    address_text = str(svi_address)
                    alternate_ssh_ips.append(address_text)
                    vlan_value = ""
                    if svi_index > 0 and headers[svi_index - 1] in {
                        "vlan_id", "evpn_l2vlan", "evpn_l3vlan",
                    }:
                        vlan_value = values[svi_index - 1].strip()
                    alternate_ssh_interfaces[address_text] = (
                        f"vlan{vlan_value}" if vlan_value else "SVI"
                    )
        ssh_user = "admin" if device_type in {"ib", "nvl"} else "cumulus"
        ssh_ips = list(dict.fromkeys(filter(None, [ip, eth1_ip, *alternate_ssh_ips])))
        ssh_interfaces = {
            **({ip: "eth0"} if ip else {}),
            **({eth1_ip: "eth1"} if eth1_ip else {}),
            **alternate_ssh_interfaces,
        }
        candidate_identity = {}
        if ip and eth0_mac_plain:
            candidate_identity[ip] = ("eth0", eth0_mac_plain)
        if eth1_ip and eth1_mac_plain:
            candidate_identity[eth1_ip] = ("eth1", eth1_mac_plain)
        for address in alternate_ssh_ips:
            if eth0_mac_plain:
                candidate_identity[address] = ("eth0", eth0_mac_plain)
        sn_value = sn_by_scoped_key.get(scoped_key, "")
        has_ztp_identity = has_identity_by_scoped_key.get(
            scoped_key, bool(eth0_mac_plain or sn_value)
        )
        identity_mode = id_mode_by_scoped_key.get(
            scoped_key,
            "mac+sn" if (eth0_mac_plain and sn_value)
            else "mac" if eth0_mac_plain
            else "sn" if sn_value
            else "pending",
        )
        csv_identity_macs = dict(identity_macs)
        devices.append({
            "hostname": hostname,
            "type": device_type,
            # Input declaration only, never an executed configuration receipt.
            "config_method": configuration_methods[scoped_key],
            "template": template,
            "ip": ip,
            "ssh_ips": ssh_ips,
            "ssh_interfaces": ssh_interfaces,
            "mac": mac_display,
            "csv_mac": mac_display,
            "mac_plain": eth0_mac_plain,
            "eth1_mac": eth1_mac_display,
            "sn": sn_value,
            "csv_sn": sn_value,
            "has_ztp_identity": has_ztp_identity,
            "identity_mode": identity_mode,
            "identity_macs": identity_macs,
            "csv_identity_macs": csv_identity_macs,
            "candidate_identity": candidate_identity,
            "ssh_user": ssh_user,
            "time_sync": {"status": "unknown", "detail": "尚未完成 SSH 身份校验"},
            "stages": {name: stage() for name in STAGE_NAMES},
            "issues": [],
            "events": [],
        })

    # AIR rows intentionally contain identity data only; their generated config
    # is paired with Production.  Inherit same-subnet SVI candidates from the
    # Production row sharing the same eth0 address.
    prod_ssh_ips = {
        device["ip"]: device["ssh_ips"]
        for device in devices
        if device["type"] != "air" and len(device["ssh_ips"]) > 1
    }
    prod_ssh_interfaces = {
        device["ip"]: device["ssh_interfaces"]
        for device in devices
        if device["type"] != "air" and len(device["ssh_ips"]) > 1
    }
    for device in devices:
        if device["type"] == "air" and len(device["ssh_ips"]) == 1:
            device["ssh_ips"] = list(prod_ssh_ips.get(device["ip"], device["ssh_ips"]))
            device["ssh_interfaces"] = dict(
                prod_ssh_interfaces.get(device["ip"], device["ssh_interfaces"])
            )
            if device.get("mac_plain"):
                device["candidate_identity"] = {
                    address: ("eth0", device["mac_plain"])
                    for address in device["ssh_ips"] if address
                }

    # A topology node can be promoted from an AIR-only dynamic client to a
    # canonical static inventory row while the running switch still owns its
    # previous dynamic lease.  Keep that address as a temporary transport
    # alias only.  The canonical hostname/template/IP continue to come from
    # the static row, and identity verification still uses the AIR MAC.
    static_by_name = {
        device_identity.short_key(str(device.get("hostname") or "")): device
        for device in devices if device.get("type") == "air"
    }
    static_by_mac = {
        str(device.get("mac_plain") or ""): device
        for device in devices
        if device.get("type") == "air" and device.get("mac_plain")
    }
    for transition in static_air_lease_fallbacks(
        csv_path, air_json=air_json, leases=dhcp_leases,
    ):
        device = (
            static_by_name.get(
                device_identity.short_key(str(transition.get("hostname") or ""))
            )
            or static_by_mac.get(str(transition.get("mac_plain") or ""))
        )
        lease_ip = str(transition.get("ip") or "").strip()
        if device is None or not lease_ip:
            continue
        device["ssh_ips"] = list(dict.fromkeys([
            *device.get("ssh_ips", []), lease_ip,
        ]))
        device.setdefault("ssh_interfaces", {})[lease_ip] = "eth0(DHCP过渡)"
        device["dynamic_lease_ips"] = [lease_ip]
        device["transition_address_source"] = "dhcp-lease-transition"

    # AIR-only topology nodes have no Production address to inherit.  They are
    # legitimate monitored devices whose current transport address comes from
    # ISC DHCP.  Keep unresolved identities in the report so they appear as
    # waiting rather than silently disappearing; SSH is attempted only after
    # an active lease or this round's DHCPACK supplies an address.
    for runtime in dynamic_air_devices(
        csv_path, air_json=air_json, leases=dhcp_leases,
    ):
        ip = str(runtime.get("ip") or "").strip()
        issue = str(runtime.get("issue") or "").strip()
        devices.append({
            "hostname": runtime["hostname"],
            "type": "air",
            "config_method": resolve_device_config_method("air"),
            "template": runtime.get("template", ""),
            "ip": ip,
            "ssh_ips": [ip] if ip else [],
            "ssh_interfaces": {ip: "eth0"} if ip else {},
            "mac": str(runtime.get("mac") or "").lower(),
            "mac_plain": str(runtime.get("mac_plain") or ""),
            "ssh_user": "cumulus",
            "time_sync": {"status": "unknown", "detail": "尚未取得可验证的 SSH 地址"},
            "dynamic_dhcp": True,
            "address_source": runtime.get("address_source", "unresolved"),
            "runtime_issue": issue,
            "stages": {name: stage() for name in STAGE_NAMES},
            "issues": ([{
                "severity": "warning",
                "code": "dynamic_address_conflict",
                "message": issue,
            }] if issue else []),
            "events": [],
        })

    if selected_inventory is not None:
        air_target_short_keys = {
            device_identity.short_key(item)
            for item in selected_inventory.air_targets
        }
        devices = [
            device for device in devices
            if device["type"] != "air"
            or device["hostname"].casefold() in selected_inventory.air_targets
            or device_identity.short_key(device["hostname"]) in air_target_short_keys
        ]
        recheck_release_inventory(selected_inventory.source_path.parent, selected_inventory.binding)
    if scope == "air":
        devices = [device for device in devices if device["type"] == "air"]
    elif scope == "prod":
        devices = [device for device in devices if device["type"] != "air"]
    if devices_selector:
        devices = select_monitored_devices(devices, devices_selector)
    return devices


def run_command(command: list[str], timeout: int = 20,
                env: Optional[dict[str, str]] = None) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=False, env=env,
        )
        return {"returncode": completed.returncode, "stdout": completed.stdout,
                "stderr": completed.stderr}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"returncode": 124, "stdout": "", "stderr": str(exc)}


def service_runtime_backend() -> ServiceRuntimeBackend:
    try:
        return runtime_backend_from_environment(os.environ)
    except RuntimeContractError as exc:
        raise ValueError(f"服务运行后端无效：{exc}") from exc


def service_state(
    name: str, *, runtime_backend: ServiceRuntimeBackend | None = None,
) -> dict[str, str]:
    backend = runtime_backend or service_runtime_backend()
    if backend.name == "supervisor":
        try:
            active = "active" if backend.is_active(name) else "inactive"
            enabled_value = backend.is_enabled(name)
            enabled = (
                "enabled" if enabled_value is True
                else "disabled" if enabled_value is False
                else "not-applicable"
            )
        except RuntimeContractError as exc:
            return {
                "active": "unknown", "enabled": "not-applicable",
                "error": str(exc),
            }
        return {"active": active, "enabled": enabled, "error": ""}
    active = run_command(["systemctl", "is-active", name], timeout=8)
    enabled = run_command(["systemctl", "is-enabled", name], timeout=8)
    return {
        "active": active["stdout"].strip() or "unknown",
        "enabled": enabled["stdout"].strip() or "unknown",
        "error": (active["stderr"] + enabled["stderr"]).strip(),
    }


def _normalize_iso_timestamp_text(raw: str) -> str:
    normalized = re.sub(r"^(\d{4}-\d{2}-\d{2})\s+", r"\1T", raw, count=1)
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    normalized = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", normalized)
    normalized = re.sub(
        r"\.(\d+)(?=(?:[+-]\d{2}:\d{2})?$)",
        lambda match: "." + (match.group(1)[:6]).ljust(6, "0"),
        normalized,
    )
    return normalized


def parse_time(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return raw
    try:
        parsed = dt.datetime.fromisoformat(_normalize_iso_timestamp_text(raw))
    except ValueError:
        return raw
    if parsed.tzinfo is None:
        parsed = parsed.astimezone()
    return parsed.isoformat(timespec="seconds")


DHCP_EVENT_RE = re.compile(r"\b(DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|DHCPNAK)\b", re.I)
MAC_RE = re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I)
IP_RE = re.compile(r"\b(?:on|for|to|from)\s+(\d{1,3}(?:\.\d{1,3}){3})\b", re.I)
NVOS_OPTION61_RE = re.compile(r"NVOS##(?:[^#\"\s]+##)?([A-Za-z0-9_-]{4,32})", re.I)
RUNTIME_DHCP_MARKER = "ZTP_DHCP_EVENT_V1 "
_DHCP_LINE_TIMESTAMP_RE = re.compile(
    r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)",
    re.I,
)


def _extract_dhcp_sn(line: str, fields: Optional[dict[str, str]] = None) -> str:
    candidates: list[str] = []
    if fields:
        for key in ("serial", "sn", "client61", "uid"):
            raw = str(fields.get(key) or "").strip().strip('"')
            if raw:
                m61 = NVOS_OPTION61_RE.search(raw)
                candidates.append(m61.group(1) if m61 else raw)
    m_line = NVOS_OPTION61_RE.search(line)
    if m_line:
        candidates.append(m_line.group(1))
    for cand in candidates:
        try:
            norm = device_identity.normalize_sn(cand, allow_empty=True)
            if norm:
                return norm
        except ValueError:
            continue
    return ""


def normalize_runtime_dhcp_mac(value: str) -> str:
    """Normalize ISC ``binary-to-ascii`` MAC octets to 12 hex digits.

    ISC does not zero-pad base-16 output, so a hardware address can appear as
    ``2:b:b0:db:e9:20`` even though ordinary dhcpd messages print the same MAC
    as ``02:0b:b0:db:e9:20``.  Keep the looser form scoped to our structured
    runtime record instead of weakening the parser for unstructured messages.
    """
    octets = (value or "").strip().split(":")
    if len(octets) != 6 or any(
        re.fullmatch(r"[0-9a-fA-F]{1,2}", octet) is None for octet in octets
    ):
        return ""
    return "".join(octet.zfill(2).lower() for octet in octets)


def parse_dhcp(text: str) -> list[dict[str, str]]:
    events: list[dict[str, str]] = []
    for line in text.splitlines():
        if RUNTIME_DHCP_MARKER in line:
            fields = dict(re.findall(r'\b([a-zA-Z0-9_]+)=("[^"]*"|[^\s]+)', line))
            runtime_kind = {
                "commit": "LEASE_COMMIT",
                "release": "LEASE_RELEASE",
                "expiry": "LEASE_EXPIRY",
            }.get(str(fields.get("event") or "").strip('"').casefold())
            if runtime_kind:
                timestamp = ""
                iso = _DHCP_LINE_TIMESTAMP_RE.match(line)
                if iso:
                    timestamp = parse_time(iso.group(1))
                raw_mac = str(fields.get("mac") or "").strip('"')
                raw_ip = str(fields.get("ip") or "").strip('"')
                events.append({
                    "kind": runtime_kind,
                    "mac_plain": normalize_runtime_dhcp_mac(raw_mac),
                    "sn": _extract_dhcp_sn(line, fields),
                    "ip": raw_ip if raw_ip != "-" else "",
                    "timestamp": timestamp,
                    "lease_state": str(fields.get("lease_state") or "").strip('"'),
                    "raw": line,
                })
                continue
        event_match = DHCP_EVENT_RE.search(line)
        if not event_match:
            continue
        mac_match = MAC_RE.search(line)
        ip_match = IP_RE.search(line)
        timestamp = ""
        iso = _DHCP_LINE_TIMESTAMP_RE.match(line)
        if iso:
            timestamp = parse_time(iso.group(1))
        events.append({
            "kind": event_match.group(1).upper(),
            "mac_plain": normalize_mac(mac_match.group(0)) if mac_match else "",
            "sn": _extract_dhcp_sn(line),
            "ip": ip_match.group(1) if ip_match else "",
            "timestamp": timestamp,
            "raw": line,
        })
    return events


def apply_dynamic_dhcp_addresses(
    devices: list[dict[str, Any]], events: list[dict[str, str]],
) -> None:
    """Resolve a live dynamic address without reviving a released lease.

    The lease parser is authoritative when it already supplies an active
    address.  Syslog DHCPACK is only a fallback for an unresolved identity and
    is invalidated by a later release/expiry event for the same MAC.
    """
    lifecycle: dict[str, tuple[dict[str, str], int]] = {}

    def event_time(event: dict[str, str]) -> Optional[dt.datetime]:
        value = str(event.get("timestamp") or "")
        if not value:
            return None
        try:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.astimezone()
        except ValueError:
            return None

    def is_newer(
        candidate: dict[str, str], candidate_index: int,
        previous: dict[str, str], previous_index: int,
    ) -> bool:
        candidate_time = event_time(candidate)
        previous_time = event_time(previous)
        if candidate_time is not None and previous_time is not None:
            return candidate_time >= previous_time
        return candidate_index >= previous_index

    for index, event in enumerate(events):
        kind = str(event.get("kind") or "")
        mac_plain = str(event.get("mac_plain") or "")
        if kind not in {"DHCPACK", "LEASE_COMMIT", "LEASE_RELEASE", "LEASE_EXPIRY"}:
            continue
        if not mac_plain:
            continue
        previous = lifecycle.get(mac_plain)
        if previous is None or is_newer(event, index, previous[0], previous[1]):
            lifecycle[mac_plain] = (event, index)

    static_addresses = {
        str(device.get("ip") or "")
        for device in devices
        if not device.get("dynamic_dhcp") and device.get("ip")
    }
    candidates: dict[str, str] = {}
    candidate_sources: dict[str, str] = {}
    owners: dict[str, list[str]] = {}
    for device in devices:
        if not device.get("dynamic_dhcp"):
            continue
        mac_plain = str(device.get("mac_plain") or "")
        lease_state = str(device.get("lease_state") or "").casefold()
        current_address = str(device.get("ip") or "")
        if lease_state and lease_state not in {"active", "observed"}:
            if current_address:
                device["last_lease_ip"] = current_address
            current_address = ""
        latest_event = lifecycle.get(mac_plain, ({}, -1))[0]
        event_kind = str(latest_event.get("kind") or "")
        event_address = str(latest_event.get("ip") or "")
        event_is_live = event_kind in {"DHCPACK", "LEASE_COMMIT"}
        address = current_address
        if (
            not address and event_is_live
            and (not lease_state or lease_state in {"active", "observed"})
        ):
            address = event_address
        if address:
            candidates[device["hostname"]] = address
            candidate_sources[device["hostname"]] = (
                "dhcp-event" if not current_address else
                str(device.get("address_source") or "dhcp-lease")
            )
            owners.setdefault(address, []).append(device["hostname"])

    for device in devices:
        if not device.get("dynamic_dhcp"):
            continue
        address = candidates.get(device["hostname"], "")
        issue = ""
        if address in static_addresses:
            issue = f"dynamic address {address} conflicts with static inventory"
        elif address and len(owners.get(address, [])) > 1:
            issue = (
                f"dynamic address {address} belongs to multiple devices: "
                + ", ".join(owners[address])
            )
        if issue:
            address = ""
            device["runtime_issue"] = issue
            device["issues"] = [{
                "severity": "warning",
                "code": "dynamic_address_conflict",
                "message": issue,
            }]
        device["ip"] = address
        device["ssh_ips"] = [address] if address else []
        interface_label = "DHCP动态" if device.get("unbound_identity") else "eth0"
        device["ssh_interfaces"] = {address: interface_label} if address else {}
        if device.get("unbound_identity"):
            device["candidate_identity"] = {
                address: ("dhcp", str(device.get("mac_plain") or ""))
            } if address else {}
            if str(device.get("platform_family") or "") in {"cumulus", "nvos"}:
                device["ssh_collect_enabled"] = bool(address)
        device["address_source"] = (
            candidate_sources.get(device["hostname"], "dhcp-lease")
            if address else "unresolved"
        )


def runtime_unknown_devices(
    csv_path: Path,
    dhcp_text: str,
    *,
    scope: str,
    dhcp_leases: Optional[Path],
) -> list[dict[str, Any]]:
    """Convert unbound DHCP identities into safe monitor-only device rows.

    The DHCP runtime inventory deliberately has no planned hostname.  A stable
    synthetic name keeps history readable, while ``unbound_identity`` prevents
    manual actions from treating it as a configured switch.  Cumulus/NVOS
    fingerprints select only the SSH username; remote identity is still proven
    by the observed management-interface MAC before any logs are consumed.
    Cumulus accepts eth0 only; NVOS resolves the DHCP chaddr against eth0/eth1.
    """
    environment = (
        "air" if scope == "air"
        else "production" if scope == "prod"
        else "unknown"
    )
    rows: list[dict[str, Any]] = []
    try:
        discovered = unknown_dhcp_devices(
            journal_text=dhcp_text,
            lease_path=dhcp_leases,
            inventory_path=csv_path,
        )
    except (OSError, UnicodeError, ValueError) as exc:
        log(f"[WARN] 未绑定 DHCP 设备解析失败：{exc}", file=sys.stderr)
        return rows

    bound_sns: set[str] = set()
    try:
        for erow in devices_csv.read_columns(csv_path, strict_config_method=False):
            if erow.sn:
                bound_sns.add(erow.sn)
    except Exception:
        pass

    for item in discovered:
        mac_plain = str(item.get("mac_plain") or "")
        if not mac_plain:
            continue
        raw_item_sn = str(item.get("serial") or "").strip().upper()
        if raw_item_sn and raw_item_sn in bound_sns:
            continue
        platform = str(item.get("platform") or "unknown").casefold()
        managed_ztp = platform in {"cumulus", "nvos"}
        lease_state = str(item.get("lease_state") or "unknown").casefold()
        lease_is_live = lease_state in {"active", "observed"}
        raw_ip = str(item.get("ip") or "").strip()
        ip = raw_ip if lease_is_live else ""
        last_lease_ip = str(item.get("last_lease_ip") or raw_ip).strip()
        prefix = "AIR-" if environment == "air" else ""
        identity_label = "DISCOVERED" if managed_ztp else "UNKNOWN"
        # The full MAC is the physical identity key.  Using only the lower
        # 24 bits can merge two devices from different OUIs into one history
        # row, so keep all 12 hexadecimal digits in the synthetic name.
        hostname = (
            f"{prefix}{identity_label}-{platform.upper()}-{mac_plain.upper()}"
        )
        last_seen = str(item.get("last_seen") or "")
        product = str(item.get("product") or "")
        serial = str(item.get("serial") or "")
        if platform == "cumulus":
            device_type = "pending_eth"
        elif platform == "nvos" and product.upper().startswith("N"):
            device_type = "pending_nvl"
        elif platform == "nvos" and product.upper().startswith("Q"):
            device_type = "pending_ib"
        elif platform == "nvos":
            device_type = "pending_nvos"
        else:
            device_type = "unknown"
        fingerprints = item.get("fingerprints") if isinstance(
            item.get("fingerprints"), dict
        ) else {}
        identity_detail = ", ".join(filter(None, [
            f"platform={platform}", f"product={product}" if product else "",
            f"serial={serial}" if serial else "", f"MAC={item.get('mac', '')}",
            f"IP={ip}" if ip else "IP=未分配",
        ]))
        stages = {name: stage() for name in STAGE_NAMES}
        stages["dhcp"] = stage(
            "success" if ip else "running",
            (f"动态 DHCP 地址 {ip}" if ip else "已收到 DHCP 请求，等待地址分配"),
            last_seen,
        )
        issues = [{
            "code": (
                "ZTP_MANAGED_IDENTITY_PENDING" if managed_ztp
                else "UNMANAGED_DHCP_DEVICE"
            ),
            "severity": "warning",
            "message": (
                (
                    f"DHCP 已将该设备识别为 {platform} 并下发对应 ZTP 引导，"
                    "可继续使用默认配置完成首次接入；"
                    if managed_ztp else
                    "DHCP 无法识别该设备平台，因此只分配地址、不下发任何 ZTP 引导；"
                )
                + "尚未把 MAC 绑定到项目设备清单。请先核对物理连接/型号，"
                "更新 02-devices_config.csv 属于 source write；请按当前后端重新发布："
                "Native/systemd 执行 DAY0-Prepare/11-load.py；Docker/Supervisor 执行 "
                "infra/docker/deploy.sh deploy，或对与 live 来源身份链匹配且经验证的"
                "镜像执行 infra/docker/deploy.sh deploy-preloaded <IMAGE_ID>；"
                "source write 后不得 load。"
                f" 当前指纹：{identity_detail}"
            ),
            "timestamp": last_seen,
        }]
        if platform == "unknown":
            issues.append({
                "code": "DHCP_PLATFORM_UNKNOWN",
                "severity": "warning",
                "message": (
                    "DHCP option 60/61/77 无法识别平台；本次只分配租约，"
                    "不下发 Cumulus 或 NVOS ZTP 引导。"
                ),
                "timestamp": last_seen,
            })
        if not lease_is_live:
            issues.append({
                "code": "DHCP_LEASE_NOT_ACTIVE",
                "severity": "warning",
                "message": (
                    f"最近租约状态为 {lease_state}；"
                    + (f"地址 {last_lease_ip} 仅保留作审计，" if last_lease_ip else "")
                    + "等待设备重新取得 active lease 后才允许 SSH。"
                ),
                "timestamp": last_seen,
            })
        rows.append({
            "hostname": hostname,
            "type": device_type,
            "template": "default",
            "environment": environment,
            "ip": ip,
            # A MAC outside the project inventory is diagnostic evidence only,
            # even when its DHCP fingerprint identifies a managed platform.
            # Keep the observed address/MAC for display and correlation, but
            # never turn it into an SSH candidate or collection binding.
            "ssh_ips": [],
            "ssh_interfaces": {},
            "mac": str(item.get("mac") or "").lower(),
            "mac_plain": mac_plain,
            # Before the device is bound, DHCP chaddr is authoritative but an
            # NVOS request may originate on eth0 or eth1.  The remote probe
            # resolves the actual interface by matching both MACs.
            "identity_macs": {"dhcp": mac_plain},
            "candidate_identity": {},
            "ssh_user": "admin" if platform == "nvos" else "cumulus",
            "ssh_collect_enabled": False,
            "managed_ztp": managed_ztp,
            "dynamic_dhcp": True,
            "unbound_identity": True,
            "identity_pending": True,
            "platform_family": platform,
            "product": product,
            "serial": serial,
            "dhcp_fingerprints": fingerprints,
            "lease_state": lease_state,
            "lease_ends": str(item.get("lease_ends") or ""),
            # This is the start/evidence boundary of the live holder epoch used
            # to prevent an old Apache GET from claiming a reassigned address.
            "runtime_last_seen": last_seen,
            "last_lease_ip": last_lease_ip,
            "address_source": "dhcp-runtime-inventory",
            "stages": stages,
            "issues": issues,
            "events": [],
        })
    return rows


def apply_static_runtime_lease_fallbacks(
    devices: list[dict[str, Any]],
    csv_path: Path,
    dhcp_text: str,
    *,
    dhcp_leases: Optional[Path],
) -> None:
    """Attach an old dynamic lease to a newly identified static device.

    This is transport discovery only: the canonical IP/template/hostname stay
    untouched.  The remote management-interface MAC must still match before
    SSH evidence is consumed, and a same-environment static-IP collision is
    rejected.
    """
    try:
        observations = unknown_dhcp_devices(
            journal_text=dhcp_text,
            lease_path=dhcp_leases,
            inventory_path=csv_path,
            include_known=True,
        )
    except (OSError, UnicodeError, ValueError) as exc:
        log(f"[WARN] DHCP 过渡地址解析失败：{exc}", file=sys.stderr)
        return

    static_by_mac: dict[str, tuple[dict[str, Any], str]] = {}
    static_by_sn: dict[str, tuple[dict[str, Any], str]] = {}
    for device in devices:
        if device.get("unbound_identity"):
            continue
        identities = device.get("identity_macs") or {
            "eth0": str(device.get("mac_plain") or "")
        }
        for interface, mac_plain in identities.items():
            if mac_plain:
                static_by_mac[str(mac_plain)] = (device, str(interface))
        sn_val = str(device.get("sn") or "").strip().upper()
        if sn_val:
            static_by_sn[sn_val] = (device, "eth0")
    same_environment_owners: dict[tuple[str, str], list[str]] = {}
    for device in devices:
        address = str(device.get("ip") or "")
        if not address:
            continue
        environment = "air" if device.get("type") == "air" else "production"
        same_environment_owners.setdefault((environment, address), []).append(
            str(device.get("hostname") or "")
        )

    for observed in observations:
        obs_sn = str(observed.get("serial") or "").strip().upper()
        matched = static_by_mac.get(str(observed.get("mac_plain") or "")) or (
            static_by_sn.get(obs_sn) if obs_sn else None
        )
        device, interface = matched if matched else (None, "")
        lease_ip = str(observed.get("ip") or "").strip()
        lease_state = str(observed.get("lease_state") or "").casefold()
        if device is None or not lease_ip or lease_state not in {"active", "observed"}:
            continue
        if lease_ip == str(device.get("ip") or ""):
            continue
        environment = "air" if device.get("type") == "air" else "production"
        other_owners = [
            hostname
            for hostname in same_environment_owners.get((environment, lease_ip), [])
            if hostname.casefold() != str(device.get("hostname") or "").casefold()
        ]
        if other_owners:
            message = (
                f"MAC {device.get('mac')} 的动态租约 {lease_ip} 与同环境静态设备 "
                f"{', '.join(other_owners)} 冲突，拒绝把它作为 SSH 候选。"
            )
            device.setdefault("issues", []).append({
                "code": "DHCP_TRANSITION_IP_CONFLICT",
                "severity": "failed", "message": message,
                "timestamp": str(observed.get("last_seen") or ""),
            })
            continue
        device["ssh_ips"] = list(dict.fromkeys([
            *device.get("ssh_ips", []), lease_ip,
        ]))
        label = f"{interface or 'management'}(DHCP过渡)"
        device.setdefault("ssh_interfaces", {})[lease_ip] = label
        device.setdefault("candidate_identity", {})[lease_ip] = (
            interface, str(observed.get("mac_plain") or ""),
        )
        device["dynamic_lease_ips"] = list(dict.fromkeys([
            *device.get("dynamic_lease_ips", []), lease_ip,
        ]))
        device["transition_address_source"] = "dhcp-runtime-transition"
        device["promotion_pending"] = True


def merge_previous_unbound_identities(
    previous_report: Optional[dict[str, Any]],
    devices: list[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    """Move an anonymous previous cycle onto its newly bound canonical row.

    MAC is the physical identity key.  This preserves audit history without
    inheriting stale success as current dedicated-config evidence: the cloned
    previous row remains ``dynamic_dhcp`` and the current row is marked as a
    pending promotion, which existing round/index logic clears.
    """
    if not previous_report:
        return previous_report
    current_by_mac: dict[str, dict[str, Any]] = {}
    for device in devices:
        if device.get("unbound_identity"):
            continue
        for mac_plain in _device_identity_mac_values(device):
            current_by_mac[mac_plain] = device
    previous_items = previous_report.get("devices")
    if not isinstance(previous_items, list):
        return previous_report
    promoted_by_name: dict[str, dict[str, Any]] = {}
    for original in previous_items:
        if not isinstance(original, dict) or not original.get("unbound_identity"):
            continue
        mac_plain = normalize_mac(str(original.get("mac") or ""))
        current = current_by_mac.get(mac_plain)
        if current is None:
            continue
        canonical_name = str(current.get("hostname") or "")
        promoted = copy.deepcopy(original)
        promoted.update({
            "hostname": canonical_name,
            "type": current.get("type", ""),
            "template": current.get("template", ""),
            "dynamic_dhcp": True,
            "promotion_pending": True,
        })
        current["promotion_pending"] = True
        promoted_by_name[canonical_name.casefold()] = promoted
    if not promoted_by_name:
        return previous_report

    # A previous snapshot can contain both the planned canonical placeholder
    # and the anonymous DHCP identity.  Emit exactly one canonical row and use
    # the anonymous/default-ZTP evidence as history; promotion_pending prevents
    # that old evidence from counting as dedicated-config success.
    merged_items: list[Any] = []
    emitted_promotions: set[str] = set()
    for original in previous_items:
        if not isinstance(original, dict):
            merged_items.append(original)
            continue
        mac_plain = normalize_mac(str(original.get("mac") or ""))
        current = current_by_mac.get(mac_plain) if original.get("unbound_identity") else None
        key = (
            str(current.get("hostname") or "").casefold()
            if current is not None else str(original.get("hostname") or "").casefold()
        )
        if key in promoted_by_name:
            if key not in emitted_promotions:
                merged_items.append(promoted_by_name[key])
                emitted_promotions.add(key)
            continue
        merged_items.append(original)
    merged_report = copy.deepcopy(previous_report)
    merged_report["devices"] = merged_items
    return merged_report


APACHE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^]]+)]\s+"(?P<method>\S+)\s+'
    r'(?P<path>\S+)(?:\s+HTTP/[^\"]+)?"\s+(?P<status>\d{3})\b'
)
APACHE_LATEST_YAML_MAC_RE = re.compile(
    r"^(?:/[A-Za-z0-9][A-Za-z0-9._~-]*)*/config/cumulus/latest_yaml/"
    r"(?P<mac>[0-9a-f]{12})\.yaml$",
    re.IGNORECASE,
)
APACHE_LATEST_YAML_SN_RE = re.compile(
    r"^(?:/[A-Za-z0-9][A-Za-z0-9._~-]*)*/config/(?:cumulus|nvos)/latest_yaml/"
    r"sn-(?P<sn>[A-Za-z0-9_-]{4,32})\.yaml$",
    re.IGNORECASE,
)


def parse_apache(text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in text.splitlines():
        match = APACHE_RE.search(line)
        if not match:
            continue
        try:
            timestamp = dt.datetime.strptime(
                match.group("time"), "%d/%b/%Y:%H:%M:%S %z"
            ).isoformat(timespec="seconds")
        except ValueError:
            timestamp = match.group("time")
        events.append({
            "ip": match.group("ip"), "path": match.group("path"),
            "method": match.group("method"), "status": int(match.group("status")),
            "timestamp": timestamp, "raw": line,
        })
    return events


def _aware_event_time(value: Any) -> Optional[dt.datetime]:
    """Parse a comparable event time; naive/invalid values fail closed."""
    text = str(value or "").strip().replace("Z", "+00:00")
    if not text:
        return None
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def _canonical_eth0_mac(device: dict[str, Any]) -> str:
    identities = device.get("identity_macs")
    if isinstance(identities, dict) and identities.get("eth0"):
        return normalize_mac(str(identities["eth0"]))
    return normalize_mac(str(device.get("mac_plain") or ""))


def _http_claim_device(claim: Any) -> Optional[dict[str, Any]]:
    if not isinstance(claim, dict):
        return None
    device = claim.get("device")
    return device if isinstance(device, dict) else None


def _event_matches_http_claim(
    event: dict[str, Any], claim: dict[str, Any], *, source: str,
) -> bool:
    """Return whether one DHCP/HTTP event belongs to the claim's live epoch."""
    if str(event.get("ip") or "") != str(claim.get("ip") or ""):
        return False
    event_time = _aware_event_time(event.get("timestamp"))
    epoch_time = _aware_event_time(claim.get("epoch_started_at"))
    if event_time is None or epoch_time is None or event_time < epoch_time:
        return False
    if source == "dhcp":
        return normalize_mac(str(event.get("mac_plain") or "")) == normalize_mac(
            str(claim.get("holder_mac") or "")
        )
    return source == "apache"


def bind_apache_ztp_identities(
    devices: list[dict[str, Any]], apache_events: list[dict[str, Any]],
    dhcp_events: Optional[list[dict[str, str]]] = None,
    *, scope: str = "all",
) -> dict[str, dict[str, Any]]:
    """Bind one current unbound DHCP epoch to a scoped canonical device.

    A switch can obtain its bootstrap lease on a front-panel port whose MAC is
    intentionally absent from the management inventory.  The bootstrap then
    requests ``latest_yaml/<eth0-mac>.yaml``.  The GET is accepted only while
    that source address has exactly one current live unbound Cumulus holder and
    its comparable timestamp is at/after the holder's runtime epoch.  The
    caller must pass only devices in the report scope; this function never
    searches a global AIR/Production inventory.
    """
    canonical_by_mac: dict[str, list[dict[str, Any]]] = {}
    canonical_by_sn: dict[str, list[dict[str, Any]]] = {}
    holders_by_ip: dict[str, list[dict[str, Any]]] = {}
    for device in devices:
        in_scope = (
            scope == "all"
            or (
                scope == "air"
                and (
                    device.get("type") == "air"
                    or device.get("environment") == "air"
                )
            )
            or (
                scope == "prod"
                and device.get("type") != "air"
                and device.get("environment") != "air"
            )
        )
        if not in_scope:
            continue
        if device.get("unbound_identity"):
            address = str(device.get("ip") or "").strip()
            if (
                address
                and str(device.get("platform_family") or "").casefold()
                in {"cumulus", "nvos"}
                and str(device.get("lease_state") or "").casefold()
                in {"active", "observed"}
            ):
                holders_by_ip.setdefault(address, []).append(device)
            continue
        eth0_mac = _canonical_eth0_mac(device)
        if eth0_mac:
            canonical_by_mac.setdefault(eth0_mac, []).append(device)
        sn_key = str(device.get("sn") or "").strip().upper()
        if sn_key:
            canonical_by_sn.setdefault(sn_key, []).append(device)

    accepted_requests: dict[str, list[tuple[str, str, dt.datetime]]] = {}
    unreliable_request_time: set[str] = set()
    for event in apache_events:
        try:
            response_status = int(event.get("status") or 0)
        except (TypeError, ValueError):
            continue
        if (
            str(event.get("method") or "").upper() != "GET"
            or response_status != 200
        ):
            continue
        request_path = str(event.get("path") or "").split("?", 1)[0]
        match_mac = APACHE_LATEST_YAML_MAC_RE.fullmatch(request_path)
        match_sn = APACHE_LATEST_YAML_SN_RE.fullmatch(request_path) if match_mac is None else None
        if not match_mac and not match_sn:
            continue
        address = str(event.get("ip") or "").strip()
        if not address:
            continue
        request_time = _aware_event_time(event.get("timestamp"))
        if request_time is None:
            unreliable_request_time.add(address)
            continue
        if match_mac:
            accepted_requests.setdefault(address, []).append((
                "mac", match_mac.group("mac").casefold(), request_time,
            ))
        elif match_sn:
            accepted_requests.setdefault(address, []).append((
                "sn", match_sn.group("sn").upper(), request_time,
            ))

    claims: dict[str, dict[str, Any]] = {}
    for address, holders in holders_by_ip.items():
        if len(holders) != 1 or address in unreliable_request_time:
            continue
        holder = holders[0]
        holder_mac = normalize_mac(str(holder.get("mac_plain") or ""))
        if re.fullmatch(r"[0-9a-f]{12}", holder_mac) is None:
            continue
        epoch_time = _aware_event_time(holder.get("runtime_last_seen"))
        if epoch_time is None:
            continue
        epoch_requests = [
            (req_kind, req_key, request_time)
            for req_kind, req_key, request_time in accepted_requests.get(address, [])
            if request_time >= epoch_time
        ]
        requested_keys = {(req_kind, req_key) for req_kind, req_key, _ in epoch_requests}
        if len(requested_keys) != 1:
            continue
        req_kind, req_key = next(iter(requested_keys))
        candidates = (
            canonical_by_mac.get(req_key, [])
            if req_kind == "mac"
            else canonical_by_sn.get(req_key, [])
        )
        if len(candidates) != 1:
            continue
        device = candidates[0]
        if req_kind == "mac" and str(holder.get("platform_family") or "").casefold() != "cumulus":
            continue
        claim_time = max(request_time for _, _, request_time in epoch_requests)
        claim = {
            "ip": address,
            "device": device,
            "holder": holder,
            "holder_mac": holder_mac,
            "requested_mac": req_key if req_kind == "mac" else holder_mac,
            "requested_sn": req_key if req_kind == "sn" else "",
            "epoch_started_at": epoch_time.isoformat(timespec="seconds"),
            "claimed_at": claim_time.isoformat(timespec="seconds"),
        }
        # A comparable holder-side DHCP event is not mandatory when the live
        # lease file supplied the epoch, but any supplied events must not show
        # a newer different holder for this address.
        lifecycle_conflict = False
        for event in (dhcp_events or []):
            if str(event.get("ip") or "") != address:
                continue
            event_time = _aware_event_time(event.get("timestamp"))
            if event_time is None:
                lifecycle_conflict = True
                break
            if event_time < epoch_time:
                continue
            event_mac = normalize_mac(str(event.get("mac_plain") or ""))
            event_kind = str(event.get("kind") or "").upper()
            if (
                (event_mac and event_mac != claim["holder_mac"])
                or event_kind in {"LEASE_RELEASE", "LEASE_EXPIRY"}
            ):
                lifecycle_conflict = True
                break
        if lifecycle_conflict:
            continue
        claims[address] = claim
        device["ztp_transport_ips"] = list(dict.fromkeys([
            *device.get("ztp_transport_ips", []), address,
        ]))
        device.setdefault("ztp_transport_holders", {})[address] = holder_mac
        device["ztp_transport_identity_source"] = (
            "apache-sn-yaml" if req_kind == "sn" else "apache-mac-yaml"
        )
        # For pure-SN Cumulus switches booting on a temporary DHCP pool address,
        # attach the verified pool IP as a DHCP transition SSH candidate while
        # keeping the canonical CSV `eth0_ip` authoritative.
        if req_kind == "sn" and address != str(device.get("ip") or "").strip():
            device["ssh_ips"] = list(dict.fromkeys([
                *device.get("ssh_ips", []), address,
            ]))
            device.setdefault("ssh_interfaces", {})[address] = "eth0(DHCP过渡)"
            device["dynamic_lease_ips"] = list(dict.fromkeys([
                *device.get("dynamic_lease_ips", []), address,
            ]))
        # A configured eth0 management address is always authoritative.  The
        # front-panel/transit lease is eligible as a temporary SSH endpoint
        # only when the inventory intentionally leaves eth0_ip empty.
        if not str(device.get("ip") or "").strip():
            device["ztp_transport_fallback"] = True
            device["ssh_ips"] = list(dict.fromkeys([
                *device.get("ssh_ips", []), address,
            ]))
            device.setdefault("ssh_interfaces", {})[address] = "ZTP transit"
            if req_kind == "mac":
                device.setdefault("candidate_identity", {})[address] = (
                    "eth0", req_key,
                )
            issues = device.setdefault("issues", [])
            if not any(
                issue.get("code") == "MANAGEMENT_VIA_ZTP_TRANSIT"
                and str(issue.get("ip") or "") == address
                for issue in issues
            ):
                issues.append({
                    "code": "MANAGEMENT_VIA_ZTP_TRANSIT",
                    "severity": "warning",
                    "message": (
                        f"清单未配置 eth0 管理地址；当前仅通过 ZTP transit IP "
                        f"{address} 临时管理。该地址不会写回设备清单，也不代表正式管理地址。"
                    ),
                    "ip": address,
                    "timestamp": claim_time.isoformat(timespec="seconds"),
                })
        holder["superseded_by_hostname"] = device.get("hostname", "")
    return claims


def read_tail(path: Path, max_bytes: int = 20 * 1024 * 1024) -> TailRead:
    """Read at most ``max_bytes`` from one regular, single-link log file.

    The initial partial line is discarded when a tail starts mid-file.  The
    returned sizes describe that exact snapshot, so callers must not claim the
    requested time window was complete when ``truncated`` is true.
    """
    source = str(path)
    descriptor = -1
    if max_bytes <= 0:
        return TailRead("", "max_bytes must be positive", source)
    try:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(path, flags)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise OSError("log source must be a single-link regular file")
        source_bytes = before.st_size
        offset = max(0, source_bytes - max_bytes)
        os.lseek(descriptor, offset, os.SEEK_SET)
        remaining = min(max_bytes, source_bytes - offset)
        chunks = []
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        if (
            (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
            or not stat.S_ISREG(after.st_mode)
            or after.st_nlink != 1
            or after.st_size < before.st_size
        ):
            raise OSError("log source changed unsafely while reading")
        truncated = offset > 0
        retained = raw
        if truncated:
            separator = raw.find(b"\n")
            retained = raw[separator + 1:] if separator >= 0 else b""
        return TailRead(
            retained.decode("utf-8", errors="replace"),
            "",
            source,
            source_bytes=source_bytes,
            read_bytes=len(raw),
            dropped_bytes=source_bytes - len(retained),
            truncated=truncated,
        )
    except OSError as exc:
        return TailRead("", str(exc), source)
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _tail_with_error(result: TailRead, error: str) -> TailRead:
    return TailRead(
        result.text,
        "; ".join(filter(None, [error, result.error])),
        result.source,
        result.source_bytes,
        result.read_bytes,
        result.dropped_bytes,
        result.truncated,
    )


def collect_dhcp(
    since_minutes: int, fixture: Optional[Path] = None, *,
    runtime_backend: ServiceRuntimeBackend | None = None,
) -> TailRead:
    if fixture:
        return read_tail(fixture)
    backend = runtime_backend or service_runtime_backend()
    if backend.name == "supervisor":
        try:
            text = backend.read_log("isc-dhcp-server")
            size = len(text.encode("utf-8", errors="replace"))
            return TailRead(
                text, "", "supervisor:isc-dhcp-server",
                source_bytes=size, read_bytes=size,
            )
        except RuntimeContractError as exc:
            raise MonitorTransientCycleError(
                "runtime-transport", str(exc),
            ) from exc
    result = run_command([
        "journalctl", "-u", "isc-dhcp-server", "--since",
        f"{since_minutes} minutes ago", "--no-pager", "-o", "short-iso",
    ], timeout=30)
    if result["returncode"] == 0:
        text = result["stdout"]
        size = len(text.encode("utf-8", errors="replace"))
        return TailRead(
            text, result["stderr"], "journalctl:isc-dhcp-server",
            source_bytes=size, read_bytes=size,
        )
    fallback = Path("/var/log/syslog")
    return _tail_with_error(read_tail(fallback), result["stderr"].strip())


def set_stage(device: dict[str, Any], name: str, status: str, detail: str,
              timestamp: str = "") -> None:
    # Inputs are processed oldest-to-newest; switch-side evidence is applied last.
    # Keep the new status/detail from the closest-to-device observation, but
    # do not move the event time backwards when a switch clock trails the
    # management server.  Apache's timestamp is authoritative for HTTP stages.
    existing_timestamp = str(device.get("stages", {}).get(name, {}).get("timestamp") or "")
    if existing_timestamp and timestamp and _timestamp_after(existing_timestamp, timestamp):
        timestamp = existing_timestamp
    device["stages"][name] = stage(status, detail, timestamp)


def _device_ips(device: dict[str, Any]) -> list[str]:
    """Return canonical and temporary transport addresses for one device."""
    return list(dict.fromkeys(
        str(value).strip()
        for value in [device.get("ip", ""), *device.get("ssh_ips", [])]
        if str(value).strip()
    ))


def _devices_by_ip(devices: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for device in devices:
        for address in _device_ips(device):
            grouped.setdefault(address, []).append(device)
    return grouped


def _device_identity_mac_values(device: dict[str, Any]) -> set[str]:
    """Return every management-interface MAC that can identify a device."""
    values = device.get("identity_macs")
    if isinstance(values, dict):
        identities = {str(value) for value in values.values() if value}
        if identities:
            return identities
    fallback = str(device.get("mac_plain") or "")
    return {fallback} if fallback else set()


def _same_device_identity(left: dict[str, Any], right: dict[str, Any]) -> bool:
    if _device_identity_mac_values(left) & _device_identity_mac_values(right):
        return True
    lsn = str(left.get("sn") or "").strip().upper()
    rsn = str(right.get("sn") or "").strip().upper()
    return bool(lsn and lsn == rsn)


def collection_row_identity(device: dict[str, Any]) -> dict[str, Any]:
    """Return the current input-row identity used by attribution records."""
    return {
        "hostname": str(device.get("hostname") or ""),
        "identity_macs": sorted(_device_identity_mac_values(device)),
    }


def _valid_collection_attribution_text(value: Any, *, maximum: int = 1024) -> str:
    if not isinstance(value, str):
        raise ValueError("collection attribution text field is not a string")
    rendered = value.strip()
    if not rendered or len(rendered.encode("utf-8")) > maximum:
        raise ValueError("collection attribution text field is empty or too large")
    return rendered


def validate_collection_attribution_record(record: Any) -> dict[str, Any]:
    """Validate one cached/provider attribution without closing ``source``."""
    required = {
        "schema_version", "address", "source", "source_kind",
        "provisioning_relationship", "observed_identity",
        "input_row_identity", "observation_time",
    }
    if not isinstance(record, dict) or set(record) != required:
        raise ValueError("collection attribution record has invalid keys")
    if record.get("schema_version") != COLLECTION_ATTRIBUTION_STATE_SCHEMA:
        raise ValueError("collection attribution record schema is unsupported")
    address = _valid_collection_attribution_text(record.get("address"), maximum=256)
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError as exc:
        raise ValueError("collection attribution address is not an IP address") from exc
    source = _valid_collection_attribution_text(record.get("source"), maximum=512)
    source_kind = _valid_collection_attribution_text(
        record.get("source_kind"), maximum=64,
    )
    if source_kind not in COLLECTION_ATTRIBUTION_SOURCE_KINDS:
        raise ValueError("collection attribution source_kind is unsupported")
    relationship = _valid_collection_attribution_text(
        record.get("provisioning_relationship"), maximum=32,
    )
    if relationship not in COLLECTION_ATTRIBUTION_RELATIONSHIPS:
        raise ValueError("collection attribution provisioning relationship is unsupported")
    observation_time = _valid_collection_attribution_text(
        record.get("observation_time"), maximum=128,
    )
    try:
        parsed_observation_time = dt.datetime.fromisoformat(
            observation_time.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError("collection attribution observation_time is invalid") from exc
    if parsed_observation_time.tzinfo is None:
        raise ValueError("collection attribution observation_time lacks timezone")
    row = record.get("input_row_identity")
    if (
        not isinstance(row, dict)
        or set(row) != {"hostname", "identity_macs"}
        or not isinstance(row.get("hostname"), str)
        or not row["hostname"].strip()
        or not isinstance(row.get("identity_macs"), list)
        or not row["identity_macs"]
    ):
        raise ValueError("collection attribution input row identity is invalid")
    identity_macs = sorted({
        normalize_mac(value) for value in row["identity_macs"]
        if isinstance(value, str)
        and re.fullmatch(r"[0-9a-f]{12}", normalize_mac(value))
    })
    if len(identity_macs) != len(row["identity_macs"]):
        raise ValueError("collection attribution input row MACs are invalid")
    observed = record.get("observed_identity")
    if not isinstance(observed, dict) or set(observed) != {
        "hostname", "interface_macs"
    }:
        raise ValueError("collection attribution observed identity is invalid")
    observed_hostname = _valid_collection_attribution_text(
        observed.get("hostname"), maximum=1024,
    )
    raw_interfaces = observed.get("interface_macs")
    if not isinstance(raw_interfaces, dict) or not raw_interfaces:
        raise ValueError("collection attribution interface identity is invalid")
    interface_macs: dict[str, str] = {}
    for interface, raw_mac in raw_interfaces.items():
        if (
            not isinstance(interface, str)
            or not re.fullmatch(r"[A-Za-z0-9_.:-]+", interface)
        ):
            raise ValueError("collection attribution interface name is invalid")
        mac = normalize_mac(str(raw_mac))
        if not re.fullmatch(r"[0-9a-f]{12}", mac):
            raise ValueError("collection attribution observed MAC is invalid")
        interface_macs[interface] = mac
    return {
        "schema_version": COLLECTION_ATTRIBUTION_STATE_SCHEMA,
        "address": address,
        "source": source,
        "source_kind": source_kind,
        "provisioning_relationship": relationship,
        "observed_identity": {
            "hostname": observed_hostname,
            "interface_macs": dict(sorted(interface_macs.items())),
        },
        "input_row_identity": {
            "hostname": row["hostname"].strip(),
            "identity_macs": identity_macs,
        },
        "observation_time": observation_time,
    }


def collection_attribution_input_digests(
    paths: dict[str, Path], *, project: Path | None = None,
) -> dict[str, str]:
    """Hash every authoritative input by content; mtime is deliberately absent."""
    digests: dict[str, str] = {}
    for label, path in sorted(paths.items()):
        if not isinstance(label, str) or not label or not isinstance(path, Path):
            raise ValueError("collection attribution input mapping is invalid")
        if (
            label == "air_json"
            and project is not None
            and (
                path == ACTIVE_AIR_JSON
                or (
                    ACTIVE_AIR_JSON.is_symlink()
                    and path == active_air_json(ACTIVE_AIR_JSON)
                )
            )
        ):
            digests[label] = _active_air_json_digest(project)
        else:
            content = _read_bounded_regular_text(
                path,
                label=f"归属输入 {label}",
                max_bytes=MAX_ACTIVE_AIR_JSON_BYTES if label == "air_json" else 64 * 1024 * 1024,
            ).encode("utf-8")
            digests[label] = hashlib.sha256(content).hexdigest()
    return digests


def _validate_collection_input_digests(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError("collection attribution input digests are invalid")
    validated: dict[str, str] = {}
    for name, digest in value.items():
        if (
            not isinstance(name, str) or not name
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise ValueError("collection attribution input digest is invalid")
        validated[name] = digest
    return dict(sorted(validated.items()))


def _set_collection_attribution_status(
    status: Optional[dict[str, Any]], *, state: str, reason: str,
    message: str, records_seen: int = 0, records_retained: int = 0,
) -> None:
    if status is None:
        return
    status.clear()
    status.update({
        "status": state,
        "reason": reason,
        "message": message,
        "records_seen": records_seen,
        "records_retained": records_retained,
    })


def collection_attribution_status_warning(status: dict[str, Any]) -> str:
    """Render a stable cycle warning for a discarded attribution cache."""
    if not isinstance(status, dict) or status.get("status") != "discarded":
        return ""
    reason = str(status.get("reason") or "unknown")
    message = str(status.get("message") or "归属缓存已整库丢弃")
    return f"归属缓存 [{reason}]: {message}"


def load_collection_attribution(
    path: Path, devices: list[dict[str, Any]], input_digests: dict[str, str],
    *, status: Optional[dict[str, Any]] = None,
) -> list[dict[str, Any]]:
    """Load and row-reconcile cache state against current authoritative input."""
    current_digests = _validate_collection_input_digests(input_digests)
    try:
        state_metadata = path.lstat()
    except FileNotFoundError:
        _set_collection_attribution_status(
            status, state="discarded", reason="absent",
            message="归属缓存不存在，本周期从空缓存继续",
        )
        return []
    except OSError:
        _set_collection_attribution_status(
            status, state="discarded", reason="unreadable",
            message="归属缓存无法读取，已整库丢弃",
        )
        return []
    if state_metadata.st_size > MAX_COLLECTION_ATTRIBUTION_BYTES:
        _set_collection_attribution_status(
            status, state="discarded", reason="over_capacity",
            message=(
                "归属缓存超过容量上限 "
                f"{MAX_COLLECTION_ATTRIBUTION_BYTES} 字节，已整库丢弃"
            ),
        )
        return []
    try:
        raw_payload = _read_bounded_regular_text(
            path, label="collection attribution state",
            max_bytes=MAX_COLLECTION_ATTRIBUTION_BYTES,
        )
    except (OSError, ValueError):
        # This file is only a cache.  An integrity failure discards it whole;
        # current-cycle evidence still has to re-establish an exact binding.
        _set_collection_attribution_status(
            status, state="discarded", reason="unreadable",
            message="归属缓存无法安全读取，已整库丢弃",
        )
        return []
    try:
        payload = json.loads(raw_payload)
    except (TypeError, ValueError, json.JSONDecodeError):
        _set_collection_attribution_status(
            status, state="discarded", reason="corrupt",
            message="归属缓存不是有效 JSON，已整库丢弃",
        )
        return []
    if (
        not isinstance(payload, dict)
        or set(payload) != {"schema_version", "input_digests", "records"}
        or not isinstance(payload.get("records"), list)
    ):
        _set_collection_attribution_status(
            status, state="discarded", reason="corrupt",
            message="归属缓存结构无效，已整库丢弃",
        )
        return []
    if payload.get("schema_version") != COLLECTION_ATTRIBUTION_STATE_SCHEMA:
        _set_collection_attribution_status(
            status, state="discarded", reason="schema_mismatch",
            message="归属缓存 schema 不受支持，已整库丢弃且不迁移",
        )
        return []
    try:
        _validate_collection_input_digests(payload.get("input_digests"))
    except (TypeError, ValueError):
        _set_collection_attribution_status(
            status, state="discarded", reason="corrupt",
            message="归属缓存输入摘要无效，已整库丢弃",
        )
        return []
    raw_records = payload["records"]
    # A digest change triggers this complete reconciliation.  It is not a
    # global flush: independent rows that remain byte-for-byte true survive.
    current_rows = {
        (
            str(address),
            json.dumps(
                collection_row_identity(device), sort_keys=True,
                separators=(",", ":"),
            ),
        )
        for device in devices
        for address in _device_ips(device)
    }
    validated: list[dict[str, Any]] = []
    addresses: set[str] = set()
    duplicate_addresses: set[str] = set()
    try:
        for raw_record in raw_records:
            record = validate_collection_attribution_record(raw_record)
            key = (
                record["address"],
                json.dumps(
                    record["input_row_identity"], sort_keys=True,
                    separators=(",", ":"),
                ),
            )
            if record["address"] in addresses:
                duplicate_addresses.add(record["address"])
            addresses.add(record["address"])
            if key in current_rows:
                validated.append(record)
    except (TypeError, ValueError):
        _set_collection_attribution_status(
            status, state="discarded", reason="corrupt",
            message="归属缓存记录无效，已整库丢弃",
        )
        return []
    if duplicate_addresses:
        _set_collection_attribution_status(
            status, state="discarded", reason="corrupt",
            message="归属缓存包含重复地址，已整库丢弃",
        )
        return []
    # Referencing current_digests here is intentional: callers must supply a
    # well-formed current fingerprint even though row truth, not equality with
    # an old whole-file digest, determines which independent records survive.
    assert isinstance(current_digests, dict)
    _set_collection_attribution_status(
        status, state="loaded",
        reason=("reconciled" if len(validated) != len(raw_records) else "current"),
        message="归属缓存已按本周期当前清单逐行核对",
        records_seen=len(raw_records), records_retained=len(validated),
    )
    return sorted(validated, key=lambda item: (
        item["address"], item["input_row_identity"]["hostname"].casefold(),
    ))


def persist_collection_attribution(
    path: Path, input_digests: dict[str, str], records: list[dict[str, Any]],
    *, operator: operator_identity.Operator | None = None,
) -> None:
    """Atomically replace private attribution state under the monitor lock.

    operator: the operator a root run acts for; the new state file is handed to it (O11 ②).
    """
    validated_digests = _validate_collection_input_digests(input_digests)
    validated_records = [
        validate_collection_attribution_record(record) for record in records
    ]
    addresses = [record["address"] for record in validated_records]
    if len(set(addresses)) != len(addresses):
        raise ValueError("collection attribution has multiple records for one address")
    payload = {
        "schema_version": COLLECTION_ATTRIBUTION_STATE_SCHEMA,
        "input_digests": validated_digests,
        "records": sorted(validated_records, key=lambda item: (
            item["address"], item["input_row_identity"]["hostname"].casefold(),
        )),
    }
    content = (
        json.dumps(
            payload, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ) + "\n"
    ).encode("utf-8")
    if len(content) > MAX_COLLECTION_ATTRIBUTION_BYTES:
        raise ValueError("collection attribution state is too large")
    path.parent.mkdir(parents=True, exist_ok=True)
    with monitor_pid_lock(path):
        _replace_bytes_durably(path, content, mode=0o600, operator=operator)


def active_device_by_ip(
    devices: list[dict[str, Any]], dhcp_events: list[dict[str, str]]
) -> dict[str, dict[str, Any]]:
    """Resolve a shared management IP to exactly one inventory row by DHCP MAC or Option 61 SN."""
    mac_candidates: dict[str, list[dict[str, Any]]] = {}
    sn_candidates: dict[str, list[dict[str, Any]]] = {}
    for device in devices:
        for mac_plain in _device_identity_mac_values(device):
            mac_candidates.setdefault(mac_plain, []).append(device)
        sn_key = str(device.get("sn") or "").strip().upper()
        if sn_key and not device.get("unbound_identity"):
            sn_candidates.setdefault(sn_key, []).append(device)
    owners: dict[str, dict[str, Any]] = {}
    for event in dhcp_events:
        candidates = mac_candidates.get(event.get("mac_plain", ""), [])
        if not candidates and event.get("sn"):
            candidates = sn_candidates.get(event["sn"].upper(), [])
        if len(candidates) != 1:
            continue
        device = candidates[0]
        event_ip = event.get("ip", "")
        if event_ip and event_ip not in _device_ips(device):
            continue
        owner_ip = event_ip or str(device.get("ip") or "")
        if owner_ip:
            owners[owner_ip] = device
            device.setdefault("dhcp_owner_observation_times", {})[owner_ip] = str(
                event.get("timestamp") or ""
            )
    return owners


def devices_for_switch_collection(
    devices: list[dict[str, Any]], owners: dict[str, dict[str, Any]],
    identity_devices: Optional[list[dict[str, Any]]] = None,
    http_identity_claims: Optional[dict[str, dict[str, Any]]] = None,
    attribution_records: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    """Annotate admission evidence, then return rows with an admissible IP."""
    selected: list[dict[str, Any]] = []
    identity_by_ip = _devices_by_ip(identity_devices or devices)
    http_claims = http_identity_claims or {}
    records_by_address: dict[str, dict[str, Any]] = {}
    for raw_record in attribution_records or []:
        record = validate_collection_attribution_record(raw_record)
        if record["address"] in records_by_address:
            raise ValueError("multiple attribution records for one address")
        records_by_address[record["address"]] = record
    claims_by_device: dict[int, list[dict[str, Any]]] = {}
    for claim in http_claims.values():
        claim_device = _http_claim_device(claim)
        if claim_device is not None:
            claims_by_device.setdefault(id(claim_device), []).append(claim)
    for claims in claims_by_device.values():
        claims.sort(key=lambda item: (
            str(item.get("claimed_at") or ""), str(item.get("ip") or ""),
        ))

    def evidence(
        *, status: str, source: str, source_kind: str,
        applicability: str, address: str,
        observed_identity: Any = None, observation_time: Any = None,
    ) -> dict[str, Any]:
        return {
            "status": status,
            "source": source,
            "source_kind": source_kind,
            "applicability": applicability,
            "address": address,
            "observed_identity": observed_identity,
            "observation_time": observation_time,
        }

    for device in devices:
        addresses = _device_ips(device)
        address_verdicts: list[dict[str, Any]] = []
        selectable = False
        disabled = device.get("ssh_collect_enabled") is False
        for address in addresses:
            claim = http_claims.get(address)
            claim_device = _http_claim_device(claim)
            fallback_claim = (
                claims_by_device.get(id(device), [])[-1]
                if claims_by_device.get(id(device)) else None
            )
            matched_claim = (
                claim if claim_device is device
                else fallback_claim if claim is None else None
            )
            if matched_claim is not None:
                http_status = "matched"
                http_identity = {
                    "hostname": str(device.get("hostname") or ""),
                    "claim_address": str(matched_claim.get("ip") or ""),
                    "holder_mac": str(matched_claim.get("holder_mac") or ""),
                    "requested_mac": str(
                        matched_claim.get("requested_mac") or ""
                    ),
                }
                http_time = matched_claim.get("claimed_at")
            elif claim is None:
                http_status = "missing"
                http_identity = None
                http_time = None
            else:
                http_status = "conflict"
                http_identity = (
                    collection_row_identity(claim_device)
                    if claim_device is not None else None
                )
                http_time = claim.get("claimed_at") if isinstance(claim, dict) else None

            candidates = identity_by_ip.get(address, [])
            if len(candidates) == 1:
                uniqueness_status = "matched"
                unique_identity: Any = collection_row_identity(candidates[0])
            elif candidates:
                uniqueness_status = "ambiguous"
                unique_identity = [
                    collection_row_identity(candidate) for candidate in candidates
                ]
            else:
                uniqueness_status = "missing"
                unique_identity = None

            owner = owners.get(address)
            if owner is None:
                owner_status = "missing"
                owner_identity = None
            elif _same_device_identity(owner, device):
                owner_status = "matched"
                owner_identity = collection_row_identity(owner)
            else:
                owner_status = "conflict"
                owner_identity = collection_row_identity(owner)

            attribution = records_by_address.get(address)
            if attribution is None:
                attribution_status = "missing"
                attribution_identity = None
                attribution_time = None
                attribution_source = "posthoc_identity"
                attribution_source_kind = "device_reported"
                attribution_relationship = "unknown"
            else:
                owner_time = str(
                    (owner or {}).get("dhcp_owner_observation_times", {}).get(
                        address, ""
                    )
                )
                claim_time = str(
                    claim.get("claimed_at") or ""
                    if isinstance(claim, dict) else ""
                )
                attribution_time_value = str(attribution["observation_time"])
                attribution_superseded = any(
                    timestamp
                    and _timestamp_after(timestamp, attribution_time_value)
                    for timestamp in (owner_time, claim_time)
                )
                attribution_status = (
                    "superseded" if attribution_superseded
                    else "verification_required"
                    if attribution["input_row_identity"]
                    == collection_row_identity(device)
                    else "conflict"
                )
                attribution_identity = attribution["observed_identity"]
                attribution_time = attribution["observation_time"]
                attribution_source = attribution["source"]
                attribution_source_kind = attribution["source_kind"]
                attribution_relationship = attribution["provisioning_relationship"]

            paths = {
                "http_claim": evidence(
                    status="not_evaluated" if disabled else http_status,
                    source="http_claim", source_kind="local_observation",
                    applicability="unknown", address=address,
                    observed_identity=http_identity,
                    observation_time=http_time,
                ),
                "ip_uniqueness": evidence(
                    status="not_evaluated" if disabled else uniqueness_status,
                    source="inventory", source_kind="inventory",
                    applicability="applicable", address=address,
                    observed_identity=unique_identity,
                ),
                "dhcp_owner": evidence(
                    status="not_evaluated" if disabled else owner_status,
                    source="dhcp", source_kind="local_observation",
                    applicability="unknown", address=address,
                    observed_identity=owner_identity,
                ),
                "posthoc_identity": evidence(
                    status="not_evaluated" if disabled else attribution_status,
                    source=attribution_source,
                    source_kind=attribution_source_kind,
                    applicability="applicable", address=address,
                    observed_identity=attribution_identity,
                    observation_time=attribution_time,
                ),
            }
            attribution_requires_verification = bool(
                attribution is not None
                and attribution_status != "superseded"
                and len(candidates) > 1
            )
            address_eligible = not disabled and (
                False
                if attribution_requires_verification
                else any(value["status"] == "matched" for value in paths.values())
            )
            if disabled:
                missing_evidence = ["inventory_collection_authority"]
            elif address_eligible:
                missing_evidence = []
            else:
                missing_evidence = [
                    name for name, path_name in (
                        ("http_identity_claim", "http_claim"),
                        ("unique_inventory_address", "ip_uniqueness"),
                        ("dhcp_mac_owner", "dhcp_owner"),
                        ("posthoc_device_identity", "posthoc_identity"),
                    )
                    if paths[path_name]["status"] != "matched"
                ]
            address_verdicts.append({
                "address": address,
                "eligible": address_eligible,
                "provisioning_relationship": attribution_relationship,
                "paths": paths,
                "missing_evidence": missing_evidence,
            })
            selectable = selectable or address_eligible

        device["collection_admission"] = {
            "schema_version": 1,
            "eligible": selectable,
            "input_row_identity": collection_row_identity(device),
            "addresses": address_verdicts,
            "disabled_reason": "ssh_collect_disabled" if disabled else "",
        }
        if device.get("ssh_collect_enabled") is False:
            continue
        if selectable:
            selected.append(device)
    return selected


def _match_shared_address_observation(
    address: str, candidates: list[dict[str, Any]], observation: dict[str, Any],
) -> Optional[dict[str, Any]]:
    observed = observation.get("observed_identity")
    if not isinstance(observed, dict):
        return None
    remote_hostname = str(observed.get("hostname") or "").strip()
    remote_short = remote_hostname.split(".", 1)[0].casefold()
    raw_interfaces = observed.get("interface_macs")
    if not remote_short or not isinstance(raw_interfaces, dict):
        return None
    interface_macs = {
        str(interface): normalize_mac(str(mac))
        for interface, mac in raw_interfaces.items()
        if re.fullmatch(r"[0-9a-f]{12}", normalize_mac(str(mac)))
    }
    matched: list[dict[str, Any]] = []
    for candidate in candidates:
        expected_short = str(candidate.get("hostname") or "").strip().split(
            ".", 1,
        )[0].casefold()
        expected_interface, expected_mac = (
            candidate.get("candidate_identity") or {}
        ).get(address, ("", ""))
        expected_interface = str(expected_interface or "")
        expected_mac = normalize_mac(str(expected_mac or ""))
        if (
            expected_short
            and remote_short == expected_short
            and expected_interface
            and re.fullmatch(r"[0-9a-f]{12}", expected_mac)
            and interface_macs.get(expected_interface) == expected_mac
        ):
            matched.append(candidate)
    return matched[0] if len(matched) == 1 else None


def resolve_shared_address_attributions(
    devices: list[dict[str, Any]], selected: list[dict[str, Any]], probe: Any,
    *, identity_devices: Optional[list[dict[str, Any]]] = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Probe shared addresses against all identity rows, admitting only scope rows."""
    def address_verdict(device: dict[str, Any], address: str) -> Optional[dict[str, Any]]:
        admission = device.get("collection_admission")
        if not isinstance(admission, dict):
            return None
        return next((
            verdict for verdict in admission.get("addresses", [])
            if isinstance(verdict, dict) and verdict.get("address") == address
        ), None)

    scoped_ids = {id(device) for device in devices}
    selected_ids = {id(device) for device in selected}
    grouped = _devices_by_ip(
        identity_devices if identity_devices is not None else devices
    )
    records: list[dict[str, Any]] = []
    attempts: dict[str, dict[str, Any]] = {}
    pending: list[tuple[str, list[dict[str, Any]], bool]] = []
    for address, candidates in sorted(grouped.items()):
        scoped_candidates = [
            candidate for candidate in candidates if id(candidate) in scoped_ids
        ]
        crosses_scope = len(scoped_candidates) != len(candidates)
        prior_binding_needs_verification = any(
            str(candidate.get("ip") or "") != address
            and (
                (address_verdict(candidate, address) or {}).get("paths") or {}
            ).get("posthoc_identity", {}).get("status") == "verification_required"
            for candidate in scoped_candidates
        )
        if (
            len(candidates) < 2
            or (crosses_scope and not any(
                id(candidate) in selected_ids for candidate in scoped_candidates
            ) and not prior_binding_needs_verification)
            or not any(
                candidate.get("ssh_collect_enabled") is not False
                and address_verdict(candidate, address) is not None
                for candidate in scoped_candidates
            )
            or any(
                (address_verdict(candidate, address) or {}).get("eligible") is True
                for candidate in scoped_candidates
            )
        ):
            continue
        pending.append((address, candidates, crosses_scope))

    cross_pending = [address for address, _, cross in pending if cross]
    cross_allowed = set(cross_pending)
    if len(cross_pending) > MAX_CROSS_SCOPE_ATTRIBUTION_PROBES:
        first = (
            int(now_local().timestamp() // 60)
            * MAX_CROSS_SCOPE_ATTRIBUTION_PROBES
        ) % len(cross_pending)
        cross_allowed = {
            cross_pending[(first + index) % len(cross_pending)]
            for index in range(MAX_CROSS_SCOPE_ATTRIBUTION_PROBES)
        }
    for address, candidates, crosses_scope in pending:
        if crosses_scope and address not in cross_allowed:
            attempts[address] = {
                "status": "probe_budget_deferred",
                "source": "posthoc_identity_budget",
                "source_kind": "local_observation",
                "observation_time": now_local().isoformat(timespec="seconds"),
            }
            continue
        raw_observation = probe(address, candidates)
        if not isinstance(raw_observation, dict):
            raw_observation = {}
        source = str(raw_observation.get("source") or "posthoc_identity")
        source_kind = str(
            raw_observation.get("source_kind") or "device_reported"
        )
        observation_time = str(
            raw_observation.get("observation_time")
            or now_local().isoformat(timespec="seconds")
        )
        observed_identity = raw_observation.get("observed_identity")
        probe_status = str(raw_observation.get("status") or "probe_failed")
        matched = (
            _match_shared_address_observation(address, candidates, raw_observation)
            if probe_status == "success" else None
        )
        matched_authorized = bool(
            matched is not None
            and id(matched) in scoped_ids
            and matched.get("ssh_collect_enabled") is not False
            and address_verdict(matched, address) is not None
        )
        terminal_status = (
            "matched" if matched_authorized
            else "out_of_scope_identity" if matched is not None
            and id(matched) not in scoped_ids
            else "not_admitted" if matched is not None
            else "identity_mismatch" if probe_status == "success"
            else probe_status
        )
        attempts[address] = {
            "status": terminal_status,
            "source": source,
            "source_kind": source_kind,
            "observation_time": observation_time,
        }
        record = None
        if matched_authorized:
            record = validate_collection_attribution_record({
                "schema_version": COLLECTION_ATTRIBUTION_STATE_SCHEMA,
                "address": address,
                "source": source,
                "source_kind": source_kind,
                "provisioning_relationship": str(
                    raw_observation.get("provisioning_relationship") or "unknown"
                ),
                "observed_identity": observed_identity,
                "input_row_identity": collection_row_identity(matched),
                "observation_time": observation_time,
            })
            records.append(record)
            if id(matched) not in selected_ids:
                selected.append(matched)
                selected_ids.add(id(matched))
        for candidate in candidates:
            if candidate.get("ssh_collect_enabled") is False:
                continue
            admission = candidate.get("collection_admission")
            if not isinstance(admission, dict):
                continue
            for verdict in admission.get("addresses", []):
                if not isinstance(verdict, dict) or verdict.get("address") != address:
                    continue
                is_match = candidate is matched
                verdict.setdefault("paths", {})["posthoc_identity"] = {
                    "status": (
                        "matched" if is_match
                        else "conflict" if matched is not None
                        else terminal_status
                    ),
                    "source": source,
                    "source_kind": source_kind,
                    "applicability": "applicable",
                    "address": address,
                    "observed_identity": observed_identity,
                    "observation_time": observation_time,
                }
                if is_match and record is not None:
                    verdict["eligible"] = True
                    verdict["missing_evidence"] = []
                    verdict["provisioning_relationship"] = record[
                        "provisioning_relationship"
                    ]
                    admission["eligible"] = True
    return selected, records, attempts


def current_collection_attributions(
    devices: list[dict[str, Any]], prior_records: list[dict[str, Any]],
    new_records: list[dict[str, Any]], attempts: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Retain only current proofs and budget-deferred prior bindings."""
    current_addresses = {
        str(verdict.get("address") or "")
        for device in devices
        for verdict in (
            device.get("collection_admission", {}).get("addresses", [])
            if isinstance(device.get("collection_admission"), dict) else []
        )
        if isinstance(verdict, dict)
        and isinstance(verdict.get("paths"), dict)
        and verdict["paths"].get("posthoc_identity", {}).get("status")
        == "matched"
    }
    deferred_addresses = {
        address for address, result in attempts.items()
        if result.get("status") == "probe_budget_deferred"
    }
    by_address = {
        record["address"]: record for record in prior_records
        if record["address"] in current_addresses | deferred_addresses
    }
    for record in new_records:
        by_address[record["address"]] = record
    return list(by_address.values())


def correlate_server_events(devices: list[dict[str, Any]], dhcp_events: list[dict[str, str]],
                            apache_events: list[dict[str, Any]],
                            identity_devices: Optional[list[dict[str, Any]]] = None,
                            http_identity_claims: Optional[
                                dict[str, dict[str, Any]]
                            ] = None,
                            ) -> dict[str, dict[str, Any]]:
    mac_candidates: dict[str, list[dict[str, Any]]] = {}
    sn_candidates: dict[str, list[dict[str, Any]]] = {}
    for device in devices:
        for mac_plain in _device_identity_mac_values(device):
            mac_candidates.setdefault(mac_plain, []).append(device)
        sn_key = str(device.get("sn") or "").strip().upper()
        if sn_key and not device.get("unbound_identity"):
            sn_candidates.setdefault(sn_key, []).append(device)
    by_ip = _devices_by_ip(devices)
    identity_by_ip = _devices_by_ip(identity_devices or devices)
    owners = active_device_by_ip(identity_devices or devices, dhcp_events)
    http_claims = http_identity_claims or {}
    for event in dhcp_events:
        claim = http_claims.get(event.get("ip", ""))
        if claim is not None:
            if not _event_matches_http_claim(event, claim, source="dhcp"):
                continue
            device = _http_claim_device(claim)
        else:
            candidates = mac_candidates.get(event["mac_plain"], [])
            if not candidates and event.get("sn"):
                candidates = sn_candidates.get(event["sn"].upper(), [])
            device = candidates[0] if len(candidates) == 1 else None
            if device is None and not event["mac_plain"] and not event.get("sn"):
                ip_candidates = by_ip.get(event["ip"], [])
                identity_candidates = identity_by_ip.get(event["ip"], [])
                device = (ip_candidates[0]
                          if len(ip_candidates) == 1 and len(identity_candidates) == 1
                          else None)
        if not device:
            continue
        rma_cutoff = _aware_event_time(device.get("rma_effective_at"))
        if rma_cutoff is not None:
            ev_time = _aware_event_time(event.get("timestamp"))
            if ev_time is None or ev_time < rma_cutoff:
                continue
        device["events"].append({"source": "dhcp", **event})
        kind = event["kind"]
        if kind == "DHCPACK":
            sn_suffix = f" (Option 61 SN={event['sn']})" if event.get("sn") else ""
            set_stage(device, "dhcp", "success", f"DHCPACK {event['ip']}{sn_suffix}", event["timestamp"])
        elif kind == "DHCPNAK":
            set_stage(device, "dhcp", "failed", "收到 DHCPNAK", event["timestamp"])
        else:
            set_stage(device, "dhcp", "running", kind, event["timestamp"])
    for event in apache_events:
        request_path = str(event.get("path") or "").split("?", 1)[0]
        sn_url_match = APACHE_LATEST_YAML_SN_RE.fullmatch(request_path)
        claim = http_claims.get(event["ip"])
        if claim is not None:
            if not _event_matches_http_claim(event, claim, source="apache"):
                continue
            device = _http_claim_device(claim)
        elif sn_url_match is not None and len(sn_candidates.get(sn_url_match.group("sn").upper(), [])) == 1:
            device = sn_candidates[sn_url_match.group("sn").upper()][0]
        else:
            ip_candidates = by_ip.get(event["ip"], [])
            identity_candidates = identity_by_ip.get(event["ip"], [])
            if len(identity_candidates) == 1 and len(ip_candidates) == 1:
                device = ip_candidates[0]
            else:
                owner = owners.get(event["ip"])
                device = next((candidate for candidate in ip_candidates
                               if owner is not None
                               and _same_device_identity(candidate, owner)), None)
        if not device:
            continue
        rma_cutoff = _aware_event_time(device.get("rma_effective_at"))
        if rma_cutoff is not None:
            ev_time = _aware_event_time(event.get("timestamp"))
            if ev_time is None or ev_time < rma_cutoff:
                continue
        path, code = event["path"], event["status"]
        request_path = path.split("?", 1)[0]
        device["events"].append({"source": "apache", **event})
        ok = 200 <= code < 400
        if "ztp-bootstrap" in request_path:
            set_stage(device, "bootstrap", "success" if ok else "failed",
                      f"HTTP {code} {path}", event["timestamp"])
        if "/latest_yaml/" in request_path and request_path.endswith(".yaml"):
            set_stage(device, "config_http", "success" if ok else "failed",
                      f"HTTP {code} {path}", event["timestamp"])
    return owners


# Raw observation only: this frame is not a durable configuration receipt or
# a generation authority. Later stage promotion must bind current local era,
# identity and expected configuration; log presence alone remains insufficient.
MAX_LIVE_CONFIG_BYTES = 8 * 1024 * 1024
MAX_APPLIED_CONFIG_BYTES = 8 * 1024 * 1024
REMOTE_APPLIED_CONFIG_SCRIPT = r'''
printf '__HTTP_MONITOR_APPLIED_V1_BEGIN__\n'
sudo -n -- /usr/local/sbin/http-manual-ztp-applied-config 2>/dev/null
applied_config_rc=$?
printf '\n__HTTP_MONITOR_APPLIED_V1_END__=%s\n' "$applied_config_rc"
'''
REMOTE_LIVE_CONFIG_SCRIPT = r'''
printf '__HTTP_MONITOR_LIVE_V1_BEGIN__\n'
nv config show 2>/dev/null
live_config_rc=$?
printf '\n__HTTP_MONITOR_LIVE_V1_END__=%s\n' "$live_config_rc"
'''


REMOTE_SCRIPT = r'''
set +e
printf '__REMOTE_TIME_START_BEGIN__\n'
date -u '+%s.%N' 2>/dev/null || date -u '+%s' 2>/dev/null || true
printf '__REMOTE_TIME_START_END__\n'
printf '__HOSTNAME_BEGIN__\n'
hostname 2>/dev/null || true
printf '__HOSTNAME_END__\n'
printf '__ETH0_MAC_BEGIN__\n'
cat /sys/class/net/eth0/address 2>/dev/null || true
printf '__ETH0_MAC_END__\n'
printf '__ETH1_MAC_BEGIN__\n'
cat /sys/class/net/eth1/address 2>/dev/null || true
printf '__ETH1_MAC_END__\n'
printf '__SERIAL_NUMBER_BEGIN__\n'
sn_probe=$(decode-syseeprom 2>/dev/null | awk '/0x23/ {print $NF; exit}')
if [ -z "$sn_probe" ]; then
    sn_probe=$(nv show platform 2>/dev/null | awk '/serial-number/ {print $NF; exit}')
fi
printf '%s\n' "$sn_probe"
printf '__SERIAL_NUMBER_END__\n'
printf '__INTERFACE_MACS_BEGIN__\n'
for mac_file in /sys/class/net/*/address; do
    [ -f "$mac_file" ] || continue
    interface=${mac_file%/address}
    interface=${interface##*/}
    mac=$(cat "$mac_file" 2>/dev/null || true)
    [ -n "$interface" ] && [ -n "$mac" ] && printf '%s=%s\n' "$interface" "$mac"
done
printf '__INTERFACE_MACS_END__\n'
printf '__BOOT_ID_BEGIN__\n'
cat /proc/sys/kernel/random/boot_id 2>/dev/null || true
printf '__BOOT_ID_END__\n'
printf '__BOOT_TIME_BEGIN__\n'
awk '/^btime / {print $2; exit}' /proc/stat 2>/dev/null || true
printf '__BOOT_TIME_END__\n'
log_dir=/var/lib/nvidia-ztp/logs
log_pointer="$log_dir/latest-log"
log_pointer_state=absent
latest=""
if [ -e "$log_pointer" ] || [ -L "$log_pointer" ]; then
    log_pointer_state=invalid
    if [ -f "$log_pointer" ] && [ ! -L "$log_pointer" ] &&
       [ "$(stat -c '%U:%a' -- "$log_pointer" 2>/dev/null)" = root:644 ] &&
       [ "$(wc -l < "$log_pointer" 2>/dev/null | tr -d ' ')" = 1 ] &&
       [ "$(wc -c < "$log_pointer" 2>/dev/null | tr -d ' ')" -le 256 ] 2>/dev/null; then
        IFS= read -r pointed_log < "$log_pointer" || pointed_log=""
        case "$pointed_log" in
            ztp-result.log_*) ;;
            *) pointed_log="" ;;
        esac
        case "$pointed_log" in
            *[!A-Za-z0-9._-]*) pointed_log="" ;;
        esac
        candidate="$log_dir/$pointed_log"
        if [ -n "$pointed_log" ] && [ -f "$candidate" ] && [ ! -L "$candidate" ] &&
           [ "$(stat -c '%U:%a' -- "$candidate" 2>/dev/null)" = root:644 ]; then
            latest="$candidate"
            log_pointer_state=valid
        fi
    fi
fi
printf '__ZTP_LOG_POINTER_STATE_BEGIN__\n%s\n__ZTP_LOG_POINTER_STATE_END__\n' "$log_pointer_state"
if [ "$log_pointer_state" = absent ]; then
    for candidate in $(ls -1t "$log_dir"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
if [ "$log_pointer_state" = absent ] && [ -z "$latest" ]; then
    for candidate in $(ls -1t "$HOME"/ztp-result.log_* 2>/dev/null); do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then latest="$candidate"; break; fi
    done
fi
printf '__ZTP_LOG_BEGIN__\n'
if [ -n "$latest" ]; then printf '__FILE__=%s\n' "$latest"; cat -- "$latest"; fi
printf '__ZTP_LOG_END__\n'
printf '__ZTP_LOG_MTIME_BEGIN__\n'
if [ -n "$latest" ]; then stat -c '%Y' -- "$latest" 2>/dev/null || true; fi
printf '__ZTP_LOG_MTIME_END__\n'
printf '__IFRELOAD_BEGIN__\n'
sudo -n journalctl -u ifreload-nvue.service --no-pager -n 120 2>/dev/null || journalctl -u ifreload-nvue.service --no-pager -n 120 2>/dev/null || true
log=$(ls -1t /var/log/ifupdown2/network_config_ifupdown2_* 2>/dev/null | head -n 1)
if [ -n "$log" ]; then sudo -n tail -n 160 "$log" 2>/dev/null || tail -n 160 "$log" 2>/dev/null || true; fi
printf '__IFRELOAD_END__\n'
printf '__FAILED_YAML_BEGIN__\n'
failed=$(ls -1t "$HOME"/ztp-failed-configs/__MAC_PLAIN___*.yaml 2>/dev/null | head -n 1)
if [ -z "$failed" ]; then failed="/tmp/ztp/__MAC_PLAIN__.yaml"; fi
if [ ! -f "$failed" ]; then failed=$(ls -1t /tmp/ztp/*.yaml 2>/dev/null | head -n 1); fi
if [ -n "$failed" ]; then printf '__FILE__=%s\n' "$failed"; cat "$failed"; fi
printf '__FAILED_YAML_END__\n'
''' + REMOTE_LIVE_CONFIG_SCRIPT + REMOTE_APPLIED_CONFIG_SCRIPT + r'''
printf '__REMOTE_TIME_END_BEGIN__\n'
date -u '+%s.%N' 2>/dev/null || date -u '+%s' 2>/dev/null || true
printf '__REMOTE_TIME_END_END__\n'
'''


REMOTE_IDENTITY_PROBE_SCRIPT = r'''
set +e
printf '__HOSTNAME_BEGIN__\n'
hostname 2>/dev/null || true
printf '__HOSTNAME_END__\n'
printf '__ETH0_MAC_BEGIN__\n'
cat /sys/class/net/eth0/address 2>/dev/null || true
printf '__ETH0_MAC_END__\n'
printf '__ETH1_MAC_BEGIN__\n'
cat /sys/class/net/eth1/address 2>/dev/null || true
printf '__ETH1_MAC_END__\n'
printf '__SERIAL_NUMBER_BEGIN__\n'
sn_probe=$(decode-syseeprom 2>/dev/null | awk '/0x23/ {print $NF; exit}')
if [ -z "$sn_probe" ]; then
    sn_probe=$(nv show platform 2>/dev/null | awk '/serial-number/ {print $NF; exit}')
fi
printf '%s\n' "$sn_probe"
printf '__SERIAL_NUMBER_END__\n'
printf '__INTERFACE_MACS_BEGIN__\n'
for mac_file in /sys/class/net/*/address; do
    [ -f "$mac_file" ] || continue
    interface=${mac_file%/address}
    interface=${interface##*/}
    mac=$(cat "$mac_file" 2>/dev/null || true)
    [ -n "$interface" ] && [ -n "$mac" ] && printf '%s=%s\n' "$interface" "$mac"
done
printf '__INTERFACE_MACS_END__\n'
'''


def marker(text: str, name: str) -> str:
    match = re.search(
        rf"__{re.escape(name)}_BEGIN__\n(.*?)__{re.escape(name)}_END__", text, re.S
    )
    return match.group(1).strip() if match else ""


def parse_live_config_observation(text: str) -> dict[str, str]:
    """Retain exact raw bytes of one closed successful live-state frame.

    This transport value carries no success authority on its own. Reject
    ambiguous/truncated framing instead of borrowing logs or older digests.
    The inserted newline before the end marker is framing, not NVUE output.
    """
    empty = {"kind": "invalid", "text": "", "sha256": ""}
    begin = "__HTTP_MONITOR_LIVE_V1_BEGIN__\n"
    end = "\n__HTTP_MONITOR_LIVE_V1_END__="
    if not isinstance(text, str):
        return empty
    if begin not in text and end not in text:
        return {**empty, "kind": "missing"}
    if text.count(begin) != 1 or text.count(end) != 1:
        return empty
    head, _separator, rest = text.partition(begin)
    if head and not head.endswith("\n"):
        return empty
    raw, _separator, tail = rest.partition(end)
    status, separator, _remaining = tail.partition("\n")
    if not separator or not re.fullmatch(r"0|[1-9][0-9]{0,2}", status):
        return empty
    if int(status) > 255:
        return empty
    if status != "0":
        return {**empty, "kind": "failed"}
    try:
        payload = raw.encode("utf-8")
    except UnicodeEncodeError:
        return empty
    if not payload or not raw.strip() or len(payload) > MAX_LIVE_CONFIG_BYTES:
        return empty
    return {"kind": "ok", "text": raw, "sha256": hashlib.sha256(payload).hexdigest()}


def _strip_and_validate_sn_receipt_wire(
    returncode: int,
    payload: str,
    device: dict[str, Any],
    *,
    live_eth0_mac: str = "",
    live_serial: str = "",
) -> tuple[str, str, Optional[str]]:
    """Project `ZTP_APPLIED_CONFIG_V1` containing optional v3.1.22 `sn`/`matched_by` onto V1 `decode_applied_config`."""
    expected_mac = str(device.get("mac_plain") or "").strip()
    expected_sn = str(device.get("sn") or "").strip().upper()
    norm_live_sn = ""
    if live_serial:
        try:
            norm_live_sn = device_identity.normalize_sn(live_serial, allow_empty=True)
        except ValueError:
            norm_live_sn = ""
    if not expected_mac and expected_sn and norm_live_sn == expected_sn and live_eth0_mac:
        expected_mac = normalize_mac(live_eth0_mac)
    if returncode != 0 or "\n---\n" not in payload or not payload.startswith(config_sync_authority.APPLIED_CONFIG_MAGIC + "\n"):
        return payload, expected_mac, None

    header, sep, raw_yaml = payload.partition("\n---\n")
    kept_lines: list[str] = []
    seen_sn: Optional[str] = None
    seen_matched_by: Optional[str] = None
    receipt_mac = ""
    for idx, line in enumerate(header.splitlines()):
        if idx == 0:
            kept_lines.append(line)
            continue
        if "=" not in line:
            return payload, expected_mac, None
        key, val = line.split("=", 1)
        if key == "sn":
            if seen_sn is not None:
                return payload, expected_mac, "duplicate receipt sn"
            try:
                seen_sn = device_identity.validate_serial_number(val)
            except ValueError:
                return payload, expected_mac, "invalid receipt sn"
            continue
        if key == "matched_by":
            if seen_matched_by is not None or val not in {"mac", "sn", "default"}:
                return payload, expected_mac, "invalid receipt matched_by"
            seen_matched_by = val
            continue
        if key == "eth0_mac":
            receipt_mac = normalize_mac(val)
        kept_lines.append(line)

    if expected_sn and seen_sn is not None and seen_sn != expected_sn:
        return payload, expected_mac, "receipt sn disagrees with expected CSV sn"
    if not expected_mac and expected_sn and seen_sn == expected_sn and receipt_mac:
        expected_mac = receipt_mac
    # Rewrite `failed_source_name=sn-<SN>.mode` -> `<eth0_mac>.mode` only after `sn` is verified
    if seen_sn and expected_mac:
        rewritten: list[str] = []
        for ln in kept_lines:
            if ln == f"failed_source_name=sn-{seen_sn}.mode":
                rewritten.append(f"failed_source_name={expected_mac.replace(':', '').lower()}.mode")
            else:
                rewritten.append(ln)
        kept_lines = rewritten
    return "\n".join(kept_lines) + sep + raw_yaml, expected_mac, None


def parse_applied_config_observation(
    text: str,
    device: dict[str, Any],
    *,
    live_eth0_mac: str = "",
    live_serial: str = "",
) -> dict[str, Any]:
    """Read source provenance from this connection, not a completion receipt.

    Decode through the same closed V1 contract as the manual reader. Failure
    cannot borrow a prior connection's receipt or suppress independent live
    collection. No writer, generation, remote operation or clock is minted.
    """
    rejected = config_sync_authority.decode_applied_config(1, "", device.get("mac_plain"))
    begin = "__HTTP_MONITOR_APPLIED_V1_BEGIN__\n"
    end = "\n__HTTP_MONITOR_APPLIED_V1_END__="
    if (not isinstance(text, str) or text.count(begin) != 1 or text.count(end) != 1):
        return {**rejected, "reason": "applied-config-frame-missing-or-ambiguous"}
    head, _separator, rest = text.partition(begin)
    if head and not head.endswith("\n"):
        return {**rejected, "reason": "applied-config-frame-invalid"}
    payload, _separator, tail = rest.partition(end)
    status, separator, _remaining = tail.partition("\n")
    if (not separator or not re.fullmatch(r"0|[1-9][0-9]{0,2}", status)
            or int(status) > 255):
        return {**rejected, "reason": "applied-config-frame-invalid"}
    projected_payload, eff_expected_mac, sn_err = _strip_and_validate_sn_receipt_wire(
        int(status), payload, device, live_eth0_mac=live_eth0_mac, live_serial=live_serial,
    )
    if sn_err is not None:
        return {**rejected, "reason": sn_err}
    try:
        return config_sync_authority.decode_applied_config(
            int(status), projected_payload, eff_expected_mac, max_bytes=MAX_APPLIED_CONFIG_BYTES,
        )
    except UnicodeError:
        return {**rejected, "reason": "applied-config-frame-invalid-encoding"}


def parse_remote_interface_macs(text: str) -> dict[str, str]:
    """Parse the fixed remote probe's interface=MAC records."""
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        interface, separator, raw_mac = line.partition("=")
        interface = interface.strip()
        mac_plain = normalize_mac(raw_mac)
        if (
            separator
            and re.fullmatch(r"[A-Za-z0-9_.:-]+", interface)
            and re.fullmatch(r"[0-9a-f]{12}", mac_plain)
        ):
            parsed[interface] = mac_plain
    return parsed


def monitor_identity_frame_valid(text: str) -> bool:
    """Do not let first-match marker parsing hide a second identity frame."""
    for name in ("HOSTNAME", "ETH0_MAC", "ETH1_MAC"):
        begin, end = f"__{name}_BEGIN__", f"__{name}_END__"
        if text.count(begin) != 1 or text.count(end) != 1:
            return False
        framed = re.findall(
            rf"(?m)^{re.escape(begin)}\n(?:([^\n]*)\n)?{re.escape(end)}(?:\n|$)", text,
        )
        if len(framed) != 1:
            return False
    sn_begin, sn_end = "__SERIAL_NUMBER_BEGIN__", "__SERIAL_NUMBER_END__"
    if sn_begin in text or sn_end in text:
        if text.count(sn_begin) != 1 or text.count(sn_end) != 1:
            return False
        sn_framed = re.findall(
            rf"(?m)^{re.escape(sn_begin)}\n(?:([^\n]*)\n)?{re.escape(sn_end)}(?:\n|$)", text,
        )
        if len(sn_framed) != 1:
            return False
    return True


def _resolve_verified_pure_sn_mac(device: dict[str, Any], result: dict[str, Any]) -> str:
    """REQ24: when CSV `eth0_mac` is empty and `sn` is configured, verify live `SN == expected_sn`
    and bind the session's observed live `eth0` MAC without weakening dual-bound or MAC-bound rows."""
    expected_sn = str(device.get("sn") or "").strip().upper()
    if not expected_sn:
        return ""
    raw_remote_sn = str(result.get("remote_serial") or "").strip()
    if not raw_remote_sn:
        return ""
    try:
        actual_sn = device_identity.normalize_sn(raw_remote_sn, allow_empty=True)
    except ValueError:
        return ""
    if actual_sn != expected_sn:
        return ""
    live_mac = normalize_mac(str(result.get("remote_eth0_mac") or ""))
    return live_mac if re.fullmatch(r"[0-9a-f]{12}", live_mac) else ""


def bind_monitor_live_observation(
    device: dict[str, Any], result: dict[str, Any],
) -> dict[str, Any]:
    """Read-only observation, not a persisted receipt or generation authority.

    The collector's own successful BatchMode connection must provide *both*
    full inventory identity and the raw live digest. Transitional collection
    identities are useful diagnostics but cannot prove intended configuration.
    Never copy a previous device observation into a new result.
    """
    rejected = {
        "schema_version": 1, "source": "monitor_batchmode",
        "batch_identity_verified": False, "hostname": "", "interface": "",
        "transport_ip": "", "mac_plain": "", "live_state_sha256": "",
        "reason": "transport-not-verified",
    }
    if (result.get("kind") != "ok" or type(result.get("returncode")) is not int
            or result["returncode"] != 0
            or result.get("batch_mode_verified") is not True
            or result.get("identity_frame_valid") is not True):
        return rejected
    rejected = {**rejected, "reason": "inventory-identity-not-matched"}
    hostname = str(device.get("hostname") or "").strip()
    remote_hostname = str(result.get("remote_hostname") or "").strip()
    address = result.get("connected_ip")
    if (str(device.get("type") or "").casefold() not in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air", "ib", "nvl"}
            or device.get("unbound_identity", False) is not False
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", hostname)
            or remote_hostname.casefold() != hostname.casefold()
            or not isinstance(address, str) or len(address) > 45):
        return rejected
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return rejected

    expected_sn = str(device.get("sn") or "").strip().upper()
    raw_remote_sn = str(result.get("remote_serial") or "").strip()
    if expected_sn and raw_remote_sn:
        try:
            norm_remote_sn = device_identity.normalize_sn(raw_remote_sn, allow_empty=True)
        except ValueError:
            return {**rejected, "reason": "inventory-sn-invalid"}
        if norm_remote_sn and norm_remote_sn != expected_sn:
            return {**rejected, "reason": "inventory-sn-mismatch"}

    candidates = device.get("candidate_identity", {})
    if not isinstance(candidates, dict):
        return rejected
    pure_sn_live_mac = ""
    if not device.get("csv_identity_macs") and not device.get("mac_plain") and expected_sn:
        pure_sn_live_mac = _resolve_verified_pure_sn_mac(device, result)
        if not pure_sn_live_mac:
            return {**rejected, "reason": "inventory-sn-not-verified"}
        device["mac_plain"] = pure_sn_live_mac
        device["observed_eth0_mac"] = ":".join(pure_sn_live_mac[i : i + 2] for i in range(0, 12, 2))
        device.setdefault("candidate_identity", {})[address] = ("eth0", pure_sn_live_mac)
        candidates = device["candidate_identity"]

    if address in candidates:
        expected = candidates[address]
        if not isinstance(expected, (tuple, list)) or len(expected) != 2:
            return rejected
        interface, raw_expected = expected
    elif address == device.get("ip") or (pure_sn_live_mac and address in set(device.get("ssh_ips") or [])):
        interface, raw_expected = "eth0", device.get("mac_plain")
        if pure_sn_live_mac:
            device.setdefault("candidate_identity", {})[address] = ("eth0", pure_sn_live_mac)
    else:
        return rejected
    # These are the two explicit management identities collected by the
    # fixed remote probe, not a guessed MAC from another interface.
    if (not isinstance(interface, str) or interface not in {"eth0", "eth1"}
            or not isinstance(raw_expected, str)
            or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}", raw_expected)):
        return rejected
    expected_mac = normalize_mac(raw_expected)
    raw_remote = result.get(f"remote_{interface}_mac")
    if (not re.fullmatch(r"[0-9a-f]{12}", expected_mac)
            or not isinstance(raw_remote, str)
            or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}", raw_remote)
            or normalize_mac(raw_remote) != expected_mac):
        return rejected
    rejected = {**rejected, "reason": "live-state-not-verified"}
    live = result.get("live_config_observation")
    if (not isinstance(live, dict) or set(live) != {"kind", "text", "sha256"}
            or live["kind"] != "ok" or not isinstance(live["text"], str)):
        return rejected
    try:
        payload = live["text"].encode("utf-8")
    except UnicodeEncodeError:
        return rejected
    if not live["text"].strip() or len(payload) > MAX_LIVE_CONFIG_BYTES:
        return rejected
    digest = hashlib.sha256(payload).hexdigest()
    if live["sha256"] != digest:
        return rejected
    return {
        **rejected, "batch_identity_verified": True, "hostname": hostname,
        "interface": interface, "transport_ip": address, "mac_plain": expected_mac,
        "live_state_sha256": digest, "reason": "",
    }


def bind_monitor_applied_source_observation(
    device: dict[str, Any], result: dict[str, Any],
) -> dict[str, Any]:
    """Necessary source evidence only; never copy an old observation or era."""
    rejected = {
        "schema_version": 1, "source": "monitor_bootstrap_applied",
        "source_receipt_verified": False, "hostname": "", "mac_plain": "",
        "raw_sha256": "", "source_fingerprint": "", "reason": "source-not-verified",
    }
    fresh_live = bind_monitor_live_observation(device, result)
    if fresh_live["batch_identity_verified"] is not True:
        return {**rejected, "reason": "source-session-identity-not-verified"}
    mac = device.get("mac_plain") or fresh_live.get("mac_plain")
    remote_mac = result.get("remote_eth0_mac")
    mac_pattern = r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}"
    if (not isinstance(mac, str) or not re.fullmatch(mac_pattern, mac)
            or not isinstance(remote_mac, str) or not re.fullmatch(mac_pattern, remote_mac)
            or normalize_mac(mac) != normalize_mac(remote_mac)):
        return {**rejected, "reason": "source-primary-identity-not-matched"}
    source = result.get("applied_config_observation")
    if (not isinstance(source, dict)
            or set(source) != {"trusted", "fingerprint", "reason", "receipt", "raw_yaml"}
            or source["trusted"] is not True or source["reason"] != ""
            or not isinstance(source["raw_yaml"], str) or not isinstance(source["receipt"], dict)
            or any(not isinstance(key, str) or not isinstance(value, str)
                   for key, value in source["receipt"].items())):
        return rejected
    # Revalidate the complete helper contract and own raw bytes before the
    # bounded report projection; a forged trusted flag/fingerprint is not proof.
    wire = (config_sync_authority.APPLIED_CONFIG_MAGIC + "\n"
            + "\n".join(key + "=" + value for key, value in sorted(source["receipt"].items()))
            + "\n---\n" + source["raw_yaml"])
    projected_wire, eff_mac, sn_err = _strip_and_validate_sn_receipt_wire(
        0, wire, device, live_eth0_mac=str(remote_mac), live_serial=str(result.get("remote_serial") or ""),
    )
    if sn_err is not None:
        return {**rejected, "reason": sn_err}
    try:
        checked = config_sync_authority.decode_applied_config(
            0, projected_wire, eff_mac or mac, max_bytes=MAX_APPLIED_CONFIG_BYTES,
        )
    except (UnicodeError, ValueError, TypeError):
        return rejected
    if checked["trusted"] is not True or checked["fingerprint"] != source["fingerprint"]:
        return rejected
    return {**rejected, "source_receipt_verified": True, "hostname": device["hostname"],
            "mac_plain": normalize_mac(eff_mac or mac), "raw_sha256": checked["receipt"]["raw_sha256"],
            "source_fingerprint": checked["fingerprint"], "reason": ""}


class _MethodNvueLoader(MacStringSafeLoader):
    """Preserve MAC scalars and reject duplicate keys without global mutation."""


_MethodNvueLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    GlobalSafeLoader.yaml_constructors[yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG],
)


def _method_nvue_state(text: str) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > MAX_LIVE_CONFIG_BYTES:
        raise ValueError("method NVUE input is missing or oversized")
    blocks = []

    def extract(value):
        if isinstance(value, list):
            for item in value:
                extract(item)
        elif isinstance(value, dict) and "set" in value:
            if not isinstance(value["set"], dict) or not value["set"]:
                raise ValueError("method NVUE set is empty or malformed")
            blocks.append(value["set"])

    for document in yaml.load_all(text, Loader=_MethodNvueLoader):
        extract(document)
    if not blocks:
        raise ValueError("method NVUE has no effective set block")
    merged = {}
    for block in blocks:
        merged = deep_merge_nvue(merged, block)
    normalized = normalize_nvue_selectors(merged)
    removed = object()

    def observable(value, path=()):
        # Password hashes are not observable from config show. Only that leaf
        # and parents emptied solely by its removal are excluded; DNS, NTP,
        # timezone, SSH keys and every other requested field remain checked.
        if isinstance(value, dict):
            result, dropped = {}, False
            for key, child in value.items():
                if key == "hashed-password" and len(path) == 4 and path[:3] == ("system", "aaa", "user"):
                    dropped = True
                    continue
                filtered = observable(child, (*path, str(key)))
                if filtered is removed:
                    dropped = True
                else:
                    result[key] = filtered
            return removed if dropped and not result else result
        if isinstance(value, list):
            return [observable(item, (*path, str(index))) for index, item in enumerate(value)]
        if value is None or type(value) in {str, bool, int, float}:
            return value
        return str(value)

    value = observable(normalized)
    if value is removed or not value:
        raise ValueError("method NVUE has no observable requested state")
    json.dumps(value, allow_nan=False)
    return value


def _method_requested_state_matches(expected, current) -> bool:
    """Check every requested field; extra live defaults are not an application."""
    if isinstance(expected, dict):
        return isinstance(current, dict) and all(
            key in current and _method_requested_state_matches(value, current[key])
            for key, value in expected.items()
        )
    if isinstance(expected, list):
        return (isinstance(current, list) and len(expected) == len(current)
                and all(_method_requested_state_matches(a, b) for a, b in zip(expected, current)))
    return type(expected) is type(current) and expected == current


def bind_monitor_method_configuration(
    device: dict[str, Any], result: dict[str, Any], expected_text: str,
) -> dict[str, Any]:
    """Pure necessary proof: caller must bind expected input and local era.

    No directory, generation, prior report, stage or wall-clock promotion is
    performed. A valid helper is only provenance: this session's live values
    must actually contain every observable field from the bound current input.
    """
    rejected = {"config_verified": False, "input_sha256": "", "live_state_sha256": "",
                "source_receipt_sha256": "", "reason": "method-current-configuration-not-verified"}
    if device.get("config_method") != "ztp":
        return rejected
    fresh = bind_monitor_live_observation(device, result)
    source = bind_monitor_applied_source_observation(device, result)
    if fresh["batch_identity_verified"] is not True or source["source_receipt_verified"] is not True:
        return rejected
    try:
        expected_digest = hashlib.sha256(expected_text.encode("utf-8")).hexdigest()
        if source["raw_sha256"] != expected_digest:
            return {**rejected, "reason": "method-current-input-not-applied"}
        expected = _method_nvue_state(expected_text)
        current = _method_nvue_state(result["live_config_observation"]["text"])
        if (expected.get("system", {}).get("hostname") != device.get("hostname")
                or not _method_requested_state_matches(expected, current)):
            return {**rejected, "reason": "method-current-live-configuration-drift"}
    except (ValueError, TypeError, AttributeError, UnicodeError, RecursionError, yaml.YAMLError):
        return {**rejected, "reason": "method-configuration-input-invalid-or-ambiguous"}
    return {**rejected, "config_verified": True, "input_sha256": expected_digest,
            "live_state_sha256": fresh["live_state_sha256"],
            "source_receipt_sha256": source["source_fingerprint"], "reason": ""}


METHOD_INPUT_DRIFT = {
    "01-global.yaml": "method current project input drift：01-global.yaml 自 load 后已变，需重新 load",
    "02-devices_config.csv": "method current project input drift：02-devices_config.csv 自 load 后已变，需重新 load"
                             "（ib.csv/eth.csv/nvsw.csv 默认链接到它）",
}


class _CurrentGlobalDigestDrift(ValueError):
    """Current-release identity was valid but its bound global bytes changed."""


def finish_monitor_method_cycle(
    device: dict[str, Any], result: dict[str, Any], root: Path,
    ticket: dict[str, Any], expected_text: str, *, input_error: str = "",
) -> None:
    """Finish only the local boundary captured before this collector session.

    The caller must capture/recheck its current release-bound expected input.
    This routine never obtains an era from reporter time or an old report.
    Configuration success does not synthesize any other ZTP stage.
    """
    fresh = bind_monitor_live_observation(device, result)
    source = bind_monitor_applied_source_observation(device, result)
    device["configuration_observation"] = fresh
    device["configuration_source_observation"] = source
    compared = bind_monitor_method_configuration(device, result, expected_text)
    matched = False
    reason = compared["reason"]
    if not compared["config_verified"] and input_error in METHOD_INPUT_DRIFT.values():
        reason = input_error
    try:
        config_sync_authority.decode_method_journal(
            config_sync_authority.wire(ticket), ticket["source_identity"],
        )
        if ticket["trigger_source"] != "ztp_monitor_cycle" or ticket["hostname"] != device["hostname"]:
            raise ValueError("method collector ticket is not its own ZTP source")
        receipt = {key: ticket[key] for key in (
            "hostname", "generation", "source_identity", "operation_id", "trigger_id", "trigger_source")}
        receipt.update(schema_version=2, record_type="configuration_method", type=device["type"],
                       config_method=device["config_method"], state="failed", reason=reason)
        if compared["config_verified"] is True:
            receipt.update(state="success", batch_identity_verified=True, config_verified=True,
                           interface=fresh["interface"], transport_ip=fresh["transport_ip"],
                           mac_plain=fresh["mac_plain"], live_state_sha256=compared["live_state_sha256"],
                           input_sha256=compared["input_sha256"], source_receipt_sha256=compared["source_receipt_sha256"])
        config_sync_authority.finish_method(root, ticket, receipt)
        # Secure post-publication reader checks the held current era and image;
        # another writer's new boundary or any persistence fault cannot qualify.
        current = config_sync_authority.read_method_receipt(root, device["hostname"])
        if receipt["state"] == "success" and current != receipt:
            raise ValueError("method receipt changed after publication")
        device["configuration_method_authority"] = receipt
        matched = config_sync_authority.monitor_method_observation_allows_completion(device)
        if receipt["state"] == "success" and not matched:
            raise ValueError("method receipt is not this observer's own current evidence")
    except (OSError, ValueError, TypeError, KeyError, UnicodeError) as exc:
        reason = str(exc)
        device["configuration_method_authority"] = {"state": "veto", "reason": reason}
        try:
            config_sync_authority.revoke_method(root, device["hostname"], expected=ticket)
        except (OSError, ValueError, TypeError, KeyError, UnicodeError):
            pass  # Never repair uncertain storage or withdraw a different era.
    observed_at = str(result.get("observed_at") or device.get("observed_at") or "")
    if matched:
        if device["stages"]["config_apply"]["status"] != "failed":
            device["stages"]["config_apply"] = stage(
                "success", "当前方法代次与本次身份/live 配置一致", observed_at, device.get("ztp_round", 0),
            )
    elif not config_sync_authority.monitor_current_config_sync_allows_application(device):
        if device["stages"]["config_apply"]["status"] != "failed":
            set_stage(device, "config_apply", "warning", "当前方法配置不可晋升：" + reason, observed_at)


def apply_current_initial_method_authority(
    device: dict[str, Any], root: Path, expected: Optional[dict[str, Any]],
    observation: dict[str, Any], expected_input_sha256: str,
    *, read_only: bool = False,
) -> None:
    """Consume a pre-session local era and independently observed initial input.

    Caller must capture/recheck its current project profile and perform the
    fresh initial-setup observer in this cycle. Never feed a saved report as
    observation. This consumer does not begin a writer or synthesize nine
    stages; it can withdraw only the exact completed era captured beforehand.
    """
    hostname = device["hostname"]
    device["configuration_method_observation"] = copy.deepcopy(observation)
    device["configuration_observation"] = {
        "schema_version": 1, "source": "monitor_batchmode", "batch_identity_verified": False,
        "hostname": "", "interface": "", "transport_ip": "", "mac_plain": "",
        "live_state_sha256": "", "reason": "initial-method-observation-not-verified",
    }
    matched = False
    reason = "initial-method-current-era-not-verified"
    try:
        if not isinstance(expected, dict):
            raise ValueError("initial method has no captured writer era")
        config_sync_authority.decode_method_journal(config_sync_authority.wire(expected), expected["source_identity"])
        if (expected["hostname"] != hostname or expected["state"] != "success"
                or expected["trigger_source"] != "initial_setup_managed"
                or config_sync_authority.read_method_current(root, hostname) != expected):
            raise ValueError("initial method current era changed or is not completed")
        receipt = config_sync_authority.read_method_receipt(root, hostname)
        if (not config_sync_authority.initial_method_observation_verified(device, observation)
                or observation["input_sha256"] != expected_input_sha256):
            raise ValueError("initial method own observation does not match current inputs")
        device["configuration_observation"] = {
            "schema_version": 1, "source": "monitor_batchmode", "batch_identity_verified": True, "reason": "",
            **{field: observation[field] for field in (
                "hostname", "interface", "transport_ip", "mac_plain", "live_state_sha256")},
        }
        device["configuration_method_authority"] = receipt
        if not config_sync_authority.monitor_method_observation_allows_completion(device):
            raise ValueError("initial method receipt differs from this cycle's own observation")
        if (config_sync_authority.read_method_receipt(root, hostname) != receipt
                or config_sync_authority.read_method_current(root, hostname) != expected):
            raise ValueError("initial method era or receipt changed after held read")
        matched = True
    except (OSError, ValueError, TypeError, KeyError, UnicodeError) as exc:
        reason = str(exc)
        device["configuration_method_authority"] = {"state": "veto", "reason": reason}
        if not read_only and isinstance(expected, dict) and expected.get("state") == "success":
            try:
                config_sync_authority.revoke_method(root, hostname, expected=expected)
            except (OSError, ValueError, TypeError, KeyError, UnicodeError):
                pass  # Unsafe/uncertain storage is a veto, never a repair opportunity.
    if device["stages"]["config_apply"]["status"] != "failed":
        device["stages"]["config_apply"] = stage(
            "success" if matched else "warning", "本轮 initial-setup 身份与配置一致" if matched else reason,
            str(device.get("observed_at") or ""), device.get("ztp_round", 0),
        )


def _method_release_text(project: Path, relative: Path, operator_uid: int | None = None) -> str:
    """Bounded held-descriptor read of an owned, immutable release member.

    Published inputs may be 0644, unlike private receipts. Ancestors below
    the resolved project must be non-link directories; leaves must be owned,
    single-link regular files. NONBLOCK prevents a substituted FIFO hanging
    the collector. Rebinding or an in-place edit rejects this observation.
    Owned means owned by the operator a root run acts for (operator_uid; I-006 scheme item 2, v3.1.2 WP-12),
    else by the running user.
    """
    if relative.is_absolute() or not relative.parts or any(p in {".", ".."} for p in relative.parts):
        raise ValueError("method release path is not canonical")
    owner = os.getuid() if operator_uid is None else operator_uid
    descriptors, edges = [], []
    identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    try:
        parent = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        descriptors.append(parent)
        root_before = os.fstat(parent)
        if root_before.st_uid != owner or root_before.st_mode & 0o022:
            raise ValueError("method project root is not privately owned")
        root_descriptor = parent
        for part in relative.parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            descriptors.append(child)
            before = os.fstat(child)
            if before.st_uid != owner or before.st_mode & 0o022:
                raise ValueError("method release ancestor is not privately owned")
            edges.append((parent, part, child, identity(before)))
            parent = child
        name = relative.name
        leaf = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        descriptors.append(leaf)
        before = os.fstat(leaf)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != owner or before.st_mode & 0o022
                or not 0 < before.st_size <= MAX_LIVE_CONFIG_BYTES):
            raise ValueError("method release member is unsafe or outside its byte bound")
        chunks, remaining = [], before.st_size + 1
        while remaining:
            chunk = os.read(leaf, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if (len(data) != before.st_size or identity(os.fstat(leaf)) != identity(before)
                or identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity(before)):
            raise ValueError("method release member changed during observation")
        for ancestor, part, held, captured in edges:
            if identity(os.fstat(held)) != captured or identity(os.stat(part, dir_fd=ancestor, follow_symlinks=False)) != captured:
                raise ValueError("method release ancestor changed during observation")
        if (identity(os.fstat(root_descriptor)) != identity(root_before)
                or identity(os.stat(project, follow_symlinks=False)) != identity(root_before)):
            raise ValueError("method project root changed during observation")
        return data.decode("utf-8")
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def capture_monitor_method_input(project: Path, device: dict[str, Any], release: dict[str, str],
                                 operator_uid: int | None = None) -> dict[str, str]:
    """Capture current parent -> child -> own YAML; never trust helper input.

    Called before AND after the actual session. A generation can qualify only
    when these exact bindings remain equal, including the current CSV and
    global input, latest target, marker and child manifest.
    """
    project = project.resolve(strict=True)
    parent_path = Path("99-output-ztp/current-release.json")
    parent_text = _method_release_text(project, parent_path, operator_uid)

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate method release JSON key")
            result[key] = value
        return result

    parent = json.loads(parent_text, object_pairs_hook=unique_object)
    try:
        current_release = load_release_identity(project)
    except _CurrentGlobalDigestDrift as exc:
        raise ValueError(METHOD_INPUT_DRIFT["01-global.yaml"]) from exc
    if current_release != release or parent.get("release_id") != release["release_id"]:
        raise ValueError("method current parent identity changed")
    global_raw_bytes = _method_release_text(project, Path("01-global.yaml"), operator_uid).encode("utf-8")
    ok_global, both_pure_monitor, _reason_global = verify_committed_global_yaml_equivalence(
        project, parent, global_raw_bytes,
    )
    if not ok_global:
        raise ValueError(METHOD_INPUT_DRIFT["01-global.yaml"])
    devices_raw_bytes = _method_release_text(project, Path("02-devices_config.csv"), operator_uid).encode("utf-8")
    projected_csv_domains: Optional[dict[str, Any]] = None
    if hashlib.sha256(devices_raw_bytes).hexdigest() != parent["inputs"].get("devices"):
        try:
            projected_csv_domains = verify_pure_monitor_devices_csv_equivalence(
                project, parent, devices_raw_bytes, both_pure_monitor=both_pure_monitor,
            )
        except ValueError as exc:
            raise ValueError(METHOD_INPUT_DRIFT["02-devices_config.csv"]) from exc
    component_name, output_name = (("nvos", "99-output-ib_nvl") if device.get("type") in {"ib", "nvl"}
                                   else ("cumulus", "99-output-eth"))
    component = parent["components"].get(component_name)
    if not isinstance(component, dict):
        raise ValueError("method current child component missing")
    relative = Path(component.get("release_dir") or "")
    if (relative.is_absolute() or len(relative.parts) != 2 or relative.parts[0] != output_name
            or any(p in {".", ".."} for p in relative.parts)):
        raise ValueError("method child release path invalid")
    latest = project / output_name / "latest"
    target = latest.resolve(strict=True)
    if target != project / relative:
        raise ValueError("method child latest is not the current parent generation")
    manifest_text = _method_release_text(project, relative / "release-manifest.json", operator_uid)
    marker = _method_release_text(project, relative / ".published-complete", operator_uid)
    if (hashlib.sha256(manifest_text.encode()).hexdigest() != component.get("manifest_sha256")
            or hashlib.sha256(marker.encode()).hexdigest() != component.get("published_marker_sha256")):
        raise ValueError("method child manifest/marker drift")
    manifest = json.loads(manifest_text, object_pairs_hook=unique_object)
    if manifest.get("release_id") != component.get("release_id"):
        raise ValueError("method child release identity drift")
    hostname = device["hostname"]
    filename = hostname + ".yaml"
    if Path(filename).name != filename:
        raise ValueError("method hostname is not a single path component")
    selected = []
    for label, rows in (("child", manifest.get("devices")), ("parent", parent.get("inventory"))):
        if not isinstance(rows, list):
            raise ValueError("method release inventory missing")
        matches = [row for row in rows if isinstance(row, dict) and row.get("hostname") == hostname]
        if len(matches) != 1 or matches[0].get("type") != device["type"]:
            raise ValueError("method release device binding ambiguous")
        selected.append(matches[0])
    child, inventory = selected
    macs = (
        device.get("csv_identity_macs")
        if "csv_identity_macs" in device
        else (device.get("identity_macs") or {"eth0": device.get("mac_plain") or ""})
    )
    ref_inventory = inventory
    if projected_csv_domains is not None:
        proj_map = projected_csv_domains.get("identity_by_hostname") or {}
        proj_rec = proj_map.get(hostname.casefold())
        if not isinstance(proj_rec, dict):
            raise ValueError("method release device binding ambiguous")
        ref_inventory = proj_rec
    for interface in ("eth0", "eth1"):
        if normalize_mac(macs.get(interface) or "") != normalize_mac(ref_inventory.get(interface + "_mac") or ""):
            raise ValueError("method current inventory MAC differs")
    csv_sn = str(device.get("csv_sn") if "csv_sn" in device else (device.get("sn") or "")).strip().upper()
    inv_sn = str(ref_inventory.get("sn") or "").strip().upper()
    if inv_sn and csv_sn != inv_sn:
        raise ValueError("method current inventory SN differs")
    if child.get("config") != filename:
        raise ValueError("method current own YAML path differs")
    text = _method_release_text(project, relative / filename, operator_uid)
    digest = hashlib.sha256(text.encode()).hexdigest()
    if digest != child.get("config_sha256"):
        raise ValueError("method current own YAML hash differs")
    if latest.resolve(strict=True) != target or _method_release_text(project, parent_path, operator_uid) != parent_text:
        raise ValueError("method release binding changed during capture")
    captured_result = {"text": text, "input_sha256": digest, "parent_sha256": hashlib.sha256(parent_text.encode()).hexdigest(),
                       "manifest_sha256": component["manifest_sha256"], "release_dir": str(relative)}
    if projected_csv_domains is not None:
        captured_result["devices_identity_sha256"] = str(projected_csv_domains["devices_identity_sha256"])
    return captured_result


def apply_current_config_sync_authority(
    device: dict[str, Any], result: dict[str, Any], root: Path,
    expected: Optional[dict[str, Any]], *, read_only: bool = False,
) -> None:
    """Reconcile an observation with a local era captured BEFORE collection.

    A monitor can withdraw that exact era on a failed observation, never mint
    one from reporter time or revoke a different writer's newer era. A config
    sync receipt proves configuration only, not a new nine-stage ZTP completion.
    """
    hostname = str(device.get("hostname") or "")
    fresh = bind_monitor_live_observation(device, result)
    current = None
    reason = "current-generation-not-verified"
    receipt = None
    matched = False
    can_revoke = False
    try:
        current = config_sync_authority.read_current(root, hostname)
        if current is None and expected is None:
            # No config-sync history: do not fabricate a config-sync era for
            # a bootstrap or initial-setup workflow.
            return
        if not isinstance(expected, dict) or current is None:
            raise ValueError("configuration era was not captured before collection")
        config_sync_authority.decode_journal(
            config_sync_authority.wire(expected), current["source_identity"],
        )
        if current != expected:
            raise ValueError("configuration era changed during collection")
        if current["state"] != "success" or current["veto"] is not False:
            raise ValueError("current configuration era is pending or vetoed")
        can_revoke = result.get("kind") not in {"not-collected", "ssh_disabled"}
        candidates = []
        for path in root.glob("*/*/result.json"):
            if path.parent.name.casefold() != hostname.casefold():
                continue
            candidate = config_sync_authority.read_current_receipt(root, hostname, path)
            if candidate is not None:
                candidates.append(candidate)
                if len(candidates) > 1:
                    break
        if len(candidates) != 1:
            raise ValueError("current receipt is missing or ambiguous")
        receipt = candidates[0]
        if (fresh["batch_identity_verified"] is not True
                or receipt["type"] != str(device.get("type") or "").casefold()
                or any(fresh[field] != receipt[field] for field in (
                    "hostname", "interface", "transport_ip", "live_state_sha256",
                ))):
            raise ValueError("fresh BatchMode identity/live state disagrees with current receipt")
        if config_sync_authority.read_current(root, hostname) != expected:
            raise ValueError("configuration era changed after receipt observation")
        matched = True
        reason = ""
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        reason = str(exc)
        if can_revoke and not read_only:
            try:
                # Compare inside the actual single-writer lock; a different
                # new era appearing here is retained and must not be revoked.
                config_sync_authority.revoke(root, hostname, expected=expected)
            except (OSError, ValueError, TypeError, UnicodeError) as revoke_error:
                reason += "; revoke uncertain: " + str(revoke_error)
    device["configuration_authority"] = {
        "schema_version": 1, "source": "local_config_sync_authority",
        "observation_source": "monitor_batchmode", "state": "success" if matched else "veto",
        "veto": not matched, "generation": current["generation"] if current else 0,
        "source_identity": current["source_identity"] if current else "",
        "live_state_sha256": fresh["live_state_sha256"] if matched else "",
        "reason": reason,
    }
    observed_at = str(result.get("observed_at") or device.get("observed_at") or "")
    apply_status = (
        "failed" if device["stages"]["config_apply"]["status"] == "failed"
        else "success" if matched else "warning"
    )
    complete_status = (
        "failed" if device["stages"]["complete"]["status"] == "failed" else "warning"
    )
    device["stages"]["config_apply"] = stage(
        apply_status,
        "当前本地配置代次与本次 BatchMode/live 观察一致" if matched else "当前配置代次不可晋升：" + reason,
        observed_at, device.get("ztp_round", 0) if matched else 0,
    )
    # Even a matching replace-config receipt does not re-execute DHCP,
    # bootstrap/version/key installation, or provide a new ZTP FINISH receipt.
    device["stages"]["complete"] = stage(
        complete_status, "配置同步收据不是本轮九阶段 ZTP 完成收据", observed_at,
    )
    device["issues"].append({
        "code": "CONFIG_SYNC_NOT_ZTP_COMPLETION" if matched else "CONFIG_SYNC_CURRENT_VETO",
        "severity": "warning", "message": device["stages"]["complete"]["detail"] if matched else reason,
        "timestamp": observed_at,
    })


def probe_shared_address_identity(
    address: str, candidates: list[dict[str, Any]], timeout: int,
    identity: Optional[Path], known_hosts: Path,
) -> dict[str, Any]:
    """Perform one unresolved identity-only SSH attempt for a shared address."""
    observed_at = now_local().isoformat(timespec="seconds")
    users = {
        str(candidate.get("ssh_user") or "").strip()
        for candidate in candidates
    }
    if len(users) != 1 or not next(iter(users), ""):
        return {
            "status": "probe_unavailable", "source": "ssh-posthoc",
            "source_kind": "device_reported", "address": address,
            "observation_time": observed_at, "observed_identity": None,
        }
    user = next(iter(users))
    command = [
        "ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout}",
        "-o", "StrictHostKeyChecking=accept-new", "-o",
        f"UserKnownHostsFile={known_hosts}", "-o", "LogLevel=ERROR",
    ]
    if identity:
        command += ["-i", str(identity)]
    command += [
        f"{user}@{address}",
        "sh -c " + shlex.quote(REMOTE_IDENTITY_PROBE_SCRIPT),
    ]
    result = run_command(command, timeout=timeout + 12)
    if result["returncode"] != 0:
        return {
            "status": "probe_failed", "source": "ssh-posthoc",
            "source_kind": "device_reported", "address": address,
            "observation_time": observed_at, "observed_identity": None,
        }
    hostname = marker(result["stdout"], "HOSTNAME").splitlines()
    interface_macs = parse_remote_interface_macs(
        marker(result["stdout"], "INTERFACE_MACS")
    )
    if not hostname or not hostname[0].strip() or not interface_macs:
        return {
            "status": "identity_incomplete", "source": "ssh-posthoc",
            "source_kind": "device_reported", "address": address,
            "observation_time": observed_at, "observed_identity": None,
        }
    return {
        "status": "success", "source": "ssh-posthoc",
        "source_kind": "device_reported", "address": address,
        "provisioning_relationship": "unknown",
        "observation_time": observed_at,
        "observed_identity": {
            "hostname": hostname[0].strip(),
            "interface_macs": interface_macs,
        },
    }


def static_secondary_probe_error(
    device: dict[str, Any], candidate: str, result: dict[str, Any],
) -> str:
    """Return a bounded reason unless a static alternate belongs to this device."""
    if result.get("returncode") != 0:
        return str(result.get("stderr") or "SSH failed").strip() or "SSH failed"
    remote_hostname = marker(str(result.get("stdout") or ""), "HOSTNAME")
    remote_short = remote_hostname.splitlines()[0].strip().split(".", 1)[0].casefold() \
        if remote_hostname else ""
    expected_short = str(device.get("hostname") or "").strip().split(
        ".", 1,
    )[0].casefold()
    if not remote_short or (expected_short and remote_short != expected_short):
        return "hostname mismatch"
    expected_interface, expected_mac = (device.get("candidate_identity") or {}).get(
        candidate, ("", ""),
    )
    expected_interface = str(expected_interface or "")
    expected_mac = normalize_mac(str(expected_mac or ""))
    if expected_interface not in {"eth0", "eth1"} or not expected_mac:
        return "missing static management identity"
    remote_mac = normalize_mac(marker(
        str(result.get("stdout") or ""), expected_interface.upper() + "_MAC",
    ))
    if remote_mac != expected_mac:
        return f"{expected_interface} MAC mismatch"
    return ""


def host_key_commands(device: dict[str, Any], stderr: str, known_hosts: Path) -> list[str]:
    targets = [device["hostname"], *device.get("ssh_ips", [device["ip"]])]
    commands = []
    for target in targets:
        if target:
            commands.append(f"ssh-keygen -f {shlex.quote(str(known_hosts))} -R {shlex.quote(target)}")
    match = re.search(r"Offending .* key in ([^:]+):(\d+)", stderr)
    if match:
        commands.insert(0, f"# 冲突位置: {match.group(1)}:{match.group(2)}")
    return commands


def refresh_air_host_keys(device: dict[str, Any], known_hosts: Path) -> list[str]:
    """Remove stale AIR entries after a simulation reset, serialized for parallel collectors."""
    removed: list[str] = []
    hostname = device.get("hostname", "")
    targets = list(dict.fromkeys(
        target for target in (
            hostname, hostname.casefold(), *device.get("ssh_ips", [device.get("ip", "")])
        ) if target
    ))
    with _KNOWN_HOSTS_LOCK:
        for target in targets:
            result = run_command(
                ["ssh-keygen", "-f", str(known_hosts), "-R", target], timeout=8
            )
            if result["returncode"] == 0:
                removed.append(target)
    return removed


def collect_switch(device: dict[str, Any], timeout: int, identity: Optional[Path],
                   known_hosts: Path) -> dict[str, Any]:
    # ``devices_for_switch_collection`` is the normal caller-side gate, but
    # keep the transport primitive fail-closed as well.  Runtime DHCP rows for
    # a genuinely unknown platform must never become SSH probes merely because
    # a future caller invokes this function directly.
    if device.get("ssh_collect_enabled") is False:
        return {
            "kind": "ssh_disabled", "returncode": 126,
            "stderr": "SSH collection is disabled for this device identity",
            "connected_ip": "", "attempt_errors": [], "attempts": [],
            "remote_hostname": "", "remote_eth0_mac": "",
            "remote_eth1_mac": "", "remote_interface_macs": {},
            "boot_id": "", "boot_time": "", "remote_time_start": "",
            "remote_time_end": "", "local_started_epoch": 0,
            "local_finished_epoch": 0, "ztp_log": "",
            "ztp_log_pointer_state": "", "ztp_log_mtime": "",
            "ifreload_log": "", "failed_yaml": "",
            "host_key_refreshed": False,
            "refreshed_host_key_targets": [], "host_key_commands": [],
            "live_config_observation": {"kind": "missing", "text": "", "sha256": ""},
            "applied_config_observation": parse_applied_config_observation("", device),
        }

    def connect(host: str, remote_script: str = REMOTE_SCRIPT) -> dict[str, Any]:
        target = f"{device['ssh_user']}@{host}"
        command = [
            "ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout}",
            "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "LogLevel=ERROR",
        ]
        if identity:
            command += ["-i", str(identity)]
        # OpenSSH concatenates arguments into one remote shell command. Send the
        # script as a single safely quoted argument so `sh -c` receives it intact.
        rendered_script = remote_script.replace(
            "__MAC_PLAIN__", device["mac_plain"],
        )
        command += [target, "sh -c " + shlex.quote(rendered_script)]
        local_started = time.time()
        result = run_command(command, timeout=timeout + 12)
        result["local_started_epoch"] = local_started
        result["local_finished_epoch"] = time.time()
        return result

    # Prefer the configured eth0 endpoint.  A current, identity-bound transit
    # lease is present in ssh_ips only when the inventory has no eth0 address.
    result: dict[str, Any] = {"returncode": 124, "stdout": "", "stderr": "no SSH target"}
    connected_ip = ""
    host_key_refreshed = False
    refreshed_targets: list[str] = []
    attempt_errors: list[str] = []
    attempts: list[dict[str, str]] = []
    candidates = list(dict.fromkeys(
        candidate for candidate in device.get("ssh_ips", [device["ip"]])
        if candidate
    ))
    connected_index = -1
    for index, candidate in enumerate(candidates):
        if not candidate:
            continue
        result = connect(candidate)
        stderr = result["stderr"].strip()
        lowered = stderr.lower()
        if (device.get("type") == "air" and result["returncode"] != 0
                and ("remote host identification has changed" in lowered
                     or "host key verification failed" in lowered)):
            refreshed_targets = refresh_air_host_keys(device, known_hosts)
            result = connect(candidate)
            stderr = result["stderr"].strip()
            lowered = stderr.lower()
            host_key_refreshed = result["returncode"] == 0
        if result["returncode"] == 0:
            connected_ip = candidate
            connected_index = index
            attempts.append({"ip": candidate, "status": "success", "error": ""})
            break
        attempt_errors.append(f"{candidate}: {stderr or 'SSH failed'}")
        attempts.append({
            "ip": candidate, "status": "failed", "error": stderr or "SSH failed",
        })
    if connected_ip:
        dynamic_addresses = set(device.get("dynamic_lease_ips") or [])
        transit_addresses = set(device.get("ztp_transport_ips") or [])
        static_identity = device.get("candidate_identity") or {}
        for candidate in candidates[connected_index + 1:]:
            if (
                device.get("dynamic_dhcp") or device.get("unbound_identity")
                or candidate in dynamic_addresses or candidate in transit_addresses
                or candidate not in static_identity
            ):
                continue
            probe = connect(candidate, REMOTE_IDENTITY_PROBE_SCRIPT)
            error = static_secondary_probe_error(device, candidate, probe)
            if error:
                attempt_errors.append(f"{candidate}: {error}")
                attempts.append({
                    "ip": candidate, "status": "failed", "error": error,
                })
            else:
                attempts.append({
                    "ip": candidate, "status": "success", "error": "",
                })
    stderr = result["stderr"].strip() if connected_ip else "\n".join(attempt_errors)
    lowered = stderr.lower()
    kind = "ok" if result["returncode"] == 0 else "ssh_failed"
    if "remote host identification has changed" in lowered or "host key verification failed" in lowered:
        kind = "host_key_changed"
    elif "permission denied" in lowered:
        kind = "authentication_failed"
    elif "timed out" in lowered or "no route to host" in lowered:
        kind = "unreachable"
    raw_remote_eth0_mac = (
        marker(result["stdout"], "ETH0_MAC").splitlines()[0].strip()
        if marker(result["stdout"], "ETH0_MAC") else ""
    )
    raw_remote_serial = (
        marker(result["stdout"], "SERIAL_NUMBER").splitlines()[0].strip()
        if marker(result["stdout"], "SERIAL_NUMBER") else ""
    )
    return {
        "kind": kind, "returncode": result["returncode"], "stderr": stderr,
        "batch_mode_verified": kind == "ok" and bool(connected_ip),
        "identity_frame_valid": monitor_identity_frame_valid(result["stdout"]),
        "live_config_observation": (
            parse_live_config_observation(result["stdout"])
            if result["returncode"] == 0
            else {"kind": "failed", "text": "", "sha256": ""}
        ),
        "applied_config_observation": parse_applied_config_observation(
            result["stdout"] if result["returncode"] == 0 else "",
            device,
            live_eth0_mac=raw_remote_eth0_mac,
            live_serial=raw_remote_serial,
        ),
        "connected_ip": connected_ip,
        "attempt_errors": attempt_errors,
        "attempts": attempts,
        "remote_hostname": marker(result["stdout"], "HOSTNAME").splitlines()[0].strip()
        if marker(result["stdout"], "HOSTNAME") else "",
        "remote_eth0_mac": raw_remote_eth0_mac,
        "remote_eth1_mac": marker(result["stdout"], "ETH1_MAC").splitlines()[0].strip()
        if marker(result["stdout"], "ETH1_MAC") else "",
        "remote_serial": raw_remote_serial,
        "remote_interface_macs": parse_remote_interface_macs(
            marker(result["stdout"], "INTERFACE_MACS")
        ),
        "boot_id": marker(result["stdout"], "BOOT_ID").splitlines()[0].strip()
        if marker(result["stdout"], "BOOT_ID") else "",
        "boot_time": marker(result["stdout"], "BOOT_TIME").splitlines()[0].strip()
        if marker(result["stdout"], "BOOT_TIME") else "",
        "remote_time_start": marker(result["stdout"], "REMOTE_TIME_START").splitlines()[0].strip()
        if marker(result["stdout"], "REMOTE_TIME_START") else "",
        "remote_time_end": marker(result["stdout"], "REMOTE_TIME_END").splitlines()[0].strip()
        if marker(result["stdout"], "REMOTE_TIME_END") else "",
        "local_started_epoch": result.get("local_started_epoch", 0),
        "local_finished_epoch": result.get("local_finished_epoch", 0),
        "ztp_log": marker(result["stdout"], "ZTP_LOG"),
        "ztp_log_pointer_state": marker(
            result["stdout"], "ZTP_LOG_POINTER_STATE"
        ).splitlines()[0].strip()
        if marker(result["stdout"], "ZTP_LOG_POINTER_STATE") else "",
        "ztp_log_mtime": marker(result["stdout"], "ZTP_LOG_MTIME").splitlines()[0].strip()
        if marker(result["stdout"], "ZTP_LOG_MTIME") else "",
        "ifreload_log": marker(result["stdout"], "IFRELOAD"),
        "failed_yaml": marker(result["stdout"], "FAILED_YAML"),
        "host_key_refreshed": host_key_refreshed,
        "refreshed_host_key_targets": refreshed_targets,
        "host_key_commands": host_key_commands(device, stderr, known_hosts)
        if kind == "host_key_changed" else [],
    }


def yaml_null_paths(text: str) -> list[str]:
    body = "\n".join(line for line in text.splitlines() if not line.startswith("__FILE__="))
    if not body.strip():
        return []
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(body)
    except Exception:
        return []
    found: list[str] = []
    def visit(value: Any, path: str) -> None:
        if value is None:
            found.append(path or "<root>")
        elif isinstance(value, dict):
            for key, child in value.items():
                visit(child, f"{path}.{key}" if path else str(key))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, f"{path}[{index}]")
    visit(data, "")
    return found[:30]


_ZTP_LOG_TIMESTAMP_PATTERN = (
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?"
)


def _parse_ztp_log_timestamp(value: str, legacy_timezone: dt.tzinfo) -> str:
    """Normalize RFC3339 UTC and legacy offset-less bootstrap timestamps."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parsed = dt.datetime.fromisoformat(_normalize_iso_timestamp_text(raw))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=legacy_timezone)
    return parsed.isoformat(timespec="seconds")


def ztp_completion_timestamp(log_text: str, source_timezone: dt.tzinfo) -> str:
    """Extract the successful provision marker timestamp from either log format."""
    matches = re.findall(
        rf"(?m)^\[({_ZTP_LOG_TIMESTAMP_PATTERN})\]\s+"
        r"\[ZTP\]\s+(?:Cumulus|NVOS) provision complete\s*$",
        log_text or "",
    )
    if not matches:
        return ""
    return _parse_ztp_log_timestamp(matches[-1], source_timezone)


def ztp_event_timestamp(
    log_text: str, marker_pattern: str, source_timezone: dt.tzinfo,
) -> str:
    """Return the last timestamp whose ZTP log message matches marker_pattern."""
    matches = []
    expression = re.compile(marker_pattern, re.IGNORECASE)
    for line in (log_text or "").splitlines():
        match = re.match(
            rf"^\[({_ZTP_LOG_TIMESTAMP_PATTERN})\]\s+(.*)$", line,
        )
        if match and expression.search(match.group(2)):
            matches.append(match.group(1))
    if not matches:
        return ""
    return _parse_ztp_log_timestamp(matches[-1], source_timezone)


def analyze_switch(
    device: dict[str, Any], result: dict[str, Any],
    source_timezone: dt.tzinfo = dt.timezone.utc,
) -> None:
    # Replace even on an early transport/log return: a failed new observation
    # must not inherit a preceding successful connection's proof.
    device["configuration_observation"] = bind_monitor_live_observation(device, result)
    if device.get("config_method") == "ztp" and (
            "applied_config_observation" in result or "configuration_source_observation" in device):
        device["configuration_source_observation"] = bind_monitor_applied_source_observation(device, result)
    kind = result["kind"]
    observed_at = str(result.get("observed_at") or now_local().isoformat(timespec="seconds"))
    device["observed_at"] = observed_at
    device["ip_probe"] = {
        "candidates": list(device.get("ssh_ips", [device.get("ip", "")])),
        "interfaces": dict(device.get("ssh_interfaces", {})),
        "connected_ip": str(result.get("connected_ip") or ""),
        "attempts": list(result.get("attempts") or []),
    }
    device["time_sync"] = {
        "status": "unknown",
        "detail": "尚未通过 SSH 身份校验，不能信任远端时间",
        "checked_at": observed_at,
    }
    if kind != "ok":
        status = "failed" if kind in {"host_key_changed", "authentication_failed"} else "unknown"
        set_stage(device, "ssh", status, kind, observed_at)
        if kind == "host_key_changed":
            fingerprint_match = re.search(r"fingerprint.*?\b(SHA256:[A-Za-z0-9+/=]+)",
                                          result["stderr"], re.I | re.S)
            fingerprint = fingerprint_match.group(1) if fingerprint_match else ""
            device["issues"].append({
                "code": "SSH_HOST_KEY_CHANGED", "severity": "failed",
                "message": "SSH 主机密钥已变化；设备重建或地址复用时常见，但应先核对新指纹。"
                           + (f" 远端报告指纹: {fingerprint}" if fingerprint else ""),
                "observed_fingerprint": fingerprint,
                "commands": result["host_key_commands"],
                "timestamp": observed_at,
            })
        elif device.get("unbound_identity") and kind == "authentication_failed":
            device["issues"].append({
                "code": "CONSOLE_INITIAL_PASSWORD_REQUIRED",
                "severity": "failed",
                "message": (
                    "动态 DHCP 地址可达，但项目公钥无法登录。首次 bootstrap 可能尚未完成，"
                    "或没有成功安装任何公钥；需从 console 完成初始账号处理或重新执行 "
                    "bootstrap，自动化不会尝试交互式改密。"
                ),
                "timestamp": observed_at,
            })
        else:
            device["issues"].append({
                "code": kind.upper(), "severity": "warning", "message": result["stderr"] or kind,
                "timestamp": observed_at,
            })
        return
    connected_ip = str(result.get("connected_ip") or device.get("ip") or "")
    expected_hostname = str(device.get("hostname") or "").strip()
    remote_hostname = str(result.get("remote_hostname") or "").strip()
    expected_short = expected_hostname.split(".", 1)[0].casefold()
    remote_short = remote_hostname.split(".", 1)[0].casefold()
    candidate_identity = device.get("candidate_identity") or {}
    expected_interface, expected_mac = candidate_identity.get(
        connected_ip,
        ("eth0", str(device.get("mac_plain") or "")),
    )
    expected_interface = str(expected_interface or "eth0")
    expected_mac = str(expected_mac or "")
    remote_macs = {
        "eth0": normalize_mac(str(result.get("remote_eth0_mac") or "")),
        "eth1": normalize_mac(str(result.get("remote_eth1_mac") or "")),
    }
    remote_interface_macs = {
        str(interface): normalize_mac(str(mac))
        for interface, mac in (result.get("remote_interface_macs") or {}).items()
        if re.fullmatch(r"[0-9a-f]{12}", normalize_mac(str(mac)))
    }
    if expected_interface == "dhcp":
        allowed_interfaces = (
            ("eth0", "eth1")
            if str(device.get("platform_family") or "").casefold() == "nvos"
            else ("eth0",)
        )
        matched_interfaces = [
            interface for interface in allowed_interfaces
            if expected_mac and remote_macs.get(interface) == expected_mac
        ]
        connected_interface = matched_interfaces[0] if len(matched_interfaces) == 1 else ""
    else:
        connected_interface = expected_interface
        matched_interfaces = (
            [expected_interface]
            if expected_mac and remote_macs.get(expected_interface) == expected_mac
            else []
        )
    transit_addresses = set(device.get("ztp_transport_ips") or [])
    transit_holder_mac = normalize_mac(str(
        (device.get("ztp_transport_holders") or {}).get(connected_ip, "")
    ))
    transit_interfaces: list[str] = []
    if connected_ip in transit_addresses:
        transit_interfaces = [
            interface for interface, mac in remote_interface_macs.items()
            if transit_holder_mac and mac == transit_holder_mac
        ]
        if len(transit_interfaces) == 1:
            connected_interface = f"ZTP transit ({transit_interfaces[0]})"
            device["ip_probe"]["interfaces"][connected_ip] = connected_interface
    device["ip_probe"]["connected_interface"] = connected_interface
    transitional = (
        connected_ip in set(device.get("dynamic_lease_ips") or [])
        or connected_ip in transit_addresses
    )
    hostname_may_be_unconfigured = (
        bool(expected_mac)
        and (
            bool(device.get("dynamic_dhcp"))
            or transitional
            or bool(device.get("unbound_identity"))
        )
    )
    identity_errors = []
    if not remote_short:
        identity_errors.append((
            "HOSTNAME_NOT_OBTAINED", "已通过 IP 登录，但未能从交换机取得 hostname。",
        ))
    elif (expected_short and remote_short != expected_short
          and not hostname_may_be_unconfigured):
        identity_errors.append((
            "HOSTNAME_MISMATCH",
            f"通过 {connected_ip} 登录后取得 hostname={remote_hostname!r}，"
            f"与 CSV hostname={device.get('hostname', '')!r} 不一致。",
        ))
    expected_sn = str(device.get("sn") or "").strip().upper()
    raw_remote_sn = str(result.get("remote_serial") or "").strip()
    norm_remote_sn = ""
    if raw_remote_sn:
        try:
            norm_remote_sn = device_identity.normalize_sn(raw_remote_sn, allow_empty=True)
        except ValueError:
            norm_remote_sn = ""
    if expected_sn and not device.get("csv_identity_macs"):
        if not norm_remote_sn or norm_remote_sn != expected_sn:
            identity_errors.append((
                "IDENTITY_MISMATCH",
                f"通过 {connected_ip} 登录后取得硬件序列号 SN={raw_remote_sn or 'unknown'}；"
                f"与清单期望 SN={expected_sn} 不一致。",
            ))
    elif expected_sn and norm_remote_sn and norm_remote_sn != expected_sn:
        identity_errors.append((
            "IDENTITY_MISMATCH",
            f"通过 {connected_ip} 登录后取得硬件序列号 SN={norm_remote_sn}；"
            f"与双绑清单期望 SN={expected_sn} 不一致。",
        ))
    if expected_mac and len(matched_interfaces) != 1:
        observed = ", ".join(
            f"{name}={value or 'unknown'}" for name, value in remote_macs.items()
        )
        identity_errors.append((
            "MANAGEMENT_MAC_MISMATCH",
            f"通过 {connected_ip} 登录后取得 {observed}；"
            f"与 DHCP/清单期望 {expected_interface} MAC={expected_mac} 不唯一匹配。",
        ))
    if connected_ip in transit_addresses and transit_holder_mac and len(transit_interfaces) != 1:
        observed = ", ".join(
            f"{name}={value}" for name, value in sorted(remote_interface_macs.items())
        ) or "未取得接口 MAC"
        identity_errors.append((
            "ZTP_TRANSIT_HOLDER_MAC_MISMATCH",
            f"通过临时 ZTP transit IP {connected_ip} 登录后，远端接口为 {observed}；"
            f"当前 DHCP holder MAC={transit_holder_mac or 'unknown'} 未唯一匹配。",
        ))
    if identity_errors:
        set_stage(device, "ssh", "failed", "设备身份校验失败", observed_at)
        for code, message in identity_errors:
            device["issues"].append({
                "code": code, "severity": "failed", "message": message,
                "timestamp": observed_at,
            })
        return

    try:
        local_started = float(result.get("local_started_epoch") or 0)
        local_finished = float(result.get("local_finished_epoch") or 0)
        remote_started = float(result.get("remote_time_start") or 0)
        remote_finished = float(result.get("remote_time_end") or 0)
    except (TypeError, ValueError):
        local_started = local_finished = remote_started = remote_finished = 0.0
    if (
        all(math.isfinite(value) for value in (
            local_started, local_finished, remote_started, remote_finished,
        ))
        and
        local_started > 0
        and local_finished >= local_started
        and remote_started > 0
        and remote_finished >= remote_started
    ):
        # NTP-style four-timestamp estimate.  The uncertainty removes time
        # spent executing the remote probe, so collecting logs does not look
        # like clock drift.
        offset_seconds = (
            (remote_started - local_started)
            + (remote_finished - local_finished)
        ) / 2.0
        uncertainty_seconds = max(
            0.001,
            ((local_finished - local_started) - (remote_finished - remote_started))
            / 2.0,
        )
        synchronized = abs(offset_seconds) + uncertainty_seconds <= 5.0
        device["time_sync"] = {
            "status": "success" if synchronized else "warning",
            "offset_seconds": round(offset_seconds, 3),
            "uncertainty_seconds": round(uncertainty_seconds, 3),
            "checked_at": observed_at,
            "detail": (
                f"交换机相对管理服务器偏移 {offset_seconds:+.3f}s，"
                f"测量不确定度 ±{uncertainty_seconds:.3f}s"
            ),
        }
    else:
        device["time_sync"] = {
            "status": "unknown",
            "detail": "SSH 身份已验证，但远端未返回有效时间戳",
            "checked_at": observed_at,
        }
    if expected_short and remote_short != expected_short:
        transition_message = (
            f"通过 {connected_ip} 登录后取得 hostname={remote_hostname!r}；"
            + (
                "设备尚未绑定项目 hostname，MAC 已匹配，按 DHCP 发现身份继续收集。"
                if device.get("unbound_identity") else
                f"尚未变更为计划 hostname={device.get('hostname', '')!r}；"
                "MAC 已匹配，按 DHCP 过渡地址继续收集。"
            )
        )
        device["issues"].append({
            "code": "HOSTNAME_TRANSITION", "severity": "warning",
            "message": transition_message,
            "timestamp": observed_at,
        })
    ssh_detail = f"已通过 {connected_ip} 收集交换机日志并通过身份校验"
    if result.get("host_key_refreshed"):
        ssh_detail += "；AIR reset 后的旧 host key 已自动刷新"
    set_stage(device, "ssh", "success", ssh_detail, observed_at)
    if device.get("unbound_identity"):
        # A successful BatchMode login with the management key is stronger
        # evidence than merely seeing a public-key HTTP GET in Apache logs.
        device["access_ready"] = True
        set_stage(
            device, "ssh_keys", "success",
            "管理服务器公钥已通过实际免密 SSH 登录验证", observed_at,
        )
    # Boot identity is valid SSH evidence even before the new ZTP log appears.
    # Persist it before the early return so round detection does not fall back to
    # ordinary DHCP renewals while a freshly rebooted switch is still starting.
    device["boot_id"] = str(result.get("boot_id") or "")
    device["boot_time"] = str(result.get("boot_time") or "")
    log = result["ztp_log"]
    device["ztp_log_stage_names"] = []
    device["ztp_log_mtime"] = ""
    device["ztp_log_current_boot"] = False
    device["ztp_log_sha256"] = ""
    log_pointer_state = str(result.get("ztp_log_pointer_state") or "")
    if log_pointer_state == "invalid":
        device["issues"].append({
            "code": "ZTP_LOG_POINTER_INVALID", "severity": "failed",
            "message": (
                "持久 ZTP 日志 latest-log 指针不安全或无效；已拒绝按 mtime "
                "猜测本轮日志。"
            ),
            "timestamp": observed_at,
        })
        return
    if not log:
        device["issues"].append({"code": "ZTP_LOG_NOT_FOUND", "severity": "warning",
                                 "message": "SSH 成功，但未找到持久 ZTP 日志（也没有旧版 home 日志）。",
                                 "timestamp": observed_at})
        return
    device["ztp_log_sha256"], _log_complete = ztp_log_evidence(log)
    completion_time = ztp_completion_timestamp(log, source_timezone)
    try:
        log_mtime_epoch = int(str(result.get("ztp_log_mtime") or "0"))
    except (TypeError, ValueError):
        log_mtime_epoch = 0
    # Completion is optional while a new ZTP is still running.  Parse the two
    # clocks independently so a missing completion marker cannot erase a valid
    # Linux boot epoch and let an incomplete log from the previous boot through
    # the stale-log gate below.
    try:
        completion_epoch = dt.datetime.fromisoformat(completion_time).timestamp()
    except (TypeError, ValueError):
        completion_epoch = 0
    try:
        boot_epoch = int(str(result.get("boot_time") or "0"))
    except (TypeError, ValueError):
        boot_epoch = 0
    if log_mtime_epoch > 0:
        device["ztp_log_mtime"] = dt.datetime.fromtimestamp(
            log_mtime_epoch, tz=dt.timezone.utc,
        ).isoformat(timespec="seconds")
        device["ztp_log_current_boot"] = bool(
            boot_epoch and log_mtime_epoch >= boot_epoch
        )
    stale_log = bool(
        boot_epoch
        and (
            (log_mtime_epoch and log_mtime_epoch < boot_epoch)
            or (not log_mtime_epoch and completion_epoch and completion_epoch < boot_epoch)
        )
    )
    if stale_log:
        device["issues"].append({
            "code": "STALE_ZTP_LOG_AFTER_REBOOT", "severity": "warning",
            "message": (
                "设备本次启动时间晚于最新 ZTP 完成日志；已忽略上一轮完成状态，"
                "等待本轮 ZTP 产生新日志。"
            ),
            "timestamp": observed_at,
        })
        return

    log_stage_names: set[str] = set()

    def set_log_stage(
        name: str, status: str, detail: str, timestamp: str = "",
    ) -> None:
        """Record both the stage value and its latest-device-log provenance."""
        set_stage(device, name, status, detail, timestamp)
        log_stage_names.add(name)

    # Apache access logs are windowed/rotated, while the device's latest ZTP log
    # is durable evidence that the bootstrap was downloaded and executed. Do not
    # let a completed device regress to pending when its HTTP event ages out.
    if device["stages"]["bootstrap"]["status"] == "pending":
        set_log_stage(
            "bootstrap", "success", "已由交换机 ZTP 日志确认 bootstrap 执行",
            ztp_event_timestamp(log, r"ZTP START", source_timezone),
        )
    elif "ZTP START" in log:
        # The server-side HTTP event may already be newer; retain its timestamp
        # while recording that this same device log independently proves it.
        log_stage_names.add("bootstrap")
    if "Network check passed" in log:
        set_log_stage("network", "success", "ZTP 网络检查通过",
                      ztp_event_timestamp(log, r"Network check passed", source_timezone))
    elif "Network check failed" in log or "Cannot reach" in log:
        set_log_stage("network", "failed", "ZTP 无法访问管理服务器",
                      ztp_event_timestamp(log, r"Network check failed|Cannot reach", source_timezone))
    if "Version matched" in log:
        set_log_stage("version", "success", "运行版本匹配",
                      ztp_event_timestamp(log, r"Version matched", source_timezone))
    elif "Version mismatch, but image upgrade is disabled" in log:
        set_log_stage("version", "warning", "版本不匹配，已按 no-upgrade 继续",
                      ztp_event_timestamp(log, r"Version mismatch, but image upgrade is disabled", source_timezone))
    elif "Version mismatch, install image" in log:
        set_log_stage("version", "running", "正在安装目标镜像",
                      ztp_event_timestamp(log, r"Version mismatch, install image", source_timezone))
    elif (
        str(device.get("type") or "").casefold() in {"ib", "nvl", "pending_ib", "pending_nvl", "pending_nvos"}
        and "NVOS provision complete" in log
    ):
        set_log_stage(
            "version", "skipped",
            "NVOS bootstrap 不执行 Cumulus 镜像版本检查，按设计跳过",
            ztp_event_timestamp(log, r"NVOS provision complete", source_timezone),
        )
    if any(tok in log for tok in ("Load per-MAC config:", "Load dedicated config:", "Load dedicated NVOS config:")):
        set_log_stage(
            "config_http", "success", "交换机已下载专用 YAML",
            ztp_event_timestamp(
                log, r"Load (?:per-MAC|dedicated(?: NVOS)?) config:", source_timezone,
            ),
        )
    if "IDENTITY_MISMATCH" in log:
        mismatch_time = ztp_event_timestamp(log, r"IDENTITY_MISMATCH", source_timezone) or observed_at
        mismatch_lines = [
            ln.strip() for ln in log.splitlines() if "IDENTITY_MISMATCH" in ln
        ]
        mismatch_detail = mismatch_lines[-1] if mismatch_lines else "ZTP 硬件序列号与 MAC 身份互验冲突"
        set_log_stage("config_apply", "failed", "ZTP 身份互验失败 (IDENTITY_MISMATCH)", mismatch_time)
        set_log_stage("complete", "failed", "ZTP 因 IDENTITY_MISMATCH 硬阻断退出", mismatch_time)
        device["issues"].append({
            "code": "IDENTITY_MISMATCH",
            "severity": "failed",
            "message": f"ZTP 身份互验失败并拒绝刷机：{mismatch_detail}",
            "timestamp": mismatch_time,
        })
    if "MAC cfg not found" in log:
        if "Default config:" in log and "patch and save complete" in log:
            missing_time = ztp_event_timestamp(log, r"MAC cfg not found", source_timezone)
            default_time = ztp_event_timestamp(log, r"Default config:.*(?:apply|patch) and save complete", source_timezone)
            set_log_stage("config_http", "warning", "无专用 YAML，已按 bootstrap 设计使用默认配置", missing_time)
            set_log_stage(
                "config_apply", "warning",
                "无设备专属 YAML，默认配置 patch/save 成功", default_time,
            )
            device["issues"].append({"code": "DEFAULT_CONFIG_USED", "severity": "warning",
                                     "message": (
                                         "设备没有专属 MAC YAML；ZTP 已成功回退并应用默认配置，"
                                         "因此 YAML Apply 与总体状态按警告显示。"
                                     ),
                                     "timestamp": missing_time or default_time})
        else:
            missing_time = ztp_event_timestamp(log, r"MAC cfg not found", source_timezone)
            set_log_stage("config_http", "failed", "专用 YAML 不存在，且未确认默认配置成功", missing_time)
            set_log_stage("config_apply", "warning", "正在或尝试回退默认配置", missing_time)
            device["issues"].append({"code": "MAC_CONFIG_NOT_FOUND", "severity": "warning",
                                     "message": "未找到按 MAC 发布的 YAML，也未看到默认配置成功记录。",
                                     "timestamp": missing_time})
    if "Dedicated config:" in log and "apply and save complete" in log:
        set_log_stage("config_apply", "success", "专用 YAML apply/save 成功",
                      ztp_event_timestamp(log, r"Dedicated config:.*apply and save complete", source_timezone))
    if "Baseline identity config:" in log and "patch and save complete" in log:
        baseline_time = ztp_event_timestamp(
            log, r"Baseline identity config:.*patch and save complete", source_timezone,
        )
        set_log_stage(
            "config_apply", "warning",
            "主机名专属 baseline 已应用：内容来自默认配置，仅增加 AIR hostname",
            baseline_time,
        )
        device["issues"].append({
            "code": "AIR_BASELINE_CONFIG_USED", "severity": "warning",
            "message": (
                "该 AIR-only 设备没有 Production 全量配置；load 已按 AIR JSON MAC "
                "发布 default-derived hostname baseline。ZTP 已成功应用该 baseline，"
                "但业务接口配置仍需在设备转为正式项目设备后补齐。"
            ),
            "timestamp": baseline_time,
        })
    if "MAC config apply failed" in log:
        detail = "专用 YAML apply 失败，bootstrap 已回退默认配置"
        failure_time = ztp_event_timestamp(log, r"MAC config apply failed", source_timezone)
        set_log_stage("config_apply", "failed", detail, failure_time)
        diagnostics = []
        combined = result["ifreload_log"] + "\n" + result["failed_yaml"]
        if re.search(r"Invalid file|values must not be ['\"]?null", combined, re.I):
            diagnostics.append("YAML 含 NVUE 不接受的 null set 值")
        missing_ports = sorted(set(re.findall(r"(?:slave|interface)\s+(swp\S+?),?\s+(?:does not exist|not found)", combined, re.I)))
        if missing_ports:
            diagnostics.append("配置引用不存在端口: " + ", ".join(missing_ports))
        if "Unable to restart services" in combined or "ifreload-nvue.service failed" in combined:
            diagnostics.append("ifreload-nvue 服务重启失败")
        nulls = yaml_null_paths(result["failed_yaml"])
        if nulls:
            diagnostics.append("检测到 null 路径: " + ", ".join(nulls))
        device["issues"].append({
            "code": "YAML_APPLY_FAILED", "severity": "failed", "message": detail,
            "diagnostics": diagnostics or ["交换机未提供更详细的 NVUE/ifreload 错误日志"],
            "retained_yaml": re.search(r"__FILE__=(.+)", result["failed_yaml"] or "").group(1)
            if re.search(r"__FILE__=(.+)", result["failed_yaml"] or "") else "",
            "timestamp": failure_time,
        })
    key_count = len(re.findall(r"SSH public key installed:", log))
    if "ACCESS_READY:" in log or key_count:
        key_detail = (
            f"日志显示安装 {key_count} 个公钥文件" if key_count
            else "bootstrap 已确认至少安装一个有效 SSH 公钥"
        )
        set_log_stage("ssh_keys", "success", key_detail,
                      ztp_event_timestamp(
                          log, r"ACCESS_READY:|SSH public key installed:", source_timezone,
                      ))
    elif "ACCESS_NOT_READY:" in log or "No non-empty SSH public key" in log:
        if device.get("access_ready"):
            set_log_stage(
                "ssh_keys", "warning",
                "本轮 bootstrap 未下载到公钥，但管理服务器现有 key 已实际登录成功",
                observed_at,
            )
        else:
            set_log_stage("ssh_keys", "failed", "未安装有效公钥",
                          ztp_event_timestamp(
                              log, r"ACCESS_NOT_READY:|No non-empty SSH public key",
                              source_timezone,
                          ))
    # A successful NVUE command is not a durable receipt publication. Honor
    # the writer's negative fence even when its nonfatal persistence failure
    # is followed by the usual provision-complete marker. Physical log order
    # matters: an older saved receipt cannot clear a later attempt's HOLD.
    # Absence of this diagnostic veto is NOT a fresh identity/digest proof.
    publication_hold = False
    for line in log.splitlines():
        if any(marker in line for marker in (
            "Applied-config attempt started; prior success is on HOLD",
            "Cannot durably revoke prior applied receipt",
            "Applied-config publication is on HOLD",
            "Applied-config attempt HOLD changed",
            "Applied-config guard completion failed",
            "Applied-config receipt is visible but directory fsync failed",
        )):
            publication_hold = True
        elif re.search(
            r"\[ZTP\] Applied-config receipt saved: status=success, "
            r"source=[A-Za-z0-9][A-Za-z0-9._-]{0,254}, sha256=[0-9a-f]{64}$", line,
        ):
            publication_hold = False
    if publication_hold:
        hold_time = observed_at
        if device["stages"]["config_apply"]["status"] != "failed":
            set_log_stage(
                "config_apply", "warning",
                "配置收据发布仍在 HOLD；apply/save 日志不能证明持久成功", hold_time,
            )
        set_log_stage("complete", "warning", "配置收据未完成可信发布", hold_time)
        device["issues"].append({
            "code": "APPLIED_CONFIG_PUBLICATION_HOLD", "severity": "warning",
            "message": "当前配置收据仍在 HOLD，不能以旧收据或 provision complete 晋升成功。",
            "timestamp": hold_time,
        })
    if "provision complete" in log and "ZTP FINISH" in log:
        config_state = device["stages"]["config_apply"]["status"]
        set_log_stage("complete", "warning" if config_state in {"failed", "warning"} else "success",
                      "bootstrap 已结束" + ("，但专用配置未成功" if config_state in {"failed", "warning"} else ""),
                      completion_time)
    device["ztp_log_stage_names"] = sorted(log_stage_names)


def annotate_progress_stall(
    device: dict[str, Any], *, now: dt.datetime,
    threshold_minutes: int = DEFAULT_STALL_WARNING_MINUTES,
) -> None:
    """Add an evidence-based warning without changing any stage to failed."""
    issues = device.setdefault("issues", [])
    issues[:] = [
        item for item in issues if item.get("code") != "PROGRESS_STALLED"
    ]
    statuses = {
        str(stage_value.get("status") or "")
        for stage_value in (device.get("stages") or {}).values()
        if isinstance(stage_value, dict)
    }
    if "failed" in statuses or (
        (device.get("stages") or {}).get("complete", {}).get("status")
        in {"success", "warning"}
    ):
        return
    candidates = []
    for stage_value in (device.get("stages") or {}).values():
        if isinstance(stage_value, dict):
            parsed = _aware_event_time(stage_value.get("timestamp"))
            if parsed is not None:
                candidates.append(parsed)
    for event in device.get("events") or []:
        if isinstance(event, dict):
            parsed = _aware_event_time(event.get("timestamp"))
            if parsed is not None:
                candidates.append(parsed)
    if not candidates:
        return
    last_evidence = max(candidates)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("stall warning 的 now 必须包含时区")
    elapsed = max(0, int((now - last_evidence).total_seconds() // 60))
    if elapsed < max(1, int(threshold_minutes)):
        return
    issues.append({
        "code": "PROGRESS_STALLED",
        "severity": "warning",
        "message": (
            f"最后一条可解析进度证据已过去 {elapsed} 分钟；"
            "这是观察告警，不会自动判定设备失败。"
        ),
        "timestamp": now.isoformat(timespec="seconds"),
        "last_evidence_at": last_evidence.isoformat(timespec="seconds"),
        "elapsed_minutes": elapsed,
    })


def finalize_device(device: dict[str, Any]) -> None:
    invalid_vetoes = [
        flag for flag in (
            "round_authority_invalid", "unbound_identity",
            "identity_pending", "promotion_pending",
        )
        if type(device.get(flag, False)) is not bool
    ]
    device["issues"][:] = [
        issue for issue in device["issues"]
        if not isinstance(issue, dict) or issue.get("code") not in {
            "AUTHORITY_VETO_INVALID", "CURRENT_NINE_STAGE_PROOF_INCOMPLETE", "APPLIED_CONFIG_SOURCE_NOT_VERIFIED",
        }
    ]
    initial_not_attempted = (
        device.get("config_method") == "initial-setup"
        and not any(field in device for field in (
            "configuration_observation", "configuration_method_observation", "configuration_method_authority"))
        and all(device["stages"][name]["status"] == "pending" for name in STAGE_NAMES)
    )
    if (not initial_not_attempted and (
            not config_sync_authority.monitor_source_observation_allows_completion(device)
            or not config_sync_authority.monitor_method_observation_allows_completion(device))):
        manual_apply_verified = config_sync_authority.monitor_current_config_sync_allows_application(device)
        for name in ("config_apply", "complete"):
            if name == "config_apply" and manual_apply_verified:
                continue
            if device["stages"][name]["status"] != "failed":
                detail = "当前 bootstrap 来源未验证，不能复用旧配置完成证据"
                method = device.get("configuration_method_authority")
                if (name == "config_apply" and isinstance(method, dict) and method.get("state") == "failed"
                        and method.get("reason") in METHOD_INPUT_DRIFT.values()):
                    detail = "当前方法配置不可晋升：" + method["reason"]
                set_stage(device, name, "warning", detail)
        device["issues"].append({
            "code": "APPLIED_CONFIG_SOURCE_NOT_VERIFIED", "severity": "warning",
            "message": "当前同会话 bootstrap 来源凭据缺失或无效；独立 live/健康采集不因此停止，配置完成不放行",
        })
    if invalid_vetoes:
        device["issues"].append({
            "code": "AUTHORITY_VETO_INVALID", "severity": "warning",
            "message": "当前设备权威否决标志不是严格布尔值：" + ", ".join(invalid_vetoes),
        })
    statuses = [device["stages"][name]["status"] for name in STAGE_NAMES]
    raw_round = device.get("ztp_round", 1)
    current_round = raw_round if type(raw_round) is int and raw_round >= 1 else 0

    def stage_success_index(name: str) -> int:
        value = device["stages"][name].get("success_index")
        return value if type(value) is int and value >= 1 else 0

    done = sum(
        current_round > 0
        and device["stages"][name]["status"] in {"success", "warning", "skipped"}
        and (
            name not in {"config_apply", "ssh_keys"}
            or device["stages"][name]["status"] == "success"
        )
        and stage_success_index(name) == current_round
        for name in STAGE_NAMES
    )
    device["progress"] = {"done": done, "total": len(STAGE_NAMES),
                          "percent": round(done * 100 / len(STAGE_NAMES))}
    if any(value == "failed" for value in statuses):
        device["overall"] = "failed"
    elif any(value == "warning" for value in statuses) or device["issues"]:
        device["overall"] = "warning"
    elif (done == len(STAGE_NAMES)
          and device["stages"]["complete"]["status"] == "success"
          and all(device.get(flag, False) is False for flag in (
              "round_authority_invalid", "unbound_identity",
              "identity_pending", "promotion_pending",
          ))
          and (device.get("manual_operation") != "reset"
               or device.get("reset_reboot_observed") is True)
          and stage_success_index("complete") == current_round):
        device["overall"] = "success"
    elif any(value in {"success", "running"} for value in statuses):
        device["overall"] = "running"
    else:
        device["overall"] = "pending"
    # The overall summary cannot claim more than the machine/HTML handoff
    # predicate. In particular a copied index cannot make untimed or stale
    # second-round stages complete. This is a derived diagnostic, not a new
    # generation or a mutation of the original source receipts.
    if device["overall"] == "success" and not completion_handoff_device_complete(device):
        device["overall"] = "warning"
        device["issues"].append({
            "code": "CURRENT_NINE_STAGE_PROOF_INCOMPLETE", "severity": "warning",
            "message": "当前轮九阶段来源、新鲜身份/live 观察或可比时间证据不完整；总体成功与完成交接均不放行",
        })


def md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    services = report["services"]
    evidence_window = report.get("evidence_window") or {}
    earliest = str(evidence_window.get("earliest_observed_at") or "无可解析时间戳")
    lines = [
        f"# ZTP 监控报告：{report['project']}", "",
        f"生成时间：{report['generated_at']}  ",
        f"Release ID：{report.get('release_id', '—')}  ",
        f"Release 生成时间：{report.get('release_generated_at', '—')}  ",
        f"观察窗口（请求）：最近 {report['since_minutes']} 分钟  ",
        f"实际最早证据：{earliest}", "",
        "## 管理服务", "",
        "| 服务 | active | enabled |", "|---|---|---|",
    ]
    if evidence_window.get("incomplete"):
        lines[8:8] = [
            "⚠️ **证据不完整**：至少一个日志超过读取上限；"
            "请求时间窗早期的事件可能未包含在本报告中。",
            "",
        ]
        for name, metadata in (evidence_window.get("sources") or {}).items():
            if not isinstance(metadata, dict) or not metadata.get("truncated"):
                continue
            read_mib = int(metadata.get("read_bytes") or 0) / (1024 * 1024)
            source_mib = int(metadata.get("source_bytes") or 0) / (1024 * 1024)
            lines[9:9] = [
                f"- {name}：读取最后 {read_mib:.1f} MiB / "
                f"源文件 {source_mib:.1f} MiB。",
            ]
    for name, value in services.items():
        lines.append(f"| {name} | {md_cell(value['active'])} | {md_cell(value['enabled'])} |")
    lines += ["", "## 设备进度", "",
              "| 设备 | 类型 | IP | DHCP | Bootstrap | YAML 下载 | SSH | YAML Apply | Key | 完成 | 进度 | 总体 |",
              "|---|---|---|---|---|---|---|---|---|---|---:|---|"]
    for device in report["devices"]:
        s = device["stages"]
        values = [device["hostname"], device["type"], device["ip"],
                  STATUS_TEXT[s["dhcp"]["status"]], STATUS_TEXT[s["bootstrap"]["status"]],
                  STATUS_TEXT[s["config_http"]["status"]], STATUS_TEXT[s["ssh"]["status"]],
                  STATUS_TEXT[s["config_apply"]["status"]], STATUS_TEXT[s["ssh_keys"]["status"]],
                  STATUS_TEXT[s["complete"]["status"]], f"{device['progress']['percent']}%",
                  STATUS_TEXT.get(device["overall"], device["overall"])]
        lines.append("| " + " | ".join(md_cell(v) for v in values) + " |")
    failed = [d for d in report["devices"] if d["issues"]]
    lines += ["", "## 诊断", ""]
    if not failed:
        lines.append("未发现已知问题。")
    for device in failed:
        lines += [f"### {device['hostname']} ({device['ip']})", ""]
        for issue in device["issues"]:
            issue_time = issue.get("timestamp") or "时间未记录"
            lines.append(f"- `{issue['code']}`（{issue_time}）：{issue['message']}")
            for detail in issue.get("diagnostics", []):
                lines.append(f"  - {detail}")
            if issue.get("commands"):
                lines += ["  - 核对设备控制台显示的新指纹后执行：", "", "```bash"]
                lines.extend(issue["commands"])
                lines += ["```", ""]
            lines.append(f"  - 下一步：{issue_remediation(issue['code'])}")
    if report.get("unassociated_requests"):
        lines += [
            "", "## 未认领/未关联 ZTP 请求（Unassociated Requests）", "",
            "| 原因 | 厂商 | MAC | Option 61 SN | IP | 子网 | 次数 | 最后时间 |",
            "|---|---|---|---|---|---|---:|---|",
        ]
        for uitem in report["unassociated_requests"]:
            lines.append(
                "| " + " | ".join(
                    md_cell(uitem.get(col) or "—")
                    for col in ("reason", "vendor", "mac", "sn", "ip", "subnet", "hit_count", "last_seen")
                ) + " |"
            )
    if report.get("unmatched_interactions"):
        lines += ["", "## 未在设备清单中匹配的 ZTP 交互", "",
                  "| 标识 | 来源 | 事件 | 最后时间 |", "|---|---|---|---|"]
        for item in report["unmatched_interactions"]:
            lines.append("| " + " | ".join(md_cell(item.get(name, "")) for name in
                         ("identity", "source", "event", "timestamp")) + " |")
    if report["collection_errors"]:
        lines += ["", "## 采集警告", ""]
        lines.extend(f"- {item}" for item in report["collection_errors"])
    return "\n".join(lines).rstrip() + "\n"


def earliest_observed_timestamp(*event_groups: list[dict[str, Any]]) -> str:
    """Return the normalized earliest timestamp present in retained evidence."""
    observed = []
    for events in event_groups:
        for event in events:
            parsed = _aware_event_time(event.get("timestamp"))
            if parsed is not None:
                observed.append(parsed)
    if not observed:
        return ""
    return min(observed).isoformat(timespec="seconds")


def snapshot_device_state(report: dict[str, Any]) -> dict[str, Any]:
    """Return only stateful fields; timestamps and changing log text are ignored."""
    devices = []
    for device in report.get("devices", []):
        stages = device.get("stages") or {}
        progress = device.get("progress") or {}
        devices.append({
            "hostname": device.get("hostname", ""),
            "type": device.get("type", ""),
            "ip": device.get("ip", ""),
            "mac": device.get("mac", ""),
            "template": device.get("template", ""),
            "config_method": device.get("config_method", ""),
            "configuration_observation": device.get("configuration_observation", {}),
            "configuration_source_observation": copy.deepcopy(device.get("configuration_source_observation", {})),
            "configuration_authority": device.get("configuration_authority", {}),
            "configuration_method_authority": copy.deepcopy(device.get("configuration_method_authority", {})),
            "dynamic_dhcp": bool(device.get("dynamic_dhcp")),
            "unbound_identity": bool(device.get("unbound_identity")),
            "managed_ztp": bool(device.get("managed_ztp")),
            "platform_family": device.get("platform_family", ""),
            "access_ready": bool(device.get("access_ready")),
            "promotion_pending": bool(device.get("promotion_pending")),
            "overall": device.get("overall", ""),
            "ztp_round": device.get("ztp_round", 1),
            "progress": progress.get("percent"),
            "stages": {
                name: {
                    "status": (stages.get(name) or {}).get("status", ""),
                    "success_index": (stages.get(name) or {}).get("success_index", 0),
                }
                for name in STAGE_NAMES
            },
            "issues": sorted({
                str(issue.get("code", ""))
                for issue in device.get("issues", []) if isinstance(issue, dict)
            }),
        })
    devices.sort(key=lambda item: (item["hostname"].casefold(), item["ip"]))
    return {"devices": devices}


def _previous_report(output_root: Path) -> Optional[dict[str, Any]]:
    """Distinguish missing history from an existing, unreadable snapshot."""
    directory = _latest_snapshot_dir(output_root)
    if directory is None:
        return None
    try:
        report = json.loads((directory / "report.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"devices": None}
    return report if isinstance(report, dict) else {"devices": None}


def _previous_cycle_devices(previous_report: object) -> tuple[dict[str, Any], bool]:
    """Unknown/ambiguous history cannot silently mint a fresh first cycle."""
    if previous_report is None:
        return {}, True
    if not isinstance(previous_report, dict):
        return {}, False
    items = previous_report.get("devices")
    if not isinstance(items, list):
        return {}, False
    indexed = {}
    for item in items:
        if not isinstance(item, dict):
            return {}, False
        hostname = item.get("hostname")
        if not isinstance(hostname, str) or not hostname.strip():
            return {}, False
        key = hostname.casefold()
        if key in indexed:
            return {}, False
        indexed[key] = item
    return indexed, True


def _veto_previous_cycle_authority(device: dict[str, Any]) -> None:
    device["round_authority_invalid"] = True
    issues = device.setdefault("issues", [])
    if not any(isinstance(issue, dict)
               and issue.get("code") == "PREVIOUS_CYCLE_AUTHORITY_INVALID"
               for issue in issues):
        issues.append({
            "code": "PREVIOUS_CYCLE_AUTHORITY_INVALID", "severity": "warning",
            "message": "Previous cycle history is unreadable or ambiguous",
        })


def _latest_dhcp_cycle_marker(device: dict[str, Any]) -> str:
    """Return a stable marker for the newest DHCP boot interaction."""
    candidates = []
    for event in device.get("events", []):
        if not isinstance(event, dict) or event.get("source") != "dhcp":
            continue
        # DHCPREQUEST is also emitted by an ordinary lease renewal and therefore
        # is not a ZTP-cycle boundary.  A real reboot is independently proven by
        # boot_id/boot_time; pre-SSH DHCP evidence uses DISCOVER only.
        if str(event.get("kind") or "").upper() != "DHCPDISCOVER":
            continue
        timestamp = str(event.get("timestamp") or "")
        if timestamp:
            candidates.append(timestamp)
    return max(candidates, default="")


def _timestamp_replaces(left: str, right: str, equal_is_newer: bool) -> bool:
    """Order two event times, failing closed on anything unparseable.

    A value that does not resolve to an absolute instant carries no ordering
    information, so it never wins: an unusable ``left`` loses to everything and
    a usable ``left`` outranks an unusable ``right``.  Comparing the raw strings
    instead would rank them lexicographically, letting junk such as "zzz" beat a
    real timestamp because "z" sorts above "2".
    """
    left_time = _aware_event_time(left)
    if left_time is None:
        return False
    right_time = _aware_event_time(right)
    if right_time is None:
        return True
    return left_time >= right_time if equal_is_newer else left_time > right_time


def _timestamp_after(left: str, right: str) -> bool:
    return _timestamp_replaces(left, right, equal_is_newer=False)


def _timestamp_at_or_after(left: str, right: str) -> bool:
    return _timestamp_replaces(left, right, equal_is_newer=True)


def _timestamp_near_boundary(left: str, boundary: str, seconds: int = 30) -> bool:
    """Allow small switch-vs-server clock skew around a manual trigger."""
    try:
        event_time = dt.datetime.fromisoformat(left)
        boundary_time = dt.datetime.fromisoformat(boundary)
        return event_time >= boundary_time - dt.timedelta(seconds=max(seconds, 0))
    except (TypeError, ValueError):
        return False


def _timestamp_within_operation_window(
    event: str, started_at: str, finished_at: str, seconds: int = 30,
) -> bool:
    """Accept an event emitted while one successfully accepted command ran."""
    event_time = _aware_event_time(event)
    start_time = _aware_event_time(started_at)
    finish_time = _aware_event_time(finished_at)
    if event_time is None or start_time is None or finish_time is None:
        return False
    if finish_time < start_time:
        return False
    tolerance = dt.timedelta(seconds=max(0, seconds))
    return start_time - tolerance <= event_time <= finish_time + tolerance


def _boot_started_after(device: dict[str, Any], boundary: str) -> bool:
    """Return true when the observed Linux boot started after an operation."""
    try:
        boot_epoch = int(str(device.get("boot_time") or "0"))
        boundary_epoch = dt.datetime.fromisoformat(boundary).timestamp()
        return boot_epoch > boundary_epoch
    except (TypeError, ValueError, OSError):
        return False


def _boot_started_near_boundary(
    device: dict[str, Any], boundary: str, seconds: int = 30,
) -> Optional[bool]:
    """Compare the absolute boot epoch with an operation boundary.

    ``None`` means the switch did not provide a usable boot epoch.  A definite
    ``False`` is important: a changed boot ID whose boot predates the accepted
    reset belongs to an independently observed reboot, not to this reset.
    """
    try:
        boot_epoch = int(str(device.get("boot_time") or "0"))
        if boot_epoch <= 0:
            return None
        boot_time = dt.datetime.fromtimestamp(
            boot_epoch, tz=dt.timezone.utc,
        ).isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError, OverflowError):
        return None
    return _timestamp_near_boundary(boot_time, boundary, seconds)


def latest_manual_trigger_markers(output_root: Path) -> dict[str, dict[str, Any]]:
    """Return the newest accepted manual-ZTP boundary for each device.

    manual-ztp.py writes a durable per-device result only after the remote ZTP
    command has been accepted.  This marker is the cycle boundary for a manual
    run, which may not reboot the switch or emit another DHCP transaction.
    """
    markers: dict[str, dict[str, Any]] = {}
    result_paths = [
        path
        for directory in ("manual-trigger", "manual-reset")
        for path in (output_root / directory).glob("*/*/result.json")
    ]
    for path in result_paths:
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(result, dict) or result.get("state") != "triggered":
            continue
        hostname = str(result.get("hostname") or "").strip().casefold()
        # The operation is accepted only when the remote command returns
        # successfully.  Keep that return time as the durable cycle boundary,
        # but retain the command start separately: a synchronous ``ztp -r``
        # can finish its device log minutes before the SSH command returns.
        marker = str(result.get("finished_at") or result.get("started_at") or "").strip()
        command_started_at = str(
            result.get("command_started_at") or result.get("started_at") or marker
        ).strip()
        command_log_sha256 = str(
            result.get("command_ztp_log_sha256") or ""
        ).strip().lower()
        command_log_complete = result.get("command_ztp_complete") is True
        if not re.fullmatch(r"[0-9a-f]{64}", command_log_sha256):
            command_log_sha256 = ""
            command_log_complete = False
        # Compatibility for operations accepted before result.json carried the
        # digest.  trigger.log is root-written alongside this exact result and
        # contains the stdout of only this SSH command.  Read it boundedly and
        # fingerprint only timestamped bootstrap log() lines.
        if (
            "command_ztp_log_sha256" not in result
            and "command_ztp_complete" not in result
        ):
            trigger_log = path.with_name("trigger.log")
            try:
                if trigger_log.is_file() and trigger_log.stat().st_size <= 8 * 1024 * 1024:
                    command_log_sha256, command_log_complete = ztp_log_evidence(
                        trigger_log.read_text(encoding="utf-8", errors="replace")
                    )
            except OSError:
                command_log_sha256, command_log_complete = "", False
        if not hostname:
            continue
        if _aware_event_time(marker) is None:
            # An unparseable marker carries no ordering information, so it must
            # not enter ``markers`` at all -- once stored it becomes the
            # baseline every later observation is compared against.  Report it
            # rather than dropping it silently: an operator cannot tell a
            # discarded result.json from a switch that never triggered.
            log(
                f"[WARN] 手工触发 result.json 的时间戳无法解析，已跳过该结果："
                f"{hostname} finished_at={marker!r} ({path})",
                file=sys.stderr,
            )
            continue
        previous = markers.get(hostname, {})
        if not previous or _timestamp_after(marker, previous.get("timestamp", "")):
            markers[hostname] = {
                "timestamp": marker,
                "trigger_source": str(result.get("trigger_source") or "manual_cli"),
                "trigger_id": str(result.get("trigger_id") or path.parent.name),
                "operation": str(result.get("operation") or "ztp"),
                "command_started_at": command_started_at,
                "finished_at": marker,
                "command_ztp_log_sha256": command_log_sha256,
                "command_ztp_complete": command_log_complete,
            }
    return markers


def _classify_device_reload_change(
    device: dict[str, Any], previous: Optional[dict[str, Any]],
) -> str:
    """Classify per-device transition across release generations (`added|identity_changed|config_updated|unchanged`)."""
    if not isinstance(previous, dict) or not previous:
        return "added"
    cur_csv_mac = normalize_mac(
        str(device.get("csv_mac") if "csv_mac" in device else (device.get("mac") or ""))
    )
    prev_csv_mac = normalize_mac(
        str(previous.get("csv_mac") if "csv_mac" in previous else (previous.get("mac") or ""))
    )
    prev_obs_mac = normalize_mac(str(previous.get("mac") or previous.get("mac_plain") or ""))
    cur_csv_sn = str(
        device.get("csv_sn") if "csv_sn" in device else (device.get("sn") or "")
    ).strip().upper()
    prev_csv_sn = str(
        previous.get("csv_sn") if "csv_sn" in previous else (previous.get("sn") or "")
    ).strip().upper()

    if cur_csv_mac and prev_csv_mac and cur_csv_mac != prev_csv_mac:
        return "identity_changed"
    if cur_csv_sn and prev_csv_sn and cur_csv_sn != prev_csv_sn:
        return "identity_changed"
    if (prev_csv_mac or prev_csv_sn) and (cur_csv_mac or cur_csv_sn):
        mac_matches = bool(cur_csv_mac and cur_csv_mac in {prev_csv_mac, prev_obs_mac})
        sn_matches = bool(cur_csv_sn and cur_csv_sn == prev_csv_sn)
        if not mac_matches and not sn_matches:
            return "identity_changed"

    rma_dt = _aware_event_time(device.get("rma_effective_at"))
    if rma_dt is not None:
        prev_complete_ts = str(
            ((previous.get("stages") or {}).get("complete") or {}).get("timestamp")
            or previous.get("observed_at")
            or ""
        )
        prev_dt = _aware_event_time(prev_complete_ts)
        if prev_dt is None or prev_dt < rma_dt:
            return "identity_changed"

    cur_cfg = str(device.get("target_config_sha256") or "")
    prev_cfg = str(previous.get("target_config_sha256") or "")
    if cur_cfg and prev_cfg and cur_cfg != prev_cfg:
        return "config_updated"
    return "unchanged"


def assign_ztp_rounds(
    devices: list[dict[str, Any]], previous_report: Optional[dict[str, Any]],
    manual_markers: Optional[dict[str, Any]] = None,
) -> None:
    """Persist and increment per-device ZTP cycles across monitor snapshots.

    A changed Linux boot ID is authoritative once SSH works. During the early
    rebuild window, a DHCP interaction newer than the previous completion is
    enough to expose the next round without waiting for SSH.
    """
    previous_devices, history_valid = _previous_cycle_devices(previous_report)
    previous_report_time = str(previous_report.get("generated_at") or "") \
        if isinstance(previous_report, dict) else ""
    manual_markers = manual_markers or {}
    for device in devices:
        if not history_valid:
            _veto_previous_cycle_authority(device)
        hostname_key = str(device.get("hostname") or "").casefold()
        previous = previous_devices.get(hostname_key)
        reload_change = _classify_device_reload_change(device, previous)
        device["_reload_change"] = reload_change
        if reload_change == "identity_changed":
            previous = None
        marker = _latest_dhcp_cycle_marker(device)
        manual_value = manual_markers.get(hostname_key) or {}
        if isinstance(manual_value, dict):
            manual_marker = str(manual_value.get("timestamp") or "")
            manual_source = str(manual_value.get("trigger_source") or "manual_cli")
            manual_trigger_id = str(manual_value.get("trigger_id") or "")
            manual_operation = str(manual_value.get("operation") or "ztp")
            manual_command_started = str(
                manual_value.get("command_started_at")
                or manual_value.get("started_at")
                or manual_marker
            )
            manual_command_finished = str(
                manual_value.get("finished_at") or manual_marker
            )
            manual_command_log_sha256 = str(
                manual_value.get("command_ztp_log_sha256") or ""
            )
            manual_command_complete = (
                manual_value.get("command_ztp_complete") is True
            )
        else:
            manual_marker = str(manual_value)
            manual_source = "manual_cli"
            manual_trigger_id = ""
            manual_operation = "ztp"
            manual_command_started = manual_marker
            manual_command_finished = manual_marker
            manual_command_log_sha256 = ""
            manual_command_complete = False
        if previous is None:
            device["ztp_round"] = 1
            device["cycle_marker"] = marker
            device["manual_cycle_marker"] = manual_marker
            device["cycle_started_at"] = manual_marker or marker
            device["trigger_source"] = manual_source if manual_marker else "automatic"
            device["trigger_id"] = manual_trigger_id if manual_marker else ""
            device["manual_operation"] = manual_operation if manual_marker else ""
            device["manual_command_started_at"] = (
                manual_command_started if manual_marker else ""
            )
            device["manual_command_finished_at"] = (
                manual_command_finished if manual_marker else ""
            )
            device["manual_command_ztp_log_sha256"] = (
                manual_command_log_sha256 if manual_marker else ""
            )
            device["manual_command_ztp_complete"] = bool(
                manual_marker and manual_command_complete
            )
            reset_current = bool(manual_marker and manual_operation == "reset")
            device["reset_boot_id_before"] = (
                str(device.get("boot_id") or "") if reset_current else ""
            )
            device["reset_reboot_observed"] = bool(
                reset_current and (
                    _boot_started_after(device, manual_marker)
                    or (marker and _timestamp_after(marker, manual_marker))
                )
            )
            continue
        raw_previous_round = previous.get("ztp_round", 1)
        invalid_round_authority = (
            type(raw_previous_round) is not int
            or raw_previous_round < 1
            or previous.get("round_authority_invalid", False) is not False
        )
        if invalid_round_authority:
            _veto_previous_cycle_authority(device)
        previous_round = raw_previous_round if not invalid_round_authority else 1
        previous_marker = str(previous.get("cycle_marker") or "")
        previous_manual_marker = str(previous.get("manual_cycle_marker") or "")
        previous_source = str(previous.get("trigger_source") or "automatic")
        previous_trigger_id = str(previous.get("trigger_id") or "")
        previous_operation = str(previous.get("manual_operation") or "")
        promotion_started = bool(
            previous.get("dynamic_dhcp") and not device.get("dynamic_dhcp")
        )
        promotion_pending = (
            bool(device.get("promotion_pending"))
            or bool(previous.get("promotion_pending"))
            or promotion_started
        )
        current_boot = str(device.get("boot_id") or "")
        previous_boot = str(previous.get("boot_id") or "")
        previous_reset_boot = str(previous.get("reset_boot_id_before") or "")
        previous_stages = previous.get("stages", {})
        if not isinstance(previous_stages, dict):
            _veto_previous_cycle_authority(device)
            previous_stages = {}
        complete = previous_stages.get("complete", {})
        if not isinstance(complete, dict):
            _veto_previous_cycle_authority(device)
            complete = {}
        # Index zero is an unfinished reset, not a completed prior receipt.
        invalid_complete_authority = (
            isinstance(complete, dict)
            and complete.get("status") == "success"
            and (
                type(complete.get("success_index")) is not int
                or complete["success_index"] not in (0, previous_round)
            )
        )
        if invalid_complete_authority:
            _veto_previous_cycle_authority(device)
        previous_complete = str(complete.get("timestamp") or "") if isinstance(complete, dict) else ""
        boot_cycle = bool(current_boot and previous_boot and current_boot != previous_boot)
        dhcp_cycle = False
        new_cycle = boot_cycle
        if not new_cycle and marker and marker != previous_marker:
            dhcp_cycle = bool(
                (previous_marker and _timestamp_after(marker, previous_marker))
                or (not previous_marker and previous_complete
                    and _timestamp_after(marker, previous_complete))
            )
            new_cycle = dhcp_cycle
        manual_cycle = False
        same_manual_trigger = bool(
            manual_trigger_id and previous_trigger_id
            and manual_trigger_id == previous_trigger_id
        )
        if manual_marker and manual_marker != previous_manual_marker and not same_manual_trigger:
            manual_cycle = bool(
                (previous_manual_marker
                 and _timestamp_after(manual_marker, previous_manual_marker))
                or (not previous_manual_marker and previous_report_time
                    and _timestamp_after(manual_marker, previous_report_time))
            )
            new_cycle = new_cycle or manual_cycle
        reset_cycle = manual_cycle and manual_operation == "reset"
        reset_in_progress = (
            previous_operation == "reset"
            and previous_source in {"manual_reset_web", "manual_reset_cli"}
            and not (
                isinstance(complete, dict)
                and complete.get("status") == "success"
                and type(complete.get("success_index")) is int
                and complete["success_index"] == previous_round
            )
        )
        if reset_in_progress and (boot_cycle or dhcp_cycle) and not manual_cycle:
            new_cycle = False
            boot_cycle = False
            dhcp_cycle = False
        repair_same_manual_marker = bool(
            same_manual_trigger and not new_cycle and not promotion_started
            and previous_manual_marker
            and _aware_event_time(previous_manual_marker) is None
            and _aware_event_time(manual_marker) is not None
        )
        device["ztp_round"] = 1 if reset_cycle else (
            previous_round + 1 if new_cycle else previous_round
        )
        device["cycle_marker"] = marker or previous_marker
        # Do not consume an unaccepted marker as a new cycle.  A valid result
        # for the same trigger may only repair a malformed persisted marker.
        device["manual_cycle_marker"] = (
            manual_marker if manual_cycle or repair_same_manual_marker
            else previous_manual_marker
        )
        if manual_cycle:
            device["cycle_started_at"] = manual_marker
            device["trigger_source"] = manual_source
            device["trigger_id"] = manual_trigger_id
            device["manual_operation"] = manual_operation
            device["manual_command_started_at"] = manual_command_started
            device["manual_command_finished_at"] = manual_command_finished
            device["manual_command_ztp_log_sha256"] = manual_command_log_sha256
            device["manual_command_ztp_complete"] = manual_command_complete
        elif dhcp_cycle:
            device["cycle_started_at"] = marker
            device["trigger_source"] = "automatic"
            device["trigger_id"] = ""
            device["manual_operation"] = ""
            device["manual_command_started_at"] = ""
            device["manual_command_finished_at"] = ""
            device["manual_command_ztp_log_sha256"] = ""
            device["manual_command_ztp_complete"] = False
        elif boot_cycle:
            try:
                device["cycle_started_at"] = dt.datetime.fromtimestamp(
                    int(device.get("boot_time") or 0), tz=dt.timezone.utc,
                ).isoformat(timespec="seconds")
            except (TypeError, ValueError, OSError):
                device["cycle_started_at"] = str(device.get("observed_at") or "")
            device["trigger_source"] = "automatic"
            device["trigger_id"] = ""
            device["manual_operation"] = ""
            device["manual_command_started_at"] = ""
            device["manual_command_finished_at"] = ""
            device["manual_command_ztp_log_sha256"] = ""
            device["manual_command_ztp_complete"] = False
        else:
            device["cycle_started_at"] = (
                manual_marker if repair_same_manual_marker
                else str(previous.get("cycle_started_at") or "")
            )
            device["trigger_source"] = previous_source
            device["trigger_id"] = previous_trigger_id
            device["manual_operation"] = previous_operation
            accepted_marker_reloaded = bool(
                repair_same_manual_marker
                or (
                    manual_marker
                    and manual_marker == previous_manual_marker
                    and (
                        not manual_trigger_id
                        or not previous_trigger_id
                        or manual_trigger_id == previous_trigger_id
                    )
                )
            )
            device["manual_command_started_at"] = (
                manual_command_started if accepted_marker_reloaded else
                str(previous.get("manual_command_started_at") or "")
            )
            device["manual_command_finished_at"] = (
                manual_command_finished if accepted_marker_reloaded else
                str(previous.get("manual_command_finished_at") or "")
            )
            device["manual_command_ztp_log_sha256"] = (
                manual_command_log_sha256 if accepted_marker_reloaded else
                str(previous.get("manual_command_ztp_log_sha256") or "")
            )
            device["manual_command_ztp_complete"] = (
                manual_command_complete if accepted_marker_reloaded else
                previous.get("manual_command_ztp_complete") is True
            )

        # Changing from a default-config dynamic identity to a dedicated
        # static profile is a configuration-generation boundary, not by itself
        # another ZTP round.  Clear old success evidence until a real automatic
        # or manual ZTP applies the new profile; the next actual cycle keeps the
        # normal round/index semantics.
        if promotion_started and not new_cycle:
            device["ztp_round"] = previous_round
            device["cycle_started_at"] = str(
                device.get("observed_at") or previous_report_time or now_local().isoformat(
                    timespec="seconds"
                )
            )
            device["trigger_source"] = "inventory_promotion"
            device["trigger_id"] = ""
            device["manual_operation"] = ""
            device["manual_command_started_at"] = ""
            device["manual_command_finished_at"] = ""
            device["manual_command_ztp_log_sha256"] = ""
            device["manual_command_ztp_complete"] = False
        device["promotion_pending"] = promotion_pending

        # A factory-default request is accepted before its detached NVUE job
        # reboots the device.  Preserve the pre-reset boot ID and require a
        # changed boot ID or a DHCP ZTP event after the accepted command before
        # any old round-1 success can count as reset completion.  The baseline
        # survives snapshots where the switch is temporarily unreachable and
        # therefore has no current boot ID.
        if reset_cycle:
            reset_boot_before = previous_reset_boot or previous_boot or current_boot
            reset_boundary = manual_marker
            boot_boundary = _boot_started_near_boundary(device, reset_boundary)
            if current_boot and reset_boot_before:
                # Once SSH provides both IDs it is authoritative.  A DHCP
                # discover on the still-running pre-reset boot must not make
                # reset stages advance, and an independently changed boot that
                # predates the accepted command is not this reset generation.
                reset_reboot_observed = bool(
                    current_boot != reset_boot_before
                    and boot_boundary is not False
                )
            else:
                reset_reboot_observed = bool(
                    boot_boundary is True
                    or (marker and reset_boundary
                        and _timestamp_after(marker, reset_boundary))
                )
        elif device.get("manual_operation") == "reset":
            reset_boot_before = previous_reset_boot or previous_boot
            reset_boundary = str(device.get("cycle_started_at") or "")
            boot_boundary = _boot_started_near_boundary(device, reset_boundary)
            if current_boot and reset_boot_before:
                reset_reboot_observed = bool(
                    current_boot != reset_boot_before
                    and boot_boundary is not False
                )
            else:
                reset_reboot_observed = bool(
                    previous.get("reset_reboot_observed") is True
                    or boot_boundary is True
                    or (marker and reset_boundary
                        and _timestamp_after(marker, reset_boundary))
                )
        else:
            reset_boot_before = ""
            reset_reboot_observed = False
        device["reset_boot_id_before"] = reset_boot_before
        device["reset_reboot_observed"] = reset_reboot_observed


def assign_stage_success_indices(
    devices: list[dict[str, Any]], previous_report: Optional[dict[str, Any]],
) -> None:
    """Carry stage success history and advance only stages proven this round."""
    previous_devices, history_valid = _previous_cycle_devices(previous_report)
    for device in devices:
        if not history_valid:
            _veto_previous_cycle_authority(device)
        raw_prev = previous_devices.get(str(device.get("hostname") or "").casefold())
        reload_change = device.get("_reload_change") or _classify_device_reload_change(device, raw_prev)
        previous = {} if reload_change == "identity_changed" else (raw_prev or {})
        config_digest_updated = reload_change == "config_updated"
        previous_stages = previous.get("stages", {}) if isinstance(previous, dict) else {}
        try:
            current_round = max(1, int(device.get("ztp_round", 1)))
            previous_round = max(0, int(previous.get("ztp_round", 0)))
        except (TypeError, ValueError):
            current_round, previous_round = 1, 0
        boundary = str(device.get("cycle_started_at") or "")
        manual_current_cycle = (
            str(device.get("trigger_source") or "") in {
                "manual_web", "manual_cli", "manual_reset_web", "manual_reset_cli",
            }
            and bool(device.get("manual_cycle_marker"))
            and str(device.get("manual_cycle_marker") or "") == boundary
        )
        reset_current_cycle = (
            manual_current_cycle
            and str(device.get("manual_operation") or "") == "reset"
        )
        reset_reboot_observed = device.get("reset_reboot_observed") is True
        log_stage_names = {
            str(name) for name in (device.get("ztp_log_stage_names") or [])
            if str(name) in STAGE_NAMES
        }
        log_mtime = str(device.get("ztp_log_mtime") or "")
        reset_boot_before = str(device.get("reset_boot_id_before") or "")
        current_boot = str(device.get("boot_id") or "")
        if reset_boot_before and current_boot:
            boot_boundary = _boot_started_near_boundary(device, boundary)
            reset_generation_proven = bool(
                current_boot != reset_boot_before
                and boot_boundary is not False
            )
        else:
            # When an older report has no boot-ID baseline, retain the existing
            # reset-reboot gate and additionally require the device log's epoch
            # mtime to be at/near the accepted server-side operation boundary.
            reset_generation_proven = bool(
                reset_reboot_observed
                and log_mtime
                and _timestamp_near_boundary(log_mtime, boundary)
            )
        completed_log_bundle_current = bool(
            reset_current_cycle
            and reset_reboot_observed
            and reset_generation_proven
            and device.get("ztp_log_current_boot") is True
            and bool(log_mtime)
            and (not boundary or _timestamp_near_boundary(log_mtime, boundary))
            and "complete" in log_stage_names
        )
        manual_log_bundle_current = bool(
            manual_current_cycle
            and not reset_current_cycle
            and device.get("ztp_log_current_boot") is True
            and bool(log_mtime)
            and "complete" in log_stage_names
            and _timestamp_within_operation_window(
                log_mtime,
                str(device.get("manual_command_started_at") or ""),
                str(device.get("manual_command_finished_at") or boundary),
            )
        )
        command_log_sha256 = str(
            device.get("manual_command_ztp_log_sha256") or ""
        )
        device_log_sha256 = str(device.get("ztp_log_sha256") or "")
        operation_started = str(device.get("manual_command_started_at") or "")
        operation_finished = str(
            device.get("manual_command_finished_at") or boundary
        )
        http_evidence_current = all(
            device["stages"][stage_name].get("status")
            in {"success", "warning"}
            and _timestamp_within_operation_window(
                str(device["stages"][stage_name].get("timestamp") or ""),
                operation_started,
                operation_finished,
            )
            for stage_name in ("bootstrap", "config_http")
        )
        # ``ztp -r`` is synchronous, but a switch that has not yet converged
        # NTP can stamp every log line and the copied file minutes away from
        # the management-server operation window.  Bind the exact stdout of
        # this accepted SSH command to the exact durable device log instead of
        # trusting cross-host wall clocks.  Current-window bootstrap and YAML
        # HTTP evidence prevents a cached/old log from satisfying the round.
        manual_command_log_bundle_current = bool(
            manual_current_cycle
            and not reset_current_cycle
            and device.get("manual_command_ztp_complete") is True
            and re.fullmatch(r"[0-9a-f]{64}", command_log_sha256)
            and command_log_sha256 == device_log_sha256
            and device.get("ztp_log_current_boot") is True
            and "complete" in log_stage_names
            and http_evidence_current
        )
        manual_evidence_bundle_current = bool(
            manual_log_bundle_current or manual_command_log_bundle_current
        )
        promotion_pending = bool(device.get("promotion_pending"))
        for name in STAGE_NAMES:
            current = device["stages"][name]
            old = previous_stages.get(name, {}) if isinstance(previous_stages, dict) else {}
            old_raw_index = old.get("success_index") if isinstance(old, dict) else None
            old_index = (
                old_raw_index
                if type(old_raw_index) is int and 0 <= old_raw_index <= previous_round
                else 0
            )
            if ((old_raw_index is None or type(old_raw_index) is int and old_raw_index == 0)
                    and isinstance(old, dict)
                    and old.get("status") in {"success", "warning", "skipped"}):
                old_index = previous_round
            if reset_current_cycle:
                old_index = 0
            if promotion_pending:
                old_index = 0
            current_timestamp = str(current.get("timestamp") or "")
            current_success = current.get("status") in {"success", "warning", "skipped"}
            old_timestamp = str(old.get("timestamp") or "") if isinstance(old, dict) else ""
            manual_skew_evidence = (
                manual_current_cycle
                and current_success
                and bool(current_timestamp)
                and current_timestamp != old_timestamp
                and _timestamp_near_boundary(current_timestamp, boundary)
            )
            if reset_current_cycle:
                proven_this_round = current_success and reset_reboot_observed and (
                    not boundary
                    or _timestamp_at_or_after(current_timestamp, boundary)
                    or manual_skew_evidence
                    or (
                        completed_log_bundle_current
                        and name in log_stage_names
                    )
                )
            elif promotion_pending:
                proven_this_round = current_success and bool(boundary) and (
                    _timestamp_at_or_after(current_timestamp, boundary)
                    or manual_skew_evidence
                    or (
                        manual_evidence_bundle_current
                        and name in log_stage_names
                    )
                )
            else:
                proven_this_round = current_success and (
                    current_round == 1
                    or (
                        _aware_event_time(boundary) is not None
                        and _aware_event_time(current_timestamp) is not None
                        and (
                            _timestamp_at_or_after(current_timestamp, boundary)
                            or manual_skew_evidence
                            or (
                                manual_evidence_bundle_current
                                and name in log_stage_names
                            )
                        )
                    )
                )
            # A second or later cycle cannot promote an untimed stage merely
            # because a reset/log bundle or previous report exists.  The
            # event and accepted cycle boundary must at least be comparable;
            # the existing clock-skew and exact-log-bundle paths still decide
            # whether a comparable event belongs to this cycle.
            if current_round > 1 and (
                _aware_event_time(boundary) is None
                or _aware_event_time(current_timestamp) is None
            ):
                proven_this_round = False
            if proven_this_round:
                current["success_index"] = current_round
            else:
                current["success_index"] = (
                    0 if (config_digest_updated and name in {"config_apply", "complete"}) else old_index
                )
                if (str(device.get("manual_operation") or "") != "reset"
                        and not promotion_pending
                        and not (config_digest_updated and name in {"config_apply", "complete"})
                        and current.get("status") == "pending" and isinstance(old, dict)) \
                        and old.get("status") in {"success", "warning", "skipped"}:
                    device["stages"][name] = {
                        "status": old.get("status", "success"),
                        "detail": old.get("detail", ""),
                        "timestamp": old.get("timestamp", ""),
                        "success_index": old_index,
                    }

        # A successfully accepted manual ZTP reaches the bootstrap directly
        # through ``ztp -r`` (or its restricted helper), so that round has no
        # DHCP exchange.  Mark the deliberate bypass as an indexed completed
        # stage; failed/unaccepted trigger attempts never create this cycle.
        if (
            str(device.get("trigger_source") or "") in {"manual_web", "manual_cli"}
            and str(device.get("type") or "").casefold()
            in {"", "eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air"}
        ):
            manual_marker = str(device.get("manual_cycle_marker") or "")
            cycle_started = str(device.get("cycle_started_at") or "")
            if manual_marker and cycle_started == manual_marker:
                device["stages"]["dhcp"] = stage(
                    "skipped", "手工 ZTP 直接执行 bootstrap，跳过 DHCP",
                    manual_marker, current_round,
                )

        complete = device["stages"]["complete"]
        # Completion closes the cycle but must not manufacture evidence for
        # earlier stages.  In particular an NVOS manual ZTP still uses DHCP;
        # an old DHCP success from round 1 must never be relabelled success 2.
        # Each stage advances only through the timestamp/boundary proof above;
        # Cumulus direct-bootstrap DHCP is the explicit indexed skip exception.

        dedicated = device["stages"].get("config_apply", {})
        dedicated_current = (
            dedicated.get("status") == "success"
            and int(dedicated.get("success_index") or 0) == current_round
            and "专用 YAML" in str(dedicated.get("detail") or "")
        )
        complete_current = (
            complete.get("status") == "success"
            and int(complete.get("success_index") or 0) == current_round
        )
        if promotion_pending and dedicated_current and complete_current:
            device["promotion_pending"] = False
        elif promotion_pending:
            device["issues"].append({
                "code": "STATIC_PROMOTION_PENDING", "severity": "warning",
                "message": (
                    "设备已进入专属静态清单，但尚未取得本次专属 YAML apply/完成证据；"
                    "请执行手工 ZTP 或 factory-default 重置。"
                ),
                "timestamp": boundary,
            })


def _latest_snapshot_dir(output_root: Path) -> Optional[Path]:
    latest = output_root / "latest"
    try:
        candidate = latest.resolve(strict=True)
        root = output_root.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if (candidate.parent == root and candidate.is_dir()
            and _SNAPSHOT_NAME_RE.fullmatch(candidate.name)):
        return candidate
    return None


def _snapshot_state_from_dir(directory: Optional[Path]) -> Optional[dict[str, Any]]:
    if directory is None:
        return None
    try:
        report = json.loads((directory / "report.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    _, history_valid = _previous_cycle_devices(report)
    return snapshot_device_state(report) if history_valid and isinstance(report, dict) else None


def _prune_snapshot_history(output_root: Path, keep: int = SNAPSHOT_RETENTION) -> list[Path]:
    snapshots = sorted(
        path for path in output_root.iterdir()
        if path.is_dir() and not path.is_symlink()
        and _SNAPSHOT_NAME_RE.fullmatch(path.name)
    )
    removed = []
    for path in snapshots[:-max(keep, 1)]:
        shutil.rmtree(path)
        removed.append(path)
    return removed


def write_report(report: dict[str, Any], output_root: Path,
                 switch_results: dict[str, dict[str, Any]],
                 server_logs: Optional[dict[str, str]] = None,
                 *, operator: operator_identity.Operator | None = None,
                 require_inventory_authority=None) -> Path:
    """Write one snapshot directory and publish it as latest.

    operator: the operator a root run acts for; every directory and file of the new snapshot is handed to it
    before publication (O11 ②, I-006 scheme item 4).  The latest link is left alone (links are never changed).
    require_inventory_authority: rechecks the committed mini inventory before staging and again before latest.
    """
    if require_inventory_authority is not None:
        require_inventory_authority()
        report = {**report, "publication_state": "prepared"}
    output_root.mkdir(parents=True, exist_ok=True)
    previous_dir = _latest_snapshot_dir(output_root)
    previous_state = _snapshot_state_from_dir(previous_dir)
    current_state = snapshot_device_state(report)
    unchanged = previous_state is not None and previous_state == current_state

    stamp = now_local().strftime("%Y%m%d_%H%M%S")
    run_dir = output_root / stamp
    suffix = 1
    while run_dir.exists():
        run_dir = output_root / f"{stamp}_{suffix}"
        suffix += 1
    raw_dir = run_dir / "raw" / "switches"
    raw_dir.mkdir(parents=True)
    server_dir = run_dir / "raw" / "server"
    server_dir.mkdir()
    for name, content in (server_logs or {}).items():
        (server_dir / f"{name}.log").write_text(content, encoding="utf-8")
    (run_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    markdown = render_markdown(report) if "services" in report else ""
    (run_dir / "report.md").write_text(markdown, encoding="utf-8")
    with (run_dir / "devices.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["hostname", "type", "ip", "mac", "ztp_round", "overall", "progress"] + list(STAGE_NAMES) + ["issues"]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for device in report["devices"]:
            writer.writerow({
                "hostname": device["hostname"], "type": device["type"], "ip": device["ip"],
                "mac": device["mac"], "overall": device["overall"],
                "ztp_round": device.get("ztp_round", 1),
                "progress": f"{device['progress']['percent']}%",
                **{name: device["stages"][name]["status"] for name in STAGE_NAMES},
                "issues": "; ".join(issue["code"] for issue in device["issues"]),
            })
    for hostname, result in switch_results.items():
        device_dir = raw_dir / re.sub(r"[^A-Za-z0-9_.-]", "_", hostname)
        device_dir.mkdir(exist_ok=True)
        for key in ("ztp_log", "ifreload_log", "failed_yaml", "stderr"):
            (device_dir / f"{key}.log").write_text(result.get(key, "") + "\n", encoding="utf-8")
    if operator is not None:
        # Held descriptors only (fwalk binds every level without following links).
        for _directory, _subdirectories, files, directory_fd in os.fwalk(run_dir):
            os.fchown(directory_fd, operator.uid, operator.gid)
            for name in files:
                descriptor = os.open(
                    name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory_fd,
                )
                try:
                    os.fchown(descriptor, operator.uid, operator.gid)
                finally:
                    os.close(descriptor)
    latest = output_root / "latest"
    temporary = output_root / ".latest.tmp"
    if require_inventory_authority is not None:
        try:
            require_inventory_authority()
        except ValueError:
            # Retain all original observations and the old latest. A staged
            # report from a changed authority is forensic HOLD, not success.
            report["publication_state"] = "HOLD"
            (run_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            raise
        report["publication_state"] = "published"
        (run_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(run_dir.name)
        temporary.replace(latest)
    except OSError as exc:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise MonitorTransientCycleError(
            "report-publication", f"无法原子更新 ZTP latest：{exc}",
        ) from exc

    if unchanged and previous_dir is not None and previous_dir != run_dir:
        shutil.rmtree(previous_dir)
        log(
            f"[INFO] 设备状态无变化：快照时间推进为 {run_dir.name}，"
            f"已替换 {previous_dir.name}"
        )
    else:
        log(f"[INFO] 设备状态发生变化：保留新快照 {run_dir.name}")
    removed = _prune_snapshot_history(output_root)
    if removed:
        log(
            f"[CLEAN] ZTP 快照只保留最近 {SNAPSHOT_RETENTION} 个："
            + ", ".join(path.name for path in removed)
        )
    return run_dir


def monitor_once(args: argparse.Namespace, project: Path) -> Path:
    scope = getattr(args, "scope", "all")
    output_root = args.output_dir or live_output_root(args)
    # main's one identity step (I-006): the operator this root run acts for, or None.  Files are handed to it
    # only under the bound live root (O11 ②; review 3 A2), never under an explicit --output-dir.
    operator = getattr(args, "_project_operator", None)
    handoff = operator if output_root == live_output_root(args) else None
    offline = bool(getattr(args, "offline", False))
    runtime_backend = None if offline else service_runtime_backend()
    release = load_release_identity(project)
    admitted_release = getattr(args, "_validated_offline_release_identity", None)
    if offline and admitted_release is not None and release != admitted_release:
        raise ValueError("--offline current release 在入口校验后发生变化")
    dhcp_status = release.get("dhcp_status")
    if type(dhcp_status) is not str or dhcp_status not in {"enabled", "disabled"}:
        raise ValueError("current release 缺少可信 DHCP 模式")
    dhcp_enabled = dhcp_status == "enabled"
    selected_inventory = committed_mini_inventory(project / "02-devices_config.csv")
    if selected_inventory is not None and selected_inventory.release_id != release["release_id"]:
        raise ValueError("monitor inventory/current parent release identity changed")
    previous_report = _previous_report(output_root)
    switch_timezone = project_timezone(project)
    air_json = args.air_json if offline else active_air_json(ACTIVE_AIR_JSON)
    managed_air = (
        not offline
        and os.path.lexists(ACTIVE_AIR_JSON)
        and (
            (air_json is not None and ACTIVE_AIR_JSON.is_symlink())
            or os.path.lexists(project / "99-output-p2p/p2p-air.json")
        )
    )
    initial_air_digest = (
        _active_air_json_digest(project) if managed_air else None
    )
    dhcp_leases = args.dhcp_leases if dhcp_enabled else None
    identity_devices = read_devices(
        project / "02-devices_config.csv",
        "all",
        air_json=air_json if air_json and air_json.is_file() else None,
        dhcp_leases=dhcp_leases,
    )
    attribution_inputs = {
        "devices_csv": (selected_inventory.effective_path if selected_inventory is not None
                        else project / "02-devices_config.csv"),
    }
    if air_json is not None:
        attribution_inputs["air_json"] = ACTIVE_AIR_JSON if managed_air else air_json
    if dhcp_leases is not None:
        attribution_inputs["dhcp_leases"] = dhcp_leases
    attribution_digests = collection_attribution_input_digests(
        attribution_inputs, project=project if managed_air else None,
    )
    if initial_air_digest is not None:
        if attribution_digests.get("air_json") != initial_air_digest:
            raise ValueError("活动 AIR JSON 在本轮设备读取期间发生变化")
    elif not offline and air_json is None and active_air_json(ACTIVE_AIR_JSON) is not None:
        raise ValueError("活动 AIR JSON 在本轮设备读取期间发生变化")
    diag_devices_mode = bool(getattr(args, "devices", None))
    diag_state_root = output_root / "_diag_state" if diag_devices_mode else None
    if diag_state_root is not None:
        live_proj_out = (project / "99-output-ztp").resolve(strict=False)
        live_status_out = ZTP_STATUS_DIR.resolve(strict=False)
        if os.path.lexists(diag_state_root) and diag_state_root.is_symlink():
            raise ValueError("--devices _diag_state 不得为软链接")
        diag_state_resolved = diag_state_root.resolve(strict=False)
        if _path_within(diag_state_resolved, live_proj_out) or _path_within(diag_state_resolved, live_status_out):
            raise ValueError("--devices _diag_state 不得位于在线发布目录或项目 99-output-ztp 内")
        diag_state_root.mkdir(parents=True, exist_ok=True)
        for candidate_sub in (
            diag_state_root / COLLECTION_ATTRIBUTION_STATE_NAME,
            diag_state_root / "configuration-methods",
        ):
            if os.path.lexists(candidate_sub) and candidate_sub.is_symlink():
                raise ValueError("--devices _diag_state 内不得包含软链接")
            resolved_sub = candidate_sub.resolve(strict=False)
            if _path_within(resolved_sub, live_proj_out) or _path_within(resolved_sub, live_status_out):
                raise ValueError("--devices _diag_state 子路径不得指向在线发布目录或项目 99-output-ztp")
    attribution_state_path = (
        diag_state_root / COLLECTION_ATTRIBUTION_STATE_NAME
        if diag_state_root is not None
        else output_root / COLLECTION_ATTRIBUTION_STATE_NAME
    )
    attribution_state_status: dict[str, Any] = {}
    attribution_records = load_collection_attribution(
        attribution_state_path, identity_devices, attribution_digests,
        status=attribution_state_status,
    )
    dhcp_read = (
        collect_dhcp(args.since, args.dhcp_log, runtime_backend=runtime_backend)
        if dhcp_enabled else TailRead("", "", "disabled:current-release")
    )
    dhcp_text, dhcp_error = dhcp_read
    dhcp_events = parse_dhcp(dhcp_text)
    runtime_diagnostics = []
    if dhcp_enabled:
        apply_static_runtime_lease_fallbacks(
            identity_devices,
            selected_inventory.effective_path if selected_inventory is not None else project / "02-devices_config.csv",
            dhcp_text,
            dhcp_leases=dhcp_leases,
        )
        runtime_devices = runtime_unknown_devices(
            project / "02-devices_config.csv",
            dhcp_text,
            scope=scope,
            dhcp_leases=dhcp_leases,
        )
        if selected_inventory is not None and selected_inventory.effective_path != selected_inventory.source_path:
            admitted_runtime = []
            for device in runtime_devices:
                if topology_qualified_runtime_air_device(device, air_json):
                    admitted_runtime.append(device)
                else:
                    runtime_diagnostics.append(device)
            runtime_devices = admitted_runtime
        identity_devices.extend(runtime_devices)
        apply_dynamic_dhcp_addresses(identity_devices, dhcp_events)
    if scope == "air":
        devices = [
            device for device in identity_devices
            if device.get("type") == "air" or device.get("environment") == "air"
        ]
    elif scope == "prod":
        devices = [
            device for device in identity_devices
            if device.get("type") != "air" and device.get("environment") != "air"
        ]
    else:
        devices = identity_devices
    raw_devices_selector = getattr(args, "devices", None)
    if raw_devices_selector:
        devices = select_monitored_devices(devices, raw_devices_selector)
    if not devices:
        raise ValueError(f"监控范围 --scope {scope} 没有匹配任何设备")
    previous_report = merge_previous_unbound_identities(previous_report, devices)
    apache_read = read_tail(args.apache_log)
    apache_text, apache_error = apache_read
    apache_events = parse_apache(apache_text)
    cutoff = now_local() - dt.timedelta(minutes=args.since)
    recent_apache = []
    for event in apache_events:
        try:
            observed = dt.datetime.fromisoformat(event["timestamp"])
        except (TypeError, ValueError):
            recent_apache.append(event)
            continue
        if observed >= cutoff:
            recent_apache.append(event)
    http_identity_claims = bind_apache_ztp_identities(
        devices, recent_apache, dhcp_events, scope=scope,
    )
    # A successful per-MAC YAML request upgrades the anonymous front-panel
    # DHCP row to the canonical eth0 identity.  Keep only the canonical row in
    # this report; its DHCP/bootstrap stages are correlated below through the
    # transit-IP claim.
    devices = [
        device for device in devices
        if not device.get("superseded_by_hostname")
    ]
    target_cfg_digests = ztp_event_timeline.read_target_config_digests(project)
    rma_cutoffs = ztp_event_timeline.load_rma_cutoffs(project, devices=devices)
    for device in devices:
        h_name = str(device.get("hostname") or "")
        device["target_config_sha256"] = target_cfg_digests.get(h_name.casefold(), "")
        s_key = device_identity.short_key(h_name) if h_name else ""
        if s_key in rma_cutoffs:
            device["rma_effective_at"] = rma_cutoffs[s_key]["effective_at"]
    known_macs = {
        mac_plain for device in devices
        for mac_plain in _device_identity_mac_values(device)
    }
    known_ips = {
        address for device in devices for address in _device_ips(device)
    }
    unmatched: list[dict[str, str]] = []
    for event in dhcp_events:
        unmatched_identity = (
            event["mac_plain"] not in known_macs if event["mac_plain"]
            else event["ip"] not in known_ips
        )
        claim = http_identity_claims.get(event.get("ip", ""))
        if claim is not None and _event_matches_http_claim(
            event, claim, source="dhcp",
        ):
            unmatched_identity = False
        if unmatched_identity:
            unmatched.append({
                "identity": event["mac_plain"] or event["ip"] or "unknown",
                "source": "dhcp", "event": event["kind"],
                "timestamp": event["timestamp"],
            })
    for event in recent_apache:
        claim = http_identity_claims.get(event["ip"])
        claimed_event = claim is not None and _event_matches_http_claim(
            event, claim, source="apache",
        )
        if (
            event["ip"] not in known_ips
            and not claimed_event
            and "/ztp/" in event["path"]
        ):
            unmatched.append({
                "identity": event["ip"], "source": "apache",
                "event": f"HTTP {event['status']} {event['path']}",
                "timestamp": event["timestamp"],
            })
    active_owners = correlate_server_events(
        devices, dhcp_events, recent_apache, identity_devices=identity_devices,
        http_identity_claims=http_identity_claims,
    )
    switch_results_by_id: dict[int, dict[str, Any]] = {}
    switch_results: dict[str, dict[str, Any]] = {}
    config_sync_root = project / "99-output-ztp/manual-config-sync"
    config_sync_contexts: dict[int, Optional[dict[str, Any]]] = {}
    method_root = project / "99-output-ztp/configuration-methods"
    method_write_root = (
        diag_state_root / "configuration-methods"
        if diag_state_root is not None
        else method_root
    )
    method_contexts: dict[int, dict[str, Any]] = {}
    initial_contexts: dict[int, dict[str, Any]] = {}
    hostname_counts: dict[str, int] = {}
    for device in devices:
        raw_name = str(device.get("hostname") or "")
        hostname_counts[raw_name] = hostname_counts.get(raw_name, 0) + 1
        try:
            config_sync_contexts[id(device)] = config_sync_authority.read_current(
                config_sync_root, device["hostname"],
            )
        except (OSError, ValueError) as exc:
            # Retain the failure so a subsequent read cannot silently turn an
            # unknown pre-collection boundary into a positive current era.
            config_sync_contexts[id(device)] = {"authority_error": str(exc)}
    if not args.no_ssh:
        effective_known_hosts = args.known_hosts
        if diag_state_root is not None and effective_known_hosts is not None:
            kh_resolved = effective_known_hosts.expanduser().resolve(strict=False)
            live_proj_out = (project / "99-output-ztp").resolve(strict=False)
            live_status_out = ZTP_STATUS_DIR.resolve(strict=False)
            if _path_within(kh_resolved, live_proj_out) or _path_within(kh_resolved, live_status_out):
                isolated_kh = diag_state_root / "ztp-known-hosts"
                if effective_known_hosts.is_file() and not isolated_kh.exists():
                    shutil.copyfile(effective_known_hosts, isolated_kh)
                effective_known_hosts = isolated_kh
        collection_devices = devices_for_switch_collection(
            devices, active_owners, identity_devices=identity_devices,
            http_identity_claims=http_identity_claims,
            attribution_records=attribution_records,
        )
        collection_devices, new_attributions, attribution_attempts = (
            resolve_shared_address_attributions(
                devices,
                collection_devices,
                lambda address, candidates: probe_shared_address_identity(
                    address, candidates, args.ssh_timeout,
                    args.identity, effective_known_hosts,
                ),
                identity_devices=identity_devices,
            )
        )
        persist_collection_attribution(
            attribution_state_path, attribution_digests,
            current_collection_attributions(
                devices, attribution_records, new_attributions,
                attribution_attempts,
            ),
            operator=handoff,
        )
        initial_reader = None
        initial_error = ""
        for device in collection_devices:
            if device.get("config_method") != "initial-setup":
                continue
            context = {}
            initial_contexts[id(device)] = context
            try:
                # Latch the existing local writer BEFORE any collector/session.
                context["current"] = config_sync_authority.read_method_current(method_root, device["hostname"])
            except (OSError, ValueError, TypeError, KeyError, UnicodeError) as exc:
                context["error"] = str(exc)
        if initial_contexts:
            try:
                paths = [getattr(args, field, None) for field in (
                    "initial_tool_inputs", "initial_target_cache", "initial_device_csv", "initial_p2p")]
                if any(path is None for path in paths):
                    raise ValueError("initial monitor requires explicit tool/cache/CSV/P2P inputs")
                initial_reader = config_sync_authority.InitialMethodMonitorInputs(
                    project, config_sync_authority.load_initial_method_executor(), *paths,
                    inventory=project / "02-devices_config.csv")
            except (OSError, ValueError, TypeError, KeyError, UnicodeError, RuntimeError) as exc:
                initial_error = str(exc)
        for device in collection_devices:
            if device.get("config_method") != "ztp" or device.get("type") not in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air", "ib", "nvl"}:
                continue
            context: dict[str, Any] = {}
            method_contexts[id(device)] = context
            try:
                operation_id = "monitor-" + uuid.uuid4().hex
                context["ticket"] = config_sync_authority.begin_method(
                    method_write_root, device["hostname"], operation_id, device["hostname"] + ":" + operation_id,
                    "ztp_monitor_cycle",
                )
                context["input"] = capture_monitor_method_input(
                    project, device, release, operator.uid if operator else None,
                )
            except (OSError, ValueError, TypeError, KeyError, UnicodeError) as exc:
                context["error"] = str(exc)
        # Every eligible device has its local pending boundary before ANY
        # collector submission. Reporter time is never a generation authority.
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = {
                pool.submit(collect_switch, device, args.ssh_timeout, args.identity,
                            effective_known_hosts): device for device in collection_devices
            }
            for future in concurrent.futures.as_completed(futures):
                device = futures[future]
                try:
                    result = future.result()
                except Exception as exc:  # defensive: keep the whole report usable
                    result = {"kind": "collector_error", "stderr": str(exc), "ztp_log": "",
                              "ifreload_log": "", "failed_yaml": "", "host_key_commands": []}
                switch_results_by_id[id(device)] = result
                raw_name = str(device.get("hostname") or "")
                result_key = (
                    f"{_network_domain(str(device.get('type') or ''))}__{raw_name}"
                    if hostname_counts.get(raw_name, 0) > 1
                    else raw_name
                )
                switch_results[result_key] = result
                analyze_switch(device, result, switch_timezone)
    for device in devices:
        if id(device) not in switch_results_by_id:
            # No current collector session is evidence too: make the veto
            # explicit before old stages are carried into this report. Never
            # borrow a preceding cycle's identity or mint a writer generation.
            device["configuration_observation"] = bind_monitor_live_observation(
                device, {"kind": "not-collected"},
            )
        device.setdefault("observed_at", now_local().isoformat(timespec="seconds"))
    assign_ztp_rounds(
        devices, previous_report, latest_manual_trigger_markers(output_root),
    )
    assign_stage_success_indices(devices, previous_report)
    for device in devices:
        apply_current_config_sync_authority(
            device, switch_results_by_id.get(id(device), {"kind": "not-collected"}),
            config_sync_root, config_sync_contexts.get(id(device)),
            read_only=diag_devices_mode,
        )
        initial_context = initial_contexts.get(id(device))
        if initial_context is not None:
            initial_observation, initial_input = {}, ""
            try:
                if initial_reader is None or initial_error or "error" in initial_context:
                    raise ValueError(initial_context.get("error") or initial_error or "initial inputs unavailable")
                initial_observation, initial_input = initial_reader.observe(device, args.identity, args.ssh_timeout)
            except (OSError, ValueError, TypeError, KeyError, UnicodeError, RuntimeError) as exc:
                initial_observation = {"reason": str(exc)}
            apply_current_initial_method_authority(device, method_root, initial_context.get("current"),
                                                   initial_observation, initial_input,
                                                   read_only=diag_devices_mode)
            if initial_reader is not None:
                try:
                    # Include mutations at the held receipt/current read boundary.
                    initial_reader.recheck()
                except (OSError, ValueError, TypeError, KeyError, UnicodeError, RuntimeError) as exc:
                    apply_current_initial_method_authority(device, method_root, initial_context.get("current"),
                                                           {"reason": str(exc)}, "",
                                                           read_only=diag_devices_mode)
        context = method_contexts.get(id(device))
        if context is not None:
            expected_text = ""
            try:
                if "error" in context or "input" not in context:
                    raise ValueError(context.get("error") or "method input capture missing")
                if capture_monitor_method_input(
                        project, device, release, operator.uid if operator else None,
                ) != context["input"]:
                    raise ValueError("method release input changed during collector session")
                expected_text = context["input"]["text"]
            except (OSError, ValueError, TypeError, KeyError, UnicodeError) as exc:
                context["error"] = str(exc)
            if "ticket" in context:
                finish_monitor_method_cycle(device, switch_results_by_id.get(id(device), {"kind": "not-collected"}),
                                            method_write_root, context["ticket"], expected_text, input_error=context.get("error", ""))
            else:
                device["configuration_method_authority"] = {"state": "veto", "reason": context.get("error", "boundary missing")}
        annotate_progress_stall(
            device, now=now_local(),
            threshold_minutes=getattr(
                args, "stall_warning_minutes", DEFAULT_STALL_WARNING_MINUTES,
            ),
        )
        finalize_device(device)

    timeline_obs: dict[str, dict[str, Any]] = {}
    hot_reload_lists: dict[str, list[str]] = {
        "unchanged_devices": [],
        "added_devices": [],
        "identity_changed_devices": [],
        "config_updated_devices": [],
    }
    for device in devices:
        h_name = str(device.get("hostname") or "")
        rel_chg = str(device.pop("_reload_change", "unchanged") or "unchanged")
        if not device.get("unbound_identity"):
            bucket = f"{rel_chg}_devices"
            if bucket in hot_reload_lists:
                hot_reload_lists[bucket].append(h_name)
        src_obs = device.get("configuration_source_observation")
        applied_at = ""
        applied_src = ""
        if isinstance(src_obs, dict) and src_obs.get("status") == "success":
            applied_at = str(src_obs.get("applied_at") or "")
            applied_src = str(src_obs.get("source_name") or "")
        if not applied_at and (device.get("stages") or {}).get("config_apply", {}).get("status") == "success":
            applied_at = str(device["stages"]["config_apply"].get("timestamp") or "")
        ssh_verified_at = ""
        if (
            device.get("overall") == "success"
            and (device.get("stages") or {}).get("ssh", {}).get("status") == "success"
        ):
            ssh_verified_at = str(
                device["stages"]["complete"].get("timestamp")
                or device["stages"]["ssh"].get("timestamp")
                or device.get("observed_at")
                or ""
            )
        if applied_at or ssh_verified_at:
            timeline_obs[h_name] = {
                "applied_at": applied_at,
                "applied_source": applied_src,
                "ssh_verified_at": ssh_verified_at,
            }

    timeline_payload = ztp_event_timeline.sync_timeline_index(
        project_dir=project,
        devices_file=(
            selected_inventory.effective_path
            if selected_inventory is not None
            else project / "02-devices_config.csv"
        ),
        dhcp_log_paths=([args.dhcp_log] if (dhcp_enabled and args.dhcp_log) else ()),
        dhcp_inline_text=(dhcp_text if (dhcp_enabled and not args.dhcp_log) else None),
        apache_log_path=(args.apache_log if (args.apache_log and args.apache_log.is_file()) else None),
        apache_inline_text=(apache_text if not (args.apache_log and args.apache_log.is_file()) else None),
        index_path=(
            output_root / ztp_event_timeline.TIMELINE_INDEX_FILENAME
            if not diag_devices_mode
            else None
        ),
        scope=scope,
        devices_selector=raw_devices_selector,
        device_observations=timeline_obs,
        persist=not diag_devices_mode,
        owner_uid_gid=((handoff.uid, handoff.gid) if handoff is not None else None),
    )
    tl_devices_map = timeline_payload.get("devices") or {}
    for device in devices:
        tl_entry = tl_devices_map.get(device.get("hostname", ""))
        if isinstance(tl_entry, dict):
            device["timeline"] = tl_entry.get("events", [])
            device["timeline_latest_stage"] = tl_entry.get("latest_stage", "waiting")
            device["timeline_latest_stage_label"] = tl_entry.get("latest_stage_label", "Waiting")
        else:
            device["timeline"] = []
            device["timeline_latest_stage"] = "waiting"
            device["timeline_latest_stage_label"] = "Waiting"

    prev_rel_id = (
        str(previous_report.get("release_id") or "")
        if isinstance(previous_report, dict)
        else ""
    )
    hot_reload_info = {
        "reloaded": bool(prev_rel_id and prev_rel_id != release["release_id"]),
        "previous_release_id": prev_rel_id,
        "current_release_id": release["release_id"],
        **hot_reload_lists,
    }

    earliest_evidence = earliest_observed_timestamp(
        dhcp_events, recent_apache,
    )
    evidence_sources = {
        "dhcp": dhcp_read.metadata(),
        "apache": apache_read.metadata(),
    }
    truncation_warnings = [
        f"{name} 日志已截断：读取 {metadata['read_bytes']} / "
        f"{metadata['source_bytes']} 字节，证据时间窗可能短于请求值"
        for name, metadata in evidence_sources.items()
        if metadata.get("truncated")
    ]
    if offline:
        services = {
            name: {"active": "offline", "enabled": "not-applicable", "error": ""}
            for name in ("apache2", "isc-dhcp-server")
        }
    else:
        assert runtime_backend is not None
        services = {
            "apache2": service_state(
                "apache2", runtime_backend=runtime_backend,
            ),
            "isc-dhcp-server": (
                service_state("isc-dhcp-server", runtime_backend=runtime_backend)
                if dhcp_enabled else {"active": "disabled", "enabled": "disabled", "error": ""}
            ),
        }
    report = {
        "schema_version": 1, "project": project.name, "scope": scope,
        "mode": "offline" if offline else "live",
        "release_id": release["release_id"],
        "release_generated_at": release["generated_at"],
        "dhcp_status": dhcp_status,
        "generated_at": now_local().isoformat(timespec="seconds"),
        "since_minutes": args.since,
        "evidence_window": {
            "requested_minutes": args.since,
            "earliest_observed_at": earliest_evidence,
            "incomplete": any(
                metadata.get("truncated") for metadata in evidence_sources.values()
            ),
            "sources": evidence_sources,
        },
        "services": services,
        "collection_attribution_state": attribution_state_status,
        "devices": devices,
        "hot_reload": hot_reload_info,
        "timeline": {
            "contract": timeline_payload.get("contract", ztp_event_timeline.ZTP_DHCP_EVENT_CONTRACT),
            "updated_at": timeline_payload.get("updated_at", ""),
            "index_path": timeline_payload.get("index_path"),
            "cursors": timeline_payload.get("cursors", {}),
        },
        "unassociated_requests": timeline_payload.get("unassociated_requests", []),
        "runtime_diagnostics": runtime_diagnostics,
        "unmatched_interactions": unmatched[-200:],
        "collection_errors": [item for item in (
            f"DHCP 日志: {dhcp_error}" if dhcp_error else "",
            f"Apache 日志: {apache_error}" if apache_error else "",
            collection_attribution_status_warning(attribution_state_status),
            *truncation_warnings,
        ) if item],
    }
    if selected_inventory is not None:
        recheck_release_inventory(project, selected_inventory.binding)
        report["inventory_authority"] = selected_inventory.binding
        return write_report(
            report, output_root, switch_results,
            {"dhcp": dhcp_text, "apache-access": apache_text}, operator=handoff,
            require_inventory_authority=lambda: recheck_release_inventory(project, selected_inventory.binding),
        )
    return write_report(
        report, output_root, switch_results,
        {"dhcp": dhcp_text, "apache-access": apache_text}, operator=handoff,
    )


def generate_monitor_html(script: Path, scope: str = "all") -> bool:
    if not script.is_file():
        log(f"[WARN] HTML 生成脚本不存在，跳过页面刷新: {script}", file=sys.stderr)
        return False
    command = [sys.executable, str(script)]
    if scope in {"air", "prod"}:
        script_text = script.read_text(encoding="utf-8", errors="replace")
        scope_flag = "--scope" if "--scope" in script_text else "--type"
        command += [scope_flag, scope]
    result = run_command(command, timeout=180)
    if result["returncode"] != 0:
        detail = result["stderr"].strip() or result["stdout"].strip()
        log(f"[WARN] monitor.html 刷新失败: {detail}", file=sys.stderr)
        return False
    log(f"[OK] 监控 HTML 已刷新: {script.parent / 'monitor.html'}")
    return True


def read_report(run_dir: Path) -> dict[str, Any]:
    data = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("devices"), list):
        raise ValueError(f"ZTP report.json 格式无效: {run_dir / 'report.json'}")
    return data


def all_devices_complete(report: dict[str, Any]) -> bool:
    """Return true only when the non-empty monitored device set is at 100%."""
    devices = report.get("devices")
    if not isinstance(devices, list) or not devices:
        return False
    return all(
        completion_handoff_device_complete(device)
        for device in devices
    )


def completion_handoff_device_complete(device: Any) -> bool:
    """Require current-round nine-stage proof, not a percentage alone."""
    if not isinstance(device, dict):
        return False
    device_type = str(device.get("type") or "").strip().casefold()
    if (completion_handoff_group(device) is None
            or device_type.startswith("pending_")
            or not config_sync_authority.monitor_observation_allows_completion(device)
            or not isinstance(device.get("progress"), dict)
            or device["progress"].get("percent") != 100
            or any(device.get(flag, False) is not False for flag in (
                "round_authority_invalid", "unbound_identity",
                "identity_pending", "promotion_pending",
            ))
            or device.get("overall") not in {"success", "warning"}):
        return False
    try:
        current_round = device["ztp_round"]
    except KeyError:
        return False
    if type(current_round) is not int or current_round < 1:
        return False
    if (device.get("manual_operation") == "reset"
            and device.get("reset_reboot_observed") is not True):
        return False
    if current_round > 1 and _aware_event_time(device.get("cycle_started_at")) is None:
        return False
    boundary = str(device.get("cycle_started_at") or "")
    manual_current_cycle = (
        str(device.get("trigger_source") or "") in {
            "manual_web", "manual_cli", "manual_reset_web", "manual_reset_cli",
        }
        and str(device.get("manual_cycle_marker") or "") == boundary
    )
    command_digest = str(device.get("manual_command_ztp_log_sha256") or "")
    operation_started = str(device.get("manual_command_started_at") or "")
    operation_finished = str(device.get("manual_command_finished_at") or boundary)
    stages = device.get("stages")
    if not isinstance(stages, dict):
        return False
    http_evidence_current = all(
        isinstance(stages.get(name), dict)
        and stages[name].get("status") in {"success", "warning"}
        and _timestamp_within_operation_window(
            str(stages[name].get("timestamp") or ""),
            operation_started, operation_finished,
        )
        for name in ("bootstrap", "config_http")
    )
    manual_command_log_current = bool(
        manual_current_cycle
        and device.get("manual_operation") != "reset"
        and device.get("manual_command_ztp_complete") is True
        and re.fullmatch(r"[0-9a-f]{64}", command_digest)
        and command_digest == str(device.get("ztp_log_sha256") or "")
        and device.get("ztp_log_current_boot") is True
        and "complete" in (device.get("ztp_log_stage_names") or [])
        and http_evidence_current
    )
    for name in STAGE_NAMES:
        stage_value = stages.get(name)
        if not isinstance(stage_value, dict):
            return False
        status = str(stage_value.get("status") or "")
        if status not in {"success", "warning", "skipped"}:
            return False
        if name in {"config_apply", "ssh_keys"} and status != "success":
            return False
        stage_round = stage_value.get("success_index")
        if type(stage_round) is not int:
            return False
        if stage_round != current_round:
            return False
        if current_round > 1:
            timestamp = str(stage_value.get("timestamp") or "")
            if _aware_event_time(timestamp) is None:
                return False
            if not (
                _timestamp_at_or_after(timestamp, boundary)
                or (manual_current_cycle
                    and _timestamp_near_boundary(timestamp, boundary))
                or (manual_command_log_current
                    and name in (device.get("ztp_log_stage_names") or []))
            ):
                return False
    return stages["complete"]["status"] == "success"


def completion_handoff_group(device: Any) -> Optional[str]:
    """Map known and classifiable-pending devices to one fixed collection key."""
    if not isinstance(device, dict):
        return None
    device_type = str(device.get("type") or "").strip().casefold()
    environment = str(device.get("environment") or "").strip().casefold()
    # AIR inventory rows can temporarily use pending_eth before runtime
    # identity promotion.  Keep them in AIR's gate instead of blocking the
    # unrelated Production Ethernet collection domain.
    if device_type.startswith("pending_"):
        if environment == "air":
            return "air-ethernet" if device_type in {"pending_air", "pending_eth"} else None
        if environment not in {"prod", "production"}:
            return None
        # A contradictory pending_air row must not cross environments merely
        # because its type token appears in the AIR mapping below.  Runtime
        # observations are fail-closed until type and environment agree.
        if device_type == "pending_air":
            return None
    for key, device_types in COMPLETION_HANDOFF_GROUP_TYPES.items():
        if device_type in device_types:
            return key
    return None


def completion_handoff_reports(
    report: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Split a monitor report into known collection domains without overlap."""
    grouped: dict[str, list[dict[str, Any]]] = {
        key: [] for key in COMPLETION_HANDOFF_KEYS
    }
    for device in report.get("devices", []):
        key = completion_handoff_group(device)
        if key is not None:
            grouped[key].append(device)
    reports: dict[str, dict[str, Any]] = {}
    for key in COMPLETION_HANDOFF_KEYS:
        if not grouped[key]:
            continue
        scoped_report = dict(report)
        scoped_report["devices"] = grouped[key]
        scoped_report["handoff_group"] = key
        reports[key] = scoped_report
    return reports


def ready_completion_handoff_reports(
    report: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Return independently ready groups; unrelated types never gate each other."""
    return {
        key: group_report
        for key, group_report in completion_handoff_reports(report).items()
        if all_devices_complete(group_report)
    }


def completion_signature(report: dict[str, Any]) -> tuple[tuple[str, str, str], ...]:
    """Identify one completed ZTP cycle without using report refresh time."""
    signature = []
    for device in report.get("devices", []):
        if not isinstance(device, dict):
            continue
        complete = device.get("stages", {}).get("complete", {})
        signature.append((
            str(device.get("hostname") or ""),
            str(device.get("boot_id") or ""),
            str(complete.get("timestamp") or "legacy-complete"),
        ))
    return tuple(sorted(signature))


def _parse_completion_handoff_signature(
    value: Any,
) -> Optional[tuple[tuple[str, str, str], ...]]:
    if not isinstance(value, list):
        return None
    signature: list[tuple[str, str, str]] = []
    for row in value:
        if (
            not isinstance(row, list) or len(row) != 3
            or any(not isinstance(item, str) or len(item) > 1024 for item in row)
        ):
            return None
        signature.append((row[0], row[1], row[2]))
    return tuple(sorted(signature))


def _load_completion_handoff_records(
    path: Path, project: Path,
) -> dict[str, dict[str, Any]]:
    """Load validated per-group signatures together with their audit times."""
    descriptor = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size > 1024 * 1024
        ):
            return {}
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            descriptor = -1
            payload = json.load(stream)
    except (OSError, ValueError, json.JSONDecodeError):
        return {}
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != HANDOFF_STATE_SCHEMA
        or payload.get("project") != str(project.resolve())
        or not isinstance(payload.get("groups"), dict)
    ):
        return {}
    groups = payload["groups"]
    if any(key not in COMPLETION_HANDOFF_KEYS for key in groups):
        return {}
    records: dict[str, dict[str, Any]] = {}
    for key, record in groups.items():
        if (
            not isinstance(record, dict)
            or not isinstance(record.get("collected_at"), str)
            or len(record["collected_at"]) > 128
        ):
            return {}
        signature = _parse_completion_handoff_signature(record.get("signature"))
        if signature is None:
            return {}
        records[key] = {
            "signature": signature,
            "collected_at": record["collected_at"],
        }
    return records


def load_completion_handoff_signatures(
    path: Path, project: Path,
) -> dict[str, tuple[tuple[str, str, str], ...]]:
    """Load successful per-group handoffs; unsafe/legacy state means recollect."""
    return {
        key: record["signature"]
        for key, record in _load_completion_handoff_records(path, project).items()
    }


def persist_completion_handoff_signatures(
    path: Path, project: Path,
    signatures: dict[str, tuple[tuple[str, str, str], ...]],
    *, operator: operator_identity.Operator | None = None,
) -> None:
    """Atomically persist all successful collection-group signatures.

    operator: the operator a root run acts for; the new state file is handed to it (O11 ②).
    """
    if any(key not in COMPLETION_HANDOFF_KEYS for key in signatures):
        raise ValueError("invalid completion handoff collection key")
    path.parent.mkdir(parents=True, exist_ok=True)
    previous_records = _load_completion_handoff_records(path, project)
    current_collected_at = now_local().isoformat(timespec="seconds")
    payload = {
        "schema_version": HANDOFF_STATE_SCHEMA,
        "project": str(project.resolve()),
        "groups": {
            key: {
                "signature": [list(row) for row in signatures[key]],
                # collected_at describes this group's successful handoff, not
                # the last time an unrelated sibling rewrote the state file.
                "collected_at": (
                    previous_records[key]["collected_at"]
                    if key in previous_records
                    and previous_records[key]["signature"] == signatures[key]
                    else current_collected_at
                ),
            }
            for key in COMPLETION_HANDOFF_KEYS if key in signatures
        },
    }
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".ztp-completion-handoff.", dir=path.parent,
    )
    temporary = Path(temporary_name)
    if operator is not None:
        os.fchown(descriptor, operator.uid, operator.gid)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def completion_handoff_retry_delay(watch_seconds: Optional[int]) -> int:
    """Bound failed collector retries so a busy lock is not polled every cycle."""
    return max(
        HANDOFF_RETRY_MIN_SECONDS,
        min(max(watch_seconds or 30, 5) * 4, 600),
    )


def monitor_control_state(path: Path = ZTP_CONTROL_FILE) -> str:
    try:
        value = path.read_text(encoding="utf-8").strip().casefold()
    except OSError:
        return "running"
    if value == "paused":
        return "paused"
    return "running"


def controlled_sleep(seconds: int, path: Path = ZTP_CONTROL_FILE) -> None:
    """Sleep in short intervals so a ZTP pause request is handled promptly."""
    deadline = time.monotonic() + max(seconds, 0)
    while time.monotonic() < deadline:
        if monitor_control_state(path) == "paused":
            return
        time.sleep(min(2, max(deadline - time.monotonic(), 0)))


def paused_sleep(seconds: int, path: Path = ZTP_CONTROL_FILE) -> None:
    """Wait without busy-spinning, but resume promptly when the page state changes."""
    deadline = time.monotonic() + max(seconds, 0)
    while time.monotonic() < deadline and monitor_control_state(path) == "paused":
        time.sleep(min(2, max(deadline - time.monotonic(), 0)))


def print_environment_summary(report: dict[str, Any]) -> None:
    """Print a compact per-environment summary for foreground/background logs."""
    groups: dict[str, list[dict[str, Any]]] = {
        "AIR": [], "Production": [], "Unknown / 未归类": [],
    }
    for device in report.get("devices", []):
        if not isinstance(device, dict):
            continue
        explicit = str(device.get("environment") or "").strip().casefold()
        device_type = str(device.get("type") or "").strip().casefold()
        if explicit == "air" or (not explicit and device_type == "air"):
            name = "AIR"
        elif explicit in {"prod", "production"} or (
            not explicit and device_type in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "ib", "nvl"}
        ):
            name = "Production"
        else:
            name = "Unknown / 未归类"
        groups[name].append(device)
    for name, devices in groups.items():
        if not devices:
            continue
        complete = sum(
            isinstance(device.get("progress"), dict)
            and device["progress"].get("percent") == 100
            for device in devices
        )
        counts = {state: 0 for state in ("success", "running", "warning", "failed", "pending")}
        for device in devices:
            state = str(device.get("overall") or "pending")
            counts[state] = counts.get(state, 0) + 1
        log(
            f"[STATUS] {name}: {complete}/{len(devices)} complete; "
            f"success={counts['success']} running={counts['running']} "
            f"warning={counts['warning']} failed={counts['failed']} "
            f"pending={counts['pending']}"
        )
    unassoc = report.get("unassociated_requests")
    if isinstance(unassoc, list) and unassoc:
        reasons: dict[str, int] = {}
        for uitem in unassoc:
            if isinstance(uitem, dict):
                rsn = str(uitem.get("reason") or "unknown")
                reasons[rsn] = reasons.get(rsn, 0) + 1
        rsn_summary = ", ".join(f"{k}={v}" for k, v in sorted(reasons.items()))
        log(f"[UNASSOCIATED] {len(unassoc)} unmatched ZTP client(s): {rsn_summary}")


def completion_collection_commands(
    report: dict[str, Any], scripts: Optional[dict[str, Path]] = None,
) -> list[list[str]]:
    """Build post-ZTP monitor collection commands without crossing scope."""
    scripts = scripts or COLLECTOR_SCRIPTS
    types = {
        str(device.get("type") or "").strip().casefold()
        for device in report.get("devices", []) if isinstance(device, dict)
    }
    commands: list[list[str]] = []
    if "air" in types:
        commands.append(["bash", str(scripts["ethernet"]), "--air"])
    if types & {"eth", "eth_spx"}:
        commands.append(["bash", str(scripts["ethernet"]), "--prod"])
    if types & device_identity.SPX_TYPES:
        commands.append(["bash", str(scripts["spx"]), "--prod"])
    if "ib" in types:
        commands.append(["bash", str(scripts["infiniband"])])
    if "nvl" in types:
        commands.append(["bash", str(scripts["nvlink"])])
    return commands


def append_collector_log(script: Path, command: list[str], result: dict[str, Any]) -> None:
    """Persist captured cron output because this caller does not use shell redirection."""
    log_file = script.parent / "cronjob.log"
    stamp = now_local().isoformat(timespec="seconds")
    lines = [f"[{stamp}] [ZTP-HANDOFF][RUN] {shlex.join(command)}"]
    lines.extend(f"[{stamp}] {line}" for line in result["stdout"].splitlines())
    lines.extend(f"[{stamp}] [stderr] {line}" for line in result["stderr"].splitlines())
    lines.append(
        f"[{now_local().isoformat(timespec='seconds')}] "
        f"[ZTP-HANDOFF][EXIT] {result['returncode']}"
    )
    try:
        with log_file.open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError as exc:
        log(f"[WARN] 无法写入 cron 日志 {log_file}: {exc}", file=sys.stderr)


def run_completion_handoff(
    report: dict[str, Any], html_script: Path, collector_timeout: int,
    manual: bool = False,
) -> bool:
    commands = completion_collection_commands(report)
    if not commands:
        log("[WARN] 当前 scope 没有可识别的监控类型，无法执行采集", file=sys.stderr)
        return False
    if manual:
        log("[INFO] 收到页面请求，开始手工采集 Switch Status")
    else:
        group = str(report.get("handoff_group") or "当前类型")
        log(f"[INFO] {group} 的 ZTP 设备已全部达到 100%，开始设备监控交接")
    for command in commands:
        script = Path(command[1])
        if not script.is_file():
            log(f"[WARN] 采集脚本不存在: {script}", file=sys.stderr)
            return False
        log("[RUN] " + shlex.join(command))
        # Non-root tree-owner monitor (v3.1.18 K4): only propagate ROOT_PARENT_MARKER when euid==0.
        collector_env = (
            {**os.environ, ROOT_PARENT_MARKER: ROOT_PARENT_MARKER_VALUE}
            if os.geteuid() == 0
            else dict(os.environ)
        )
        result = run_command(command, timeout=collector_timeout, env=collector_env)
        append_collector_log(script, command, result)
        for line in result["stdout"].splitlines():
            log(f"[COLLECT][stdout] {line}")
        for line in result["stderr"].splitlines():
            log(f"[COLLECT][stderr] {line}", file=sys.stderr)
        if result["returncode"] != 0:
            detail = result["stderr"].strip() or result["stdout"].strip()
            retry = "可在页面再次发起" if manual else "ZTP 监控保持运行并将在下一轮重试"
            log(f"[WARN] 设备采集失败（exit={result['returncode']}），{retry}: {detail[-2000:]}",
                file=sys.stderr)
            return False
    if not generate_monitor_html(html_script, str(report.get("scope") or "all")):
        log("[WARN] HTML 交接刷新失败，ZTP 监控保持运行并将在下一轮重试", file=sys.stderr)
        return False
    log("[OK] 设备采集和 monitor.html 刷新完成，ZTP 后台监控继续运行")
    return True


def run_completion_handoff_with_gate(
    report: dict[str, Any], html_script: Path, collector_timeout: int,
    project: Path, collection_key: str,
    status_dir: Path = SWITCH_COLLECTION_STATUS_DIR,
) -> bool:
    """Serialize an unseen completed-cycle handoff without a time cooldown."""
    scope = "air" if collection_key == "air-ethernet" else "prod"
    try:
        with CollectionGate(
            str(project.resolve()), scope, collection_keys=(collection_key,),
            status_dir=status_dir, enforce_cooldown=False,
        ) as gate:
            decision = gate.decision
            if not decision.allowed:
                log(
                    "[WARN] 另一项管理面 Switch 采集正在运行；本轮稍后重试",
                    file=sys.stderr,
                )
                return False
            success = run_completion_handoff(
                report, html_script, collector_timeout,
            )
            if success:
                gate.mark_success()
            return success
    except CollectionGateError as exc:
        log(f"[WARN] Switch 采集串行门禁失败：{exc}", file=sys.stderr)
        return False


def run_completion_handoff_with_cooldown(
    report: dict[str, Any], html_script: Path, collector_timeout: int,
    project: Path, collection_key: str,
    status_dir: Path = SWITCH_COLLECTION_STATUS_DIR,
) -> bool:
    """Deprecated compatibility alias for the automatic gate-only handoff."""
    return run_completion_handoff_with_gate(
        report, html_script, collector_timeout, project, collection_key,
        status_dir=status_dir,
    )


WORKER_REQUEST_NAME = "switch-collection.request"
WORKER_STATUS_NAME = "switch-collection.status.json"
WORKER_POLL_SECONDS = 2.0


def request_worker_collection(
    report: dict[str, Any], timeout: int, *,
    status_dir: Path = SWITCH_COLLECTION_STATUS_DIR,
    clock=time.time, sleep=time.sleep,
) -> bool:
    """Hand a completed type to the switch-collection worker (owner 2026-10-23).

    Under Docker the worker is the only collection writer, so instead of running
    cron.sh this writes the same request as the page's collect button and waits for
    the worker: True only for a cycle that started after the request and succeeded
    (collection, LLDP/IB analysis, page). Busy, failed or timed out returns False and
    the caller's per-type retry asks again later; a still-pending request is kept.
    """
    import fcntl
    group = str(report.get("handoff_group") or "当前类型")
    request, status = status_dir / WORKER_REQUEST_NAME, status_dir / WORKER_STATUS_NAME
    asked_at = clock()
    flags = os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(request, flags)
    except OSError as exc:
        log(f"[WARN] 无法向采集 worker 发起请求（{request}）：{exc}", file=sys.stderr)
        return False
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > 64:
            log("[WARN] 采集请求文件不是单链接普通文件，未发起请求", file=sys.stderr)
            return False
        if os.read(descriptor, 64).decode("ascii", "replace").strip() != "collect":
            os.lseek(descriptor, 0, os.SEEK_SET)
            os.ftruncate(descriptor, 0)
            os.write(descriptor, b"collect\n")
            os.fsync(descriptor)
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
    log(f"[INFO] {group} 的 ZTP 设备已全部达到 100%，已请求采集 worker 运行一轮（采集、分析、刷新页面）")
    started = False
    deadline = asked_at + max(timeout, 60)
    while clock() < deadline:
        sleep(WORKER_POLL_SECONDS)
        try:
            item = os.stat(status, follow_symlinks=False)
            if not stat.S_ISREG(item.st_mode) or item.st_mtime < asked_at:
                continue
            payload = json.loads(status.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        state = payload.get("state") if isinstance(payload, dict) else None
        if state in ("queued", "collecting"):
            started = True
        elif state == "success":
            try:
                began = dt.datetime.fromisoformat(str(payload.get("started_at"))).timestamp()
            except ValueError:
                began = 0.0
            if started or began >= asked_at - 1:
                log("[OK] 采集 worker 已完成本轮采集、分析和页面刷新")
                return True
        elif state == "failed":
            reason = str(payload.get("reason") or "")[:500]
            log(f"[WARN] 采集 worker 本轮失败，稍后重试：{reason}", file=sys.stderr)
            return False
    log("[WARN] 等待采集 worker 超时；请求保留，worker 空闲后仍会执行", file=sys.stderr)
    return False


def process_ready_completion_handoffs(
    report: dict[str, Any], html_script: Path, collector_timeout: int,
    project: Path, handoff_state_path: Path,
    handed_off_signatures: dict[str, tuple[tuple[str, str, str], ...]],
    retry_signatures: dict[str, tuple[tuple[str, str, str], ...]],
    retry_after: dict[str, float], watch_seconds: Optional[int],
    *, monotonic=time.monotonic,
    status_dir: Path = SWITCH_COLLECTION_STATUS_DIR,
    via_worker: bool = False,
    operator: operator_identity.Operator | None = None,
) -> tuple[
    dict[str, tuple[tuple[str, str, str], ...]],
    dict[str, tuple[tuple[str, str, str], ...]],
    dict[str, float],
]:
    """Attempt every ready type independently; one failure never stops siblings."""
    for collection_key, group_report in ready_completion_handoff_reports(report).items():
        signature = completion_signature(group_report)
        retry_deferred = bool(
            signature == retry_signatures.get(collection_key)
            and monotonic() < retry_after.get(collection_key, 0.0)
        )
        if signature == handed_off_signatures.get(collection_key) or retry_deferred:
            continue
        try:
            handoff_succeeded = (
                request_worker_collection(group_report, collector_timeout, status_dir=status_dir)
                if via_worker else
                run_completion_handoff_with_gate(
                    group_report, html_script, collector_timeout, project,
                    collection_key, status_dir=status_dir,
                )
            )
        except OSError as exc:
            # A permission, disk, or state-file failure belongs to this
            # collection domain.  Preserve the monitor and let independently
            # ready sibling domains continue in the same report cycle.
            log(
                f"[WARN] {collection_key} Switch 交接 I/O 失败：{exc}",
                file=sys.stderr,
            )
            handoff_succeeded = False
        if handoff_succeeded:
            handed_off_signatures[collection_key] = signature
            retry_signatures.pop(collection_key, None)
            retry_after.pop(collection_key, None)
            try:
                persist_completion_handoff_signatures(
                    handoff_state_path, project, handed_off_signatures,
                    operator=operator,
                )
            except OSError as exc:
                log(
                    f"[WARN] {collection_key} 交接已成功，但无法持久化去重签名：{exc}",
                    file=sys.stderr,
                )
            continue
        retry_delay = completion_handoff_retry_delay(watch_seconds)
        retry_signatures[collection_key] = signature
        retry_after[collection_key] = monotonic() + retry_delay
        log(
            f"[INFO] {collection_key} 完成轮次的 Switch 交接失败或采集锁忙；"
            f"{retry_delay} 秒后再重试，其他已就绪类型继续独立处理"
        )
    return handed_off_signatures, retry_signatures, retry_after


def remove_own_pid_file(pid_file: Path) -> None:
    """Remove only the still-identical PID record owned by this process."""
    try:
        with monitor_pid_lock(pid_file):
            before = pid_file.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                return
            if int(pid_file.read_text(encoding="utf-8").strip()) != os.getpid():
                return
            after = pid_file.lstat()
            if (
                not stat.S_ISREG(after.st_mode)
                or after.st_nlink != 1
                or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
            ):
                return
            pid_file.unlink(missing_ok=True)
    except (OSError, ValueError, RuntimeContractError):
        pass


def _watch_state_bytes(payload: dict[str, Any]) -> bytes:
    return (
        json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")


def _replace_bytes_durably(
    path: Path, content: bytes, *, mode: int = 0o644,
    operator: operator_identity.Operator | None = None,
) -> None:
    descriptor = -1
    temporary: Path | None = None
    try:
        descriptor, raw_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
        )
        temporary = Path(raw_name)
        os.fchmod(descriptor, mode)
        if operator is not None:  # O11 ②: root's new project file belongs to the operator
            os.fchown(descriptor, operator.uid, operator.gid)
        offset = 0
        while offset < len(content):
            offset += os.write(descriptor, content[offset:])
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.replace(temporary, path)
        temporary = None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass


def _write_watch_state_atomic(
    path: Path, payload: dict[str, Any],
    *, operator: operator_identity.Operator | None = None,
) -> None:
    """Publish the watch sidecar atomically and roll back failed durability."""
    path.parent.mkdir(parents=True, exist_ok=True)
    previous: bytes | None = None
    if path.exists() or path.is_symlink():
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError(f"unsafe existing watch-state path: {path}")
        previous = path.read_bytes()
    published = False
    directory_fd = -1
    try:
        _replace_bytes_durably(path, _watch_state_bytes(payload), operator=operator)
        published = True
        directory_fd = os.open(
            path.parent,
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
        os.fsync(directory_fd)
    except BaseException:
        if published:
            try:
                if previous is None:
                    path.unlink(missing_ok=True)
                else:
                    _replace_bytes_durably(path, previous, operator=operator)
                if directory_fd < 0:
                    directory_fd = os.open(
                        path.parent,
                        os.O_RDONLY
                        | getattr(os, "O_DIRECTORY", 0)
                        | getattr(os, "O_CLOEXEC", 0),
                    )
                os.fsync(directory_fd)
            except OSError:
                pass
        raise
    finally:
        if directory_fd >= 0:
            os.close(directory_fd)


def _read_bounded_regular_text(
    path: Path, *, label: str, max_bytes: int = MAX_RUNTIME_METADATA_BYTES,
) -> str:
    """Read immutable runtime metadata from one no-follow, stable descriptor."""
    descriptor = -1
    try:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(path, flags)
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size > max_bytes
        ):
            raise ValueError(
                f"{label} 必须是 single-link 普通文件且不超过 {max_bytes} 字节: {path}"
            )
        remaining = before.st_size
        chunks = []
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_size,
            getattr(item, "st_mtime_ns", int(item.st_mtime * 1_000_000_000)),
        )
        if identity(after) != identity(before) or remaining:
            raise ValueError(f"{label} 在读取期间发生变化: {path}")
        try:
            return b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{label} 不是 UTF-8 文本: {path}") from exc
    except OSError as exc:
        raise ValueError(f"无法安全读取{label}: {path}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Identity and content-change fields for a stable runtime descriptor."""
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_mode,
        metadata.st_nlink, metadata.st_size,
        metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


def _active_air_json_digest(project: Path) -> str:
    """Hash setup's fixed I-031 AIR JSON publication without detours or races."""
    link = ACTIVE_AIR_JSON
    target_parent = project / "99-output-p2p"
    target = target_parent / "p2p-air.json"
    directory_fd = descriptor = -1
    try:
        parent_before = target_parent.lstat()
        if not stat.S_ISDIR(parent_before.st_mode):
            raise ValueError(f"活动 AIR 输出目录无效: {target_parent}")
        link_parent_before = link.parent.lstat()
        if not stat.S_ISDIR(link_parent_before.st_mode):
            raise ValueError(f"活动 AIR 发布目录无效: {link.parent}")
        link_before = link.lstat()
        if not stat.S_ISLNK(link_before.st_mode) or link_before.st_nlink != 1:
            raise ValueError(f"活动 AIR 发布链接必须是单链接符号链接: {link}")
        raw_target = os.readlink(link)
        allowed_raw_targets = {
            os.path.relpath(target, link.parent),
            os.path.relpath(
                target.resolve(strict=False), link.parent.resolve(strict=False),
            ),
        }
        try:
            allowed_raw_targets.add(
                pointer_link_target(
                    link.relative_to(HERE.parent).as_posix(),
                    "99-output-p2p/p2p-air.json",
                )
            )
        except ValueError:
            pass
        resolved_link = link.resolve(strict=True)
        resolved_target = target.resolve(strict=True)
        if raw_target not in allowed_raw_targets or resolved_link != resolved_target:
            raise ValueError(
                f"活动 AIR 发布链接无效: actual={raw_target}, target={target}: {link}"
            )
        target_before = target.lstat()
        if (
            not stat.S_ISREG(target_before.st_mode)
            or target_before.st_nlink != 1
            or target_before.st_size > MAX_ACTIVE_AIR_JSON_BYTES
        ):
            raise ValueError(
                f"活动 AIR JSON 必须是单链接普通文件且不超过 "
                f"{MAX_ACTIVE_AIR_JSON_BYTES} 字节: {target}"
            )
        directory_fd = os.open(
            target_parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        if _file_identity(os.fstat(directory_fd)) != _file_identity(parent_before):
            raise ValueError(f"活动 AIR 输出目录在读取前发生变化: {target_parent}")
        descriptor = os.open(
            target.name,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0),
            dir_fd=directory_fd,
        )
        before = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(target_before):
            raise ValueError(f"活动 AIR JSON 在读取前发生变化: {target}")
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                raise ValueError(f"活动 AIR JSON 在读取期间缩短: {target}")
            digest.update(chunk)
            remaining -= len(chunk)
        if (
            _file_identity(os.fstat(descriptor)) != _file_identity(before)
            or _file_identity(target.lstat()) != _file_identity(before)
            or _file_identity(target_parent.lstat()) != _file_identity(parent_before)
            or _file_identity(link.parent.lstat()) != _file_identity(link_parent_before)
            or _file_identity(link.lstat()) != _file_identity(link_before)
            or os.readlink(link) != raw_target
            or link.resolve(strict=True) != resolved_target
        ):
            raise ValueError(f"活动 AIR JSON 在读取期间发生变化: {link}")
        return digest.hexdigest()
    except OSError as exc:
        raise ValueError(f"无法安全读取活动 AIR JSON: {link}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if directory_fd >= 0:
            os.close(directory_fd)


def active_air_json(link: Path) -> Path | None:
    """I-030: setup's AIR json link (ACTIVE_AIR_JSON) resolved to its real file; None when there is none.

    The link is resolved first and the real file is then read without following links
    (_read_bounded_regular_text); a missing or dangling link is a project without an AIR json
    (R-016 §3.4 optional) and is skipped.
    """
    try:
        return link.resolve(strict=True)
    except FileNotFoundError:
        return None


def _require_exact_runtime_link(
    link: Path, project: Path, name: str, *, label: str, target_directory: bool = False,
) -> None:
    """Require setup's canonical link through DAY0-Prepare/activate-project (R-016 §2).

    The text must be exactly relpath(DAY0-Prepare/activate-project/<name>, link's directory), and it
    must reach <name> in the project the pointer selects, rejecting equivalent detours.
    """
    target = project / name
    try:
        expected_raw = pointer_link_target(link.relative_to(HERE.parent).as_posix(), name)
        metadata = link.lstat()
        target_metadata = target.lstat()
        raw_target = os.readlink(link)
        resolved = link.resolve(strict=True)
        expected_target = target.resolve(strict=True)
    except (OSError, ValueError) as exc:
        raise ValueError(f"活动项目身份无效（{label}）: {exc}") from exc
    target_ok = (
        stat.S_ISDIR(target_metadata.st_mode)
        if target_directory else
        stat.S_ISREG(target_metadata.st_mode) and target_metadata.st_nlink == 1
    )
    if (
        not stat.S_ISLNK(metadata.st_mode)
        or metadata.st_nlink != 1
        or raw_target != expected_raw
        or resolved != expected_target
        or not target_ok
    ):
        raise ValueError(
            f"活动项目身份无效（{label}）；expected={expected_raw}, actual={raw_target}"
        )


def active_project_moved(project: Path) -> str | None:
    """R-016 §6, Q3: why this live monitor must stop, or None while the pointer still selects project.

    Read every round: a pointer to another project or no pointer at all ends this process; the next
    load starts a monitor for the project it activates.
    """
    try:
        active = active_project_dir(HERE.parent)
    except ValueError as exc:  # project_contract.ActiveProjectPointerError
        return f"activate-project 无效：{exc}"
    if active is None:
        return "没有激活的项目（DAY0-Prepare/activate-project 不存在）"
    if active != Path(os.path.realpath(project)):
        return f"activate-project 已指向其他项目：{active.name}"
    return None


def require_active_project(project: Path) -> Path:
    """Bind live logs and publications to the project DAY0-Prepare/activate-project selects.

    R-016 §5.1, §5.2: the project is identified only by the pointer (never by the setup manifest's
    first line), and the monitor's two runtime links are checked for setup's canonical text.
    Returns the real project directory, which the run then uses instead of the tree links.
    """
    try:
        canonical = project.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"无法解析活动项目身份: {exc}") from exc
    active = active_project_dir(HERE.parent)
    if active is None:
        raise ValueError("请求项目不是 active-project；没有激活的项目（DAY0-Prepare/activate-project 不存在）")
    if canonical != active:
        raise ValueError(
            f"请求项目不是 active-project；requested={canonical}, active={active}"
        )
    _require_exact_runtime_link(
        ACTIVE_INVENTORY, active, "02-devices_config.csv",
        label="active inventory",
    )
    _require_exact_runtime_link(
        ZTP_STATUS_DIR, active, "99-output-ztp",
        label="status publication",
        target_directory=True,
    )
    return active


def live_output_root(args: argparse.Namespace) -> Path:
    """This run's ZTP output root: the real <project>/99-output-ztp bound by the live checks, else ztp/status.

    R-016 §5.1: resolved once per run.  ztp/status follows the pointer on every open, so after the pointer
    moves it would name another project (review 3 A2).
    """
    return getattr(args, "_live_output_root", None) or ZTP_STATUS_DIR


def _validate_release_generated_inputs(project: Path, value: object) -> None:
    """Bind monitor reports to load's private effective inventory bytes."""
    if not isinstance(value, dict) or set(value) != {"effective_devices"}:
        raise ValueError("current release 派生 inventory 结构无效")
    authority = value.get("effective_devices")
    if not isinstance(authority, dict) or set(authority) != {"path", "sha256"}:
        raise ValueError("current release 派生 inventory authority 无效")
    raw_path = authority.get("path")
    if not isinstance(raw_path, str) or "\\" in raw_path:
        raise ValueError("current release 派生 inventory 路径无效")
    relative = Path(raw_path)
    prefix = ".load-inventory-"
    if (
        relative.is_absolute()
        or len(relative.parts) != 2
        or any(part in {"", ".", ".."} for part in relative.parts)
        or relative.as_posix() != raw_path
        or not relative.parts[0].startswith(prefix)
        or len(relative.parts[0]) == len(prefix)
        or relative.name != "02-devices_config.csv"
    ):
        raise ValueError("current release 派生 inventory 路径不安全")

    canonical_project = project.resolve(strict=True)
    directory = project / relative.parts[0]
    derived = project / relative
    try:
        directory_before = directory.lstat()
        derived_before = derived.lstat()
        if (
            directory.resolve(strict=True)
            != canonical_project / relative.parts[0]
            or derived.resolve(strict=True)
            != canonical_project.joinpath(*relative.parts)
        ):
            raise ValueError("current release 派生 inventory 不是 canonical 路径")
    except OSError as exc:
        raise ValueError(f"current release 派生 inventory 无法读取: {exc}") from exc
    if (
        not stat.S_ISDIR(directory_before.st_mode)
        or stat.S_IMODE(directory_before.st_mode) != 0o700
    ):
        raise ValueError("current release 派生 inventory 目录必须是 mode 0700")
    if (
        not stat.S_ISREG(derived_before.st_mode)
        or derived_before.st_nlink != 1
        or derived_before.st_size <= 0
        or stat.S_IMODE(derived_before.st_mode) != 0o600
    ):
        raise ValueError(
            "current release 派生 inventory 必须是 mode 0600 single-link 普通文件"
        )
    text = _read_bounded_regular_text(
        derived, label="current release 派生 inventory",
        max_bytes=64 * 1024 * 1024,
    )
    try:
        if (
            _file_identity(directory.lstat()) != _file_identity(directory_before)
            or _file_identity(derived.lstat()) != _file_identity(derived_before)
        ):
            raise ValueError("current release 派生 inventory 在读取期间发生变化")
    except OSError as exc:
        raise ValueError(
            f"current release 派生 inventory 在读取后无法复验: {exc}"
        ) from exc
    expected = authority.get("sha256")
    if (
        not isinstance(expected, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected) is None
        or hashlib.sha256(text.encode("utf-8")).hexdigest() != expected
    ):
        raise ValueError("current release 派生 inventory SHA-256 漂移")


def load_release_identity(project: Path) -> dict[str, str]:
    """Load the content-addressed release named by a monitor report."""
    path = project / "99-output-ztp/current-release.json"
    text = _read_bounded_regular_text(path, label="current release")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"current release JSON 无效: {path}: {exc}") from exc
    if (
        not isinstance(payload, dict)
        or type(payload.get("schema_version")) is not int
        or payload.get("schema_version") not in {1, 2}
    ):
        raise ValueError(f"current release schema 无效: {path}")
    if payload.get("project") != project.name:
        raise ValueError(
            f"current release 项目身份不匹配: expected={project.name}, "
            f"actual={payload.get('project')!r}"
        )
    schema = payload["schema_version"]
    components = payload.get("components")
    inputs = payload.get("inputs")
    if not isinstance(components, dict) or not isinstance(inputs, dict):
        raise ValueError(f"current release components/inputs 无效: {path}")
    if schema == 1:
        if "dhcp_status" in payload:
            raise ValueError(f"current release legacy v1 不允许 dhcp_status: {path}")
        dhcp_status = "enabled"
    else:
        dhcp_status = payload.get("dhcp_status")
        if dhcp_status not in {"enabled", "disabled"}:
            raise ValueError(f"current release DHCP status 无效: {path}")
    if dhcp_status == "enabled" and not isinstance(components.get("dhcp"), dict):
        raise ValueError(f"current release enabled 缺少 DHCP component: {path}")
    if dhcp_status == "disabled" and "dhcp" in components:
        raise ValueError(f"current release disabled 不允许 DHCP component: {path}")
    basis_keys = (
        "project", "deployment_scope", "switch_scope", "inputs",
        "input_sources", "components", "inventory",
    )
    if schema == 2:
        basis_keys += ("dhcp_status",)
    has_generated_inputs = "generated_inputs" in payload
    generated_inputs = payload.get("generated_inputs")
    if has_generated_inputs:
        if schema != 2:
            raise ValueError(
                f"current release legacy v1 不允许 generated_inputs: {path}"
            )
        basis_keys += ("generated_inputs",)
    if "imported_configs" in payload:
        if schema != 2:
            raise ValueError(f"current release legacy v1 不允许 imported_configs: {path}")
        basis_keys += ("imported_configs",)
    if any(key not in payload for key in basis_keys):
        raise ValueError(f"current release canonical basis 不完整: {path}")
    expected_id = hashlib.sha256(json.dumps(
        {key: payload[key] for key in basis_keys},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()[:20]
    if payload.get("release_id") != expected_id:
        raise ValueError(f"current release canonical release_id 无效: {path}")
    if has_generated_inputs:
        _validate_release_generated_inputs(project, generated_inputs)
    global_text = _read_bounded_regular_text(
        project / "01-global.yaml", label="current global YAML",
    )
    global_bytes = global_text.encode("utf-8")
    if inputs.get("global") != hashlib.sha256(global_bytes).hexdigest():
        ok_global, _both_pure_monitor, _reason_global = verify_committed_global_yaml_equivalence(
            project, payload, global_bytes,
        )
        if not ok_global:
            raise _CurrentGlobalDigestDrift(
                f"{METHOD_INPUT_DRIFT['01-global.yaml']}（current release global 输入 SHA-256 漂移: {path}）"
            )
    else:
        ok_global, _both_pure_monitor, reason_global = verify_committed_global_yaml_equivalence(
            project, payload, global_bytes,
        )
        if not ok_global and reason_global == "frozen_global_corrupt":
            raise _CurrentGlobalDigestDrift(
                f"{METHOD_INPUT_DRIFT['01-global.yaml']}（current release global 封存基准损坏: {path}）"
            )
    try:
        global_document = safe_load_global_yaml(global_text)
        actual_status = global_document["common"]["mgmt"]["dhcp-server"]["status"]
    except (KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        raise ValueError(f"current global DHCP status 无效: {exc}") from exc
    if str(actual_status or "").strip().casefold() != dhcp_status:
        raise ValueError(f"current global DHCP status 与 release 模式不一致: {path}")
    release_id = str(payload.get("release_id") or "")
    generated_at = str(payload.get("generated_at") or "")
    if payload.get("validation") != "passed" or not re.fullmatch(
        r"[0-9a-f]{20}", release_id,
    ):
        raise ValueError(f"current release 身份或 validation 无效: {path}")
    try:
        generated = dt.datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"current release generated_at 无效: {generated_at!r}") from exc
    if generated.tzinfo is None or generated.utcoffset() is None:
        raise ValueError(f"current release generated_at 必须包含时区: {generated_at!r}")
    return {"release_id": release_id, "generated_at": generated_at, "dhcp_status": dhcp_status}


def _governed_watch_identity(
    args: argparse.Namespace, project: Path,
) -> tuple[str, ...]:
    """Capture the live setup and exact four per-cycle governed inputs.

    The project is the one the pointer selects (require_active_project); the AIR json is optional
    and read through its resolved real file (I-030); a project without one has no AIR digest.
    """
    require_active_project(project)
    release = load_release_identity(project)
    paths = (
        SETUP_MANIFEST,
        project / "01-global.yaml",
        project / "02-devices_config.csv",
        project / "99-output-ztp/current-release.json",
    )
    air_json = active_air_json(ACTIVE_AIR_JSON)
    digests = (
        tuple(
            hashlib.sha256(
                _read_bounded_regular_text(path, label=f"monitor identity {path.name}")
                .encode("utf-8")
            ).hexdigest()
            for path in paths
        )
        + (
            ()
            if air_json is None
            else (
                _active_air_json_digest(project)
                if ACTIVE_AIR_JSON.is_symlink()
                else hashlib.sha256(
                    _read_bounded_regular_text(
                        air_json,
                        label=f"monitor identity {air_json.name}",
                        max_bytes=MAX_ACTIVE_AIR_JSON_BYTES,
                    ).encode("utf-8")
                ).hexdigest(),
            )
        )
    )
    try:
        active_link = os.readlink(ACTIVE_INVENTORY)
        active_resolved = str(ACTIVE_INVENTORY.resolve(strict=True))
    except OSError as exc:
        raise ValueError(f"活动 inventory 身份无效: {exc}") from exc
    return (
        str(project.resolve(strict=True)), str(args.scope),
        release["release_id"], active_link, active_resolved, *digests,
    )


def _path_within(path: Path, root: Path) -> bool:
    try:
        os.path.commonpath((str(path), str(root))) == str(root)
    except ValueError:
        return False
    return os.path.commonpath((str(path), str(root))) == str(root)


def validate_monitor_mode(args: argparse.Namespace, project: Path) -> None:
    """Separate active live observation from explicit, inert offline analysis."""
    if getattr(args, "collect_on_complete", False) and getattr(args, "request_collection_on_complete", False):
        raise ValueError("--collect-on-complete 与 --request-collection-on-complete 只能选一个")
    raw_devices = getattr(args, "devices", None)
    if raw_devices is not None:
        cleaned_devices = str(raw_devices).strip()
        if not cleaned_devices:
            raise ValueError("--devices 不能为空")
        hostname_ranges.parse_selector(cleaned_devices)
        if args.watch is not None or getattr(args, "generate_html", False) or completion_handoff_requested(args):
            raise ValueError("--devices 仅允许一次性筛选分析，不可与 --watch、--generate-html 或完成交接同用")
        if args.output_dir is None:
            raise ValueError("--devices 局部查看必须显式指定独立的 --output-dir，禁止覆盖在线状态目录")
        live_proj_out = (project / "99-output-ztp").resolve(strict=False)
        live_status_out = ZTP_STATUS_DIR.resolve(strict=False)
        raw_out = args.output_dir.expanduser()
        raw_diag_state = raw_out / "_diag_state"
        if os.path.lexists(raw_diag_state) and raw_diag_state.is_symlink():
            raise ValueError("--devices 输出目录下的 _diag_state 不得为软链接")
        out_resolved = raw_out.resolve(strict=False)
        diag_state_resolved = raw_diag_state.resolve(strict=False)
        if (
            _path_within(out_resolved, live_proj_out)
            or _path_within(out_resolved, live_status_out)
            or _path_within(diag_state_resolved, live_proj_out)
            or _path_within(diag_state_resolved, live_status_out)
        ):
            raise ValueError("--devices 输出目录不得位于在线发布目录或项目 99-output-ztp 内")
        if raw_diag_state.is_dir():
            for child in (raw_diag_state, *raw_diag_state.rglob("*")):
                if child.is_symlink():
                    raise ValueError("--devices _diag_state 内不得包含软链接")
                resolved_child = child.resolve(strict=False)
                if _path_within(resolved_child, live_proj_out) or _path_within(resolved_child, live_status_out):
                    raise ValueError("--devices _diag_state 不得指向在线发布目录或项目 99-output-ztp")
    if not args.offline:
        if args.dhcp_log is not None or args.air_json is not None:
            raise ValueError("自定义 DHCP/AIR 证据必须使用 --offline")
        args.apache_log = DEFAULT_APACHE_LOG
        args.dhcp_leases = DEFAULT_DHCP_LEASES
        args._live_output_root = require_active_project(project) / "99-output-ztp"
        if args.watch:
            args._validated_live_watch = True
        return

    # Legacy inert evidence validation has no mode authority and therefore
    # retains every explicit DHCP input. A present release must be verified;
    # malformed or dangling release paths cannot downgrade to that legacy case.
    release_path = project / "99-output-ztp/current-release.json"
    admitted_release = None
    try:
        release_path.lstat()
    except FileNotFoundError:
        dhcp_enabled = True
    except OSError as exc:
        raise ValueError(f"--offline current release 无法检查: {release_path}: {exc}") from exc
    else:
        admitted_release = load_release_identity(project)
        mode = admitted_release.get("dhcp_status")
        if type(mode) is not str or mode not in {"enabled", "disabled"}:
            raise ValueError("--offline current release 缺少可信 DHCP 模式")
        dhcp_enabled = mode == "enabled"
    evidence_paths = [("Apache log", args.apache_log), ("AIR JSON", args.air_json)]
    required_options = [("--apache-log", args.apache_log),
                        ("--air-json", args.air_json), ("--output-dir", args.output_dir)]
    if dhcp_enabled:
        evidence_paths += [("DHCP log", args.dhcp_log), ("DHCP leases", args.dhcp_leases)]
        required_options += [("--dhcp-log", args.dhcp_log), ("--dhcp-leases", args.dhcp_leases)]
    missing = [
        option for option, value in required_options if value is None
    ]
    if missing or not args.no_ssh:
        detail = ", ".join(missing + ([] if args.no_ssh else ["--no-ssh"]))
        raise ValueError(f"--offline 必须显式指定 {detail}")
    if args.watch or args.generate_html or completion_handoff_requested(args):
        raise ValueError("--offline 仅允许一次性分析，不允许 watch/HTML/完成交接")
    live_root = ZTP_STATUS_DIR.resolve(strict=False)
    output = args.output_dir.expanduser().resolve(strict=False)
    if _path_within(output, live_root):
        raise ValueError("--offline 输出不得位于 live ztp/status 发布目录")
    for label, path in evidence_paths:
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ValueError(f"--offline {label} 无法读取: {path}: {exc}") from exc
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ValueError(f"--offline {label} 必须是 single-link 普通文件: {path}")
    args._validated_offline_release_identity = admitted_release


def resolve_project(value: str) -> Path:
    candidate = Path(value).expanduser()
    if not candidate.is_absolute() and not candidate.exists():
        candidate = HERE / candidate
    candidate = candidate.resolve()
    if not (candidate / "02-devices_config.csv").is_file():
        raise FileNotFoundError(f"项目缺少 02-devices_config.csv: {candidate}")
    return candidate


def completion_handoff_requested(args: argparse.Namespace) -> bool:
    """Support older embedders while exposing one canonical CLI destination."""
    return bool(getattr(
        args, "collect_on_complete", getattr(args, "exit_on_complete", False),
    ) or getattr(args, "request_collection_on_complete", False))


def _positive_minutes(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("必须至少为 1 分钟")
    return parsed


def _positive_seconds(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"必须是正整数秒数: {value!r}") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("必须 >= 1 秒（禁止 --watch 0）")
    return parsed


def parser() -> argparse.ArgumentParser:
    result = cli_args.create_parser(
        description="关联 DHCP、Apache 与交换机日志，生成逐设备 ZTP 进度报告",
        epilog="完整、受支持的操作流程见仓库根目录 user-manual.html 与 docs/scripts/README.md。",
    )
    cli_args.reject_retired_flag(result, "--exit-on-complete", replacement="--collect-on-complete")
    cli_args.reject_retired_flag(result, "--ssh-timeout", replacement="--connect-timeout")

    proj_group = result.add_mutually_exclusive_group()
    proj_group.add_argument(
        "project",
        nargs="?",
        default=None,
        help="指定目标 DAY0 项目名或项目目录路径。取值格式：项目名或路径。默认自动解析活动项目。约束：与 -p/--project 互斥。",
    )
    cli_args.add_project_arg(result, dest="project_opt", mutex_group=proj_group)
    cli_args.add_since_minutes_arg(result, default=1440, dest="since")
    result.add_argument("--since", type=_positive_minutes, dest="since", help=argparse.SUPPRESS)
    result.add_argument(
        "--watch",
        type=_positive_seconds,
        metavar="SECONDS",
        help="持续监控轮询间隔秒数。取值格式：正整数秒数（>= 1）。默认未传（单次运行即退）。约束：与 --devices 和 --offline 互斥。",
    )
    result.add_argument(
        "--stall-warning-minutes", type=_positive_minutes,
        default=DEFAULT_STALL_WARNING_MINUTES, metavar="MINUTES",
        help=f"进度停滞告警阈值分钟数。取值格式：正整数分钟（>= 1）。默认值：{DEFAULT_STALL_WARNING_MINUTES}。约束：仅输出 warning 不判失败。",
    )
    result.add_argument(
        "--output-dir", type=Path,
        help=f"指定报告输出根目录路径。取值格式：目录路径。默认写入项目 99-output-ztp（或 {ZTP_STATUS_DIR}）。约束：--devices 禁入正式发布目录。",
    )
    result.add_argument(
        "--offline", action="store_true",
        help="仅用显式本地证据做一次性离线分析。取值格式：布尔开关。默认关闭（在线读取）。约束：不连接交换机，禁配 --watch/--generate-html。",
    )
    result.add_argument(
        "--apache-log", type=Path,
        help="指定离线读取的 Apache 访问日志文件路径。取值格式：普通文件路径。默认在线读取系统日志。约束：仅配合 --offline 使用。",
    )
    result.add_argument(
        "--dhcp-log", type=Path,
        help="指定离线读取的 DHCP 日志文件路径。取值格式：普通文件路径。默认在线读取 journalctl/syslog。约束：仅配合 --offline 使用。",
    )
    result.add_argument(
        "--dhcp-leases", type=Path,
        help="指定 ISC DHCP 租约文件路径。取值格式：普通文件路径。默认 /var/lib/dhcp/dhcpd.leases。约束：用于解析动态地址。",
    )
    result.add_argument(
        "--air-json", type=Path,
        help="指定离线分析使用的显式 AIR 拓扑 JSON 文件路径。取值格式：普通文件路径。默认读取活动项目 p2p-air.json。约束：仅配合 --offline。",
    )
    result.add_argument(
        "--no-ssh", action="store_true",
        help="只分析管理服务器 DHCP/Apache 日志，不向交换机发起 SSH 连接。取值格式：布尔开关。默认关闭。约束：--offline 模式必传。",
    )
    cli_args.add_connect_timeout_arg(result, default=8, dest="ssh_timeout")
    cli_args.add_jobs_arg(result, default=12, dest="jobs")
    environment = result.add_mutually_exclusive_group()
    environment.add_argument(
        "--scope", choices=("all", "prod", "air"), dest="scope",
        help=cli_args.format_param_help(cli_args.CLI_PARAMETER_SPECS["scope"], choices=("all", "prod", "air"), default="all"),
    )
    environment.add_argument(
        "--type", choices=("all", "prod", "air"), dest="scope",
        help=argparse.SUPPRESS,
    )
    environment.add_argument(
        "--air", action="store_const", const="air", dest="scope",
        help="仅监控 AIR 仿真环境设备（等价于 --scope air）。取值格式：布尔开关。默认监控范围 all。约束：与 --prod/--scope 互斥。",
    )
    environment.add_argument(
        "--prod", action="store_const", const="prod", dest="scope",
        help="仅监控 Production 生产环境设备（等价于 --scope prod）。取值格式：布尔开关。默认监控范围 all。约束：与 --air/--scope 互斥。",
    )
    result.set_defaults(scope="all")
    cli_args.add_devices_arg(
        result, dest="devices", metavar="EXPR",
        help_extra="禁配 --watch、--generate-html 或完成交接；未传 --output-dir 时使用临时目录且零写入正式状态。",
    )
    result.add_argument(
        "--identity", type=Path,
        help="显式指定 SSH 私钥文件路径。取值格式：私钥文件路径。默认使用操作员 ~/.ssh/id_ed25519。约束：只读使用。",
    )
    result.add_argument(
        "--initial-target-cache", type=Path,
        help="initial-setup 本轮目标缓存文件路径。取值格式：文件路径。默认不启用。约束：须同时提供其余三项 --initial-* 参数。",
    )
    result.add_argument(
        "--initial-device-csv", type=Path,
        help="initial-setup 原始设备 CSV 路径。取值格式：CSV 路径。默认不启用。约束：配合 --initial-target-cache 使用。",
    )
    result.add_argument(
        "--initial-p2p", type=Path,
        help="initial-setup 原始 P2P 工作簿路径。取值格式：.xlsx 路径。默认不启用。约束：配合 --initial-target-cache 使用。",
    )
    result.add_argument(
        "--initial-tool-inputs", type=Path,
        help="项目内 initial-setup 输入目录路径。取值格式：目录路径。默认不启用。约束：只读配置与公钥，不加载代码。",
    )
    result.add_argument(
        "--known-hosts", type=Path, default=Path.home() / ".ssh" / "known_hosts",
        help="指定 SSH known_hosts 文件路径。取值格式：文件路径。默认值：~/.ssh/known_hosts。约束：仅用于主机指纹核验。",
    )
    result.add_argument(
        "--generate-html", action="store_true",
        help="每轮 ZTP 报告完成后调用 generate-monitor-html.py 刷新监控页。取值格式：布尔开关。默认关闭。约束：禁配 --devices/--offline。",
    )
    result.add_argument(
        "--html-script", type=Path, default=DEFAULT_HTML_SCRIPT,
        help=f"指定 HTML 生成脚本路径。取值格式：脚本路径。默认值：{DEFAULT_HTML_SCRIPT}。约束：仅配合 --generate-html 生效。",
    )
    result.add_argument(
        "--collect-on-complete", action="store_true",
        dest="collect_on_complete",
        help=("各采集类型全部达到 100%% 后独立触发一轮交换机采集并继续监控。"
              "取值格式：布尔开关。默认关闭。约束：与 --request-collection-on-complete 及 --devices 互斥。"),
    )
    result.add_argument(
        "--request-collection-on-complete", action="store_true",
        dest="request_collection_on_complete",
        help=("各采集类型全部达到 100%% 后向 switch-collection-worker 提交采集请求。"
              "取值格式：布尔开关。默认关闭。约束：与 --collect-on-complete 及 --devices 互斥。"),
    )
    result.add_argument(
        "--collector-timeout", type=int, default=1200, metavar="SECONDS",
        help="完成交接触发单次采集命令的最大超时秒数。取值格式：正整数秒（>= 60）。默认值：1200。约束：仅完成交接启用时生效。",
    )
    cli_args.add_json_arg(result)
    return result


def monitor_signal_handler(signum: int, _frame: object) -> None:
    if signum == signal.SIGINT:
        raise KeyboardInterrupt
    if signum == signal.SIGTERM:
        raise SystemExit(128 + signal.SIGTERM)


def _watch_state_payload(
    *, project: Path, scope: str, state: str, consecutive_failures: int,
    last_success_at: str, last_failure_at: str, next_retry_at: str,
    category: str, message: object,
) -> dict[str, Any]:
    return {
        "schema_version": WATCH_STATE_SCHEMA,
        "project": project.name,
        "scope": scope,
        "pid": os.getpid(),
        "state": state,
        "consecutive_failures": consecutive_failures,
        "last_success_at": last_success_at,
        "last_failure_at": last_failure_at,
        "next_retry_at": next_retry_at,
        "category": str(category),
        "message": _bounded_watch_message(message),
    }


def _best_effort_watch_state(
    path: Path, payload: dict[str, Any],
    *, operator: operator_identity.Operator | None = None,
) -> None:
    try:
        _write_watch_state_atomic(path, payload, operator=operator)
    except OSError as exc:
        log(
            f"[WARN] watch-state sidecar 写入失败：{_bounded_watch_message(exc)}",
            file=sys.stderr,
        )


def _best_effort_failure_html(args: argparse.Namespace) -> None:
    if not args.generate_html:
        return
    try:
        generate_monitor_html(args.html_script, args.scope)
    except Exception as exc:
        log(
            f"[WARN] unhealthy monitor.html 刷新失败：{_bounded_watch_message(exc)}",
            file=sys.stderr,
        )


def _next_monitor_control_state(current: str = "running") -> str:
    try:
        return monitor_control_state()
    except StopIteration:
        # A finite embedded state provider has no new decision; retain the
        # last explicit state rather than turning iterator exhaustion into a
        # monitor-cycle failure.
        return current


def _install_exec_trace_lazy(argv: list[str]) -> None:
    """EVO-012 safe, fail-open lazy hook for `tools.exec_trace` (`ET-2`)."""
    try:
        import importlib
        exec_trace = importlib.import_module("tools.exec_trace")
        exec_trace.install_entrypoint_trace(__file__, argv)
    except Exception:
        pass


def _is_valid_release_hot_reload(
    governed_identity: tuple[str, ...],
    current_identity: tuple[str, ...],
    project: Path,
) -> bool:
    """Return True when `current_identity` represents a valid committed `current-release.json` generation update (`DYN-2`)."""
    if len(governed_identity) < 9 or len(current_identity) < 9:
        return False
    # Project, scope, active_link, active_resolved, and `.setup_manifest` must remain unchanged.
    if (
        current_identity[:2] != governed_identity[:2]
        or current_identity[3:6] != governed_identity[3:6]
    ):
        return False
    # A genuine release hot-reload MUST advance `release_id` (`[2]`); uncommitted edits keep the old `release_id`.
    if current_identity[2] == governed_identity[2]:
        return False
    release_text = _read_bounded_regular_text(
        project / "99-output-ztp/current-release.json",
        label="current release",
    )
    payload = json.loads(release_text)
    inputs = payload.get("inputs") if isinstance(payload, dict) else None
    if isinstance(inputs, dict) and "devices" in inputs:
        if inputs.get("devices") != current_identity[7]:
            global_bytes = _read_bounded_regular_text(
                project / "01-global.yaml", label="current global YAML",
            ).encode("utf-8")
            ok_g, both_pure, _ = verify_committed_global_yaml_equivalence(
                project, payload, global_bytes,
            )
            if not ok_g or not both_pure:
                raise ValueError(METHOD_INPUT_DRIFT["02-devices_config.csv"])
            devices_bytes = _read_bounded_regular_text(
                project / "02-devices_config.csv", label="current devices CSV",
            ).encode("utf-8")
            try:
                verify_pure_monitor_devices_csv_equivalence(
                    project, payload, devices_bytes, both_pure_monitor=both_pure,
                )
            except ValueError as exc:
                raise ValueError(METHOD_INPUT_DRIFT["02-devices_config.csv"]) from exc
    return True


def main(argv: Optional[list[str]] = None) -> int:
    global _JSON_OUTPUT_MODE
    args = parser().parse_args(argv)
    eff_project_arg = getattr(args, "project_opt", None) or getattr(args, "project", None)
    args.project = eff_project_arg
    json_mode = bool(getattr(args, "json", False))
    prev_json_mode = _JSON_OUTPUT_MODE
    _JSON_OUTPUT_MODE = json_mode
    signal.signal(signal.SIGINT, monitor_signal_handler)
    signal.signal(signal.SIGTERM, monitor_signal_handler)
    _install_exec_trace_lazy(
        [__file__, *(sys.argv[1:] if argv is None else list(argv))]
    )
    pause_announced = False
    handoff_retry_signatures: dict[
        str, tuple[tuple[str, str, str], ...]
    ] = {}
    handoff_retry_after: dict[str, float] = {}
    temp_devices_dir: Optional[tempfile.TemporaryDirectory[str]] = None
    if getattr(args, "devices", None) and args.output_dir is None and not args.offline:
        temp_devices_dir = tempfile.TemporaryDirectory(prefix="ztp-monitor-devices-")
        args.output_dir = Path(temp_devices_dir.name)
    output_root = args.output_dir or ZTP_STATUS_DIR
    watch_state_path: Path | None = None
    project: Path | None = None
    initialized = False
    watch_mode = args.watch is not None
    watch_seconds = max(args.watch or 5, 5)
    last_success_at = ""
    last_failure_at = ""
    consecutive_failures = 0
    limiter = WatchFailureLogLimiter(args.watch or 5)
    operator = handoff = None
    try:
        if args.project:
            project = resolve_project(args.project)
        else:
            project = project_loader.resolve_project_dir(caller_file=__file__, http_root=HERE.parent)
            if not (project / "02-devices_config.csv").is_file():
                raise FileNotFoundError(f"项目缺少 02-devices_config.csv: {project}")
        validate_monitor_mode(args, project)
        if not args.offline and os.environ.get(RUNTIME_BACKEND_ENV) != "supervisor":
            # I-006 (owner 2026-10-27: the identity check applies to the monitor too; design §4.3): the operator
            # owns the project require_active_project bound for this run -- never a second pointer read (review 3
            # A2).  Offline analysis binds no project and stays as it is.  Docker stays v3.1.1 (owner 11-02, Docker
            # waits for stage 6): deploy.sh runs the container as root with the supervisor backend, and the
            # project owner is often missing from the container's passwd.
            resolution = operator_identity.resolve_operator(live_output_root(args).parent)
            if resolution.refusal is not None:
                log(f"[ERROR] {resolution.refusal}", file=sys.stderr)
                return 2
            log(f"[INFO] {resolution.banner}")
            if resolution.action == "represent":
                operator = args._project_operator = resolution.operator
                if args.identity is None:
                    # O12 ①: root logs in with the operator's key; no IdentitiesOnly, root's own keys stay a fallback.
                    args.identity = Path(operator.home) / ".ssh" / "id_ed25519"
        output_root = args.output_dir or live_output_root(args)
        handoff = operator if output_root == live_output_root(args) else None
        watch_state_path = output_root / WATCH_STATE_NAME
        handoff_state_path = output_root / HANDOFF_STATE_NAME
        handed_off_signatures = (
            {} if args.offline else
            load_completion_handoff_signatures(handoff_state_path, project)
        )
        if handed_off_signatures:
            log(
                f"[INFO] 已恢复 {len(handed_off_signatures)} 个类型的 "
                "ZTP→Switch 交接签名；相同完成轮次不会因 monitor/load 重启而重复采集"
            )
        governed_identity = (
            _governed_watch_identity(args, project)
            if getattr(args, "_validated_live_watch", False)
            else None
        )
        initialized = True
        control_state = (
            "running" if args.offline else _next_monitor_control_state()
        )
        while True:
            if args.watch and control_state == "paused":
                if not pause_announced:
                    log("[INFO] 页面控制已暂停 ZTP 采集；进程保留并等待恢复")
                    pause_announced = True
                paused_sleep(max(args.watch or 5, 5))
                control_state = (
                    "running" if args.offline else
                    _next_monitor_control_state(control_state)
                )
                continue
            if pause_announced:
                log("[INFO] 页面控制已恢复 ZTP 采集")
                pause_announced = False
            try:
                if governed_identity is not None:
                    # R-016 §6, Q3: before any write; ztp/status may already be another project's.
                    moved = active_project_moved(project)
                    if moved is not None:
                        log(f"[INFO] {moved}；ZTP 监控退出，由下一次 load 重新启动")
                        return 0
                    current_identity = _governed_watch_identity(args, project)
                    if current_identity != governed_identity:
                        # Five identity fields, then setup(5), global(6), inventory(7), release(8) and optional AIR digest.
                        if (current_identity[:6] == governed_identity[:6]
                                and current_identity[8:] == governed_identity[8:]):
                            rel_payload = json.loads(
                                _read_bounded_regular_text(
                                    project / "99-output-ztp/current-release.json",
                                    label="current release",
                                )
                            )
                            g_bytes = _read_bounded_regular_text(
                                project / "01-global.yaml", label="current global YAML",
                            ).encode("utf-8")
                            ok_g, both_pure, _ = verify_committed_global_yaml_equivalence(
                                project, rel_payload, g_bytes,
                            )
                            if not ok_g:
                                raise ValueError("同一监控进程的 governed identity 已变化")
                            if current_identity[7] != governed_identity[7]:
                                if not both_pure:
                                    raise ValueError(METHOD_INPUT_DRIFT["02-devices_config.csv"])
                                d_bytes = _read_bounded_regular_text(
                                    project / "02-devices_config.csv", label="current devices CSV",
                                ).encode("utf-8")
                                try:
                                    verify_pure_monitor_devices_csv_equivalence(
                                        project, rel_payload, d_bytes, both_pure_monitor=both_pure,
                                    )
                                except ValueError as exc:
                                    raise ValueError(METHOD_INPUT_DRIFT["02-devices_config.csv"]) from exc
                            governed_identity = current_identity
                        elif _is_valid_release_hot_reload(governed_identity, current_identity, project):
                            log(
                                f"[INFO] 检测到 current-release 代次热更新 "
                                f"({governed_identity[2]} -> {current_identity[2]})，平滑合并设备监控状态"
                            )
                            governed_identity = current_identity
                            handoff_retry_signatures.clear()
                            handoff_retry_after.clear()
                        else:
                            raise ValueError("同一监控进程的 governed identity 已变化")
                run_dir = monitor_once(args, project)
            except MonitorTransientCycleError as exc:
                if not watch_mode:
                    log(
                        f"[ERROR] {exc.category}: {_bounded_watch_message(exc.message)}",
                        file=sys.stderr,
                    )
                    return 2
                consecutive_failures += 1
                failed_at = now_local()
                last_failure_at = failed_at.isoformat()
                terminal = consecutive_failures >= WATCH_FAILURE_LIMIT
                retry_seconds = watch_seconds
                next_retry_at = (
                    "" if terminal else
                    (failed_at + dt.timedelta(seconds=retry_seconds)).isoformat()
                )
                payload = _watch_state_payload(
                    project=project, scope=args.scope, state="unhealthy",
                    consecutive_failures=consecutive_failures,
                    last_success_at=last_success_at,
                    last_failure_at=last_failure_at,
                    next_retry_at=next_retry_at,
                    category=exc.category, message=exc.message,
                )
                _best_effort_watch_state(watch_state_path, payload, operator=handoff)
                _best_effort_failure_html(args)
                failure_log = limiter.record_failure(
                    exc.category, exc.message, now=time.monotonic(),
                )
                if failure_log:
                    log(f"[WARN] {failure_log}", file=sys.stderr)
                if terminal:
                    return 2
                controlled_sleep(retry_seconds)
                continue
            except Exception as exc:
                if initialized and watch_mode and watch_state_path is not None:
                    failed_at = now_local()
                    last_failure_at = failed_at.isoformat()
                    payload = _watch_state_payload(
                        project=project, scope=args.scope, state="unhealthy",
                        consecutive_failures=consecutive_failures,
                        last_success_at=last_success_at,
                        last_failure_at=last_failure_at,
                        next_retry_at="", category="permanent-cycle",
                        message=exc,
                    )
                    _best_effort_watch_state(watch_state_path, payload, operator=handoff)
                    _best_effort_failure_html(args)
                log(f"[ERROR] {_bounded_watch_message(exc)}", file=sys.stderr)
                return 2
            log(f"[OK] ZTP 监控报告: {run_dir / 'report.md'}")
            log(f"[OK] JSON: {run_dir / 'report.json'}")
            report = read_report(run_dir)
            print_environment_summary(report)
            if json_mode:
                sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
                sys.stdout.flush()
            if watch_mode and watch_state_path is not None:
                last_success_at = now_local().isoformat()
                consecutive_failures = 0
                payload = _watch_state_payload(
                    project=project, scope=args.scope, state="healthy",
                    consecutive_failures=0, last_success_at=last_success_at,
                    last_failure_at=last_failure_at, next_retry_at="",
                    category="", message="",
                )
                _best_effort_watch_state(watch_state_path, payload, operator=handoff)
                recovery_log = limiter.record_recovery(now=time.monotonic())
                if recovery_log:
                    log(f"[INFO] {recovery_log}")
            if args.generate_html:
                generate_monitor_html(args.html_script, args.scope)
            if completion_handoff_requested(args):
                (
                    handed_off_signatures,
                    handoff_retry_signatures,
                    handoff_retry_after,
                ) = process_ready_completion_handoffs(
                    report, args.html_script, max(args.collector_timeout, 60),
                    project, handoff_state_path, handed_off_signatures,
                    handoff_retry_signatures, handoff_retry_after, args.watch,
                    via_worker=bool(getattr(args, "request_collection_on_complete", False)),
                    operator=handoff,
                )
            if not args.watch:
                return 0
            controlled_sleep(max(args.watch, 5))
            control_state = (
                "running" if args.offline else
                _next_monitor_control_state(control_state)
            )
    except KeyboardInterrupt:
        log("[INFO] 监控已停止")
        return 130
    except Exception as exc:
        if (
            initialized and watch_mode and project is not None
            and watch_state_path is not None
        ):
            failed_at = now_local().isoformat()
            last_failure_at = failed_at
            _best_effort_watch_state(
                watch_state_path,
                _watch_state_payload(
                    project=project, scope=args.scope, state="unhealthy",
                    consecutive_failures=consecutive_failures,
                    last_success_at=last_success_at,
                    last_failure_at=last_failure_at,
                    next_retry_at="", category="permanent-cycle", message=exc,
                ),
                operator=handoff,
            )
            _best_effort_failure_html(args)
        log(f"[ERROR] {_bounded_watch_message(exc)}", file=sys.stderr)
        return 2
    finally:
        _JSON_OUTPUT_MODE = prev_json_mode
        if temp_devices_dir is not None:
            temp_devices_dir.cleanup()
        if not args.offline and not getattr(args, "devices", None):
            remove_own_pid_file(live_output_root(args) / "ztp-monitor.pid")


if __name__ == "__main__":
    raise SystemExit(main())
