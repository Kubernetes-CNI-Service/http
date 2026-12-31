#!/usr/bin/env python3
"""Safely trigger ZTP on explicitly selected project switches.

Positional selectors are exact hostnames or shell-style patterns.  Selection,
identity verification and confirmation happen before any remote ZTP action.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import csv
from datetime import datetime
import difflib
import fnmatch
import fcntl
import getpass
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from urllib.request import Request, urlopen

import yaml


HTTP_ROOT = Path(__file__).resolve().parent.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))
TOOLS_DIR = HTTP_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
from project_contract import (
    safe_load_global_yaml,
    open_selected_dhcp_release,
    recheck_selected_dhcp_release,
    safe_load_all_yaml_preserving_mac,
    safe_load_yaml_preserving_mac,
    service_url,
    validate_service_endpoint,
    validate_ztp_url_prefix,
    active_project_dir,
    verify_committed_global_yaml_equivalence,
    verify_pure_monitor_devices_csv_equivalence,
)
from deployment_lock import (
    DeploymentLockError,
    acquire_lock_descriptor,
    release_lock_descriptor,
)
from ztp.tools.dynamic_air_inventory import (
    active_leases,
    dynamic_air_devices,
)
from ztp.tools.nvue_normalizer import (
    deep_merge_nvue as _deep_merge_nvue,
    expand_nvue_selector as _expand_nvue_selector,
    normalize_nvue_selectors as _normalize_nvue_selectors,
)
from ztp.tools import config_sync_authority
import tools.cli_args as cli_args
import tools.device_identity as device_identity
import tools.devices_csv as devices_csv
import tools.hostname_ranges as hostname_ranges

DAY0_ROOT = HTTP_ROOT / "DAY0-Prepare"
DEPLOYMENT_LOCK = HTTP_ROOT / ".deployment.lock"
DHCP_RELEASE_MANIFEST = (
    HTTP_ROOT / "ztp/config/isc-dhcp-server/dhcp-release-manifest.json"
)
AIR_TOPOLOGY_POLICY_NAME = "03-air-topology-policy.json"
MINI_AIR_DEVICES_NAME = "04-air-mini-devices.txt"
SUPPORTED_TYPES = {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air", "ib", "nvl"}
# Rows that are never ZTP/reset targets: server_mgmt is the new spelling of
# server; server_ufm is a UFM appliance that fills only the first seven columns
# (owner 2026-10-19..22); eth_jump is transport only.
NON_SWITCH_TYPES = {"server", "server_mgmt", "server_ufm", "server_bcm", "server_minerva", "eth_jump"}
ETHERNET_TYPES = {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air"}
SAFE_HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
SAFE_OPERATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,511}$")
CUMULUS_PROFILES = {"oob", "oobofoob", "none"}
NVOS_ZTP_VALUES = {"yes", "no"}
APPLIED_CONFIG_HELPER = (
    "sudo -n -- /usr/local/sbin/http-manual-ztp-applied-config"
)
APPLIED_CONFIG_MAGIC = config_sync_authority.APPLIED_CONFIG_MAGIC
TIME_SYNC_HELPER = "/usr/local/sbin/http-sync-management-time"
MAX_APPLIED_CONFIG_BYTES = 8 * 1024 * 1024
ZTP_LOG_LINE = re.compile(
    r"^\[\d{4}-\d{2}-\d{2}(?:T|\s)[^\]\r\n]+\]\s.*$"
)
UNIFIED_LOAD_RECOVERY = (
    "请按当前后端重新执行统一 load 事务：Native/systemd 使用 "
    "DAY0-Prepare/11-load.py；Docker/Supervisor 如有 source/input/release write，使用 "
    "infra/docker/deploy.sh deploy，或对与 live 来源身份链匹配且经验证的镜像使用 "
    "infra/docker/deploy.sh deploy-preloaded <IMAGE_ID>；仅在没有 source write 且已有"
    "运行中的 inactive 控制容器时使用 infra/docker/deploy.sh load"
)


class ManualZtpError(RuntimeError):
    pass


def ztp_command_log_evidence(text: str) -> tuple[str, bool]:
    """Fingerprint only bootstrap ``log()`` lines from one ztp invocation.

    ``ztp -r`` writes the provisioning script's stdout back to the caller.
    Device wall time can be minutes away from management-server time while NTP
    is converging, so the exact log bytes are a safer operation binding than a
    cross-host timestamp comparison.  Raw ``nv`` output is intentionally
    excluded because it is not emitted by bootstrap ``log()`` into the
    root-owned persistent ZTP result log.
    """
    lines = [
        line.rstrip("\r")
        for line in str(text or "").splitlines()
        if ZTP_LOG_LINE.fullmatch(line.rstrip("\r"))
    ]
    if not lines:
        return "", False
    rendered = "\n".join(lines) + "\n"
    complete = bool(
        any("provision complete" in line for line in lines)
        and any("ZTP FINISH" in line for line in lines)
    )
    return hashlib.sha256(rendered.encode("utf-8")).hexdigest(), complete


def acquire_deployment_lock() -> int:
    """Join the shared deployment generation or fail instead of racing load."""
    try:
        return acquire_lock_descriptor(
            DEPLOYMENT_LOCK.parent, exclusive=False, create=True,
        )
    except DeploymentLockError as exc:
        raise ManualZtpError(
            "无法安全取得部署共享锁，或 load 正在切换部署 release；"
            "人工 ZTP/重置已拒绝，请稍后重试"
        ) from exc


def release_deployment_lock(descriptor: int | None) -> None:
    release_lock_descriptor(descriptor)


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_parent_release_input_hashes(
    project: Path, expected_inputs: dict, *,
    expected_p2p_source: dict | None = None,
    parent: Mapping | None = None,
) -> dict[str, object] | None:
    """Require current project inputs to match (or semantically qualify under) the committed parent release."""
    if expected_p2p_source is not None:
        source_name = expected_p2p_source.get("path") if isinstance(expected_p2p_source, dict) else None
        source_digest = expected_p2p_source.get("sha256") if isinstance(expected_p2p_source, dict) else None
        if (
            not isinstance(expected_p2p_source, dict)
            or set(expected_p2p_source) != {"path", "sha256"}
            or not isinstance(source_name, str)
            or Path(source_name).name != source_name
            or source_name in {".", ".."}
            or source_name.casefold() == "p2p.xlsx"
            or source_name.startswith(("~$", "._"))
            or "p2p" not in source_name.casefold()
            or not source_name.casefold().endswith(".xlsx")
            or not isinstance(source_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", source_digest)
            or source_digest != expected_inputs.get("p2p")
        ):
            raise ManualZtpError("统一 release P2P 真实来源记录无效")
        canonical = project / "p2p.xlsx"
        source = project / source_name
        try:
            if not canonical.is_symlink() or os.readlink(canonical) != source_name:
                raise ManualZtpError("统一 release P2P 选择链接已变化")
            source_stat = source.lstat()
            if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_size <= 0:
                raise ManualZtpError("统一 release P2P 真实来源不是非空普通文件")
            if sha256_path(source) != source_digest:
                raise ManualZtpError("统一 release 输入 p2p.xlsx 已变化（真实来源）")
        except OSError as exc:
            raise ManualZtpError(f"统一 release P2P 真实来源无法读取: {exc}") from exc

    eff_parent: Mapping | None = parent
    if eff_parent is None:
        rel_candidate = project / "99-output-ztp/current-release.json"
        if rel_candidate.is_file():
            try:
                loaded_parent = json.loads(rel_candidate.read_text(encoding="utf-8"))
                if isinstance(loaded_parent, dict) and loaded_parent.get("inputs") == expected_inputs:
                    eff_parent = loaded_parent
            except (OSError, UnicodeError, json.JSONDecodeError):
                eff_parent = None

    global_path = project / "01-global.yaml"
    expected_global = str(expected_inputs.get("global") or "")
    try:
        global_bytes = global_path.read_bytes()
    except OSError as exc:
        raise ManualZtpError(
            f"统一 release 输入 01-global.yaml 无法读取: {exc}"
        ) from exc
    if not expected_global:
        raise ManualZtpError(
            f"统一 release 输入 01-global.yaml 已变化；{UNIFIED_LOAD_RECOVERY}"
        )
    actual_global = hashlib.sha256(global_bytes).hexdigest()
    both_pure_monitor = False
    if actual_global != expected_global:
        if eff_parent is None:
            raise ManualZtpError(
                f"统一 release 输入 01-global.yaml 已变化；{UNIFIED_LOAD_RECOVERY}"
            )
        ok_global, both_pure_monitor, reason_global = verify_committed_global_yaml_equivalence(
            project, eff_parent, global_bytes,
        )
        if not ok_global:
            raise ManualZtpError(
                f"统一 release 输入 01-global.yaml 已变化 ({reason_global})；{UNIFIED_LOAD_RECOVERY}"
            )
    elif eff_parent is not None:
        ok_global, both_pure_monitor, _reason_global = verify_committed_global_yaml_equivalence(
            project, eff_parent, global_bytes,
        )
        if not ok_global and _reason_global == "frozen_global_corrupt":
            raise ManualZtpError(
                f"统一 release 输入 01-global.yaml 封存基准损坏；{UNIFIED_LOAD_RECOVERY}"
            )

    input_paths = {
        "devices": (project / "02-devices_config.csv", "02-devices_config.csv"),
        "subnet": (
            project / "02-dhcp-subnet_config.csv",
            "02-dhcp-subnet_config.csv",
        ),
        "p2p": (project / "p2p.xlsx", "p2p.xlsx"),
    }
    policy_path = project / AIR_TOPOLOGY_POLICY_NAME
    if (
        "air_topology_policy" in expected_inputs
        or os.path.lexists(policy_path)
    ):
        input_paths["air_topology_policy"] = (
            policy_path, "AIR 拓扑策略",
        )
    if "mini_air_devices" in expected_inputs:
        input_paths["mini_air_devices"] = (
            project / MINI_AIR_DEVICES_NAME, "mini AIR 设备清单",
        )

    projected_csv_domains: dict[str, object] | None = None
    for name, (path, label) in input_paths.items():
        expected = str(expected_inputs.get(name) or "")
        if name == "devices":
            try:
                devices_bytes = path.read_bytes()
            except OSError as exc:
                raise ManualZtpError(
                    f"统一 release 输入 {label} 无法读取: {exc}"
                ) from exc
            actual = hashlib.sha256(devices_bytes).hexdigest()
            if not expected:
                raise ManualZtpError(
                    f"统一 release 输入 {label} 已变化；{UNIFIED_LOAD_RECOVERY}"
                )
            if actual != expected:
                if eff_parent is None or not both_pure_monitor:
                    raise ManualZtpError(
                        f"统一 release 输入 {label} 已变化；{UNIFIED_LOAD_RECOVERY}"
                    )
                try:
                    projected_csv_domains = verify_pure_monitor_devices_csv_equivalence(
                        project, eff_parent, devices_bytes, both_pure_monitor=both_pure_monitor,
                    )
                except ValueError as exc:
                    raise ManualZtpError(
                        f"统一 release 输入 {label} 已变化 ({exc})；{UNIFIED_LOAD_RECOVERY}"
                    ) from exc
            continue

        try:
            actual = sha256_path(path)
        except OSError as exc:
            raise ManualZtpError(
                f"统一 release 输入 {label} 无法读取: {exc}"
            ) from exc
        if not expected:
            raise ManualZtpError(
                f"统一 release 输入 {label} 已变化；{UNIFIED_LOAD_RECOVERY}"
            )
        if actual != expected:
            if name == "subnet" and both_pure_monitor:
                continue
            raise ManualZtpError(
                f"统一 release 输入 {label} 已变化；{UNIFIED_LOAD_RECOVERY}"
            )
    return projected_csv_domains


def current_project_dhcp_status(project: Path) -> str:
    """Read the source-of-truth DHCP mode, never infer it from old outputs."""
    global_yaml = project / "01-global.yaml"
    require_bound_regular_file(global_yaml, "统一 release global YAML")
    try:
        document = safe_load_global_yaml(global_yaml.read_text(encoding="utf-8"))
        raw = document["common"]["mgmt"]["dhcp-server"]["status"]
    except (OSError, KeyError, TypeError, yaml.YAMLError, ValueError) as exc:
        raise ManualZtpError(
            f"无法验证 common.mgmt.dhcp-server.status: {exc}"
        ) from exc
    status = str(raw or "").strip().casefold()
    if status not in {"enabled", "disabled"}:
        raise ManualZtpError(
            "common.mgmt.dhcp-server.status 必须是 enabled 或 disabled"
        )
    return status


def require_bound_regular_file(path: Path, label: str) -> None:
    """Reject aliases for files that form a committed release binding."""
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ManualZtpError(f"{label} 无法验证: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ManualZtpError(
            f"{label} 必须是非符号链接、单硬链接的普通文件: {path}"
        )


def validate_derived_inventory(project: Path, generated: object) -> tuple[Path, str]:
    """Validate the private generated authority before trusting its release hash."""
    try:
        if not isinstance(generated, dict) or set(generated) != {"effective_devices"}:
            raise ValueError("invalid generated inputs")
        authority = generated["effective_devices"]
        if not isinstance(authority, dict) or set(authority) != {"path", "sha256"}:
            raise ValueError("invalid authority")
        relative, expected = authority["path"], authority["sha256"]
        if not isinstance(relative, str) or not isinstance(expected, str):
            raise ValueError("invalid authority values")
        path = PurePosixPath(relative)
        prefix = ".load-inventory-"
        if (path.is_absolute() or len(path.parts) != 2 or ".." in path.parts
                or "\\" in relative or path.as_posix() != relative
                or not path.parts[0].startswith(prefix) or len(path.parts[0]) == len(prefix)
                or path.name != "02-devices_config.csv"
                or not re.fullmatch(r"[0-9a-f]{64}", expected)):
            raise ValueError("unsafe path or digest")
        canonical_project = project.resolve(strict=True)
        current = canonical_project / path.parts[0]
        directory_before = current.lstat()
        if (not stat.S_ISDIR(directory_before.st_mode)
                or stat.S_IMODE(directory_before.st_mode) != 0o700
                or current.resolve(strict=True) != current):
            raise ValueError("unsafe private directory")
        source = current / path.name
        if source.resolve(strict=True) != source:
            raise ValueError("aliased inventory")
        descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or stat.S_IMODE(before.st_mode) != 0o600
                    or not 0 < before.st_size <= 64 * 1024 * 1024):
                raise ValueError("unsafe file identity or mode")
            content = stream.read(64 * 1024 * 1024 + 1)
            if len(content) != before.st_size:
                raise ValueError("inventory size changed")
            digest = hashlib.sha256(content).hexdigest()
            after = os.fstat(stream.fileno())
        identity = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns,
                                 item.st_ctime_ns, item.st_mode, item.st_nlink)
        if (identity(before) != identity(after) or identity(after) != identity(source.lstat())
                or identity(directory_before) != identity(current.lstat())):
            raise ValueError("file changed while reading")
        if digest != expected:
            raise ValueError("content hash changed")
        return source, expected
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        raise ManualZtpError(f"derived inventory authority invalid: {exc}") from exc


def _network_domain(device_type: str) -> str:
    cleaned = str(device_type or "").strip().casefold()
    if cleaned == "air":
        return "air"
    return device_identity.device_network_from_type(cleaned)


def normalize_mac(value: str) -> str:
    try:
        return device_identity.normalize_mac(str(value or "")).replace(":", "")
    except ValueError:
        return ""


def resolve_project(value: str | None) -> Path:
    if value:
        candidate = Path(value).expanduser()
        if not candidate.is_absolute() and not candidate.exists():
            candidate = DAY0_ROOT / candidate
        candidate = candidate.resolve()
    else:
        # R-016 §5.1: the project DAY0-Prepare/activate-project selects, resolved once for this run.
        try:
            candidate = active_project_dir(HTTP_ROOT)
        except ValueError as exc:  # project_contract.ActiveProjectPointerError
            raise ManualZtpError(
                f"无法识别当前项目：{exc}；请重新运行 setup 或使用 -p/--project"
            ) from exc
        if candidate is None:
            raise ManualZtpError(
                "没有激活的项目（DAY0-Prepare/activate-project 不存在）；请先运行 setup 或使用 -p/--project"
            )
    if not (candidate / "02-devices_config.csv").is_file():
        raise ManualZtpError(f"项目缺少 02-devices_config.csv: {candidate}")
    if not (candidate / "02-dhcp-subnet_config.csv").is_file():
        raise ManualZtpError(f"项目缺少 02-dhcp-subnet_config.csv: {candidate}")
    return candidate


def read_devices(
    csv_path: Path,
    *,
    dhcp_leases: Path = Path("/var/lib/dhcp/dhcpd.leases"),
) -> list[dict]:
    sn_by_host: dict[str, str] = {}
    try:
        for drow in devices_csv.read_columns(csv_path, strict_config_method=False):
            sn_by_host[drow.hostname.casefold()] = drow.sn
    except ValueError as exc:
        msg = str(exc)
        if any(tok in msg for tok in ("sn", "全局唯一性冲突", "source metadata", "扩展列", "未知列")):
            raise ManualZtpError(msg) from exc

    with csv_path.open(newline="", encoding="utf-8-sig", errors="replace") as stream:
        reader = csv.reader(stream)
        headers = next(reader, [])
        normalized_headers = [str(value or "").strip().casefold() for value in headers]
        try:
            eth0_column = normalized_headers.index("eth0_ip")
        except ValueError as exc:
            raise ManualZtpError("02-devices_config.csv 缺少 eth0_ip 列") from exc
        if ("netmask" in normalized_headers
                and (eth0_column + 1 >= len(normalized_headers)
                     or normalized_headers[eth0_column + 1] != "netmask")):
            raise ManualZtpError(
                "02-devices_config.csv 中 eth0_ip 后必须紧跟 netmask 列"
            )
        sn_col = normalized_headers.index("sn") if "sn" in normalized_headers else None
        rows = []
        seen_full_hostnames: dict[str, tuple[int, str]] = {}
        seen_hostnames: dict[tuple[str, str], tuple[int, str]] = {}
        seen_sns: dict[str, tuple[int, str]] = {}
        for lineno, values in enumerate(reader, start=2):
            padded = values + [""] * max(0, len(headers) - len(values))
            row = dict(zip(headers, padded))
            hostname = str(row.get("hostname") or "").strip()
            device_type = str(row.get("type") or "").strip().casefold()
            if not any(str(value or "").strip() for value in values):
                continue
            if hostname:
                full_key = hostname.casefold()
                if full_key in seen_full_hostnames:
                    prev_lineno, prev_hostname = seen_full_hostnames[full_key]
                    raise ManualZtpError(
                        f"02-devices_config.csv 第 {lineno} 行 hostname 与第 "
                        f"{prev_lineno} 行重复 ({prev_hostname!r}): {hostname!r}"
                    )
                seen_full_hostnames[full_key] = (lineno, hostname)
            if device_type in NON_SWITCH_TYPES:
                continue
            if not hostname:
                raise ManualZtpError(f"02-devices_config.csv 第 {lineno} 行 hostname 为空")
            if device_type not in SUPPORTED_TYPES:
                raise ManualZtpError(
                    f"02-devices_config.csv 第 {lineno} 行 type={device_type!r} 无效"
                )
            if not SAFE_HOSTNAME.fullmatch(hostname):
                raise ManualZtpError(f"设备 hostname 含不安全字符: {hostname!r}")
            short = device_identity.short_key(hostname)
            if not short:
                raise ManualZtpError(
                    f"02-devices_config.csv 第 {lineno} 行 hostname 无效: {hostname!r}"
                )
            hostname_key = (_network_domain(device_type), short)
            if hostname_key in seen_hostnames:
                prev_lineno, prev_hostname = seen_hostnames[hostname_key]
                raise ManualZtpError(
                    f"02-devices_config.csv 第 {lineno} 行 hostname 与第 "
                    f"{prev_lineno} 行重复 ({prev_hostname!r}): {hostname!r}"
                )
            seen_hostnames[hostname_key] = (lineno, hostname)
            ip = str(row.get("eth0_ip") or "").strip()
            try:
                ipaddress.ip_address(ip)
            except ValueError as exc:
                raise ManualZtpError(f"{hostname} 的 eth0_ip 无效: {ip!r}") from exc
            candidates = [(ip, "eth0")]
            eth0_mac_raw = str(row.get("eth0_mac") or "").strip()
            try:
                eth0_mac_plain = device_identity.normalize_mac(eth0_mac_raw).replace(":", "")
            except ValueError as exc:
                raise ManualZtpError(f"{hostname} 的 eth0_mac 无效") from exc
            identity_macs = {"eth0": eth0_mac_plain} if eth0_mac_plain else {}
            candidate_identity = {
                f"{ip}|eth0": ("eth0", eth0_mac_plain),
            }
            configured_ips = {ip}
            if device_type in {"ib", "nvl"}:
                eth1_ip = str(row.get("eth1_ip") or "").strip()
                eth1_mac_raw = str(row.get("eth1_mac") or "").strip()
                try:
                    eth1_mac_plain = device_identity.normalize_mac(eth1_mac_raw).replace(":", "")
                except ValueError as exc:
                    raise ManualZtpError(f"{hostname} 的 eth1_mac 无效") from exc
                if eth1_mac_plain:
                    identity_macs["eth1"] = eth1_mac_plain
                try:
                    ipaddress.ip_address(eth1_ip)
                except ValueError:
                    eth1_ip = ""
                if eth1_ip and eth1_ip != ip:
                    candidates.append((eth1_ip, "eth1"))
                    configured_ips.add(eth1_ip)
                    candidate_identity[f"{eth1_ip}|eth1"] = (
                        "eth1", eth1_mac_plain or eth0_mac_plain,
                    )
            if device_type in ETHERNET_TYPES:
                try:
                    eth0_index = headers.index("eth0_ip")
                    prefix = padded[eth0_index + 1].strip()
                    network = ipaddress.ip_interface(f"{ip}/{prefix}").network
                except (ValueError, IndexError):
                    network = None
                if network is not None:
                    for index, column in enumerate(headers):
                        if column != "svi_ip" or index >= len(padded):
                            continue
                        svi = padded[index].strip()
                        if not svi or svi.casefold() in {"na", "none"}:
                            continue
                        try:
                            address = ipaddress.ip_address(svi.split("/", 1)[0])
                        except ValueError:
                            continue
                        if address not in network or str(address) == ip:
                            continue
                        vlan = ""
                        if index and headers[index - 1] in {
                            "vlan_id", "evpn_l2vlan", "evpn_l3vlan",
                        }:
                            vlan = padded[index - 1].strip()
                        candidates.append((str(address), f"vlan{vlan}" if vlan else "SVI"))
                        label = f"vlan{vlan}" if vlan else "SVI"
                        candidate_identity[f"{address}|{label}"] = (
                            "eth0", eth0_mac_plain,
                        )
            sn_val = sn_by_host.get(hostname.casefold(), "")
            if sn_col is not None and not sn_val:
                try:
                    sn_val = device_identity.normalize_sn(padded[sn_col], allow_empty=True)
                except ValueError as exc:
                    raise ManualZtpError(f"{hostname} 的 sn 无效: {exc}") from exc
            if sn_val:
                if sn_val in seen_sns:
                    prev_ln, prev_h = seen_sns[sn_val]
                    raise ManualZtpError(
                        f"02-devices_config.csv 第 {lineno} 行 {hostname} sn={sn_val!r} 与第 {prev_ln} 行 ({prev_h}) 重复"
                    )
                seen_sns[sn_val] = (lineno, hostname)
            rows.append({
                "hostname": hostname,
                "type": device_type,
                "template": str(row.get("template") or "").strip(),
                "ip": ip,
                "mac": str(row.get("eth0_mac") or "").strip(),
                "mac_plain": eth0_mac_plain,
                "sn": sn_val,
                "has_ztp_identity": bool(eth0_mac_plain or sn_val),
                "identity_macs": identity_macs,
                "csv_identity_macs": dict(identity_macs),
                "candidate_identity": candidate_identity,
                "configured_ips": configured_ips,
                "candidates": list(dict.fromkeys(candidates)),
                "user": "admin" if device_type in {"ib", "nvl"} else "cumulus",
            })

    # AIR rows intentionally omit repeated SVI fields.  Inherit the Production
    # transport candidates sharing the same eth0 address.
    prod_candidates = {
        row["ip"]: row["candidates"] for row in rows
        if row["type"] != "air" and len(row["candidates"]) > 1
    }
    for row in rows:
        if row["type"] == "air" and len(row["candidates"]) == 1:
            row["candidates"] = list(prod_candidates.get(row["ip"], row["candidates"]))

    # A switch that was initially provisioned from a dynamic pool keeps that
    # lease until it actually consumes its newly published fixed identity.
    # Resolve this transport by MAC for every environment and switch family,
    # not just AIR.  The lease is never written back or extended here.
    lease_by_mac = active_leases(dhcp_leases)
    static_ip_owners = {
        address: row["hostname"]
        for row in rows for address in row.get("configured_ips", set()) if address
    }
    for row in rows:
        transition_ips = []
        for interface, mac_plain in row.get("identity_macs", {}).items():
            lease_ip = str(lease_by_mac.get(mac_plain) or "").strip()
            if (
                not mac_plain or not lease_ip
                or lease_ip in row.get("configured_ips", set())
            ):
                continue
            conflict = static_ip_owners.get(lease_ip, "")
            if conflict and conflict.casefold() != row["hostname"].casefold():
                row["lease_transition_issue"] = (
                    f"active lease {lease_ip} conflicts with static device {conflict}"
                )
                continue
            label = f"{interface}(DHCP过渡)"
            row["candidates"] = list(dict.fromkeys([
                *row["candidates"], (lease_ip, label),
            ]))
            row["candidate_identity"][f"{lease_ip}|{label}"] = (
                interface, mac_plain,
            )
            transition_ips.append(lease_ip)
        if transition_ips:
            row["dynamic_lease_ips"] = list(dict.fromkeys(transition_ips))

    # The AIR json sits in the project beside its inventory name: csv_path is <project>/02-devices_config.csv
    # of the project resolve_project() selected (the pointer, R-016 §5.1), never resolved first -- the
    # inventory may be a user link to a file outside the project (R-014 第 3 条; v3.1.1 WP-9, WP-9c P4).
    # dynamic_air_inventory.find_air_json accepts only the fixed 99-output-p2p/p2p-air.json (I-031).
    for runtime in dynamic_air_devices(csv_path, leases=dhcp_leases):
        ip = str(runtime.get("ip") or "").strip()
        rows.append({
            "hostname": runtime["hostname"],
            "type": "air",
            "template": str(runtime.get("template") or ""),
            "ip": ip,
            "mac": str(runtime.get("mac") or ""),
            "mac_plain": str(runtime.get("mac_plain") or ""),
            "identity_macs": {"eth0": str(runtime.get("mac_plain") or "")},
            "candidate_identity": {
                f"{ip}|eth0": ("eth0", str(runtime.get("mac_plain") or "")),
            } if ip else {},
            "configured_ips": set(),
            "candidates": [(ip, "eth0")] if ip else [],
            "user": "cumulus",
            "dynamic_dhcp": True,
            "address_source": str(runtime.get("address_source") or "unresolved"),
            "runtime_issue": str(runtime.get("issue") or ""),
        })
    return rows


def type_matches(device_type: str, requested: str) -> bool:
    if requested == "all":
        return True
    if requested == "prod":
        return device_type != "air"
    if requested == "spx":
        return device_type in device_identity.SPX_TYPES
    if requested == "ethernet":
        return device_type in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}
    return device_type == requested


def select_devices(devices: list[dict], selectors: list[str], requested_type: str) -> list[dict]:
    scoped_devices = [
        device for device in devices
        if type_matches(device["type"], requested_type)
    ]
    scoped_names = [device["hostname"] for device in scoped_devices]
    matched_names: set[str] = set()
    unmatched: list[str] = []
    for raw_selector in selectors:
        try:
            hostname_ranges.parse_selector(raw_selector, option="DEVICE_OR_PATTERN")
        except hostname_ranges.SelectorError as exc:
            raise ManualZtpError(str(exc)) from exc
        for item_text in (part.strip() for part in raw_selector.split(",")):
            item_selector = hostname_ranges.parse_selector(
                item_text, option="DEVICE_OR_PATTERN",
            )
            try:
                hits = hostname_ranges.select(item_selector, scoped_names)
            except hostname_ranges.SelectorError:
                unmatched.append(item_text)
            else:
                matched_names.update(hits)
    if unmatched:
        raise ManualZtpError(
            "以下设备名/通配符没有匹配当前类型的交换机: " + ", ".join(unmatched)
        )
    selected: dict[tuple[str, str], dict] = {}
    for device in scoped_devices:
        if device["hostname"] in matched_names:
            key = (
                _network_domain(device["type"]),
                device_identity.short_key(device["hostname"]),
            )
            selected[key] = device
    if not selected:
        raise ManualZtpError("没有选择任何交换机")
    return sorted(
        selected.values(),
        key=lambda item: (item["hostname"].casefold(), item["type"]),
    )


def choose_one_device(devices: list[dict], *, non_interactive: bool) -> list[dict]:
    """Require an explicit choice whenever selectors resolve to several devices."""
    if len(devices) <= 1:
        return devices
    if non_interactive:
        names = ", ".join(
            hostname_ranges.compress(device["hostname"] for device in devices)
        )
        raise ManualZtpError(
            "非交互模式要求位置参数唯一匹配一台设备；当前匹配: " + names
        )
    print("\n位置参数匹配到多台交换机，请明确选择本次要操作的一台：")
    for index, device in enumerate(devices, 1):
        print(
            f"  {index}. {device['hostname']}  "
            f"type={device['type']}  ip={device['ip']}"
        )
    while True:
        answer = input(
            f"请选择设备编号 [1-{len(devices)}]，输入 q 取消："
        ).strip().casefold()
        if answer in {"q", "quit", "cancel"}:
            raise KeyboardInterrupt
        try:
            selected = int(answer)
        except ValueError:
            selected = 0
        if 1 <= selected <= len(devices):
            return [devices[selected - 1]]
        print(f"[WARN] 请输入 1-{len(devices)} 之间的编号，或输入 q 取消")


def validate_host_key_refresh_policy(
    args: argparse.Namespace, devices: list[dict],
) -> None:
    """Restrict explicit trust replacement to one exact Production target."""
    args.host_key_refresh_authorized = False
    if not args.refresh_host_key:
        return
    if args.non_interactive or args.origin != "cli":
        raise ManualZtpError(
            "--refresh-host-key 只允许交互 CLI 使用；GUI/--non-interactive 禁止刷新信任"
        )
    if len(devices) != 1:
        raise ManualZtpError(
            "--refresh-host-key 必须精确选择一台 Production 设备"
        )
    device = devices[0]
    if device.get("type") == "air":
        raise ManualZtpError(
            "--refresh-host-key 仅用于 Production；AIR 公钥模式会在 rebuild 后自动安全刷新"
        )
    if (
        len(args.selectors) != 1
        or args.selectors[0].casefold() != device["hostname"].casefold()
    ):
        raise ManualZtpError(
            "--refresh-host-key 必须使用设备完整 hostname 精确选择，不能使用通配符或多个 selector"
        )
    args.host_key_refresh_authorized = True


def published_yaml_paths(project: Path, device: dict) -> tuple[Path, Path, Path]:
    """Return current marker, hostname YAML and MAC link for one device."""
    output_name = (
        "99-output-ib_nvl" if device.get("type") in {"ib", "nvl"}
        else "99-output-eth"
    )
    latest = project / output_name / "latest"
    hostname_yaml = latest / f"{device['hostname']}.yaml"
    mac_plain = str(device.get("mac_plain") or "")
    mac_yaml = latest / f"{mac_plain}.yaml"
    return latest / ".published-complete", hostname_yaml, mac_yaml


def published_mac_paths(project: Path, device: dict) -> list[Path]:
    marker, _hostname, primary = published_yaml_paths(project, device)
    latest = marker.parent
    macs = list(dict.fromkeys(
        str(value or "") for value in (
            device.get("identity_macs") or {"eth0": device.get("mac_plain")}
        ).values() if str(value or "")
    ))
    paths = [latest / f"{mac}.yaml" for mac in macs]
    sn_val = str(device.get("sn") or "").strip().upper()
    if sn_val and (not paths or os.path.lexists(latest / f"sn-{sn_val}.yaml")):
        paths.append(latest / f"sn-{sn_val}.yaml")
    return paths or [primary]


def _json_object(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManualZtpError(f"{label} 无法读取或不是有效 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ManualZtpError(f"{label} 必须是 JSON object")
    return value


def validate_parent_release_binding(project: Path, device: dict) -> dict[str, str]:
    """Prove current-release binds inputs, DHCP and the active child latest.

    A child generator publishes ``latest`` before load installs DHCP and
    commits the parent.  The deployment flock prevents a cooperating process
    from observing that window; this gate additionally rejects stale/manual
    artifacts or any out-of-band edit that does not match the committed parent.
    """
    parent_path = project / "99-output-ztp/current-release.json"
    parent = _json_object(parent_path, "统一 current-release")
    schema = parent.get("schema_version")
    if (
        schema not in {1, 2}
        or parent.get("validation") != "passed"
        or str(parent.get("project") or "") != project.name
    ):
        raise ManualZtpError("统一 current-release schema/project/validation 门禁未通过")
    if schema == 1:
        if "dhcp_status" in parent:
            raise ManualZtpError("旧版统一 current-release 不允许 DHCP status")
        parent_dhcp_status = "enabled"
    else:
        parent_dhcp_status = parent.get("dhcp_status")
        if parent_dhcp_status not in {"enabled", "disabled"}:
            raise ManualZtpError("统一 current-release DHCP status 无效")
    derived_binding = None
    if "generated_inputs" in parent:
        if schema != 2:
            raise ManualZtpError("derived inventory requires schema 2 parent")
        derived_binding = validate_derived_inventory(project, parent["generated_inputs"])
    release_basis = {
        "project": parent.get("project"),
        "deployment_scope": parent.get("deployment_scope", "all"),
        "switch_scope": parent.get("switch_scope", "all"),
        "inputs": parent.get("inputs"),
        "input_sources": parent.get("input_sources"),
        "components": parent.get("components"),
        "inventory": parent.get("inventory"),
    }
    if schema == 2:
        release_basis["dhcp_status"] = parent_dhcp_status
    if derived_binding is not None:
        release_basis["generated_inputs"] = parent["generated_inputs"]
    if "imported_configs" in parent:
        if schema != 2:
            raise ManualZtpError("imported configs require schema 2 parent")
        release_basis["imported_configs"] = parent["imported_configs"]
    calculated_release_id = hashlib.sha256(
        json.dumps(
            release_basis, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:20]
    if str(parent.get("release_id") or "") != calculated_release_id:
        raise ManualZtpError("统一 current-release release_id 与内容不一致")

    expected_inputs = parent.get("inputs")
    if not isinstance(expected_inputs, dict):
        raise ManualZtpError("统一 current-release 缺少 inputs hash")
    input_sources = parent.get("input_sources")
    if not isinstance(input_sources, dict) or set(input_sources) != {"p2p"}:
        raise ManualZtpError("统一 current-release 缺少 P2P 真实来源")
    projected_csv_domains = validate_parent_release_input_hashes(
        project, expected_inputs, expected_p2p_source=input_sources["p2p"],
        parent=parent,
    )

    components = parent.get("components")
    if not isinstance(components, dict):
        raise ManualZtpError("统一 current-release 缺少 components")
    if current_project_dhcp_status(project) != parent_dhcp_status:
        raise ManualZtpError("统一 current-release DHCP status 与当前 global 不一致")

    dhcp_component = components.get("dhcp")
    verified_dhcp_outputs: dict[str, tuple[Path, str]] = {}
    dhcp: dict = {}
    dhcp_hash = ""
    dhcp_manifest_path = DHCP_RELEASE_MANIFEST
    selected_dhcp = None
    # A malformed or dangling current is authority, not permission to fall back.
    # Legacy runtime aliases retain their old contract only when no selector exists.
    if os.path.lexists(project / "99-output-ztp/current"):
        try:
            selected_dhcp = open_selected_dhcp_release(project, expected_parent=parent)
        except (OSError, ValueError) as exc:
            raise ManualZtpError(f"selected DHCP authority 无法验证: {exc}") from exc
    if selected_dhcp is not None:
        if selected_dhcp.mode == "pinned":
            dhcp = dict(selected_dhcp.manifest)
            dhcp_manifest_path = selected_dhcp.manifest_path
            dhcp_hash = str(dhcp_component["manifest_sha256"])
            verified_dhcp_outputs = {
                name: (selected_dhcp.output_paths[name], selected_dhcp.output_hashes[name])
                for name in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts")
            }
        elif selected_dhcp.mode != "disabled":
            raise ManualZtpError("current selector 不允许 legacy DHCP authority")
    elif parent_dhcp_status == "disabled":
        if "dhcp" in components:
            raise ManualZtpError("DHCP disabled 统一 release 不允许 DHCP 子 release")
    else:
        if not isinstance(dhcp_component, dict):
            raise ManualZtpError("统一 current-release 缺少 DHCP 子 release")
        dhcp = _json_object(DHCP_RELEASE_MANIFEST, "DHCP release manifest")
        dhcp_hash = sha256_path(DHCP_RELEASE_MANIFEST)
        if (
            str(dhcp.get("release_id") or "")
            != str(dhcp_component.get("release_id") or "")
            or dhcp_hash != str(dhcp_component.get("manifest_sha256") or "")
        ):
            raise ManualZtpError(
                "当前 DHCP manifest 未绑定到统一 current-release；"
                + UNIFIED_LOAD_RECOVERY
            )
        dhcp_outputs = dhcp.get("outputs")
        if not isinstance(dhcp_outputs, dict):
            raise ManualZtpError("DHCP release manifest 缺少 outputs hash")
        for name in (
            "dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts",
        ):
            output = dhcp_outputs.get(name)
            expected_hash = str(output.get("sha256") or "") if isinstance(output, dict) else ""
            output_path = DHCP_RELEASE_MANIFEST.parent / name
            try:
                actual_hash = sha256_path(output_path)
            except OSError as exc:
                raise ManualZtpError(f"DHCP release 输出 {name} 无法读取: {exc}") from exc
            if not expected_hash or actual_hash != expected_hash:
                raise ManualZtpError(
                    f"DHCP release 输出 {name} 与 manifest hash 不一致；"
                    + UNIFIED_LOAD_RECOVERY
                )
            verified_dhcp_outputs[name] = (output_path, actual_hash)

    component_name = "nvos" if device.get("type") in {"ib", "nvl"} else "cumulus"
    component = components.get(component_name)
    if not isinstance(component, dict):
        raise ManualZtpError(
            f"统一 current-release 缺少 {component_name} 子 release"
        )
    marker, hostname_yaml, _mac_yaml = published_yaml_paths(project, device)
    try:
        current_release_dir = marker.parent.resolve(strict=True)
        project_root = project.resolve(strict=True)
        relative_release = Path(str(component.get("release_dir") or ""))
        if relative_release.is_absolute():
            raise OSError("release_dir must be relative")
        committed_release_dir = (project_root / relative_release).resolve(strict=True)
        committed_release_dir.relative_to(project_root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ManualZtpError(f"{component_name} release_dir 无法验证: {exc}") from exc
    if current_release_dir != committed_release_dir:
        raise ManualZtpError(
            f"{component_name} latest 与统一 current-release 不属于同一代；"
            + UNIFIED_LOAD_RECOVERY
        )

    manifest_path = current_release_dir / "release-manifest.json"
    marker_path = current_release_dir / ".published-complete"
    require_bound_regular_file(
        manifest_path, f"{component_name} release manifest",
    )
    manifest = _json_object(manifest_path, f"{component_name} release manifest")
    require_bound_regular_file(marker_path, f"{component_name} published marker")
    manifest_hash = sha256_path(manifest_path)
    marker_hash = sha256_path(marker_path)
    if (
        str(manifest.get("release_id") or "")
        != str(component.get("release_id") or "")
        or manifest_hash != str(component.get("manifest_sha256") or "")
        or marker_hash != str(component.get("published_marker_sha256") or "")
    ):
        raise ManualZtpError(
            f"{component_name} latest manifest/marker 未绑定到统一 current-release"
        )
    manifest_devices = manifest.get("devices")
    if not isinstance(manifest_devices, list):
        raise ManualZtpError(f"{component_name} release manifest 缺少 devices")
    child_matches = [
        item for item in manifest_devices
        if isinstance(item, dict)
        and str(item.get("hostname") or "").casefold()
        == str(device.get("hostname") or "").casefold()
    ]
    if len(child_matches) != 1:
        raise ManualZtpError(f"设备未唯一绑定到 {component_name} release manifest")
    child_device = child_matches[0]
    try:
        require_bound_regular_file(hostname_yaml, "专属 YAML")
        hostname_yaml_resolved = hostname_yaml.resolve(strict=True)
        config_hash = sha256_path(hostname_yaml_resolved)
    except OSError as exc:
        raise ManualZtpError(f"专属 YAML 无法读取 {hostname_yaml}: {exc}") from exc
    if (
        hostname_yaml_resolved.parent != current_release_dir
        or str(child_device.get("config") or "") != hostname_yaml.name
        or str(child_device.get("config_sha256") or "") != config_hash
    ):
        raise ManualZtpError(
            f"专属 YAML {hostname_yaml.name} 未绑定到 {component_name} release manifest"
        )

    inventory = parent.get("inventory")
    if not isinstance(inventory, list):
        raise ManualZtpError("统一 current-release 缺少 inventory")
    hostname_key = str(device.get("hostname") or "").casefold()
    matches = [
        item for item in inventory
        if isinstance(item, dict)
        and str(item.get("hostname") or "").casefold() == hostname_key
    ]
    if len(matches) != 1:
        raise ManualZtpError("设备未唯一绑定到统一 current-release inventory")
    inventory_device = matches[0]
    if str(inventory_device.get("type") or "").casefold() != str(
        device.get("type") or ""
    ).casefold():
        raise ManualZtpError("设备 type 与统一 current-release inventory 不一致")
    identity_macs = (
        device.get("csv_identity_macs")
        if "csv_identity_macs" in device
        else (device.get("identity_macs") or {"eth0": device.get("mac_plain") or ""})
    )
    projected_id_entry = (
        projected_csv_domains["identity_by_hostname"].get(hostname_key)  # type: ignore[index]
        if isinstance(projected_csv_domains, dict)
        and isinstance(projected_csv_domains.get("identity_by_hostname"), Mapping)
        else None
    )
    if projected_csv_domains is not None and projected_id_entry is None:
        raise ManualZtpError("设备未唯一绑定到纯监控投影 inventory")
    reference_identity = projected_id_entry if projected_id_entry is not None else inventory_device
    for interface in ("eth0", "eth1"):
        actual_mac = normalize_mac(identity_macs.get(interface) or "")
        expected_mac = normalize_mac(reference_identity.get(f"{interface}_mac") or "")
        if actual_mac != expected_mac:
            raise ManualZtpError(
                f"设备 {interface} MAC 与统一 current-release inventory 不一致"
            )
    inv_sn = str(reference_identity.get("sn") or "").strip().upper()
    dev_sn = str(device.get("sn") or "").strip().upper()
    if inv_sn and dev_sn != inv_sn:
        raise ManualZtpError("设备 SN 与统一 current-release inventory 不一致")

    binding = {
        "parent_release_id": str(parent.get("release_id") or ""),
        "parent_manifest_path": str(parent_path),
        "parent_manifest_sha256": sha256_path(parent_path),
        "dhcp_status": parent_dhcp_status,
        "child_component": component_name,
        "child_release_id": str(manifest.get("release_id") or ""),
        "child_manifest_path": str(manifest_path),
        "child_manifest_sha256": manifest_hash,
        "child_marker_path": str(marker_path),
        "child_marker_sha256": marker_hash,
        "child_release_dir": str(current_release_dir),
        "child_config_path": str(hostname_yaml_resolved),
        "child_config_sha256": config_hash,
    }
    if parent_dhcp_status == "enabled":
        binding.update({
            "dhcp_release_id": str(dhcp.get("release_id") or ""),
            "dhcp_manifest_path": str(dhcp_manifest_path),
            "dhcp_manifest_sha256": dhcp_hash,
        })
    for name, (output_path, output_hash) in verified_dhcp_outputs.items():
        key = name.replace(".", "_")
        binding[f"dhcp_output_{key}_path"] = str(output_path)
        binding[f"dhcp_output_{key}_sha256"] = output_hash
    if derived_binding is not None:
        binding["effective_devices_path"] = str(derived_binding[0])
        binding["effective_devices_sha256"] = derived_binding[1]
    if selected_dhcp is not None:
        try:
            recheck_selected_dhcp_release(project, selected_dhcp.binding)
        except (OSError, ValueError) as exc:
            raise ManualZtpError(f"selected DHCP authority 预检期间发生变化: {exc}") from exc
        binding["selected_dhcp_authority_binding"] = dict(selected_dhcp.binding)
    binding["binding_sha256"] = hashlib.sha256(
        json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return binding


def verify_prepared_release_binding(prepared: dict) -> None:
    """Recheck every committed release artifact immediately before mutation."""
    try:
        project = Path(prepared["parent_manifest_path"]).parent.parent
        qualification = prepared.get("selected_dhcp_authority_binding")
        if qualification is not None:
            selected = recheck_selected_dhcp_release(project, qualification)
            if selected.mode == "pinned":
                if (prepared.get("dhcp_manifest_path") != str(selected.manifest_path)
                        or prepared.get("dhcp_release_id") != selected.manifest["release_id"]
                        or prepared.get("dhcp_manifest_sha256")
                           != selected.parent["components"]["dhcp"]["manifest_sha256"]):
                    raise ValueError("prepared pinned manifest qualification differs")
                for name, expected in selected.output_hashes.items():
                    key = name.replace(".", "_")
                    if (prepared.get(f"dhcp_output_{key}_path") != str(selected.output_paths[name])
                            or prepared.get(f"dhcp_output_{key}_sha256") != expected):
                        raise ValueError(f"prepared pinned output qualification differs: {name}")
            elif selected.mode != "disabled" or prepared.get("dhcp_status") != "disabled":
                raise ValueError("prepared selected DHCP mode differs")
        elif os.path.lexists(project / "99-output-ztp/current"):
            raise ValueError("new selector requires selected DHCP preflight qualification")
    except (KeyError, TypeError, OSError, ValueError) as exc:
        raise ManualZtpError(f"确认后 selected DHCP authority 变化；请重新预检: {exc}") from exc
    if "effective_devices_path" in prepared or "effective_devices_sha256" in prepared:
        try:
            project = Path(prepared["parent_manifest_path"]).parent.parent
            relative = Path(prepared["effective_devices_path"]).relative_to(project).as_posix()
            validate_derived_inventory(project, {"effective_devices": {
                "path": relative, "sha256": prepared["effective_devices_sha256"],
            }})
        except (KeyError, TypeError, ValueError) as exc:
            raise ManualZtpError(f"derived inventory prepared binding invalid: {exc}") from exc
    dhcp_status = prepared.get("dhcp_status")
    if dhcp_status not in {"enabled", "disabled"}:
        raise ManualZtpError("确认后 release DHCP status 无效")
    checks = [
        ("parent_manifest_path", "parent_manifest_sha256"),
        ("child_manifest_path", "child_manifest_sha256"),
        ("child_marker_path", "child_marker_sha256"),
        ("child_config_path", "child_config_sha256"),
    ]
    if dhcp_status == "disabled":
        if any(
            key.startswith("dhcp_") and key != "dhcp_status"
            for key in prepared
        ):
            raise ManualZtpError("确认后 DHCP disabled 绑定包含陈旧 DHCP 字段")
    else:
        checks.append(("dhcp_manifest_path", "dhcp_manifest_sha256"))
        for name in (
            "dhcpd_conf", "dhcpd_eth_hosts", "dhcpd_ib_hosts", "dhcpd_nvl_hosts",
        ):
            checks.append(
                (f"dhcp_output_{name}_path", f"dhcp_output_{name}_sha256")
            )
    for path_key, hash_key in checks:
        path = Path(str(prepared.get(path_key) or ""))
        expected = str(prepared.get(hash_key) or "")
        try:
            if path_key in {
                "parent_manifest_path", "child_manifest_path",
                "child_marker_path", "child_config_path",
            }:
                require_bound_regular_file(path, "确认后 release 绑定文件")
            actual = sha256_path(path)
        except OSError as exc:
            raise ManualZtpError(f"确认后 release 绑定文件无法读取 {path}: {exc}") from exc
        if not expected or actual != expected:
            raise ManualZtpError(
                f"确认后 release 绑定文件已变化 {path.name}；请重新预检"
            )


def dedicated_yaml_ready(
    project: Path, device: dict, *, require_completion: bool = False,
) -> tuple[bool, str]:
    """Validate current published per-host YAML and the exact per-MAC link.

    ``require_completion`` is enabled by every real manual operation.  The
    default remains useful to callers that only want to inspect link shape.
    """
    marker, hostname_yaml, mac_yaml = published_yaml_paths(project, device)
    if require_completion and not marker.is_file():
        return False, f"当前 latest 缺少发布完成标记 {marker.name}"
    if not hostname_yaml.is_file() or hostname_yaml.is_symlink():
        return False, f"当前 latest 缺少专属配置 {hostname_yaml.name}"
    if not str(device.get("mac_plain") or "") and not str(device.get("sn") or ""):
        return False, "设备缺少 eth0 MAC 与 SN，无法校验专属配置和 SSH 身份"
    for id_yaml in published_mac_paths(project, device):
        if not id_yaml.is_symlink():
            return False, f"当前 latest 缺少身份配置链接 {id_yaml.name}"
        try:
            if id_yaml.resolve(strict=True) != hostname_yaml.resolve(strict=True):
                return False, (
                    f"身份配置 {id_yaml.name} 未指向 {hostname_yaml.name}"
                )
        except OSError as exc:
            return False, f"无法验证专属配置链接: {exc}"
    return True, ""


def effective_operation(requested: str, device: dict) -> str:
    """Map a user intent to the fixed safe action for this switch state."""
    if requested == "replace-config":
        return "replace-config"
    if requested == "reset":
        return "reset" if device.get("type") in ETHERNET_TYPES else "ztp"
    if requested == "renew":
        if device.get("type") in ETHERNET_TYPES and device.get("dynamic_lease_ips"):
            return "reset"
        return "ztp"
    return "ztp"


def _canonical_yaml(value):
    """Canonicalize NVUE YAML without relying on textual ordering/quoting."""
    if isinstance(value, dict):
        return {
            str(key): _canonical_yaml(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, list):
        return [_canonical_yaml(item) for item in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    # PyYAML may materialize unquoted timestamps as date/datetime objects.
    # NVUE treats these scalar keys/values textually for our comparison.
    return str(value)


def _nvue_set_blocks(value):
    """Return only effective ``set`` blocks, intentionally ignoring headers."""
    if isinstance(value, list):
        blocks = []
        for item in value:
            blocks.extend(_nvue_set_blocks(item))
        return blocks
    if isinstance(value, dict) and "set" in value:
        block = value.get("set")
        return [block] if isinstance(block, dict) else []
    return []


def normalized_nvue_config(text: str, *, label: str) -> tuple[object, str, str]:
    """Canonicalize effective NVUE state across show/input YAML encodings.

    ``nv config show`` adds a header and combines selector keys.  Generated
    ZTP inputs do neither, so comparing the complete YAML documents would
    report a permanent false difference.  Only ``set`` is configuration state.
    """
    try:
        documents = list(safe_load_all_yaml_preserving_mac(text))
    except yaml.YAMLError as exc:
        raise ManualZtpError(f"{label} 不是可解析的 YAML: {exc}") from exc
    blocks = []
    for document in documents:
        blocks.extend(_nvue_set_blocks(document))
    if not blocks:
        raise ManualZtpError(f"{label} 没有有效的 set 配置段")
    merged = {}
    for block in blocks:
        merged = _deep_merge_nvue(merged, block)
    canonical = _canonical_yaml(_normalize_nvue_selectors(merged))
    rendered = json.dumps(canonical, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    return canonical, rendered, digest


_RUNTIME_VALUE_REMOVED = object()


def _remove_runtime_unobservable_nvue(value, path=()):
    """Remove fields that ``nv config show`` cannot reveal faithfully.

    A generated ZTP input contains the configured password hash, while NVUE
    either omits that field or returns a mask.  Removing only that leaf is not
    enough when it was the sole child: the resulting empty parent hierarchy
    would still create a false difference, so containers emptied solely by an
    ignored field are removed as well.  Native empty mappings remain intact.
    """
    if isinstance(value, dict):
        normalized = {}
        removed_child = False
        for key, child in value.items():
            key_text = str(key)
            if (
                key_text == "hashed-password"
                and len(path) == 4
                and path[:3] == ("system", "aaa", "user")
            ):
                removed_child = True
                continue
            comparable_child = _remove_runtime_unobservable_nvue(
                child, (*path, key_text),
            )
            if comparable_child is _RUNTIME_VALUE_REMOVED:
                removed_child = True
                continue
            normalized[key] = comparable_child
        if removed_child and not normalized:
            return _RUNTIME_VALUE_REMOVED
        return normalized
    if isinstance(value, list):
        normalized = []
        removed_child = False
        for index, child in enumerate(value):
            comparable_child = _remove_runtime_unobservable_nvue(
                child, (*path, f"[{index}]"),
            )
            if comparable_child is _RUNTIME_VALUE_REMOVED:
                removed_child = True
                continue
            normalized.append(comparable_child)
        if removed_child and not normalized:
            return _RUNTIME_VALUE_REMOVED
        return normalized
    return value


def runtime_comparable_nvue_config(
    text: str, *, label: str,
) -> tuple[object, str, str]:
    """Return the observable projection used only for live/latest comparison.

    Full normalized and raw hashes remain independent release/TOCTOU evidence;
    this projection must not be used to validate publication integrity.
    """
    canonical, _rendered, _digest = normalized_nvue_config(text, label=label)
    comparable = _remove_runtime_unobservable_nvue(canonical)
    if comparable is _RUNTIME_VALUE_REMOVED:
        comparable = {}
    rendered = json.dumps(
        comparable, ensure_ascii=False, indent=2, sort_keys=True,
    ) + "\n"
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    return comparable, rendered, digest


def _changed_config_paths(current, expected, path=""):
    """Return value-free paths for GUI review; never expose config values."""
    if isinstance(current, dict) and isinstance(expected, dict):
        changed = []
        for key in sorted(set(current) | set(expected), key=str):
            child = f"{path}.{key}" if path else str(key)
            if key not in current or key not in expected:
                changed.append(child)
            else:
                changed.extend(_changed_config_paths(current[key], expected[key], child))
        return changed
    if isinstance(current, list) and isinstance(expected, list):
        changed = []
        for index in range(max(len(current), len(expected))):
            child = f"{path}[{index}]"
            if index >= len(current) or index >= len(expected):
                changed.append(child)
            else:
                changed.extend(_changed_config_paths(current[index], expected[index], child))
        return changed
    return [] if current == expected else [path or "<root>"]


_RUNTIME_DRIFT_CATEGORIES = (
    "acl", "bridge", "interface", "router", "service", "system", "vrf", "other",
)
_RUNTIME_DRIFT_REPORT_LIMIT = 100


def _bounded_config_change_count(current, prior, limit):
    """Count changed nodes without retaining config paths, keys, or values."""
    if current == prior:
        return 0
    if isinstance(current, dict) and isinstance(prior, dict):
        count = 0
        for key in sorted(set(current) | set(prior), key=str):
            if key not in current or key not in prior:
                count += 1
            else:
                count += _bounded_config_change_count(
                    current[key], prior[key], limit - count,
                )
            if count >= limit:
                return limit
        return count
    if isinstance(current, list) and isinstance(prior, list):
        count = 0
        for index in range(max(len(current), len(prior))):
            if index >= len(current) or index >= len(prior):
                count += 1
            else:
                count += _bounded_config_change_count(
                    current[index], prior[index], limit - count,
                )
            if count >= limit:
                return limit
        return count
    return 1


def _runtime_drift_summary(current, prior):
    """Expose only a bounded count grouped by fixed, non-dynamic root labels."""
    limit = _RUNTIME_DRIFT_REPORT_LIMIT
    root_change = object()
    grouped = {category: [] for category in _RUNTIME_DRIFT_CATEGORIES}
    if isinstance(current, dict) and isinstance(prior, dict):
        for key in sorted(set(current) | set(prior), key=str):
            category = key if key in grouped else "other"
            grouped[category].append(key)
    else:
        grouped["other"].append(root_change)
    observed = 0
    categories = {}
    for category in _RUNTIME_DRIFT_CATEGORIES:
        for key in grouped[category]:
            if key is root_change:
                changed = _bounded_config_change_count(
                    current, prior, limit + 1 - observed,
                )
            elif key not in current or key not in prior:
                changed = 1
            else:
                changed = _bounded_config_change_count(
                    current[key], prior[key], limit + 1 - observed,
                )
            if changed:
                visible = min(changed, limit - observed)
                if visible:
                    categories[category] = categories.get(category, 0) + visible
                observed += changed
            if observed > limit:
                break
        if observed > limit:
            break
    return {
        "difference_count": min(observed, limit),
        "capped": observed > limit,
        "categories": categories,
    }


def _config_value(config, path):
    value = config
    for key in path:
        if not isinstance(value, dict) or key not in value:
            return _RUNTIME_VALUE_REMOVED
        value = value[key]
    return value


def _protected_subtree_changes(current, expected):
    changed = []
    for path in (
        ("interface", "eth0"),
        ("system", "aaa", "user"),
        ("system", "ssh-server"),
    ):
        prefix = ".".join(path)
        before = _config_value(current, path)
        after = _config_value(expected, path)
        if before is _RUNTIME_VALUE_REMOVED or after is _RUNTIME_VALUE_REMOVED:
            if before is not after:
                changed.append(prefix)
            continue
        changed.extend(_changed_config_paths(before, after, prefix))
    return changed


def evaluate_replace_config_guard(
    current_text: str, applied: dict, expected_text: str,
) -> dict:
    """Fail closed before destructive full NVUE replacement.

    Runtime-readable protected values are compared current -> generated. AAA
    password hashes are compared prior-applied full input -> generated input
    because ``nv config show`` masks or omits those leaves.
    """
    result = {
        "allowed": False,
        "reason_code": "untrusted-prior",
        "protected_changed_paths": [],
        "runtime_matches_prior": False,
    }
    if not isinstance(applied, dict) or not applied.get("trusted"):
        return result
    receipt = applied.get("receipt")
    if not isinstance(receipt, dict) or receipt.get("apply_mode") != "replace":
        result["reason_code"] = "patch-mode-prior"
        return result
    raw_prior = str(applied.get("raw_yaml") or "")
    try:
        prior_full, _prior_json, _prior_digest = normalized_nvue_config(
            raw_prior, label="上次成功 replace 完整配置",
        )
    except ManualZtpError:
        result["reason_code"] = "prior-full-parse-failed"
        return result
    prior_users = _config_value(prior_full, ("system", "aaa", "user"))
    if not isinstance(prior_users, dict) or not prior_users:
        result["reason_code"] = "aaa-subtree-absent"
        return result
    try:
        current_runtime, _current_json, _current_digest = (
            runtime_comparable_nvue_config(current_text, label="当前运行配置")
        )
        prior_runtime, _prior_runtime_json, _prior_runtime_digest = (
            runtime_comparable_nvue_config(
                raw_prior, label="上次成功 replace 配置",
            )
        )
        expected_full, _expected_json, _expected_digest = normalized_nvue_config(
            expected_text, label="新生成完整配置",
        )
        expected_runtime, _expected_runtime_json, _expected_runtime_digest = (
            runtime_comparable_nvue_config(
                expected_text, label="新生成运行态投影",
            )
        )
    except ManualZtpError:
        result["reason_code"] = "read-normalize-failed"
        return result
    result["runtime_matches_prior"] = current_runtime == prior_runtime
    if not result["runtime_matches_prior"]:
        result["reason_code"] = "runtime-drift"
        result["runtime_drift_summary"] = _runtime_drift_summary(
            current_runtime, prior_runtime,
        )
        return result

    protected = _protected_subtree_changes(current_runtime, expected_runtime)
    expected_users = _config_value(
        expected_full, ("system", "aaa", "user"),
    )
    if not isinstance(expected_users, dict):
        protected.append("system.aaa.user")
    else:
        for name in sorted(set(prior_users) | set(expected_users), key=str):
            prefix = f"system.aaa.user.{name}"
            if name not in prior_users or name not in expected_users:
                protected.append(prefix)
                continue
            prior_user = prior_users[name]
            expected_user = expected_users[name]
            if not isinstance(prior_user, dict) or not isinstance(
                expected_user, dict,
            ):
                protected.append(prefix)
                continue
            prior_hash = prior_user.get(
                "hashed-password", _RUNTIME_VALUE_REMOVED,
            )
            expected_hash = expected_user.get(
                "hashed-password", _RUNTIME_VALUE_REMOVED,
            )
            if prior_hash != expected_hash:
                protected.append(f"{prefix}.hashed-password")
    result["protected_changed_paths"] = sorted(set(protected))
    if result["protected_changed_paths"]:
        result["reason_code"] = "protected-prefix-changed"
        return result
    result["allowed"] = True
    result["reason_code"] = "ready"
    return result


def normalized_yaml(text: str, *, label: str) -> tuple[object, str, str]:
    """Backward-compatible name for effective NVUE configuration parsing."""
    return normalized_nvue_config(text, label=label)


def _raw_text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _strip_sn_receipt_fields(returncode: int, stdout: str, device: dict) -> tuple[str, str]:
    eff_mac = str(device.get("mac_plain") or device.get("_verified_live_mac") or "").strip()
    expected_sn = str(device.get("sn") or "").strip().upper()
    if returncode != 0 or "\n---\n" not in (stdout or ""):
        return stdout, eff_mac
    header, sep, raw_yaml = stdout.partition("\n---\n")
    lines = header.splitlines()
    if not lines or lines[0] != APPLIED_CONFIG_MAGIC:
        return stdout, eff_mac
    kept = [lines[0]]
    seen_sn = ""
    receipt_mac = ""
    for ln in lines[1:]:
        if "=" not in ln:
            return stdout, eff_mac
        k, v = ln.split("=", 1)
        if k == "sn":
            try:
                seen_sn = device_identity.validate_serial_number(v)
            except ValueError:
                return "", eff_mac
            if expected_sn and seen_sn != expected_sn:
                return "", eff_mac
            continue
        if k == "matched_by":
            if v not in {"mac", "sn", "default"}:
                return "", eff_mac
            continue
        if k == "eth0_mac":
            receipt_mac = normalize_mac(v)
        kept.append(ln)
    if not eff_mac and expected_sn and seen_sn == expected_sn and receipt_mac:
        eff_mac = receipt_mac
    if seen_sn and eff_mac:
        kept = [
            f"failed_source_name={eff_mac.replace(':', '').lower()}.mode"
            if ln == f"failed_source_name=sn-{seen_sn}.mode" else ln
            for ln in kept
        ]
    return "\n".join(kept) + sep + raw_yaml, eff_mac


def collect_applied_config(
    client: "SshClient", device: dict, host: str,
) -> dict:
    """Read fixed source provenance; the independent live check still proceeds."""
    result = client.run(
        device, host, APPLIED_CONFIG_HELPER,
        timeout=client.args.command_timeout,
    )
    projected_stdout, eff_mac = _strip_sn_receipt_fields(result.returncode, result.stdout, device)
    return config_sync_authority.decode_applied_config(
        result.returncode, projected_stdout, eff_mac,
        max_bytes=MAX_APPLIED_CONFIG_BYTES,
    )


def _secure_text(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


def preflight_one(
    client: "SshClient", project: Path, device: dict, target_dir: Path,
    *, replace_config: bool = False,
) -> dict:
    """Verify identity and compare normalized current NVUE state with latest.

    The applied receipt is collected only as audit context and as part of the
    preview/confirm TOCTOU fingerprint.
    """
    release_binding = validate_parent_release_binding(project, device)
    if release_binding.get("selected_dhcp_authority_binding") is not None:
        # The first read is admission only: invalid releases create no output.
        # Reserve this operation's private parents before sampling the final
        # preflight qualification, as main already does for its stamped run.
        # Creating a new manual namespace legitimately changes output's full
        # directory identity. Never reseal an already prepared qualification
        # after collecting device state or writing the preview evidence.
        public_output = project.resolve(strict=True) / "99-output-ztp"
        target_name = Path(os.path.abspath(os.fspath(target_dir)))
        if (target_name == public_output or not target_name.is_relative_to(public_output)
                or ".." in target_dir.parts):
            raise ManualZtpError("selected release preflight evidence escapes project output")
        parent_fd = _open_receipt_parent(target_name, create=True)
        try:
            _assert_receipt_parent_bound(target_name, parent_fd)
            release_binding = validate_parent_release_binding(project, device)
        finally:
            os.close(parent_fd)
    host, interface = connect_and_verify(client, device)
    current = client.run(
        device, host, "nv config show", timeout=client.args.command_timeout,
    )
    if current.returncode or not current.stdout.strip():
        raise ManualZtpError(
            f"{device['hostname']} 配置采集失败: "
            f"{current.stderr.strip() or 'empty nv config show'}"
        )
    marker, expected_path, _mac_path = published_yaml_paths(project, device)
    try:
        release_dir = marker.parent.resolve(strict=True)
        expected_resolved = expected_path.resolve(strict=True)
        if expected_resolved.parent != release_dir or not marker.is_file():
            raise OSError("latest hostname YAML/marker is not in one published release")
        expected_text = expected_resolved.read_text(encoding="utf-8")
        if marker.parent.resolve(strict=True) != release_dir:
            raise OSError("latest changed while collecting preflight evidence")
    except OSError as exc:
        raise ManualZtpError(f"无法读取专属 YAML {expected_path}: {exc}") from exc
    _current_full_value, _current_full_json, current_semantic_digest = (
        normalized_nvue_config(
            current.stdout, label=f"{device['hostname']} 当前配置完整性",
        )
    )
    current_value, current_json, current_comparison_digest = (
        runtime_comparable_nvue_config(
            current.stdout, label=f"{device['hostname']} 当前配置",
        )
    )
    expected_value, expected_json, _expected_comparison_digest = (
        runtime_comparable_nvue_config(
            expected_text, label=f"{device['hostname']} 专属配置",
        )
    )
    # Keep the full semantic digest (including hashed-password) for release
    # and preview/confirm TOCTOU validation.  Only the equality/diff projection
    # above ignores that field.
    _expected_full_value, _expected_full_json, expected_digest = (
        normalized_nvue_config(
            expected_text, label=f"{device['hostname']} 专属配置完整性",
        )
    )
    current_digest = _raw_text_sha256(current.stdout)
    expected_raw_digest = _raw_text_sha256(expected_text)

    applied = collect_applied_config(client, device, host)
    replace_guard = None
    if replace_config:
        replace_guard = evaluate_replace_config_guard(
            current.stdout, applied, expected_text,
        )
        if not replace_guard["allowed"]:
            paths = ", ".join(
                replace_guard.get("protected_changed_paths") or []
            )
            suffix = f" ({paths})" if paths else ""
            drift_summary = replace_guard.get("runtime_drift_summary")
            if drift_summary is not None:
                count = drift_summary["difference_count"]
                comparator = ">" if drift_summary["capped"] else "="
                categories = ",".join(
                    f"{category}:{amount}"
                    for category, amount in drift_summary["categories"].items()
                )
                label = "类别(前100)" if drift_summary["capped"] else "类别"
                suffix = f" [差异节点{comparator}{count}; {label}={categories}]"
            raise ManualZtpError(
                "配置同步安全门禁拒绝执行: "
                f"{replace_guard['reason_code']}{suffix}"
            )
    comparison_warnings = []
    receipt = applied.get("receipt") if applied["trusted"] else {}
    source_kind = str(receipt.get("source_kind") or "")
    comparison_source = "nv_config_show_runtime"
    comparison_digest = current_comparison_digest
    payload_matches_latest = None
    fallback_semantic_matches = None
    comparison_reason = (
        "当前 nv config show 已忽略 header 并展开 NVUE 合并 selector，"
        "忽略 hashed-password 不可观测值后，仅与管理服务器发布的 latest 专属配置比较"
    )
    if not applied["trusted"]:
        comparison_warnings.append(
            f"{applied.get('reason') or '设备没有 applied-config receipt'}；"
            "不影响当前运行配置与 latest 的比较，但缺少上次 ZTP 输入审计凭据"
        )

    # The receipt proves what ZTP last applied; it is intentionally immutable
    # and therefore cannot reveal configuration changes made afterwards.  The
    # normalized live NVUE state is a separate comparison, so a trusted and
    # still-current receipt must never hide real device drift.
    runtime_matches_latest = current_value == expected_value
    if not runtime_matches_latest:
        comparison_warnings.append(
            "设备当前 nv config show 与 latest 存在运行态漂移；"
            "变化路径以下方“当前运行配置”比较为准"
        )

    expected_binding_digest = hashlib.sha256(
        (
            f"{expected_digest}:{release_binding['binding_sha256']}:"
            f"{applied['fingerprint']}:{comparison_source}"
        ).encode("utf-8")
    ).hexdigest()
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, 0o700)
    _secure_text(target_dir / "before.yaml", current.stdout)
    _secure_text(target_dir / "expected.yaml", expected_text)
    _secure_text(target_dir / "before.normalized.json", current_json)
    _secure_text(target_dir / "expected.normalized.json", expected_json)
    if applied["trusted"]:
        _secure_text(target_dir / "applied.yaml", applied["raw_yaml"])
    runtime_diff = "".join(difflib.unified_diff(
        current_json.splitlines(keepends=True),
        expected_json.splitlines(keepends=True),
        fromfile="runtime:current-nv-config-show",
        tofile=f"latest:{expected_path.name}",
    ))
    if not runtime_diff:
        runtime_diff = "# 当前 nv config show 与 latest 的规范化 NVUE 语义一致\n"
    _secure_text(target_dir / "config.diff", runtime_diff)

    diff_lines = runtime_diff.splitlines()
    excerpt_limit = 120
    changed_paths = _changed_config_paths(current_value, expected_value)
    # Retain the historical field for API compatibility, but make its name
    # truthful: "configuration" now means the current device state.
    configuration_matches = runtime_matches_latest
    payload = {
        "hostname": device["hostname"], "transport_ip": host,
        "interface": interface, "expected_yaml": str(expected_path),
        "published_marker": str(marker),
        "published_release_dir": str(release_dir),
        "published_mac_links": [
            str(path) for path in published_mac_paths(project, device)
        ],
        # Raw nv-config-show bytes are deliberately retained as the independent
        # preview -> confirm TOCTOU gate.  They are not compared across YAML
        # representations to decide whether the ZTP input is current.
        "current_sha256": current_digest,
        "current_semantic_sha256": current_semantic_digest,
        "comparison_sha256": comparison_digest,
        "applied_fingerprint": applied["fingerprint"],
        # This is intentionally the user-confirmed fingerprint: it binds the
        # latest YAML/release to the exact applied-receipt state observed by
        # the preview.  Existing CGI fields therefore also cover the receipt.
        "expected_sha256": expected_binding_digest,
        "expected_yaml_sha256": expected_digest,
        "expected_yaml_raw_sha256": expected_raw_digest,
        **release_binding,
        "comparison_source": comparison_source,
        "payload_matches_latest": payload_matches_latest,
        "fallback_semantic_matches": fallback_semantic_matches,
        "runtime_matches_latest": runtime_matches_latest,
        "configuration_matches": configuration_matches,
        "comparison_reason": comparison_reason,
        "comparison_warnings": comparison_warnings,
        "applied_source_kind": source_kind,
        "applied_apply_mode": str(receipt.get("apply_mode") or ""),
        "applied_source_name": str(receipt.get("source_name") or ""),
        "applied_at": str(receipt.get("applied_at") or ""),
        "failed_payload_matches_latest": False,
        "replace_guard": replace_guard,
        "diff_summary": {
            "configuration_matches": configuration_matches,
            "comparison_source": comparison_source,
            "payload_matches_latest": payload_matches_latest,
            "fallback_semantic_matches": fallback_semantic_matches,
            "runtime_matches_latest": runtime_matches_latest,
            "comparison_reason": comparison_reason,
            "warnings": comparison_warnings,
            "applied_source_kind": source_kind,
            "applied_apply_mode": str(receipt.get("apply_mode") or ""),
            "failed_payload_matches_latest": False,
            "added_lines": sum(
                1 for line in diff_lines
                if line.startswith("+") and not line.startswith("+++")
            ),
            "removed_lines": sum(
                1 for line in diff_lines
                if line.startswith("-") and not line.startswith("---")
            ),
            "total_lines": len(diff_lines),
            # The CGI status endpoint is HTTP-readable by the dashboard.  It
            # receives only value-free paths/counts; the full unified diff is
            # retained in the local evidence directory for privileged review.
            "changed_paths": changed_paths[:excerpt_limit],
            "truncated": len(changed_paths) > excerpt_limit,
        },
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    atomic_json(target_dir / "preflight.json", payload)
    return payload


def display_preflight_diff(target_dir: Path, *, limit: int = 240) -> None:
    diff_path = target_dir / "config.diff"
    lines = diff_path.read_text(encoding="utf-8", errors="replace").splitlines()
    try:
        metadata = json.loads(
            (target_dir / "preflight.json").read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        metadata = {}
    runtime_matches = "是" if metadata.get("runtime_matches_latest") else "否"
    print(f"\n--- {target_dir.name} 当前 nv config show vs latest ---")
    print(f"设备当前运行配置是否与 latest 一致：{runtime_matches}")
    if metadata.get("comparison_reason"):
        print(f"原因：{metadata['comparison_reason']}")
    for warning in metadata.get("comparison_warnings") or []:
        print(f"[WARN] {warning}")
    for line in lines[:limit]:
        print(line)
    if len(lines) > limit:
        print(f"... 已省略 {len(lines) - limit} 行，完整 diff: {diff_path}")
    else:
        print(f"完整 diff: {diff_path}")


def global_ztp_http_policy(global_yaml: Path) -> tuple[str, int, str | None]:
    """Return the project URL prefix, port, and explicit HTTP authority."""
    try:
        document = safe_load_yaml_preserving_mac(
            global_yaml.read_text(encoding="utf-8")
        )
        prefix = str(document["common"]["mgmt"]["ztp"]["ztp_url_prefix"]).strip()
        http_policy = document["common"]["mgmt"].get("http", {})
        if not isinstance(http_policy, dict):
            raise ManualZtpError("common.mgmt.http 必须是 mapping")
        port_value = http_policy.get("port", 80)
        http_address = http_policy.get("address")
        ztp_policy = document["common"]["mgmt"]["ztp"]
        if (
            str(http_policy.get("status") or "").strip().casefold() == "enabled"
            or str(ztp_policy.get("status") or "").strip().casefold() == "enabled"
        ) and http_address is None:
            raise ManualZtpError(
                "common.mgmt.http.address 必须显式指定独立的 HTTP 服务 IPv4"
            )
    except (OSError, KeyError, TypeError, yaml.YAMLError) as exc:
        raise ManualZtpError(
            f"无法读取 01-global.yaml 的 common.mgmt.ztp.ztp_url_prefix: {exc}"
        ) from exc
    try:
        port = validate_service_endpoint(
            "192.0.2.1", port_value, field="common.mgmt.http.port"
        ).port
        address = (
            validate_service_endpoint(
                http_address, field="common.mgmt.http.address",
            ).host if http_address is not None else None
        )
        return validate_ztp_url_prefix(prefix), port, address
    except ValueError as exc:
        raise ManualZtpError(str(exc)) from exc


def global_ztp_url_prefix(global_yaml: Path) -> str:
    """Return the validated project-owned URL prefix (legacy public helper)."""
    return global_ztp_http_policy(global_yaml)[0]


def provision_urls(
    subnet_csv: Path, global_yaml: Path,
) -> list[tuple[ipaddress.IPv4Network, str]]:
    """Derive Cumulus bootstrap URLs from the declarative subnet contract."""
    prefix, http_port, http_address = global_ztp_http_policy(global_yaml)
    result = []
    profile_services: dict[str, tuple[ipaddress.IPv4Address, int]] = {}
    nvos_service: tuple[ipaddress.IPv4Address, int] | None = None
    with subnet_csv.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        reader.fieldnames = [
            str(column or "").strip().casefold().replace(" ", "_")
            for column in (reader.fieldnames or [])
        ]
        duplicates = sorted({
            column for column in reader.fieldnames
            if reader.fieldnames.count(column) > 1
        })
        if duplicates:
            raise ManualZtpError(
                "02-dhcp-subnet_config.csv 列名重复: " + ", ".join(duplicates)
            )
        legacy = sorted(
            {"bootfile_name", "cumulus_provision_url"} & set(reader.fieldnames)
        )
        if legacy:
            raise ManualZtpError(
                "02-dhcp-subnet_config.csv 仍包含已废弃 URL 列: "
                + ", ".join(legacy)
                + "；请改用 ztp_service_ip,cumulus_profile,nvos_ztp"
            )
        required = {
            "shared_network", "subnet", "netmask", "range_start", "range_end",
            "routers", "ztp_service_ip", "cumulus_profile", "nvos_ztp",
        }
        missing = sorted(required - set(reader.fieldnames or []))
        if missing:
            raise ManualZtpError(
                "02-dhcp-subnet_config.csv 缺少列: " + ", ".join(missing)
            )
        for line_number, row in enumerate(reader, 2):
            if not any(str(value or "").strip() for value in row.values()):
                continue
            profile = str(row.get("cumulus_profile") or "").strip().casefold()
            nvos_ztp = str(row.get("nvos_ztp") or "").strip().casefold()
            if profile not in CUMULUS_PROFILES:
                raise ManualZtpError(
                    f"02-dhcp-subnet_config.csv:{line_number} cumulus_profile "
                    f"必须是 oob/oobofoob/none: {profile!r}"
                )
            if nvos_ztp not in NVOS_ZTP_VALUES:
                raise ManualZtpError(
                    f"02-dhcp-subnet_config.csv:{line_number} nvos_ztp "
                    f"必须是 yes/no: {nvos_ztp!r}"
                )
            service_ip_text = str(row.get("ztp_service_ip") or "").strip()
            service_ip = None
            if service_ip_text:
                try:
                    service_ip = validate_service_endpoint(
                        service_ip_text,
                        field=(
                            "02-dhcp-subnet_config.csv:"
                            f"{line_number} ztp_service_ip"
                        ),
                    ).address
                except ValueError as exc:
                    raise ManualZtpError(
                        f"02-dhcp-subnet_config.csv:{line_number} "
                        f"ztp_service_ip={service_ip_text} 不是可用单播地址"
                    ) from exc
            if (profile != "none" or nvos_ztp == "yes") and service_ip is None:
                raise ManualZtpError(
                    f"02-dhcp-subnet_config.csv:{line_number} 启用 ZTP 时 "
                    "ztp_service_ip 不能为空"
                )
            if profile == "none" and nvos_ztp == "no" and service_ip is not None:
                raise ManualZtpError(
                    f"02-dhcp-subnet_config.csv:{line_number} Cumulus/NVOS ZTP "
                    "均停用时 ztp_service_ip 必须为空"
                )
            if service_ip is not None and profile != "none":
                previous = profile_services.setdefault(
                    profile, (service_ip, line_number),
                )
                if previous[0] != service_ip:
                    raise ManualZtpError(
                        f"02-dhcp-subnet_config.csv:{line_number} "
                        f"cumulus_profile={profile} 使用 {service_ip}，但第 "
                        f"{previous[1]} 行使用 {previous[0]}；同一 profile "
                        "只能有一个 ztp_service_ip"
                    )
            if service_ip is not None and nvos_ztp == "yes":
                if nvos_service is None:
                    nvos_service = (service_ip, line_number)
                elif nvos_service[0] != service_ip:
                    raise ManualZtpError(
                        f"02-dhcp-subnet_config.csv:{line_number} NVOS ZTP 使用 "
                        f"{service_ip}，但第 {nvos_service[1]} 行使用 "
                        f"{nvos_service[0]}；ztp.json 只能有一个 ztp_service_ip"
                    )
            subnet = str(row.get("subnet") or "").strip()
            netmask = str(row.get("netmask") or "").strip()
            try:
                network = ipaddress.IPv4Network(
                    f"{subnet}/{netmask}", strict=False,
                )
            except ValueError as exc:
                raise ManualZtpError(
                    f"02-dhcp-subnet_config.csv 的 subnet/netmask 无效: "
                    f"{subnet!r}/{netmask!r}"
                ) from exc
            if profile == "none":
                continue
            assert service_ip is not None
            if http_address is None:
                raise ManualZtpError(
                    "common.mgmt.http.address 必须显式指定独立的 HTTP 服务 IPv4"
                )
            filename = f"ztp-bootstrap_{profile}.sh"
            endpoint = validate_service_endpoint(
                http_address, http_port, field="common.mgmt.http.address"
            )
            url = service_url(
                endpoint, f"/{filename}", prefix=prefix, channel="manual-ztp"
            )
            result.append((network, url))
    if not result:
        raise ManualZtpError(
            "02-dhcp-subnet_config.csv 没有启用 Cumulus ZTP 的 subnet"
        )
    return result


def bootstrap_url(
    device: dict,
    urls: list[tuple[ipaddress.IPv4Network, str]],
) -> str:
    if device["type"] not in ETHERNET_TYPES:
        return ""
    address = ipaddress.ip_address(device["ip"])
    matches = [(network, url) for network, url in urls if address in network]
    selected_address = address
    if not matches:
        # transit_dynamic deliberately keeps the final management address out
        # of the DHCP/ZTP subnet.  In that state the active lease discovered by
        # authoritative MAC is the only valid subnet selector for bootstrap.
        transition_matches = []
        for value in device.get("dynamic_lease_ips") or []:
            try:
                candidate = ipaddress.ip_address(value)
            except ValueError:
                continue
            for network, url in urls:
                if candidate in network:
                    transition_matches.append((candidate, network, url))
        unique = {
            (str(candidate), str(network), url): (candidate, network, url)
            for candidate, network, url in transition_matches
        }
        if len(unique) == 1:
            selected_address, network, url = next(iter(unique.values()))
            matches = [(network, url)]
        elif len(unique) > 1:
            detail = ", ".join(
                f"{candidate}@{network}" for candidate, network, _url in unique.values()
            )
            raise ManualZtpError(
                f"{device['hostname']} 的 DHCP 过渡地址同时匹配多个 provision subnet: "
                f"{detail}"
            )
    if not matches:
        raise ManualZtpError(
            f"{device['hostname']} 的计划 eth0_ip={address} 不属于任何带 provision "
            "URL 的 subnet，且没有唯一的 active DHCP transit lease 可用于选择 bootstrap"
        )
    if len(matches) > 1:
        networks = ", ".join(str(network) for network, _url in matches)
        raise ManualZtpError(
            f"{device['hostname']} 的 eth0_ip={address} 同时匹配多个 DHCP subnet: {networks}"
        )
    device["bootstrap_source_ip"] = str(selected_address)
    device["bootstrap_source_network"] = str(matches[0][0])
    return matches[0][1]


def check_bootstrap_url(url: str, timeout: int) -> None:
    try:
        request = Request(url, headers={"Range": "bytes=0-65535"})
        with urlopen(request, timeout=timeout) as response:
            payload = response.read(65536)
    except Exception as exc:
        raise ManualZtpError(f"bootstrap URL 无法读取: {url}: {exc}") from exc
    if b"CUMULUS-AUTOPROVISIONING" not in payload:
        raise ManualZtpError(f"bootstrap URL 缺少 CUMULUS-AUTOPROVISIONING 标记: {url}")


def restricted_helper(url: str) -> str:
    bootstrap = Path(url.split("?", 1)[0]).name
    helpers = {
        "ztp-bootstrap_oob.sh": "/usr/local/sbin/http-manual-ztp-oob",
        "ztp-bootstrap_oobofoob.sh": "/usr/local/sbin/http-manual-ztp-oobofoob",
    }
    try:
        return helpers[bootstrap]
    except KeyError as exc:
        raise ManualZtpError(f"不支持的 Cumulus bootstrap URL: {url}") from exc


class SshClient:
    def __init__(self, args, known_hosts: Path):
        self.args = args
        self.known_hosts = known_hosts
        self.passwords: dict[str, str] = {}
        self.sudo_passwords: dict[str, str] = {}

    def _prefix(self, user: str, host: str) -> tuple[list[str], dict[str, str]]:
        command = []
        environment = os.environ.copy()
        if self.args.ssh_password:
            if self.args.non_interactive:
                raise ManualZtpError("--ssh-password 不能用于 --non-interactive")
            password = self.passwords.get(user)
            if password is None:
                password = getpass.getpass(f"SSH password for {user}@{host}: ")
                self.passwords[user] = password
            if not shutil_which("sshpass"):
                raise ManualZtpError("密码 SSH 需要先安装 sshpass")
            environment["SSHPASS"] = password
            command += ["sshpass", "-e"]
        host_key_file = self.host_key_file(host)
        command += [
            "ssh", "-o", f"ConnectTimeout={max(self.args.connect_timeout, 1)}",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={host_key_file}",
        ]
        if not self.args.ssh_password:
            command += ["-o", "BatchMode=yes"]
        if self.args.identity:
            command += ["-i", str(self.args.identity)]
        command += [f"{user}@{host}"]
        return command, environment

    def host_key_file(self, host: str) -> Path:
        """Return a per-target trust file, avoiding cross-device races."""
        directory = self.known_hosts.parent / "known_hosts.d"
        directory.mkdir(parents=True, exist_ok=True)
        safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", host)
        path = directory / f"{safe_host}.known_hosts"
        path.touch(exist_ok=True)
        return path

    def reset_host_key(self, host: str) -> None:
        """Forget one rebuilt target; hostname and eth0 MAC are rechecked."""
        self.host_key_file(host).unlink(missing_ok=True)

    def run(self, device: dict, host: str, remote: str, *, timeout: int, stdin: str = ""):
        prefix, environment = self._prefix(device["user"], host)
        return subprocess.run(
            [*prefix, remote], input=stdin, text=True, capture_output=True,
            timeout=timeout, check=False, env=environment,
        )

    def sudo_command(self, device: dict, command: list[str]) -> tuple[str, str]:
        quoted = " ".join(shlex.quote(item) for item in command)
        if self.args.sudo_password:
            if self.args.non_interactive:
                raise ManualZtpError("--sudo-password 不能用于 --non-interactive")
            password = self.sudo_passwords.get(device["hostname"])
            if password is None:
                password = getpass.getpass(f"sudo password for {device['user']}@{device['hostname']}: ")
                self.sudo_passwords[device["hostname"]] = password
            return f"sudo -S -p '' -- {quoted}", password + "\n"
        return f"sudo -n -- {quoted}", ""


def shutil_which(command: str) -> str | None:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory) / command
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def connect_and_verify(client: SshClient, device: dict) -> tuple[str, str]:
    failures = []
    expected_sn = str(device.get("sn") or "").strip().upper()
    for host, interface in device["candidates"]:
        identity_interface, expected_mac = (
            device.get("candidate_identity", {}).get(f"{host}|{interface}")
            or ("eth0", str(device.get("mac_plain") or ""))
        )
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", str(identity_interface)):
            failures.append(f"{interface}:{host}=unsafe identity interface")
            continue
        remote = (
            "printf '%s\\n%s\\n%s\\n' \"$(hostname)\" "
            f"\"$(cat /sys/class/net/{identity_interface}/address 2>/dev/null)\" "
            "\"$(sn_v=$(decode-syseeprom 2>/dev/null | awk '/0x23/ {print $NF; exit}'); "
            "[ -n \\\"$sn_v\\\" ] || sn_v=$(nv show platform 2>/dev/null | awk '/serial-number/ {print $NF; exit}'); "
            "printf '%s' \\\"$sn_v\\\")\""
        )
        try:
            result = client.run(device, host, remote, timeout=client.args.connect_timeout + 5)
        except subprocess.TimeoutExpired:
            failures.append(f"{interface}:{host}=timeout")
            continue
        if result.returncode and (
            "REMOTE HOST IDENTIFICATION HAS CHANGED" in result.stderr
            or "Host key verification failed" in result.stderr
        ):
            explicit_refresh = (
                getattr(client.args, "host_key_refresh_authorized", False) is True
            )
            password_auth = getattr(client.args, "ssh_password", False) is True
            air_auto_refresh = (
                device.get("type") == "air" and not password_auth
            )
            if not (explicit_refresh or air_auto_refresh):
                if password_auth:
                    reason = (
                        "host key changed; password SSH never refreshes trust "
                        "without an authorized Production --refresh-host-key"
                    )
                else:
                    reason = (
                        "host key changed; Production defaults to fail-closed "
                        "(use interactive CLI with the exact hostname and "
                        "--refresh-host-key after verifying the rebuild)"
                    )
                failures.append(f"{interface}:{host}={reason}")
                continue
            client.reset_host_key(host)
            try:
                result = client.run(
                    device, host, remote,
                    timeout=client.args.connect_timeout + 5,
                )
            except subprocess.TimeoutExpired:
                failures.append(f"{interface}:{host}=timeout after host-key refresh")
                continue
        if result.returncode:
            failures.append(f"{interface}:{host}={result.stderr.strip() or 'SSH failed'}")
            continue
        lines = result.stdout.splitlines()
        actual_hostname = lines[0].strip() if lines else ""
        actual_mac = normalize_mac(lines[1] if len(lines) > 1 else "")
        raw_sn = lines[2].strip() if len(lines) > 2 else ""
        actual_sn = ""
        if raw_sn:
            try:
                actual_sn = device_identity.normalize_sn(raw_sn, allow_empty=True)
            except ValueError:
                actual_sn = ""
        transitional = host in set(device.get("dynamic_lease_ips") or [])
        hostname_may_be_unconfigured = (
            bool(device.get("mac_plain") or expected_sn)
            and (bool(device.get("dynamic_dhcp")) or transitional)
        )
        if (actual_hostname.casefold() != device["hostname"].casefold()
                and not hostname_may_be_unconfigured):
            failures.append(f"{interface}:{host}=hostname {actual_hostname!r}")
            continue
        if expected_mac and actual_mac != expected_mac:
            failures.append(
                f"{interface}:{host}={identity_interface} MAC {actual_mac or 'unknown'}"
            )
            continue
        if not expected_mac:
            if not expected_sn or not actual_sn or actual_sn != expected_sn:
                failures.append(
                    f"{interface}:{host}=SN {raw_sn or 'unknown'} (expected {expected_sn})"
                )
                continue
            if actual_mac:
                device["_verified_live_mac"] = actual_mac
                device.setdefault("candidate_identity", {})[f"{host}|{interface}"] = (
                    identity_interface, actual_mac,
                )
        elif expected_sn and actual_sn and actual_sn != expected_sn:
            failures.append(
                f"{interface}:{host}=SN {actual_sn} != expected {expected_sn}"
            )
            continue
        return host, interface
    raise ManualZtpError(f"{device['hostname']} 身份校验失败: " + " | ".join(failures))


def collect_config_sync_live_state(
    client: SshClient, device: dict, host: str, interface: str,
) -> str:
    """Bind post-apply identity and live YAML to one BatchMode SSH result."""
    if getattr(client.args, "ssh_password", None) is not False:
        raise ManualZtpError("同会话配置证明需要非交互 BatchMode 身份")
    if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", interface):
        raise ManualZtpError("同会话配置证明的身份接口无效")
    identity_interface, expected_mac = (
        device.get("candidate_identity", {}).get(f"{host}|{interface}")
        or ("eth0", str(device.get("mac_plain") or device.get("_verified_live_mac") or ""))
    )
    expected_mac = normalize_mac(expected_mac)
    expected_sn = str(device.get("sn") or "").strip().upper()
    if (not isinstance(identity_interface, str)
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", identity_interface)
            or not re.fullmatch(r"[0-9a-f]{12}", expected_mac)):
        raise ManualZtpError("同会话配置证明缺少有效的设备 MAC/接口身份")
    if expected_sn and not str(device.get("mac_plain") or ""):
        remote = (
            "printf 'HTTP_CONFIG_SYNC_LIVE_V1\\n%s\\n%s\\n%s\\n' \"$(hostname)\" "
            f"\"$(cat /sys/class/net/{identity_interface}/address 2>/dev/null)\" "
            "\"$(sn_v=$(decode-syseeprom 2>/dev/null | awk '/0x23/ {print $NF; exit}'); "
            "[ -n \\\"$sn_v\\\" ] || sn_v=$(nv show platform 2>/dev/null | awk '/serial-number/ {print $NF; exit}'); "
            "printf '%s' \\\"$sn_v\\\")\" "
            "&& nv config show"
        )
        result = client.run(device, host, remote, timeout=client.args.command_timeout)
        if result.returncode:
            raise ManualZtpError("配置同步后同会话身份/live-state 读取失败")
        output = result.stdout
        if (not isinstance(output, str)
                or len(output.encode("utf-8")) > MAX_APPLIED_CONFIG_BYTES):
            raise ManualZtpError("配置同步后同会话观察格式或大小无效")
        parts = output.split("\n", 4)
        if len(parts) != 5 or parts[0] != "HTTP_CONFIG_SYNC_LIVE_V1":
            raise ManualZtpError("配置同步后 live-state 缺少同连接身份证明")
        hostname, mac, raw_sn, live_text = parts[1:]
        try:
            norm_sn = device_identity.normalize_sn(raw_sn, allow_empty=True)
        except ValueError:
            norm_sn = ""
        if (hostname.casefold() != device["hostname"].casefold()
                or norm_sn != expected_sn
                or not re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", mac)
                or normalize_mac(mac) != expected_mac):
            raise ManualZtpError("配置同步后同连接设备身份已变更；不得晋升成功")
        if not live_text.strip():
            raise ManualZtpError("配置同步后同连接 live-state 为空；不得晋升成功")
        return live_text
    remote = (
        "printf 'HTTP_CONFIG_SYNC_LIVE_V1\\n%s\\n%s\\n' \"$(hostname)\" "
        f"\"$(cat /sys/class/net/{identity_interface}/address 2>/dev/null)\" "
        "&& nv config show"
    )
    result = client.run(device, host, remote, timeout=client.args.command_timeout)
    if result.returncode:
        raise ManualZtpError("配置同步后同会话身份/live-state 读取失败")
    output = result.stdout
    if (not isinstance(output, str)
            or len(output.encode("utf-8")) > MAX_APPLIED_CONFIG_BYTES):
        raise ManualZtpError("配置同步后同会话观察格式或大小无效")
    parts = output.split("\n", 3)
    if len(parts) != 4 or parts[0] != "HTTP_CONFIG_SYNC_LIVE_V1":
        raise ManualZtpError("配置同步后 live-state 缺少同连接身份证明")
    hostname, mac, live_text = parts[1:]
    if (hostname.casefold() != device["hostname"].casefold()
            or not re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", mac)
            or normalize_mac(mac) != expected_mac):
        raise ManualZtpError("配置同步后同连接设备身份已变更；不得晋升成功")
    if not live_text.strip():
        raise ManualZtpError("配置同步后同连接 live-state 为空；不得晋升成功")
    return live_text


def sync_management_time(
    client: SshClient, device: dict, host: str, interface: str,
) -> dict:
    """Run the fixed device helper, then independently re-measure its clock."""
    helper = client.run(
        device, host, f"sudo -n -- {TIME_SYNC_HELPER}",
        timeout=max(client.args.command_timeout, 30),
    )
    if helper.returncode:
        detail = helper.stderr.strip() or helper.stdout.strip() or "helper failed"
        raise ManualZtpError(
            f"{device['hostname']} 时间同步失败: {detail}。"
            "设备必须先通过新版 bootstrap 安装固定无参数 time-sync helper"
        )
    local_started = datetime.now().timestamp()
    measured = client.run(
        device, host,
        "date -u '+%s.%N' 2>/dev/null || date -u '+%s'",
        timeout=max(client.args.connect_timeout + 5, 10),
    )
    local_finished = datetime.now().timestamp()
    if measured.returncode:
        raise ManualZtpError(
            f"{device['hostname']} helper 返回成功，但重新读取交换机时间失败: "
            f"{measured.stderr.strip() or 'empty result'}"
        )
    try:
        remote_epoch = float(measured.stdout.strip().splitlines()[0])
    except (IndexError, ValueError) as exc:
        raise ManualZtpError(
            f"{device['hostname']} helper 返回成功，但交换机时间格式无效"
        ) from exc
    offset = remote_epoch - ((local_started + local_finished) / 2.0)
    uncertainty = max(0.501, (local_finished - local_started) / 2.0 + 0.5)
    worst_case_offset = abs(offset) + uncertainty
    if (
        not all(math.isfinite(value) for value in (
            remote_epoch, local_started, local_finished, offset, uncertainty,
        ))
        or local_finished < local_started
        or worst_case_offset > 5.0
    ):
        raise ManualZtpError(
            f"{device['hostname']} helper 执行后无法证明时间偏移不超过 5 秒："
            f"估计 {offset:+.3f}s、不确定度 ±{uncertainty:.3f}s、"
            f"最坏界限 {worst_case_offset:.3f}s"
        )
    return {
        "schema": 1,
        "state": "success",
        "hostname": device["hostname"],
        "transport_ip": host,
        "interface": interface,
        "offset_seconds": round(offset, 3),
        "uncertainty_seconds": round(uncertainty, 3),
        "helper_output": helper.stdout.strip()[-2000:],
        "measured_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }


def _open_receipt_parent(path: Path, *, create: bool) -> int:
    """Walk receipt directories without following a symlink at any component."""
    parent = path.parent.absolute()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(parent.anchor, flags)
    try:
        for component in parent.parts[1:]:
            if component in ("", "."):
                continue
            if component == "..":
                raise ValueError("unsafe manual receipt parent")
            if create:
                try:
                    os.mkdir(component, 0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
                else:
                    os.fsync(descriptor)
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except OSError:
                entry = os.stat(component, dir_fd=descriptor, follow_symlinks=False)
                owner = os.fstat(descriptor)
                # macOS exposes private temporary directories via /var ->
                # /private/var.  Only an immutable root-owned ancestor may
                # provide such an alias; project-writable links stay closed.
                if (
                    not stat.S_ISLNK(entry.st_mode)
                    or owner.st_uid != 0
                    or owner.st_mode & 0o022
                ):
                    raise
                child = os.open(component, flags & ~os.O_NOFOLLOW, dir_fd=descriptor)
                after = os.stat(component, dir_fd=descriptor, follow_symlinks=False)
                if (entry.st_dev, entry.st_ino) != (after.st_dev, after.st_ino):
                    os.close(child)
                    raise ValueError("manual receipt publication parent changed")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _assert_receipt_parent_bound(path: Path, parent_fd: int) -> None:
    try:
        visible_fd = _open_receipt_parent(path, create=False)
    except OSError as exc:
        raise ValueError("manual receipt publication parent changed") from exc
    try:
        held = os.fstat(parent_fd)
        visible = os.fstat(visible_fd)
        if ((held.st_dev, held.st_ino) != (visible.st_dev, visible.st_ino)
                or held.st_uid != os.geteuid() or held.st_mode & 0o022):
            raise ValueError("manual receipt publication parent changed")
    finally:
        os.close(visible_fd)


def atomic_json(path: Path, value: dict) -> None:
    """Publish a durable held image, preserving foreign replacement evidence."""
    parent_fd = _open_receipt_parent(path, create=True)
    temporary = None
    staged = None
    staged_fd = None
    published = None
    existing = None
    previous = None

    def identity(item):
        if item is None:
            return None
        return (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns,
                item.st_ctime_ns, item.st_mode, item.st_uid, item.st_gid, item.st_nlink)

    def current(name):
        try:
            return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def stage(contents, permissions, owner):
        nonlocal temporary, staged, staged_fd
        if staged_fd is not None:
            os.close(staged_fd)
            staged_fd = None
        temporary = f".{path.name}.{uuid.uuid4().hex}.tmp"
        staged = None
        staged_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                            | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent_fd)
        staged = os.fstat(staged_fd)
        with os.fdopen(os.dup(staged_fd), "wb") as stream:
            stream.write(contents)
            stream.flush()
        if owner is not None:
            os.fchown(staged_fd, owner.st_uid, owner.st_gid)
        os.fchmod(staged_fd, permissions)
        staged = os.fstat(staged_fd)
        os.fsync(staged_fd)
        named = current(temporary)
        if (named is None or not stat.S_ISREG(named.st_mode) or named.st_nlink != 1
                or identity(staged) != identity(os.fstat(staged_fd))
                or identity(staged) != identity(named)):
            raise OSError("manual receipt stage changed")

    try:
        held_parent = os.fstat(parent_fd)
        if held_parent.st_uid != os.geteuid() or held_parent.st_mode & 0o022:
            raise ValueError("unsafe manual receipt parent owner or mode")
        existing = current(path.name)
        if existing is not None:
            if (not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1
                    or existing.st_uid != os.geteuid() or existing.st_mode & 0o022):
                raise ValueError("unsafe manual receipt target")
            descriptor = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK
                                 | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
            try:
                held = os.fstat(descriptor)
                if (not stat.S_ISREG(held.st_mode) or held.st_nlink != 1
                        or identity(existing) != identity(held)):
                    raise OSError("previous manual receipt changed")
                with os.fdopen(os.dup(descriptor), "rb") as stream:
                    previous = stream.read()
                if (identity(existing) != identity(os.fstat(descriptor))
                        or identity(existing) != identity(current(path.name))):
                    raise OSError("previous manual receipt changed")
            finally:
                os.close(descriptor)
        contents = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        stage(contents, 0o600, existing)
        _assert_receipt_parent_bound(path, parent_fd)
        if identity(existing) != identity(current(path.name)):
            raise OSError("manual receipt destination changed")
        os.rename(temporary, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        temporary = None
        published = os.fstat(staged_fd)
        # Rename may change ctime, but no other held stage metadata.
        if (identity(staged)[:4] + identity(staged)[5:]
                != identity(published)[:4] + identity(published)[5:]
                or identity(published) != identity(current(path.name))):
            raise OSError("manual receipt publication changed")
        os.fsync(parent_fd)
        _assert_receipt_parent_bound(path, parent_fd)
        if (identity(published) != identity(os.fstat(staged_fd))
                or identity(published) != identity(current(path.name))):
            raise OSError("manual receipt changed during directory sync")
    except Exception:
        if published is not None:
            if identity(current(path.name)) != identity(published):
                raise OSError("manual receipt rollback refused: foreign final image")
            if existing is None:
                os.unlink(path.name, dir_fd=parent_fd)
            else:
                stage(previous, stat.S_IMODE(existing.st_mode), existing)
                os.rename(temporary, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                temporary = None
            os.fsync(parent_fd)
        raise
    finally:
        try:
            if temporary is not None:
                named = current(temporary)
                if (named is not None and stat.S_ISREG(named.st_mode)
                        and named.st_nlink == 1 and identity(named) == identity(staged)):
                    os.unlink(temporary, dir_fd=parent_fd)
        finally:
            if staged_fd is not None:
                os.close(staged_fd)
            os.close(parent_fd)


def acquire_operation_lock(output_root: Path, hostname: str) -> int:
    """Hold one device lock across preflight, confirmation and submission."""
    lock_dir = output_root / ".manual-operation-locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(
        lock_dir / f"{hostname}.lock", os.O_RDWR | os.O_CREAT, 0o644,
    )
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(descriptor)
        raise ManualZtpError(f"{hostname} 已有 CLI 或页面人工 ZTP/重置正在执行") from exc
    return descriptor


# N11/N23 retention (v3.1.10 WP-4; OD-1 executed by default under 04 Q-122, its 48
# rounds extended to run directories): each operation directory keeps its newest 48
# terminal runs.  The current run, each device's newest run and newest accepted run, and a
# configuration-sync run its device's current authority names are kept however old.
MANUAL_RUN_RETENTION = 48
MANUAL_RUN_OWNERS = {
    "manual-trigger": ("ztp", frozenset({"manual_cli", "manual_web"})),
    "manual-reset": ("reset", frozenset({"manual_reset_cli", "manual_reset_web"})),
    "manual-config-sync": (
        "replace-config",
        frozenset({"manual_config_sync_cli", "manual_config_sync_web"}),
    ),
}
MANUAL_RUN_TERMINAL_STATES = frozenset({"triggered", "failed", "cancelled", "preview_ready"})
# A moved run keeps its inodes this long before it is freed: far above the 1200 s web execute
# command timeout (monitor/manual-ztp-worker.py --timeout default; both launchers pass none).
MANUAL_RUN_TRASH_GRACE_SECONDS = 24 * 3600


def select_operation_runs(project: Path, operation_dir: str, current: Path) -> dict:
    """Choose the old runs of one operation directory that may go (guide WP-4 step 2).

    A run qualifies only when it is a real directory owned by this user or by the project
    owner (load hands non-private project output to the operator) whose own summary.json
    names this project, this operation and one of its trigger sources, is
    in a terminal state and carries an aware ``generated_at``; that terminal time orders
    the runs, never the directory name or an mtime.  Links, other files, unreadable,
    foreign, active and unknown runs are kept and never followed.  Ties at the boundary
    are all kept.
    """
    operation, sources = MANUAL_RUN_OWNERS[operation_dir]
    base = project / "99-output-ztp" / operation_dir
    for parent in (project / "99-output-ztp", base):
        if parent.is_symlink() or not parent.is_dir():
            raise ManualZtpError(f"{parent} 不是真实目录，跳过运行目录保留期清理")
    owners = {os.geteuid(), project.stat().st_uid}
    protected: dict[str, str] = {}
    candidates = []
    with os.scandir(base) as listing:
        entries = sorted(listing, key=lambda item: item.name)
    for entry in entries:
        run = base / entry.name
        if entry.name.startswith(".") or not (entry.is_dir() or entry.is_symlink()):
            continue
        if run == current:
            protected[entry.name] = "current"
            continue
        if entry.is_symlink():
            protected[entry.name] = "link"
            continue
        summary_path = run / "summary.json"
        try:
            info = os.lstat(run)
            summary_info = os.lstat(summary_path)
            if (info.st_uid not in owners or not stat.S_ISREG(summary_info.st_mode)
                    or summary_info.st_uid not in owners
                    or summary_info.st_size > 16 * 1024 * 1024):
                protected[entry.name] = "unowned"
                continue
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            protected[entry.name] = "unreadable"
            continue
        targets = summary.get("targets") if isinstance(summary, dict) else None
        hosts = [
            item.get("hostname") for item in targets if isinstance(item, dict)
        ] if isinstance(targets, list) else []
        if (not isinstance(summary, dict) or summary.get("project") != project.name
                or summary.get("operation") != operation
                or not isinstance(summary.get("trigger_source"), str)
                or summary.get("trigger_source") not in sources
                or not hosts or len(hosts) != len(targets)
                or not all(isinstance(host, str)
                           and config_sync_authority.HOST.fullmatch(host) for host in hosts)):
            protected[entry.name] = "foreign"
            continue
        if (not isinstance(summary.get("state"), str)
                or summary.get("state") not in MANUAL_RUN_TERMINAL_STATES):
            protected[entry.name] = "active"
            continue
        try:
            finished = datetime.fromisoformat(str(summary.get("generated_at") or ""))
        except ValueError:
            finished = None
        if finished is None or finished.tzinfo is None or finished.utcoffset() is None:
            protected[entry.name] = "untrusted_time"
            continue
        candidates.append({
            "path": run, "time": finished, "hosts": hosts,
            "state": summary.get("state"), "operation_id": summary.get("operation_id"),
            "identity": (info.st_dev, info.st_ino, summary_info.st_dev,
                         summary_info.st_ino, summary_info.st_size,
                         summary_info.st_mtime_ns),
        })
    for accepted_only in (False, True):
        newest: dict[str, datetime] = {}
        for item in candidates:
            if accepted_only and item["state"] != "triggered":
                continue
            for host in item["hosts"]:
                key = host.casefold()
                newest[key] = max(newest.get(key, item["time"]), item["time"])
        for item in candidates:
            if (not accepted_only or item["state"] == "triggered") and any(
                    newest[host.casefold()] == item["time"] for host in item["hosts"]):
                protected.setdefault(
                    item["path"].name,
                    "last_success" if accepted_only else "device_latest",
                )
    if operation_dir == "manual-config-sync":
        authorities: dict[str, object] = {}
        for item in candidates:
            for host in item["hosts"]:
                key = host.casefold()
                if key not in authorities:
                    try:
                        authorities[key] = config_sync_authority.read_current(base, host)
                    except (OSError, config_sync_authority.AuthorityError):
                        authorities[key] = "unknown"
                authority = authorities[key]
                if authority == "unknown" or (
                        isinstance(authority, dict)
                        and authority.get("operation_id") == item["operation_id"]):
                    protected.setdefault(item["path"].name, "referenced")
    times = sorted((item["time"] for item in candidates), reverse=True)
    remove = []
    if len(times) > MANUAL_RUN_RETENTION:
        boundary = times[MANUAL_RUN_RETENTION - 1]
        remove = [
            item for item in sorted(candidates, key=lambda item: item["time"])
            if item["time"] < boundary and item["path"].name not in protected
        ][:MANUAL_RUN_RETENTION]  # at most 48 per pass; a backlog goes over later runs
    return {
        "remove": [item["path"] for item in remove],
        "identity": {item["path"]: item["identity"] for item in remove},
        "hosts": {item["path"]: item["hosts"] for item in remove},
        "protected": protected,
    }


def remove_operation_runs(
    project: Path, operation_dir: str, selection: dict, held_lock: tuple,
    *, now: float | None = None,
) -> dict:
    """Move selected runs aside while the caller's device lock is still held; free old ones.

    Each run is rechecked first (same directory and summary.json, no other device lock
    held for its devices), recorded in a marker, then renamed into ``.retention-trash``,
    so readers never see half a run.  A rename keeps every inode allocated.  Only a run
    whose own marker says it was moved at least MANUAL_RUN_TRASH_GRACE_SECONDS ago is
    removed for good: a web execute snapshots receipt (dev, ino) identities before its
    child starts and compares them after the child ends (monitor/manual-ztp-worker.py
    ::execute), within its 1200 s command timeout, so no inode it saw can be freed and
    reused during that window (review F1).  Entries without a matching marker are never
    touched.  Failures are recorded and retried.  The report is only a record.
    """
    descriptor, lock_path = held_lock
    now = datetime.now().timestamp() if now is None else now
    base = project / "99-output-ztp" / operation_dir
    trash = base / ".retention-trash"
    lock_dir = project / "99-output-ztp" / ".manual-operation-locks"
    own_host = lock_path.name[:-len(".lock")]
    owners = {os.geteuid(), project.stat().st_uid}

    def lock_held() -> bool:
        try:
            held, named = os.fstat(descriptor), os.lstat(lock_path)
        except OSError:
            return False
        return (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino)

    def occupied(host: str) -> bool:
        if host == own_host:
            return False
        try:
            probe = os.open(
                lock_dir / f"{host}.lock",
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            )
        except FileNotFoundError:
            return False
        except OSError:
            return True
        try:
            fcntl.flock(probe, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        finally:
            os.close(probe)
        return False

    def write_json(directory: Path, name: str, value: dict) -> None:
        handle, temporary = tempfile.mkstemp(prefix=f".{name}.", dir=directory)
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
        os.replace(temporary, directory / name)

    def trash_private(create: bool) -> bool | None:
        if create and not os.path.lexists(trash):
            trash.mkdir(mode=0o700)
            os.chmod(trash, 0o700)
        if not os.path.lexists(trash):
            return None
        info = os.lstat(trash)
        return (stat.S_ISDIR(info.st_mode) and info.st_uid in owners
                and stat.S_IMODE(info.st_mode) == 0o700)

    removed, moved, waiting, skipped, errors = [], [], [], [], []
    if trash_private(create=bool(selection["remove"])) is False:
        errors.append({"run": trash.name, "error": "trash is not a private real directory"})
    elif os.path.lexists(trash):
        for marker in sorted(trash.glob("*.retention.json")):
            if len(removed) >= MANUAL_RUN_RETENTION:
                break
            if not lock_held():
                errors.append({"run": marker.name, "error": "device lock lost"})
                break
            name = marker.name[:-len(".retention.json")]
            moved_run = trash / name
            try:
                marker_info = os.lstat(marker)
                record = json.loads(marker.read_text(encoding="utf-8"))
                if (not stat.S_ISREG(marker_info.st_mode) or marker_info.st_uid not in owners
                        or not isinstance(record, dict) or record.get("run") != name
                        or type(record.get("moved_at")) not in {int, float}):
                    skipped.append({"run": name, "reason": "unknown"})
                    continue
                if not os.path.lexists(moved_run):
                    marker.unlink()
                    continue
                run_info = os.lstat(moved_run)
                if (not stat.S_ISDIR(run_info.st_mode) or run_info.st_uid not in owners
                        or [run_info.st_dev, run_info.st_ino] != [record.get("dev"), record.get("ino")]):
                    skipped.append({"run": name, "reason": "unknown"})
                    continue
                if now - record["moved_at"] < MANUAL_RUN_TRASH_GRACE_SECONDS:
                    waiting.append(name)
                    continue
                shutil.rmtree(moved_run)
                marker.unlink()
            except (OSError, UnicodeError, ValueError) as exc:
                errors.append({"run": name, "error": str(exc)[-300:]})
                continue
            removed.append(name)
        for run in selection["remove"]:
            if not lock_held():
                errors.append({"run": run.name, "error": "device lock lost"})
                break
            try:
                info = os.lstat(run)
                summary_info = os.lstat(run / "summary.json")
            except OSError as exc:
                errors.append({"run": run.name, "error": str(exc)[-300:]})
                continue
            if (stat.S_ISLNK(info.st_mode) or (
                    info.st_dev, info.st_ino, summary_info.st_dev, summary_info.st_ino,
                    summary_info.st_size, summary_info.st_mtime_ns,
            ) != selection["identity"][run]):
                skipped.append({"run": run.name, "reason": "changed"})
                continue
            if any(occupied(host) for host in selection["hosts"][run]):
                skipped.append({"run": run.name, "reason": "occupied"})
                continue
            try:
                write_json(trash, f"{run.name}.retention.json", {
                    "schema_version": 1, "run": run.name, "dev": info.st_dev,
                    "ino": info.st_ino, "moved_at": now,
                })
                os.rename(run, trash / run.name)
            except OSError as exc:
                errors.append({"run": run.name, "error": str(exc)[-300:]})
                continue
            moved.append(run.name)
    report = {
        "schema_version": 1, "at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "keep": MANUAL_RUN_RETENTION, "grace_seconds": MANUAL_RUN_TRASH_GRACE_SECONDS,
        "moved": moved, "removed": removed, "waiting": waiting, "skipped": skipped,
        "errors": errors, "protected": selection["protected"],
    }
    if moved or removed or skipped or errors:
        write_json(base, ".retention-report.json", report)
    return report


def prune_operation_runs(
    project: Path, operation_dir: str, current: Path, held_lock: tuple,
    *, now: float | None = None,
) -> dict:
    """N11-O1 (a): one retention pass right after the writer created ``current``."""
    selection = select_operation_runs(project, operation_dir, current)
    return remove_operation_runs(project, operation_dir, selection, held_lock, now=now)


def _manual_command_timestamp() -> str:
    """Retain an aware command clock's offset; localize only a naive clock."""
    now = datetime.now()
    if now.tzinfo is None or now.utcoffset() is None:
        now = now.astimezone()
    return now.isoformat(timespec="seconds")


def trigger_one(
    client: SshClient, device: dict, url: str, run_dir: Path,
    trigger_source: str = "manual_cli", trigger_id: str = "", operation: str = "ztp",
    direct_privileged: bool = False, operation_id: str = "",
    prepared: dict | None = None, requested_operation: str = "",
    authority_ticket: dict | None = None,
) -> dict:
    started = _manual_command_timestamp()
    command_started_at = ""
    target_dir = run_dir / device["hostname"]
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, 0o700)
    lock_descriptor = None
    try:
        if not prepared:
            lock_descriptor = acquire_operation_lock(
                run_dir.parent.parent, device["hostname"],
            )
        host, interface = connect_and_verify(client, device)
        backup = client.run(device, host, "nv config show", timeout=client.args.command_timeout)
        if backup.returncode or not backup.stdout.strip():
            raise ManualZtpError(
                f"配置备份失败: {backup.stderr.strip() or 'empty nv config show'}"
            )
        if prepared:
            marker = Path(str(prepared.get("published_marker") or ""))
            expected_path = Path(str(prepared.get("expected_yaml") or ""))
            verify_prepared_release_binding(prepared)
            try:
                current_release = marker.parent.resolve(strict=True)
            except OSError as exc:
                raise ManualZtpError(f"确认后 latest 发布入口失效: {exc}") from exc
            if (
                not marker.is_file()
                or str(current_release) != str(prepared.get("published_release_dir") or "")
            ):
                raise ManualZtpError(
                    "用户确认后 latest 发布代际已切换；已拒绝执行，请重新预检"
                )
            try:
                expected_text = expected_path.read_text(encoding="utf-8")
                _value, _rendered, expected_digest = normalized_yaml(
                    expected_text,
                    label=f"{device['hostname']} 确认后 latest 配置",
                )
            except OSError as exc:
                raise ManualZtpError(f"确认后无法读取 latest 配置: {exc}") from exc
            if expected_digest != prepared.get("expected_yaml_sha256"):
                raise ManualZtpError(
                    "用户确认后 latest 专属 YAML 已变化；已拒绝执行，请重新预检"
                )
            for mac_link_value in prepared.get("published_mac_links") or []:
                mac_link = Path(str(mac_link_value))
                try:
                    linked = mac_link.is_symlink() and (
                        mac_link.resolve(strict=True) == expected_path.resolve(strict=True)
                    )
                except OSError:
                    linked = False
                if not linked:
                    raise ManualZtpError(
                        f"用户确认后 MAC 链接 {mac_link.name} 已变化；"
                        "已拒绝执行，请重新预检"
                    )
            try:
                release_stable = marker.parent.resolve(strict=True) == current_release
            except OSError:
                release_stable = False
            if not release_stable:
                raise ManualZtpError(
                    "用户确认后 latest 发布代际在复核期间切换；"
                    "已拒绝执行，请重新预检"
                )
            current_digest = _raw_text_sha256(backup.stdout)
            if current_digest != prepared.get("current_sha256"):
                _secure_text(target_dir / "before-confirm.yaml", backup.stdout)
                raise ManualZtpError(
                    "用户确认后设备配置发生变化；已拒绝执行，请重新预检"
                )
            applied_now = collect_applied_config(client, device, host)
            if applied_now.get("fingerprint") != prepared.get("applied_fingerprint"):
                raise ManualZtpError(
                    "用户确认后设备的已应用 ZTP 输入凭据发生变化；"
                    "已拒绝执行，请重新预检"
                )
            if operation == "replace-config":
                replace_guard = evaluate_replace_config_guard(
                    backup.stdout, applied_now, expected_text,
                )
                if not replace_guard["allowed"]:
                    raise ManualZtpError(
                        "用户确认后配置同步安全门禁不再成立: "
                        f"{replace_guard['reason_code']}；请重新预检"
                    )
        else:
            _secure_text(target_dir / "before.yaml", backup.stdout)
        if operation == "replace-config":
            if not prepared:
                raise ManualZtpError("配置同步必须先完成并绑定只读差异预览")
            remote = (
                "set -eu; umask 077; "
                "replace_file=$(mktemp /tmp/http-nvue-replace.XXXXXX); "
                "trap 'rm -f \"$replace_file\"' EXIT HUP INT TERM; "
                "cat >\"$replace_file\"; "
                "nv config replace \"$replace_file\"; "
                "nv config apply -y; nv config save"
            )
            stdin = expected_text
            action = "nv config replace <latest-hostname.yaml>; nv config apply -y; nv config save"
        elif operation == "reset":
            if device["type"] not in ETHERNET_TYPES:
                raise ManualZtpError("手工重置仅支持 Cumulus Ethernet/AIR 交换机")
            # Keep the GUI/CLI boundary fixed: no caller-controlled reset
            # command or URL is sent to the switch.  The two-second delay lets
            # SSH return success before NVUE deletes configuration/logs and
            # reboots.  The fixed `force` action is non-interactive.
            remote = (
                "command -v nv >/dev/null 2>&1 || "
                "{ echo 'nv command not found' >&2; exit 127; }; "
                "nohup sh -c 'sleep 2; "
                "nv action reset system factory-default force' "
                "</dev/null >/home/cumulus/http-manual-reset.log 2>&1 & "
                "reset_pid=$!; sleep 1; "
                "kill -0 \"$reset_pid\" 2>/dev/null || "
                "{ echo 'failed to start NVUE factory-default reset' >&2; exit 1; }; "
                "echo \"scheduled NVUE factory-default reset pid=$reset_pid\""
            )
            stdin = ""
            action = "nv action reset system factory-default force (background)"
        elif device["type"] in ETHERNET_TYPES:
            if not direct_privileged:
                remote, stdin = client.sudo_command(
                    device, [restricted_helper(url)],
                )
                action = Path(restricted_helper(url)).name
            else:
                remote, stdin = client.sudo_command(device, ["ztp", "-r", url])
                action = f"ztp -r {url}"
        else:
            remote, stdin = "nv action run system ztp force", ""
            action = remote
        command_started_at = _manual_command_timestamp()
        result = client.run(
            device, host, remote, timeout=client.args.command_timeout, stdin=stdin,
        )
        _secure_text(
            target_dir / "trigger.log",
            f"command: {action}\nreturncode: {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}\n",
        )
        if result.returncode:
            raise ManualZtpError(
                f"触发命令失败 exit={result.returncode}: "
                f"{result.stderr.strip() or result.stdout.strip() or 'no detail'}"
            )
        live_state_sha256 = ""
        batch_identity_verified = False
        batch_identity_verified_at = ""
        if operation == "replace-config":
            # An accepted command exit is not a configuration receipt.  The
            # password/interactive route may execute, but cannot promote a
            # Switch/host success without a fresh BatchMode identity and live
            # NVUE observation from this same execution session.
            if getattr(client.args, "ssh_password", None) is not False:
                raise ManualZtpError(
                    "配置已尝试执行，但缺少非交互 BatchMode 身份证明；"
                    "不得晋升配置同步成功"
                )
            live_state = collect_config_sync_live_state(client, device, host, interface)
            live_value, _live_json, _live_digest = runtime_comparable_nvue_config(
                live_state, label=f"{device['hostname']} 同会话 live-state",
            )
            expected_value, _expected_json, _expected_digest = (
                runtime_comparable_nvue_config(
                    expected_text, label=f"{device['hostname']} 发布配置",
                )
            )
            if live_value != expected_value:
                raise ManualZtpError(
                    "配置同步后 live-state 与发布配置不一致；不得晋升成功"
                )
            live_state_sha256 = _raw_text_sha256(live_state)
            batch_identity_verified = True
            batch_identity_verified_at = datetime.now().astimezone().isoformat(
                timespec="seconds"
            )
        command_log_sha256, command_log_complete = ztp_command_log_evidence(
            result.stdout
        )
        payload = {
            "hostname": device["hostname"], "type": device["type"],
            "state": "triggered", "transport_ip": host, "interface": interface,
            "action": action, "started_at": started,
            "command_started_at": command_started_at,
            "operation": operation,
            "effective_operation": operation,
            "requested_operation": requested_operation or operation,
            "operation_id": operation_id,
            "trigger_source": trigger_source, "trigger_id": trigger_id,
            "command_ztp_log_sha256": command_log_sha256,
            "command_ztp_complete": command_log_complete,
            "batch_identity_verified": batch_identity_verified,
            "batch_identity_verified_at": batch_identity_verified_at,
            "live_state_sha256": live_state_sha256,
            "finished_at": _manual_command_timestamp(),
        }
    except (ManualZtpError, subprocess.TimeoutExpired) as exc:
        payload = {
            "hostname": device["hostname"], "type": device["type"],
            "state": "failed", "reason": str(exc), "started_at": started,
            "command_started_at": command_started_at,
            "operation": operation,
            "effective_operation": operation,
            "requested_operation": requested_operation or operation,
            "operation_id": operation_id,
            "trigger_source": trigger_source, "trigger_id": trigger_id,
            "finished_at": _manual_command_timestamp(),
        }
    finally:
        if lock_descriptor is not None:
            try:
                fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
            finally:
                os.close(lock_descriptor)
    if authority_ticket is not None:
        payload["schema_version"] = 1
        payload["generation"] = authority_ticket["generation"]
        payload["source_identity"] = authority_ticket["source_identity"]
    atomic_json(target_dir / "result.json", payload)
    if authority_ticket is not None:
        config_sync_authority.finish(run_dir.parent, authority_ticket, payload)
    return payload


_LOCKED_RESET_ENTRY = False
_SINGLE_VALUE_FLAG_GROUPS = (
    ("--operation",),
    ("--url",),
    ("-p", "--project"),
    ("--dhcp-leases",),
    ("--scope", "--air", "--prod"),
    ("--device-type",),
    ("--type",),
    ("--devices",),
    ("--identity",),
    ("--connect-timeout",),
    ("--command-timeout",),
    ("--http-timeout",),
    ("--origin",),
    ("--operation-id",),
    ("--trigger-id",),
)


def _reject_duplicate_single_value_flags(parser_obj: argparse.ArgumentParser, argv: list[str]) -> None:
    head: list[str] = []
    for tok in argv:
        if tok == "--":
            break
        head.append(tok)
    if "-h" in head or "--help" in head:
        return
    counts = {group: 0 for group in _SINGLE_VALUE_FLAG_GROUPS}
    for tok in head:
        opt = tok.split("=", 1)[0] if tok.startswith("--") and "=" in tok else tok
        for group in _SINGLE_VALUE_FLAG_GROUPS:
            if opt in group:
                counts[group] += 1
                if counts[group] > 1:
                    parser_obj.error(f"单值参数 {'/'.join(group)} 禁止重复传入多次")


def parser(operation: str = "ztp", *, locked_reset: bool = False) -> argparse.ArgumentParser:
    is_locked = locked_reset or bool(globals().get("_LOCKED_RESET_ENTRY"))
    result = cli_args.create_parser(
        prog="manual-reset.py" if is_locked else None,
        description=(
            "手工执行交换机平台安全恢复（Cumulus factory-default 重置 / NVOS system ztp force）"
            if is_locked else
            "手工触发交换机 ZTP、配置同步或 NVUE 恢复操作；支持位置参数或 --devices 表达式选择目标"
        ),
    )
    result.add_argument(
        "selectors", nargs="*", metavar="DEVICE_OR_PATTERN",
        help="目标设备名、短名或通配符模式。取值格式：非空主机名或范围模式。默认无（可改用 --devices）。约束：与 --devices 互斥。",
    )
    cli_args.add_devices_arg(
        result, dest="devices",
        help_extra="与位置参数 DEVICE_OR_PATTERN 互斥；预览可匹配多台，实际执行须唯一选定一台。",
    )
    if not is_locked:
        action = result.add_mutually_exclusive_group()
        action.add_argument(
            "--operation", choices=("ztp", "reset", "renew", "time-sync"),
            default="ztp",
            help=(
                "指定要执行的手工操作类型。可选值：ztp（重新执行 ZTP）；reset（平台安全恢复）；"
                "renew（重新获取 DHCP 并进入 ZTP）；time-sync（仅调用固定时间同步 helper）。"
                "默认值：ztp。约束：与 --replace-config 互斥；非 ztp 操作禁止搭配 --url。"
            ),
        )
        action.add_argument(
            "--replace-config", action="store_true",
            help=(
                "预览并确认后以 latest 专属 YAML 执行完整 nv config replace。"
                "取值格式：布尔开关。默认关闭。约束：与 --operation 及 --url 互斥。"
            ),
        )
    else:
        result.add_argument("--operation", choices=("reset",), default="reset", help=argparse.SUPPRESS)
        result.set_defaults(replace_config=False)

    result.set_defaults(url=None)
    if operation != "reset" and not is_locked:
        result.add_argument(
            "--url",
            help=(
                "显式覆盖 Cumulus ZTP bootstrap URL。"
                "取值格式：http(s)://... URL 字符串。默认按子网与项目配置自动推导。"
                "约束：仅允许配合 --operation ztp 且仅限交互 CLI Cumulus 交换机。"
            ),
        )
    cli_args.add_project_arg(result)
    result.add_argument(
        "--dhcp-leases", type=Path,
        default=Path("/var/lib/dhcp/dhcpd.leases"),
        help="ISC DHCP 租约文件路径。取值格式：普通文件路径。默认值：/var/lib/dhcp/dhcpd.leases。约束：用于解析动态过渡地址。",
    )
    environment = result.add_mutually_exclusive_group()
    cli_args.add_scope_arg(environment, choices=("all", "prod", "air"), default=None, dest="scope")
    environment.add_argument(
        "--air", action="store_const", const="air", dest="scope",
        help="仅筛选 AIR 仿真环境设备（等价于 --scope air）。取值格式：布尔开关。默认范围 all。约束：与 --prod/--scope 互斥。",
    )
    environment.add_argument(
        "--prod", action="store_const", const="prod", dest="scope",
        help="仅筛选 Production 生产环境设备（等价于 --scope prod）。取值格式：布尔开关。默认范围 all。约束：与 --air/--scope 互斥。",
    )
    cli_args.add_device_type_arg(
        result,
        choices=("eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "ib", "nvl", "air"),
        default=None,
        dest="device_type",
    )
    result.add_argument(
        "--type",
        dest="legacy_type",
        default=None,
        choices=("all", "prod", "air", "ethernet", "eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "ib", "nvl"),
        help=argparse.SUPPRESS,
    )
    cli_args.add_yes_arg(result)
    result.add_argument(
        "--dry-run", action="store_true",
        help="只展开并打印目标计划，不连接设备或获取排他锁。取值格式：布尔开关。默认关闭。约束：与 --preflight-only 互斥。",
    )
    result.add_argument("--non-interactive", action="store_true", help=argparse.SUPPRESS)
    result.add_argument("--preflight-only", action="store_true", help=argparse.SUPPRESS)
    result.add_argument(
        "--origin", choices=("cli", "web"), default="cli", help=argparse.SUPPRESS,
    )
    result.add_argument("--operation-id", default="", help=argparse.SUPPRESS)
    result.add_argument("--trigger-id", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-current-sha256", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-expected-sha256", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-release-dir", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-effective-operation", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-transport-ip", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-interface", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-bootstrap-url", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-bootstrap-source-ip", default="", help=argparse.SUPPRESS)
    result.add_argument("--confirmed-bootstrap-source-network", default="", help=argparse.SUPPRESS)
    result.add_argument(
        "--identity", type=Path,
        help="指定 SSH 私钥文件路径。取值格式：私钥文件路径。默认使用操作员 ~/.ssh/id_ed25519。约束：只读使用。",
    )
    result.add_argument(
        "--ssh-password", action="store_true",
        help="交互输入 SSH 密码登录（需安装 sshpass）。取值格式：布尔开关。默认使用免密公钥登录。约束：配置同步禁止密码模式。",
    )
    result.add_argument(
        "--refresh-host-key", action="store_true",
        help=(
            "显式授权在确认 Production 设备已重装后刷新对应 known_hosts 条目。"
            "取值格式：布尔开关。默认关闭（主机密钥变化即阻断）。"
            "约束：仅限交互 CLI 用完整 hostname 精确指定单台生产设备；重连后仍强制校验 hostname 与 MAC/SN。"
        ),
    )
    if operation != "reset" and not is_locked:
        sudo_auth = result.add_mutually_exclusive_group()
        sudo_auth.add_argument(
            "--sudo-password", dest="sudo_password", action="store_true",
            help="显式启用交互式 sudo 密码提示。取值格式：布尔开关。默认仅在指定 --url 时启用。约束：与 --no-sudo-password 互斥。",
        )
        sudo_auth.add_argument(
            "--no-sudo-password", dest="sudo_password", action="store_false",
            help="显式禁用交互式 sudo 密码提示。取值格式：布尔开关。默认无 --url 时即免密。约束：指定 --url 时禁止使用。",
        )
        result.set_defaults(sudo_password=None)
    else:
        result.set_defaults(sudo_password=False)
    cli_args.add_connect_timeout_arg(result, default=10, dest="connect_timeout")
    result.add_argument(
        "--command-timeout", type=int, default=900,
        help="指定单次远端设备命令执行超时秒数。取值格式：正整数秒（>= 1）。默认值：900。约束：超时立即中止当前操作。",
    )
    if operation != "reset" and not is_locked:
        result.add_argument(
            "--http-timeout", type=int, default=10,
            help="指定预检 ZTP bootstrap URL 的 HTTP 超时秒数。取值格式：正整数秒（>= 1）。默认值：10。约束：仅触发 ZTP 时生效。",
        )
    else:
        result.set_defaults(http_timeout=10)
    return result


def apply_sudo_policy(args: argparse.Namespace) -> None:
    """Select the least-privileged sudo path from caller-controlled inputs."""
    explicit_url = bool(args.url)
    if not explicit_url:
        # The rendered, zero-argument helper has an exact NOPASSWD sudoers
        # entry.  Never ask for a broad sudo credential on this safe path,
        # even if an obsolete caller still passes --sudo-password.
        args.sudo_password = False
        return
    if args.sudo_password is None:
        args.sudo_password = not args.non_interactive
    if explicit_url and args.sudo_password is False:
        raise ManualZtpError("显式 URL 必须使用 sudo 密码，不能使用 --no-sudo-password")


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    arg_parser = parser("ztp")
    _reject_duplicate_single_value_flags(arg_parser, raw_argv)
    args = arg_parser.parse_args(raw_argv)
    try:
        import tools.exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            raw_argv,
            project_hint=args.project,
            http_root=HTTP_ROOT,
        )
    except Exception:
        pass
    if args.selectors and args.devices:
        arg_parser.error("位置参数 DEVICE_OR_PATTERN 与 --devices 互斥，禁止同时指定")
    if not args.selectors and not args.devices:
        arg_parser.error("必须通过位置参数 DEVICE_OR_PATTERN 或 --devices 指定目标交换机")
    if args.devices:
        args.selectors = [args.devices]
    if args.replace_config:
        args.operation = "replace-config"
    if args.url and args.operation != "ztp":
        arg_parser.error(f"--operation {args.operation}（或 --replace-config）不允许指定 --url")
    if args.device_type and args.scope and args.scope == "air" and args.device_type != "air":
        arg_parser.error("--scope air 不能与非 air 的 --device-type 同时使用")
    if args.device_type and args.scope and args.scope == "prod" and args.device_type == "air":
        arg_parser.error("--scope prod 不能与 --device-type air 同时使用")
    args.type = args.device_type or args.scope or args.legacy_type or "all"
    # A no-URL CLI call and the GUI both use a root-owned, zero-argument
    # restricted helper.  Caller-controlled URLs deliberately require the
    # broader direct sudo path and therefore an interactive sudo password.
    operation_lock_descriptor = None
    deployment_lock_descriptor = None
    try:
        apply_sudo_policy(args)
        for label, value in (
            ("operation_id", args.operation_id), ("trigger_id", args.trigger_id),
        ):
            if value and not SAFE_OPERATION_ID.fullmatch(value):
                raise ManualZtpError(f"{label} 含不安全字符")
        if args.trigger_id and not args.operation_id:
            raise ManualZtpError("--trigger-id 必须与 --operation-id 同时使用")
        if args.preflight_only and args.dry_run:
            raise ManualZtpError("--preflight-only 与 --dry-run 不能同时使用")
        project = resolve_project(args.project).resolve()
        if not args.dry_run:
            deployment_lock_descriptor = acquire_deployment_lock()
        devices = select_devices(
            read_devices(
                project / "02-devices_config.csv", dhcp_leases=args.dhcp_leases,
            ),
            args.selectors,
            args.type,
        )
        if args.url and any(item["type"] not in ETHERNET_TYPES for item in devices):
            raise ManualZtpError("--url 仅适用于 Cumulus Ethernet/AIR 交换机")
        if args.replace_config and args.url:
            raise ManualZtpError("--replace-config 不允许指定 ZTP URL")
        if len(devices) > 1 and not args.dry_run:
            devices = choose_one_device(devices, non_interactive=args.non_interactive)
        validate_host_key_refresh_policy(args, devices)
        if args.refresh_host_key:
            print(
                "[RISK] 已显式授权 Production host-key 刷新：仅在检测到 mismatch 时删除"
                "所选设备目标地址的旧记录；重连后仍必须通过 hostname 和身份 MAC 校验"
            )
        unresolved = [
            device for device in devices
            if device.get("dynamic_dhcp") and not device.get("ip")
        ]
        if unresolved:
            details = []
            for device in unresolved:
                reason = str(device.get("runtime_issue") or "").strip()
                details.append(
                    f"{device['hostname']} ({device.get('mac') or 'MAC unknown'}): "
                    + (reason or f"未从 {args.dhcp_leases} 解析到 active lease")
                )
            raise ManualZtpError(
                "以下 AIR-only 动态设备尚无可用 SSH 地址：" + "；".join(details)
            )
        unsafe_identity = [
            device["hostname"] for device in devices
            if not (device.get("mac_plain") or device.get("sn"))
        ]
        if unsafe_identity:
            raise ManualZtpError(
                "以下设备缺少 eth0 MAC 与硬件序列号 SN，无法严格校验 SSH 身份："
                + ", ".join(unsafe_identity)
                + "。请先更新 02-devices_config.csv；"
                + UNIFIED_LOAD_RECOVERY
            )
        lease_conflicts = [
            f"{device['hostname']}: {device['lease_transition_issue']}"
            for device in devices if device.get("lease_transition_issue")
        ]
        if lease_conflicts:
            raise ManualZtpError(
                "旧动态 lease 与静态清单冲突，拒绝作为 SSH transport："
                + "；".join(lease_conflicts)
            )
        if args.operation == "time-sync":
            if args.url:
                raise ManualZtpError("时间同步不允许指定 URL 或时间值")
            print(f"项目：{project}")
            print(f"匹配设备：{len(devices)} 台")
            for device in devices:
                print(
                    f"  - {device['hostname']} type={device['type']} ip={device['ip']} "
                    f"action={Path(TIME_SYNC_HELPER).name} (固定无参数 helper)"
                )
            if args.dry_run:
                print("[DRY-RUN] 未连接设备、未改变交换机时间")
                return 0
            if args.non_interactive and not args.yes:
                raise ManualZtpError("--non-interactive 必须同时使用 --yes")
            if len(devices) != 1:
                devices = choose_one_device(
                    devices, non_interactive=args.non_interactive,
                )
            device = devices[0]
            operation_lock_descriptor = acquire_operation_lock(
                project / "99-output-ztp", device["hostname"],
            )
            evidence_root = project / "99-output-ztp" / "manual-time-sync"
            evidence_root.mkdir(parents=True, exist_ok=True)
            known_hosts = evidence_root / "known_hosts"
            known_hosts.touch(exist_ok=True)
            client = SshClient(args, known_hosts)
            host, interface = connect_and_verify(client, device)
            result = sync_management_time(client, device, host, interface)
            stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S_%f")
            result_dir = evidence_root / stamp / device["hostname"]
            result_dir.mkdir(parents=True, exist_ok=False)
            os.chmod(result_dir.parent, 0o700)
            os.chmod(result_dir, 0o700)
            result["operation_id"] = args.operation_id
            result["trigger_id"] = args.trigger_id
            result_path = result_dir / "result.json"
            atomic_json(result_path, result)
            os.chmod(result_path, 0o600)
            print("[TIME_SYNC_RESULT] " + json.dumps(result, ensure_ascii=False))
            return 0
        unready = []
        for device in devices:
            ready, reason = dedicated_yaml_ready(
                project, device, require_completion=True,
            )
            if not ready:
                unready.append(f"{device['hostname']}: {reason}")
        if unready:
            raise ManualZtpError(
                "专属 YAML 当前发布门禁未通过，拒绝触发："
                + "；".join(unready)
                + "。请先修复生成问题；"
                + UNIFIED_LOAD_RECOVERY
            )
        if args.non_interactive and args.url:
            raise ManualZtpError("非交互/GUI 模式不允许调用者指定 URL")
        plans_without_url = [
            (
                device,
                "ztp" if args.url else effective_operation(args.operation, device),
            )
            for device in devices
        ]
        needs_cumulus_url = any(
            actual == "ztp" and device["type"] in ETHERNET_TYPES
            for device, actual in plans_without_url
        )
        urls = (
            provision_urls(
                project / "02-dhcp-subnet_config.csv",
                project / "01-global.yaml",
            )
            if needs_cumulus_url and not args.url else []
        )
        plans = []
        for device, actual in plans_without_url:
            url = (
                args.url or bootstrap_url(device, urls)
                if actual == "ztp" and device["type"] in ETHERNET_TYPES
                else ""
            )
            plans.append((device, url, actual))
        print(f"项目：{project}")
        print(f"匹配设备：{len(plans)} 台")
        for device, url, actual in plans:
            if actual == "replace-config":
                action = "nv config replace <latest-hostname.yaml>; nv config apply -y; nv config save"
            elif actual == "reset":
                action = "nv action reset system factory-default force (后台)"
            else:
                action = (
                    f"ztp -r {url}" if args.url
                    else Path(restricted_helper(url)).name if url
                    else "nv action run system ztp force"
                )
            print(
                f"  - {device['hostname']}  type={device['type']}  ip={device['ip']}  "
                f"requested={args.operation}  effective={actual}  action={action}"
            )
        if args.dry_run:
            if len(plans) > 1:
                print("[DRY-RUN] 实际执行时将要求从以上匹配结果中明确选择一台设备")
            print("[DRY-RUN] 未连接设备、未执行 SSH 预检或远程操作")
            return 0
        if args.non_interactive and not args.yes:
            raise ManualZtpError("--non-interactive 必须同时使用 --yes")
        operation_lock_descriptor = acquire_operation_lock(
            project / "99-output-ztp", plans[0][0]["hostname"],
        )
        for device, url, _actual in plans:
            if url:
                check_bootstrap_url(url, max(args.http_timeout, 1))
        # GUI requests run concurrently; microseconds prevent two devices
        # accepted in the same second from sharing/overwriting one run dir.
        stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S_%f")
        actual_operations = {actual for _device, _url, actual in plans}
        if len(actual_operations) != 1:
            raise ManualZtpError("一次操作不能混合 factory reset 和 ZTP")
        actual_operation = next(iter(actual_operations))
        operation_dir = (
            "manual-reset" if actual_operation == "reset"
            else "manual-config-sync" if actual_operation == "replace-config"
            else "manual-trigger"
        )
        run_dir = project / "99-output-ztp" / operation_dir / stamp
        known_hosts = project / "99-output-ztp" / operation_dir / "known_hosts"
        known_hosts.parent.mkdir(parents=True, exist_ok=True)
        known_hosts.touch(exist_ok=True)
        client = SshClient(args, known_hosts)
        requested_at = datetime.now().astimezone().isoformat(timespec="seconds")
        operation_id = args.operation_id or (
            f"{args.origin}:{project.name}:{stamp}:{uuid.uuid4().hex}"
        )
        trigger_source = (
            f"manual_reset_{args.origin}" if actual_operation == "reset"
            else f"manual_config_sync_{args.origin}"
            if actual_operation == "replace-config"
            else f"manual_{args.origin}"
        )
        trigger_ids = {
            device["hostname"]: (
                args.trigger_id
                or f"{operation_id}:{device['hostname']}"
            )
            for device, _url, _actual in plans
        }
        authority_tickets = {}
        if actual_operation == "replace-config" and not args.preflight_only:
            authority_root = project.resolve() / "99-output-ztp/manual-config-sync"
            # Allocate before preflight/apply: a failed or cancelled attempt
            # must not leave the previous configuration success current.
            for device, _url, _actual in plans:
                authority_tickets[device["hostname"]] = config_sync_authority.begin(
                    authority_root, device["hostname"], operation_id,
                    trigger_ids[device["hostname"]], trigger_source,
                )
        elif actual_operation in {"reset", "ztp"} and not args.preflight_only:
            # Teardown/reprovision has its own receipts, never a new config
            # success. Withdraw any prior config-sync authority before it can
            # change the device; a failed attempt must not re-expose that era.
            for device, _url, _actual in plans:
                config_sync_authority.revoke(
                    project / "99-output-ztp/manual-config-sync", device["hostname"],
                )
        summary = {
            "project": project.name, "selectors": args.selectors,
            "requested_type": args.type, "trigger_source": trigger_source,
            "requested_operation": args.operation,
            "operation": actual_operation,
            "effective_operation": actual_operation,
            "operation_id": operation_id,
            "state": "preflight", "requested_at": requested_at,
            "generated_at": requested_at,
            "targets": [
                {
                    "hostname": device["hostname"], "type": device["type"],
                    "trigger_id": trigger_ids[device["hostname"]],
                    "effective_operation": actual,
                }
                for device, _url, actual in plans
            ],
            "preflight": [],
            "results": [],
        }
        if authority_tickets:
            summary["generation"] = authority_tickets[plans[0][0]["hostname"]]["generation"]
            for target in summary["targets"]:
                target["generation"] = authority_tickets[target["hostname"]]["generation"]
        atomic_json(run_dir / "summary.json", summary)
        # N11-O1 (a): prune this operation directory once, right after this run exists and
        # while this device's lock and the deployment lock are still held.
        try:
            prune_operation_runs(project, operation_dir, run_dir, (
                operation_lock_descriptor,
                project / "99-output-ztp/.manual-operation-locks"
                / f"{plans[0][0]['hostname']}.lock",
            ))
        except (ManualZtpError, OSError) as exc:
            print(f"[WARN] 运行目录保留期清理已跳过：{exc}", file=sys.stderr)
        prepared = {}
        try:
            for device, _url, _actual in plans:
                evidence = preflight_one(
                    client, project, device, run_dir / device["hostname"],
                    replace_config=actual_operation == "replace-config",
                )
                evidence["bootstrap_url"] = _url
                evidence["bootstrap_source_ip"] = str(
                    device.get("bootstrap_source_ip") or ""
                )
                evidence["bootstrap_source_network"] = str(
                    device.get("bootstrap_source_network") or ""
                )
                evidence["operation_id"] = operation_id
                evidence["trigger_id"] = trigger_ids[device["hostname"]]
                atomic_json(run_dir / device["hostname"] / "preflight.json", evidence)
                prepared[device["hostname"]] = evidence
                summary["preflight"].append(evidence)
                summary["generated_at"] = datetime.now().astimezone().isoformat(
                    timespec="seconds"
                )
                atomic_json(run_dir / "summary.json", summary)
                display_preflight_diff(run_dir / device["hostname"])
        except (ManualZtpError, OSError, subprocess.TimeoutExpired) as exc:
            summary["state"] = "failed"
            summary["reason"] = str(exc)
            summary["generated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
            atomic_json(run_dir / "summary.json", summary)
            raise
        if args.preflight_only:
            summary["state"] = "preview_ready"
            summary["generated_at"] = datetime.now().astimezone().isoformat(
                timespec="seconds"
            )
            atomic_json(run_dir / "summary.json", summary)
            print(
                f"[PREVIEW_READY] operation_id={operation_id} "
                f"trigger_id={trigger_ids[plans[0][0]['hostname']]} "
                f"证据={run_dir}"
            )
            return 0
        confirmed_values = (
            args.confirmed_current_sha256,
            args.confirmed_expected_sha256,
            args.confirmed_release_dir,
        )
        if any(confirmed_values):
            if (
                not all(confirmed_values) or len(plans) != 1
                or args.confirmed_effective_operation
                not in {"ztp", "reset", "replace-config"}
                or not args.confirmed_transport_ip
                or not args.confirmed_interface
            ):
                raise ManualZtpError("确认预览指纹不完整")
            evidence = prepared[plans[0][0]["hostname"]]
            material_matches = (
                str(evidence.get("current_sha256") or "")
                == args.confirmed_current_sha256
                and str(evidence.get("expected_sha256") or "")
                == args.confirmed_expected_sha256
                and str(evidence.get("published_release_dir") or "")
                == args.confirmed_release_dir
                and actual_operation == args.confirmed_effective_operation
                and str(evidence.get("transport_ip") or "")
                == args.confirmed_transport_ip
                and str(evidence.get("interface") or "")
                == args.confirmed_interface
                and str(evidence.get("bootstrap_url") or "")
                == args.confirmed_bootstrap_url
                and str(evidence.get("bootstrap_source_ip") or "")
                == args.confirmed_bootstrap_source_ip
                and str(evidence.get("bootstrap_source_network") or "")
                == args.confirmed_bootstrap_source_network
            )
            if not material_matches:
                summary["state"] = "failed"
                summary["reason"] = (
                    "实际执行预检与用户确认的 preview 指纹不一致"
                )
                summary["generated_at"] = datetime.now().astimezone().isoformat(
                    timespec="seconds"
                )
                atomic_json(run_dir / "summary.json", summary)
                raise ManualZtpError(
                    "当前配置、已应用 ZTP 输入凭据或 latest 发布已在预览后变化；"
                    "拒绝执行，请重新预检并确认"
                )
        if not args.yes:
            impact = (
                "系统配置和日志将被清除，交换机随后重启。"
                if actual_operation == "reset"
                else (
                    "本机手工配置若未出现在新生成配置中，将被删除；"
                    "该操作使用完整 nv config replace。"
                    if actual_operation == "replace-config" else
                    "将按 latest 专属 YAML 重新执行 ZTP；版本不符时可能升级或重启。"
                )
            )
            answer = input(
                f"\n已保存当前运行配置与 latest 的差异，以及 applied receipt 审计指纹。即将"
                f"{('执行 factory-default 重置' if actual_operation == 'reset' else '执行配置同步' if actual_operation == 'replace-config' else '触发 ZTP')}"
                f"以上 {len(plans)} 台交换机；{impact}继续？[y/N] "
            ).strip().casefold()
            if answer not in {"y", "yes"}:
                summary["state"] = "cancelled"
                summary["generated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
                atomic_json(run_dir / "summary.json", summary)
                print(f"[CANCEL] 用户取消，未执行远程变更；预检证据：{run_dir}")
                return 130
        summary["state"] = "running"
        summary["confirmed_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
        atomic_json(run_dir / "summary.json", summary)
        results = []
        for device, url, actual in plans:
            trigger_id = trigger_ids[device["hostname"]]
            trigger_arguments = {}
            if device["hostname"] in authority_tickets:
                trigger_arguments["authority_ticket"] = authority_tickets[device["hostname"]]
            results.append(trigger_one(
                client, device, url, run_dir, trigger_source, trigger_id,
                actual, bool(args.url), operation_id,
                prepared[device["hostname"]], args.operation,
                **trigger_arguments,
            ))
            summary["results"] = results
            summary["generated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
            atomic_json(run_dir / "summary.json", summary)
        summary["state"] = (
            "triggered" if all(item["state"] == "triggered" for item in results)
            else "failed"
        )
        summary["generated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
        atomic_json(run_dir / "summary.json", summary)
        for item in results:
            label = "OK" if item["state"] == "triggered" else "FAIL"
            detail = item.get("reason") or item.get("action") or ""
            print(f"[{label}] {item['hostname']}: {detail}")
        print(f"日志：{run_dir}")
        return 0 if all(item["state"] == "triggered" for item in results) else 1
    except (ManualZtpError, config_sync_authority.AuthorityError, OSError, csv.Error) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n[CANCEL] 用户取消或中断")
        return 130
    finally:
        if operation_lock_descriptor is not None:
            try:
                fcntl.flock(operation_lock_descriptor, fcntl.LOCK_UN)
            finally:
                os.close(operation_lock_descriptor)
        release_deployment_lock(deployment_lock_descriptor)


if __name__ == "__main__":
    raise SystemExit(main())
