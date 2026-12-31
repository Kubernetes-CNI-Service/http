#!/usr/bin/env python3
"""Standalone BCM host/shelf interface sync tool for `<project>/04-host-interfaces.py` (`REQ26`).

Decoupled from switch collection (`collector-cron.py` / `post-collect.py`) and
topology analysis (`analyze_lldp.py`). Supports:
1. Online mTLS REST v2 fetch from `01-global.yaml` `common.mgmt.bcm`
   (`https://<headnode>:8081/rest/v2/entities/Device` using project-local client
   cert & key).
2. Offline `--from-file` import from a saved BCM REST v2 JSON file, a terminal
   session capture log (`bcm device.log`), or an 8-column CSV export.

Invariants:
- Fixed 8-col CSV header: `source,hostname,sn,interface,mac,ip,bond_master,timestamp`.
- Preserves 100% of `source=manual` rows untouched during BCM sync.
- Preserves original first-seen `timestamp` whenever `(source, hostname, interface)`
  has identical `(sn, mac, ip, bond_master)` attributes.
- Zero-rewrite: when `added == 0`, `updated == 0`, and `removed == 0`, does NOT
  touch `04-host-interfaces.csv` on disk (preserving `inode`, `mtime`, and `sha256`).
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
from typing import Iterable, Optional, Sequence
import urllib.error
import urllib.request
from contextlib import nullcontext

import yaml


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import cli_args  # noqa: E402
from tools import device_identity  # noqa: E402
from tools import fs_atomic  # noqa: E402
from tools import project_contract  # noqa: E402
from tools import project_loader  # noqa: E402


HOST_INTERFACES_FILENAME = project_contract.HOST_INTERFACES_FILENAME
CSV_HEADERS_8 = ("source", "hostname", "sn", "interface", "mac", "ip", "bond_master", "timestamp")
CSV_HEADERS_9 = (*CSV_HEADERS_8, "guid")
CSV_HEADERS = CSV_HEADERS_8
SIM_SOURCES = frozenset({"oem_lom_sim"})
_SIM_SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*_sim$")


def _effective_allow_sim_sources(allow_sim_sources: Optional[bool] = None) -> bool:
    if allow_sim_sources is not None:
        return bool(allow_sim_sources)
    return os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1"


def _is_sim_source(src: str) -> bool:
    s = str(src or "").strip().casefold()
    return bool(s in SIM_SOURCES or _SIM_SOURCE_RE.fullmatch(s))

_ZERO_MACS = frozenset({"00:00:00:00:00:00", "000000000000", "ff:ff:ff:ff:ff:ff"})
_ZERO_IPS = frozenset({"", "0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0", "na", "n/a", "none", "null", "-"})
_EMPTY_GUID_WORDS = frozenset({"", "na", "n/a", "none", "null", "-"})
_HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_COLON_GUID_RE = re.compile(r"^[0-9a-fA-F]{4}(?::[0-9a-fA-F]{4}){3}$")
ZERO_GUID = "0x0000000000000000"
_SAFE_SN_FALLBACK_RE = re.compile(r"^[A-Za-z0-9._/-]{2,64}$")
_NATURAL_SPLIT_RE = re.compile(r"(\d+)")

BCM_REST_V2_REMEDY = (
    "BCM REST v2 未启用（收到 'REST v2 is disabled'）；请在 BCM 头节点执行：\n"
    "  /cm/local/apps/cmd/sbin/cm-manipulate-advanced-config.py RestV2Enabled=1 && systemctl restart cmd"
)


class BcmSyncError(ValueError):
    """Actionable configuration, input, or transport error in `bcm-device-sync.py`."""


@dataclass(frozen=True)
class HostInterfaceRow:
    source: str
    hostname: str
    sn: str
    interface: str
    mac: str
    ip: str
    bond_master: str
    timestamp: str
    guid: str = ""

    def identity_key(self) -> tuple[str, str, str]:
        return (self.source.casefold(), self.hostname.casefold(), self.interface.casefold())

    def attribute_tuple(self) -> tuple[str, str, str, str, str, str, str]:
        return (self.hostname, self.sn, self.interface, self.mac, self.ip, self.bond_master, self.guid)

    def to_csv_list(self, *, include_guid: bool = False) -> list[str]:
        base = [
            self.source,
            self.hostname,
            self.sn,
            self.interface,
            self.mac,
            self.ip,
            self.bond_master,
            self.timestamp,
        ]
        if include_guid:
            base.append(self.guid)
        return base


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _natural_key(value: str) -> tuple[tuple[int, object], ...]:
    return tuple(
        (1, int(part)) if part.isdigit() else (0, part.casefold())
        for part in _NATURAL_SPLIT_RE.split(value or "")
        if part
    )


def _normalize_host_mac(raw: object) -> str:
    text = str(raw or "").strip()
    if not text or text.casefold() in device_identity.MAC_NA_WORDS:
        return ""
    norm = device_identity.normalize_mac(text)
    if norm in _ZERO_MACS:
        return ""
    return norm


def _normalize_host_ip(raw: object) -> str:
    text = str(raw or "").strip()
    if text.casefold() in _ZERO_IPS:
        return ""
    if "/" in text:
        text = text.split("/", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        raise BcmSyncError(f"非法 IP 地址 {raw!r}") from exc
    if addr.is_unspecified:
        return ""
    return str(addr)


def _normalize_host_sn(raw: object) -> str:
    text = str(raw or "").strip()
    if not text or text.casefold() in device_identity.SN_EMPTY_WORDS:
        return ""
    if text.upper() in device_identity.SN_PLACEHOLDER_WORDS or device_identity.is_mac_shaped_sn(text):
        return ""
    try:
        return device_identity.normalize_sn(text, allow_empty=True)
    except ValueError:
        upper = text.upper()
        if _SAFE_SN_FALLBACK_RE.fullmatch(upper):
            return upper
        return ""


def _normalize_host_guid(raw: object) -> str:
    text = str(raw or "").strip()
    if text.casefold() in _EMPTY_GUID_WORDS:
        return ""
    if text.casefold().startswith("0x"):
        hex_body = text[2:]
    elif _COLON_GUID_RE.fullmatch(text):
        hex_body = text.replace(":", "")
    else:
        hex_body = text
    if not _HEX16_RE.fullmatch(hex_body):
        raise BcmSyncError(f"非法 GUID 格式 {raw!r}（期望 0x + 16 位十六进制 HCA PortGUID）")
    norm = f"0x{hex_body.lower()}"
    if norm == ZERO_GUID:
        raise BcmSyncError(f"严禁全零 GUID {raw!r}")
    return norm


def _validate_and_normalize_row(
    *,
    source: str,
    hostname: str,
    sn: str,
    interface: str,
    mac: str,
    ip: str,
    bond_master: str,
    timestamp: str,
    guid: str = "",
    strict_required: bool,
    allow_sim_sources: Optional[bool] = None,
) -> Optional[HostInterfaceRow]:
    src = str(source or "").strip().casefold()
    eff_allow_sim = _effective_allow_sim_sources(allow_sim_sources)
    if not src:
        raise BcmSyncError("source 列不能为空")
    if src.endswith("_sim") and not (eff_allow_sim and _is_sim_source(src)):
        raise BcmSyncError(
            f"source 列值非法：{source!r}（生产默认禁止仿真来源 oem_lom_sim / *_sim，"
            "需显式传入 --allow-sim-sources 或 HTTP_ALLOW_SIM_SOURCES=1）"
        )
    host = str(hostname or "").strip()
    iface = str(interface or "").strip()
    if not host or not iface:
        if strict_required:
            raise BcmSyncError(f"hostname 与 interface 不能为空（收到 hostname={hostname!r}, interface={interface!r}）")
        return None

    norm_mac = _normalize_host_mac(mac)
    norm_ip = _normalize_host_ip(ip)
    norm_sn = _normalize_host_sn(sn)
    norm_guid = _normalize_host_guid(guid)
    norm_bond = str(bond_master or "").strip()
    norm_ts = str(timestamp or "").strip()

    if not norm_mac and not norm_ip and not norm_guid:
        if strict_required:
            raise BcmSyncError(f"{host}:{iface} 缺少有效 mac、ip 与 guid")
        return None

    is_bond_iface = iface.casefold().startswith("bond")
    if not norm_mac and not is_bond_iface and not norm_guid:
        if strict_required:
            raise BcmSyncError(f"非 bond 接口 {host}:{iface} 必须提供有效 MAC 地址或 HCA GUID")
        return None

    return HostInterfaceRow(
        source=src,
        hostname=host,
        sn=norm_sn,
        interface=iface,
        mac=norm_mac,
        ip=norm_ip,
        bond_master=norm_bond,
        timestamp=norm_ts,
        guid=norm_guid,
    )


def _parse_host_interfaces_csv_with_meta(
    text: str,
    *,
    source_label: str = HOST_INTERFACES_FILENAME,
    allow_sim_sources: Optional[bool] = None,
) -> tuple[list[HostInterfaceRow], bool]:
    """Parse `04-host-interfaces.csv` (8-col or 9-col with `guid`) returning `(rows, has_guid_header)`."""
    cleaned_text = text.lstrip("\ufeff")
    if not cleaned_text.strip():
        return [], False

    logical_lines: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate(cleaned_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        logical_lines.append((lineno, raw_line))
    if not logical_lines:
        return [], False

    header_lineno, header_raw = logical_lines[0]
    header_cells = tuple(c.strip().casefold() for c in next(csv.reader([header_raw])))
    if header_cells == CSV_HEADERS_8:
        has_guid_col = False
        expected_cols = len(CSV_HEADERS_8)
    elif header_cells == CSV_HEADERS_9:
        has_guid_col = True
        expected_cols = len(CSV_HEADERS_9)
    else:
        raise BcmSyncError(
            f"{source_label}:{header_lineno}: 非法表头 {list(header_cells)!r}；"
            f"期望 8 列 {list(CSV_HEADERS_8)!r} 或 9 列 {list(CSV_HEADERS_9)!r}"
        )

    rows: list[HostInterfaceRow] = []
    for lineno, raw_line in logical_lines[1:]:
        cells = [c.strip() for c in next(csv.reader([raw_line]))]
        if not any(cells):
            continue
        if len(cells) > expected_cols:
            raise BcmSyncError(
                f"{source_label}:{lineno}: 列数超出 {expected_cols} 列上限（收到 {len(cells)} 列）"
            )
        padded = cells + [""] * (expected_cols - len(cells))
        try:
            parsed = _validate_and_normalize_row(
                source=padded[0],
                hostname=padded[1],
                sn=padded[2],
                interface=padded[3],
                mac=padded[4],
                ip=padded[5],
                bond_master=padded[6],
                timestamp=padded[7],
                guid=padded[8] if has_guid_col else "",
                strict_required=True,
                allow_sim_sources=allow_sim_sources,
            )
        except (BcmSyncError, ValueError) as exc:
            raise BcmSyncError(f"{source_label}:{lineno}: {exc}") from exc
        if parsed is not None:
            rows.append(parsed)
    return rows, has_guid_col


def parse_host_interfaces_csv_text(
    text: str,
    *,
    source_label: str = HOST_INTERFACES_FILENAME,
    allow_sim_sources: Optional[bool] = None,
) -> list[HostInterfaceRow]:
    """Parse `04-host-interfaces.csv` tolerating UTF-8 BOM, comments, omitted trailing commas, and 8/9-col headers."""
    rows, _has_guid = _parse_host_interfaces_csv_with_meta(
        text,
        source_label=source_label,
        allow_sim_sources=allow_sim_sources,
    )
    return rows


def extract_bcm_entities_from_text(raw_text: str, *, source_label: str = "BCM response") -> list[dict]:
    """Extract BCM `/rest/v2/entities/Device` entity list from JSON or terminal capture log."""
    text = raw_text.lstrip("\ufeff")
    decoder = json.JSONDecoder()
    valid_data_lists: list[list[dict]] = []
    errors_seen: list[str] = []

    idx = 0
    n = len(text)
    while idx < n:
        pos_brace = text.find("{", idx)
        pos_bracket = text.find("[", idx)
        candidates = [p for p in (pos_brace, pos_bracket) if p != -1]
        if not candidates:
            break
        start = min(candidates)
        try:
            obj, end = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            idx = start + 1
            continue
        idx = max(end, start + 1)

        if isinstance(obj, dict):
            if obj.get("success") is False or "error" in obj:
                err_msg = str(obj.get("error") or "unknown BCM REST error").strip()
                errors_seen.append(err_msg)
                continue
            data_val = obj.get("data")
            if isinstance(data_val, list) and all(isinstance(x, dict) for x in data_val):
                valid_data_lists.append(data_val)
        elif isinstance(obj, list) and obj and all(isinstance(x, dict) for x in obj):
            if any("interfaces" in x or x.get("baseType") == "Device" for x in obj):
                valid_data_lists.append(obj)

    if valid_data_lists:
        return valid_data_lists[-1]

    if errors_seen:
        last_err = errors_seen[-1]
        if "rest v2 is disabled" in last_err.casefold():
            raise BcmSyncError(BCM_REST_V2_REMEDY)
        raise BcmSyncError(f"{source_label}: BCM 接口返回错误：{last_err}")

    raise BcmSyncError(f"{source_label}: 未能解析出有效的 BCM Device JSON 数据或 04-host-interfaces.csv 表头")


def bcm_entities_to_rows(entities: Iterable[dict]) -> list[HostInterfaceRow]:
    """Convert BCM `Device` entities into normalized `source=bcm` `HostInterfaceRow` items."""
    deduped: dict[tuple[str, str, str], HostInterfaceRow] = {}
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        if entity.get("to_be_removed") is True:
            continue
        hostname = str(entity.get("hostname") or entity.get("name") or "").strip()
        if not hostname:
            continue
        sn = _normalize_host_sn(entity.get("serialNumber") or "")
        interfaces = entity.get("interfaces")
        if not isinstance(interfaces, list) or not interfaces:
            continue

        slave_to_bond: dict[str, str] = {}
        for iface_obj in interfaces:
            if not isinstance(iface_obj, dict):
                continue
            child_type = str(iface_obj.get("childType") or "")
            bond_name = str(iface_obj.get("name") or "").strip()
            if not bond_name:
                continue
            if child_type == "NetworkBondInterface" or bond_name.casefold().startswith("bond"):
                members = iface_obj.get("interfaces")
                if isinstance(members, list):
                    for member in members:
                        m_name = str(member or "").strip()
                        if m_name:
                            slave_to_bond[m_name.casefold()] = bond_name

        for iface_obj in interfaces:
            if not isinstance(iface_obj, dict) or iface_obj.get("to_be_removed") is True:
                continue
            if_name = str(iface_obj.get("name") or "").strip()
            if not if_name or if_name.casefold() == "lo":
                continue
            explicit_master = str(iface_obj.get("master") or iface_obj.get("bond_master") or "").strip()
            bond_master = explicit_master or slave_to_bond.get(if_name.casefold(), "")
            try:
                row = _validate_and_normalize_row(
                    source="bcm",
                    hostname=hostname,
                    sn=sn,
                    interface=if_name,
                    mac=str(iface_obj.get("mac") or ""),
                    ip=str(iface_obj.get("ip") or ""),
                    bond_master=bond_master,
                    timestamp="",
                    strict_required=False,
                )
            except (BcmSyncError, ValueError):
                continue
            if row is not None:
                deduped[row.identity_key()] = row

    return sorted(
        deduped.values(),
        key=lambda r: (_natural_key(r.hostname), _natural_key(r.interface)),
    )


def _load_incoming_from_file(
    path: Path,
    *,
    allow_sim_sources: Optional[bool] = None,
) -> tuple[list[HostInterfaceRow], bool, bool]:
    """Return `(incoming_rows, is_full_bcm_snapshot, incoming_has_guid_col)`."""
    if not path.is_file():
        raise BcmSyncError(f"--from-file 指定文件不存在：{path}")
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    stripped = raw_text.lstrip("\ufeff").lstrip()
    first_non_comment = next(
        (ln.strip() for ln in stripped.splitlines() if ln.strip() and not ln.strip().startswith("#")),
        "",
    )
    if first_non_comment.casefold().startswith("source,hostname,"):
        csv_rows, has_guid_col = _parse_host_interfaces_csv_with_meta(
            raw_text,
            source_label=str(path),
            allow_sim_sources=allow_sim_sources,
        )
        has_only_bcm = all(r.source == "bcm" for r in csv_rows)
        return csv_rows, has_only_bcm, has_guid_col

    entities = extract_bcm_entities_from_text(raw_text, source_label=str(path))
    return bcm_entities_to_rows(entities), True, False


def _resolve_project_credential_file(project_dir: Path, filename: str, label: str, service: str = "BCM") -> Path:
    proj_canon = project_dir.resolve(strict=True)
    candidate = project_dir / filename
    try:
        st = candidate.lstat()
    except FileNotFoundError as exc:
        raise BcmSyncError(f"缺少项目 {service} {label} 文件：{candidate}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise BcmSyncError(f"拒绝软链接形式的 {service} {label} 文件：{candidate}")
    if not stat.S_ISREG(st.st_mode):
        raise BcmSyncError(f"{service} {label} 路径不是普通文件：{candidate}")
    resolved = candidate.resolve(strict=True)
    if resolved.parent != proj_canon:
        raise BcmSyncError(f"{service} {label} 文件必须直接位于项目目录内：{candidate}")
    return resolved


def _build_bcm_ssl_context(project_dir: Path, policy: dict[str, object], *, service: str = "BCM") -> ssl.SSLContext:
    if service == "Minerva" and not (policy.get("cert") and policy.get("key")):
        raise BcmSyncError("Minerva client credentials are missing")
    cert_name = str(policy.get("cert") or project_contract.DEFAULT_BCM_CERT)
    key_name = str(policy.get("key") or project_contract.DEFAULT_BCM_KEY)
    cert_path = _resolve_project_credential_file(project_dir, cert_name, "cert", service)
    key_path = _resolve_project_credential_file(project_dir, key_name, "key", service)

    verify_tls = policy.get("verify_tls", False)
    if verify_tls is False:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif verify_tls is True:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    elif isinstance(verify_tls, str):
        ca_path = _resolve_project_credential_file(project_dir, verify_tls, "CA verify_tls", service)
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
    else:
        raise BcmSyncError(f"无效的 common.mgmt.bcm.verify_tls 配置：{verify_tls!r}")

    try:
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    except (OSError, ssl.SSLError) as exc:
        raise BcmSyncError(f"加载 {service} 客户端证书/私钥失败（{cert_path.name} / {key_path.name}）：{exc}") from exc
    return ctx


def query_minerva(project_dir: Path, confirmed_path: str) -> object:
    """Use only an explicitly confirmed read-only route. No production route has been assigned yet."""
    doc = yaml.safe_load((project_dir / "01-global.yaml").read_text(encoding="utf-8-sig"))
    policy = project_contract.normalize_minerva_policy(doc)
    if policy["status"] != "enabled":
        return None
    if not confirmed_path.startswith("/") or confirmed_path.startswith("//"):
        raise BcmSyncError("Minerva requires a confirmed relative API path")
    url = str(policy["endpoint"]).rstrip("/") + confirmed_path
    try:
        ctx = _build_bcm_ssl_context(project_dir, policy, service="Minerva")
        request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(request, context=ctx, timeout=int(policy.get("timeout", 30))) as response:
            return json.loads(response.read(16 * 1024 * 1024))
    except (OSError, urllib.error.URLError, ValueError) as exc:
        raise BcmSyncError(f"Minerva read failed ({type(exc).__name__})") from exc


def _fetch_online_bcm_rows(project_dir: Path) -> list[HostInterfaceRow]:
    global_path = project_dir / "01-global.yaml"
    if not global_path.is_file():
        raise BcmSyncError(f"项目缺少配置文件：{global_path}")
    try:
        doc = yaml.safe_load(global_path.read_text(encoding="utf-8-sig"))
    except yaml.YAMLError as exc:
        raise BcmSyncError(f"{global_path}: YAML 解析失败：{exc}") from exc
    try:
        policy = project_contract.normalize_bcm_policy(doc)
    except ValueError as exc:
        raise BcmSyncError(str(exc)) from exc

    if policy.get("status") != "enabled" or not policy.get("endpoint"):
        raise BcmSyncError(
            "当前项目 common.mgmt.bcm 未启用（status != enabled）；"
            "请在 01-global.yaml 启用 common.mgmt.bcm 或使用 --from-file 离线导入"
        )

    endpoint = str(policy["endpoint"]).rstrip("/")
    if not endpoint.casefold().endswith("/entities/device"):
        if endpoint.casefold().endswith("/rest/v2"):
            url = f"{endpoint}/entities/Device"
        else:
            url = f"{endpoint}/rest/v2/entities/Device"
    else:
        url = endpoint

    timeout_sec = int(policy.get("timeout") or 30)
    ssl_ctx = _build_bcm_ssl_context(project_dir, policy)
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout_sec) as resp:
            raw_bytes = resp.read(256 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            pass
        if "rest v2 is disabled" in err_body.casefold():
            raise BcmSyncError(BCM_REST_V2_REMEDY) from exc
        raise BcmSyncError(f"连接 BCM REST v2 失败（HTTP {exc.code} {url}）：{err_body or exc.reason}") from exc
    except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
        raise BcmSyncError(f"连接 BCM REST v2 失败（{url}）：{exc}") from exc

    entities = extract_bcm_entities_from_text(
        raw_bytes.decode("utf-8", errors="replace"),
        source_label=url,
    )
    return bcm_entities_to_rows(entities)


def reconcile_host_interfaces(
    existing_rows: Sequence[HostInterfaceRow],
    incoming_rows: Sequence[HostInterfaceRow],
    *,
    full_bcm_snapshot: bool,
    now_iso: str,
    local_bcm_hosts: frozenset[str] = frozenset(),
) -> tuple[list[HostInterfaceRow], dict[str, int]]:
    """Reconcile incoming rows with existing CSV rows preserving first-seen `timestamp`, non-`bcm` rows & existing non-empty `guid`."""
    non_bcm_by_key: dict[tuple[str, str, str], HostInterfaceRow] = {}
    non_bcm_order: list[tuple[str, str, str]] = []
    bcm_by_key: dict[tuple[str, str, str], HostInterfaceRow] = {}

    for row in existing_rows:
        key = row.identity_key()
        if row.source != "bcm":
            if key not in non_bcm_by_key:
                non_bcm_order.append(key)
            non_bcm_by_key[key] = row
        else:
            bcm_by_key[key] = row

    added = 0
    updated = 0
    unchanged = 0
    seen_bcm_keys: set[tuple[str, str, str]] = set()
    next_bcm: dict[tuple[str, str, str], HostInterfaceRow] = {}
    if not full_bcm_snapshot:
        next_bcm.update(bcm_by_key)

    for inc in incoming_rows:
        key = inc.identity_key()
        if inc.source != "bcm":
            old_nb = non_bcm_by_key.get(key)
            if old_nb is None:
                ts = inc.timestamp or now_iso
                non_bcm_order.append(key)
                non_bcm_by_key[key] = HostInterfaceRow(
                    source=inc.source, hostname=inc.hostname, sn=inc.sn,
                    interface=inc.interface, mac=inc.mac, ip=inc.ip,
                    bond_master=inc.bond_master, timestamp=ts, guid=inc.guid,
                )
                added += 1
            else:
                eff_guid = inc.guid or old_nb.guid
                inc_eff_attrs = (
                    inc.hostname, inc.sn, inc.interface, inc.mac, inc.ip, inc.bond_master, eff_guid,
                )
                if old_nb.attribute_tuple() == inc_eff_attrs and old_nb.timestamp:
                    unchanged += 1
                else:
                    ts = inc.timestamp or (old_nb.timestamp if old_nb.attribute_tuple() == inc_eff_attrs else "") or now_iso
                    non_bcm_by_key[key] = HostInterfaceRow(
                        source=inc.source, hostname=inc.hostname, sn=inc.sn,
                        interface=inc.interface, mac=inc.mac, ip=inc.ip,
                        bond_master=inc.bond_master, timestamp=ts, guid=eff_guid,
                    )
                    updated += 1
            continue

        seen_bcm_keys.add(key)
        old_b = bcm_by_key.get(key)
        if old_b is None:
            ts = inc.timestamp or now_iso
            next_bcm[key] = HostInterfaceRow(
                source="bcm", hostname=inc.hostname, sn=inc.sn,
                interface=inc.interface, mac=inc.mac, ip=inc.ip,
                bond_master=inc.bond_master, timestamp=ts, guid=inc.guid,
            )
            added += 1
        else:
            eff_guid = inc.guid or old_b.guid
            inc_eff_attrs = (
                inc.hostname, inc.sn, inc.interface, inc.mac, inc.ip, inc.bond_master, eff_guid,
            )
            if old_b.attribute_tuple() == inc_eff_attrs:
                preserved_ts = old_b.timestamp or inc.timestamp or now_iso
                if not old_b.timestamp and preserved_ts != old_b.timestamp:
                    updated += 1
                else:
                    unchanged += 1
                next_bcm[key] = HostInterfaceRow(
                    source="bcm", hostname=old_b.hostname, sn=old_b.sn,
                    interface=old_b.interface, mac=old_b.mac, ip=old_b.ip,
                    bond_master=old_b.bond_master, timestamp=preserved_ts, guid=eff_guid,
                )
            else:
                ts = inc.timestamp or now_iso
                next_bcm[key] = HostInterfaceRow(
                    source="bcm", hostname=inc.hostname, sn=inc.sn,
                    interface=inc.interface, mac=inc.mac, ip=inc.ip,
                    bond_master=inc.bond_master, timestamp=ts, guid=eff_guid,
                )
                updated += 1

    # A remote managed-device snapshot does not own the head nodes' local NICs.
    if full_bcm_snapshot:
        for key, row in bcm_by_key.items():
            if key not in seen_bcm_keys and device_identity.normalize_alias_token(row.hostname) in local_bcm_hosts:
                next_bcm[key] = row
                unchanged += 1
    removed = len(set(bcm_by_key) - set(next_bcm)) if full_bcm_snapshot else 0
    if not full_bcm_snapshot:
        unchanged += len(set(bcm_by_key) - seen_bcm_keys)

    ordered_non_bcm = [non_bcm_by_key[k] for k in non_bcm_order]
    ordered_bcm = sorted(
        next_bcm.values(),
        key=lambda r: (_natural_key(r.hostname), _natural_key(r.interface)),
    )
    merged = ordered_non_bcm + ordered_bcm
    stats = {
        "added": added,
        "updated": updated,
        "removed": removed,
        "unchanged": unchanged,
        "manual_preserved": sum(1 for r in ordered_non_bcm if r.source == "manual"),
        "non_bcm_preserved": len(ordered_non_bcm),
        "bcm_total": len(ordered_bcm),
        "total_rows": len(merged),
    }
    return merged, stats


def render_host_interfaces_csv(
    rows: Sequence[HostInterfaceRow],
    *,
    include_guid: Optional[bool] = None,
) -> str:
    emit_guid = bool(include_guid) or any(bool(r.guid) for r in rows)
    headers = CSV_HEADERS_9 if emit_guid else CSV_HEADERS_8
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow(row.to_csv_list(include_guid=emit_guid))
    return buf.getvalue()


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        prog="bcm-device-sync.py",
        description=(
            "Synchronize BCM-managed host/power-shelf interfaces into `<project>/04-host-interfaces.csv` (`REQ26`).\n"
            "Preserves `source=manual` rows and keeps first-seen `timestamp` unchanged when attributes do not drift."
        ),
        epilog=(
            "Examples:\n"
            "  python3 tools/bcm-device-sync.py --project 2099-example-site\n"
            "  python3 tools/bcm-device-sync.py --project-dir DAY0-Prepare/2099-example-site --from-file bcm.json --dry-run\n"
        ),
    )
    proj_group = parser.add_mutually_exclusive_group()
    cli_args.add_project_arg(
        parser,
        mutex_group=proj_group,
        help_extra="与 --project-dir 互斥。",
    )
    cli_args.add_project_dir_arg(
        parser,
        mutex_group=proj_group,
        help_extra="与 -p/--project 互斥。",
    )
    parser.add_argument(
        "--from-file",
        dest="from_file",
        type=cli_args._non_empty_expr("--from-file"),
        default=None,
        metavar="PATH",
        help=(
            "从本地离线文件导入主机接口清单（支持 BCM REST v2 JSON、终端采集日志或 8 列 CSV）。 "
            "取值格式：可读文件路径 PATH。 "
            "默认行为：未传时读取项目 01-global.yaml 的 common.mgmt.bcm 在线发起 mTLS 拉取。 "
            "约束：离线导入零网络请求，自动跳过 MAC 与 IP 均为空的未纳管空壳接口。"
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "仅预演计算新增、变更与移除行数，不修改磁盘上的 04-host-interfaces.csv。 "
            "取值格式：布尔开关（无参数值）。 "
            "默认行为：默认关闭，检测到实质属性变更时原子更新目标 CSV。 "
            "约束：与 --json 组合时输出结构化预演统计结果。"
        ),
    )
    parser.add_argument(
        "--allow-sim-sources",
        dest="allow_sim_sources",
        action="store_true",
        default=False,
        help=(
            "允许导入或保留 oem_lom_sim / *_sim 仿真来源主机接口行。 "
            "取值格式：布尔开关（无参数值）。 "
            "默认行为：默认关闭，生产严格拒绝仿真来源并报 BcmSyncError。 "
            "约束：亦可通过环境变量 HTTP_ALLOW_SIM_SOURCES=1 显式启用，仅用于离线仿真环境。"
        ),
    )
    cli_args.add_json_arg(parser)
    return parser


def _local_bcm_hosts(project: Path) -> frozenset[str]:
    path = project / "02-devices_config.csv"
    if not path.exists():
        return frozenset()
    aliases = device_identity.read_device_aliases(project / "04-device-aliases.csv")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        names = {device_identity.normalize_alias_token(row["hostname"])
                 for row in csv.DictReader(stream) if (row.get("type") or "").strip().casefold() == "server_bcm"}
    names.update(aliases.alias_to_canonical.get(n, n) for n in list(names))
    names.update(alias for alias, name in aliases.alias_to_canonical.items() if name in names)
    return frozenset(names)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    eff_allow_sim = bool(args.allow_sim_sources or os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1")

    cli_proj = args.project_dir if args.project_dir is not None else args.project
    try:
        project_dir = project_loader.resolve_project_dir(
            cli_project=cli_proj,
            caller_file=__file__,
            http_root=REPO_ROOT,
        )
        try:
            try:
                from tools import exec_trace as _et
            except Exception:
                import exec_trace as _et  # type: ignore[no-redef]
            eff_argv = list(sys.argv) if argv is None else [__file__, *(str(x) for x in argv)]
            if "unittest" not in sys.modules or _et.resolve_trace_policy(
                project_dir=project_dir, caller_file=__file__, http_root=REPO_ROOT
            ).get("mode") != "off":
                _et.install_entrypoint_trace(__file__, eff_argv, project_dir=project_dir, http_root=REPO_ROOT)
        except Exception:
            pass
        target_csv = project_dir / HOST_INTERFACES_FILENAME
        if os.path.lexists(target_csv) and target_csv.is_symlink():
            raise BcmSyncError(f"拒绝软链接目标文件：{target_csv}")

        incoming_has_guid_col = False
        if args.from_file is not None:
            incoming_rows, full_snapshot, incoming_has_guid_col = _load_incoming_from_file(
                Path(args.from_file).expanduser(),
                allow_sim_sources=eff_allow_sim,
            )
            mode = "from-file"
        else:
            incoming_rows = _fetch_online_bcm_rows(project_dir)
            full_snapshot = True
            mode = "online-mtls"

        # Wait for the network outside the shared UFM/BCM/Minerva write lock.
        with nullcontext() if args.dry_run else fs_atomic.exclusive_flock(project_dir / ".04-host-interfaces.lock"):
            if target_csv.is_symlink():
                raise BcmSyncError(f"拒绝软链接目标文件：{target_csv}")
            existing_rows: list[HostInterfaceRow] = []
            existing_has_guid_col = False
            target_existed = target_csv.is_file()
            if target_existed:
                existing_rows, existing_has_guid_col = _parse_host_interfaces_csv_with_meta(
                    target_csv.read_text(encoding="utf-8", errors="replace"),
                    source_label=str(target_csv),
                    allow_sim_sources=eff_allow_sim,
                )

            now_iso = _utc_now_iso()
            merged_rows, stats = reconcile_host_interfaces(
                existing_rows,
                incoming_rows,
                full_bcm_snapshot=full_snapshot,
                now_iso=now_iso,
                local_bcm_hosts=_local_bcm_hosts(project_dir) if full_snapshot else frozenset(),
            )
            include_guid_header = (
                existing_has_guid_col
                or incoming_has_guid_col
                or any(bool(r.guid) for r in merged_rows)
            )
            header_upgraded = target_existed and not existing_has_guid_col and include_guid_header
            has_effective_change = (stats["added"] + stats["updated"] + stats["removed"]) > 0 or header_upgraded
            should_write = has_effective_change or (not target_existed and len(merged_rows) > 0)

            wrote_file = False
            if should_write and not args.dry_run:
                rendered = render_host_interfaces_csv(merged_rows, include_guid=include_guid_header)
                fs_atomic.atomic_write_text(target_csv, rendered, encoding="utf-8", mode=0o644)
                wrote_file = True

            file_sha = (
                hashlib.sha256(target_csv.read_bytes()).hexdigest()
                if target_csv.is_file()
                else None
            )
        summary_payload = {
            "schema_version": 1,
            "mode": mode,
            "dry_run": bool(args.dry_run),
            "project_dir": str(project_dir),
            "target_csv": str(target_csv),
            "effective_change": has_effective_change,
            "would_write": should_write,
            "wrote_file": wrote_file,
            "sha256": file_sha,
            **stats,
        }

        if args.json:
            sys.stdout.write(json.dumps(summary_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        else:
            state_tag = "DRY-RUN" if args.dry_run else ("UPDATED" if wrote_file else "UNCHANGED")
            sys.stdout.write(
                f"[{state_tag}] {target_csv} (mode={mode}): "
                f"added={stats['added']}, updated={stats['updated']}, removed={stats['removed']}, "
                f"unchanged={stats['unchanged']}, manual_preserved={stats['manual_preserved']}, "
                f"total={stats['total_rows']}\n"
            )
        return 0
    except (project_loader.ProjectResolutionError, BcmSyncError, OSError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
