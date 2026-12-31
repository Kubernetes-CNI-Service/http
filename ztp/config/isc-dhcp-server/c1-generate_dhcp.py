#!/usr/bin/env python3
"""
读取当前目录下的 CSV 文件，生成 dhcpd.conf、dhcpd_eth.hosts、
dhcpd_ib.hosts 和 dhcpd_nvl.hosts。

本脚本只生成当前项目的候选文件，不直接写入 /etc/dhcp；独立生成仅用于开发预览。
生产发布必须按当前后端执行统一事务：Native/systemd 使用
DAY0-Prepare/11-load.py；Docker/Supervisor 在 source write 后使用
infra/docker/deploy.sh deploy，或对与 live 来源身份链匹配且经验证的镜像使用
infra/docker/deploy.sh deploy-preloaded <IMAGE_ID>。Docker load 仅用于没有 source write
且已有运行中的 inactive 控制容器。

用法：
  python3 c1-generate_dhcp.py [-y] [--deployment-scope all|prod|air]
      [--switch eth|ib|nvl] [--inventory-output PATH] [--inventory-only]
      [--candidate-dir ABSOLUTE_PROJECT_PRIVATE_DIRECTORY]

--inventory-output 只接受客户 CSV 同目录下真实 0700 的 .load-inventory-<suffix>/02-devices_config.csv
规范绝对路径；目标须不存在，原子发布为 single-link 0600，保持客户 CSV 不变。
--inventory-only 只派生清单，不读取或改写五个 DHCP 输出，必须同时指定输出路径。
--preserve-input-csv 禁止独立候选生成后的客户 CSV 回写；11-load 始终传入此参数。
--candidate-dir 是 11-load 的私有 prepare-only 模式：目录须由 LOAD 在当前项目
99-output-dhcp 下预建为空的 0700 .load-dhcp-candidate-* 目录；本脚本只写完整五件，
不改变项目平铺 DHCP 输出、latest 或客户 CSV。此目录不是可发布 release。

默认 `all` 同时生成 Production 与 AIR host；`prod` 排除 AIR，`air` 只生成 AIR host。
`--switch` 只保留对应平台族；AIR 未指定时由 11-load 默认选择 eth。
shared-network/subnet 声明是两个环境复用的管理网络合同，不按设备范围裁剪。

完整、受支持的操作流程见仓库根目录 user-manual.html 与 docs/scripts/README.md。

输入文件：
  01-global.yaml          — 提供 common.mgmt.ztp.ztp_url_prefix
  02-subnet_config.csv   — shared-network / subnet 配置
  02-devices_config.csv      — 统一设备清单；非 AIR 行人工维护，末尾 AIR 行由本脚本维护
  p2p-air.json           — 可选；提供 AIR Cumulus 节点名称和 eth0 MAC；管理字段继承同名 production 设备
"""

import csv
from contextlib import ExitStack, contextmanager
import glob
import hashlib
import ipaddress
import io
import json
import os
import re
import secrets
import select
import shutil
import stat
import sys
import tempfile
from datetime import datetime

try:
    import yaml
except ModuleNotFoundError:
    yaml = None

SCRIPT_DIR   = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR    = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "..", "..", "tools"))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)
from project_contract import (
    active_project_dir,
    detect_global_schema_version,
    parse_device_base_header,
    parse_device_csv_layout,
    require_device_csv_row_width,
    service_url,
    validate_device_config_method,
    resolve_device_config_method,
    validate_service_endpoint,
    validate_ztp_url_prefix,
)
from deployment_lock import DeploymentLockError, deployment_lock
from ztp_service_runtime import RuntimeContractError, stop_native_ztp_monitors
HTTP_ROOT    = os.path.dirname(TOOLS_DIR)
# M4 needs the repository root and the package name (P3b :162); tools/ stays for the flat imports above.
if HTTP_ROOT not in sys.path:
    sys.path.insert(0, HTTP_ROOT)
import tools.device_identity as device_identity
OUTPUT_ETH   = os.path.join(SCRIPT_DIR, "dhcpd_eth.hosts")
OUTPUT_IB    = os.path.join(SCRIPT_DIR, "dhcpd_ib.hosts")
OUTPUT_NVL   = os.path.join(SCRIPT_DIR, "dhcpd_nvl.hosts")
OUTPUT_CONF  = os.path.join(SCRIPT_DIR, "dhcpd.conf")
OUTPUT_MANIFEST = os.path.join(
    os.path.dirname(os.path.realpath(OUTPUT_CONF)), "dhcp-release-manifest.json"
)
SUBNET_CSV   = os.path.join(SCRIPT_DIR, "02-subnet_config.csv")
GLOBAL_YAML  = os.path.join(SCRIPT_DIR, "01-global.yaml")
P2P_AIR_JSON = os.path.join(SCRIPT_DIR, "p2p-air.json")
DEVICES_CSV  = os.path.join(SCRIPT_DIR, "02-devices_config.csv")

_AUTO_YES = False
_CONFIRM_TIMEOUT = 15

_LEGACY_SUBNET_COLUMNS = {"bootfile_name", "cumulus_provision_url"}
# 服务器行不生成 DHCP 条目：server_mgmt 是 server 的新写法（由 infra 部署）；
# server_ufm 是 UFM，只填前 7 列，由 ufm-setup-upgrade 处理（owner 2026-10-19..22）。
_SERVER_TYPES = frozenset({"server", "server_mgmt", "server_ufm", "server_bcm", "server_minerva"})
_CSV_TYPES = frozenset({"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "ib", "nvl", "air", "eth_jump"}) | _SERVER_TYPES
_CUMULUS_BOOTSTRAP_BY_PROFILE = {
    "oob": "ztp-bootstrap_oob.sh",
    "oobofoob": "ztp-bootstrap_oobofoob.sh",
}
_SPX_BOOTSTRAP_BY_PROFILE = {
    "oob": "ztp-bootstrap_spx_oob.sh",
    "oobofoob": "ztp-bootstrap_spx_oobofoob.sh",
}


def _spx_version_differs_from_eth(versions):
    if not isinstance(versions, dict):
        return False
    eth_ver = str(versions.get("eth") or "").strip()
    spx_ver = str(versions.get("spx") or "").strip()
    return bool(spx_ver and eth_ver and spx_ver != eth_ver)


def _is_host_declared(rec):
    if rec.get("identity_pending"):
        return False
    if rec.get("sn_only") and str(rec.get("type") or "").casefold() not in {"ib", "nvl"}:
        return False
    return True

# ── 交互 ──────────────────────────────────────────────────────────────────────

def _confirm(prompt, default="y"):
    """default='y' 超时自动确认，default='n' 超时自动拒绝。"""
    if _AUTO_YES:
        print(prompt + f" {default}（-y 模式自动确认）")
        return default == "y"
    print(prompt + f"（{_CONFIRM_TIMEOUT} 秒后自动 {default}）", end=" ", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], _CONFIRM_TIMEOUT)
    if ready:
        ans = sys.stdin.readline().strip().lower()
        if default == "y":
            return ans not in ("n", "no")
        else:
            return ans in ("y", "yes")
    print(default)
    return default == "y"

# ── 验证工具 ──────────────────────────────────────────────────────────────────

_IP_RE  = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_SAFE_DHCP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_EXPECTED_DEVICE_HEADER_PREFIX = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
)

def valid_ip(s):
    m = _IP_RE.match(s.strip())
    if not m:
        return False
    return all(0 <= int(g) <= 255 for g in m.groups())

def normalize_mac(s):
    """M4 的小写冒号写法（I-018）；缺（空或 NA 词）为 ""，认不出为 None。

    P3b :67「O1-7 的后果：H10 接入 c1 时，c1 不再接受空白分隔的写法」。
    """
    try:
        return device_identity.normalize_mac(s)
    except ValueError:
        return None


def _validate_ztp_url_prefix(value):
    """Return one canonical, safe URL path prefix or raise ValueError."""
    return validate_ztp_url_prefix(value)


def load_project_global(path, *, include_ztp_status=False,
                        include_dhcp_status=False, include_versions=False):
    """Read the URL prefix and authoritative input schema from global YAML."""
    if yaml is None:
        raise ValueError("缺少 PyYAML，无法读取 01-global.yaml")
    if not os.path.isfile(path):
        raise ValueError(f"找不到 {os.path.basename(path)}")
    try:
        with open(path, "rb") as stream:
            source = stream.read()
        expected = os.environ.get("HTTP_EXPECTED_GLOBAL_SHA256")
        if expected is not None:
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise ValueError("invalid global source authority")
            if hashlib.sha256(source).hexdigest() != expected:
                raise ValueError("global input source drift from LOAD authority")
        data = yaml.safe_load(source)
        value = data["common"]["mgmt"]["ztp"]["ztp_url_prefix"]
        mgmt = data["common"]["mgmt"]
        http_policy = mgmt.get("http", {})
        if not isinstance(http_policy, dict):
            raise ValueError("common.mgmt.http 必须是 mapping")
        http_enabled = str(http_policy.get("status") or "").strip().casefold() == "enabled"
        raw_ztp_status = data["common"]["mgmt"]["ztp"].get("status")
        if raw_ztp_status is None:
            # Legacy standalone generator inputs may omit this field.  The
            # parent load validates its own complete global contract; absence
            # is not an explicit disabled/enabled policy for row comparison.
            ztp_enabled = None
        elif (not isinstance(raw_ztp_status, str)
              or raw_ztp_status.strip().casefold() not in {"enabled", "disabled"}):
            raise ValueError("common.mgmt.ztp.status 必须显式为 enabled/disabled")
        else:
            ztp_enabled = raw_ztp_status.strip().casefold() == "enabled"
        dhcp_policy = data["common"]["mgmt"].get("dhcp-server")
        dhcp_enabled = None
        if dhcp_policy is not None:
            if not isinstance(dhcp_policy, dict):
                raise ValueError("common.mgmt.dhcp-server 必须是 mapping")
            raw_dhcp_status = dhcp_policy.get("status")
            if (not isinstance(raw_dhcp_status, str)
                    or raw_dhcp_status.strip().casefold() not in {"enabled", "disabled"}):
                raise ValueError(
                    "common.mgmt.dhcp-server.status 必须显式为 enabled/disabled"
                )
            dhcp_enabled = raw_dhcp_status.strip().casefold() == "enabled"
            if dhcp_enabled is False and ztp_enabled is True:
                raise ValueError("DHCP disabled + ZTP enabled 是非法组合")
        if (http_enabled or ztp_enabled) and "address" not in http_policy:
            raise ValueError(
                "common.mgmt.http.address 必须显式指定独立的 HTTP 服务 IPv4"
            )
        http_address = None
        if "address" in http_policy:
            http_address = validate_service_endpoint(
                http_policy["address"], field="common.mgmt.http.address"
            ).host
        port_value = http_policy.get("port", 80)
        schema_version = detect_global_schema_version(data)
        versions = {}
        switches_list = data.get("switches")
        if isinstance(switches_list, list):
            for entry in switches_list:
                if isinstance(entry, dict) and len(entry) == 1:
                    fam, cfg = next(iter(entry.items()))
                    if isinstance(cfg, dict) and cfg.get("version"):
                        versions[str(fam)] = str(cfg["version"]).strip()
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"01-global.yaml 无法读取：{exc}") from exc
    except (KeyError, TypeError) as exc:
        raise ValueError(
            "01-global.yaml 缺少 common.mgmt.ztp.ztp_url_prefix"
        ) from exc
    port = validate_service_endpoint(
        "192.0.2.1", port_value, field="common.mgmt.http.port"
    ).port
    result = (_validate_ztp_url_prefix(value), schema_version, port, http_address)
    if include_ztp_status:
        result = (*result, ztp_enabled)
    if include_dhcp_status:
        result = (*result, dhcp_enabled)
    return (*result, versions) if include_versions else result


def load_ztp_url_prefix(path):
    """Read the URL path policy (legacy public helper)."""
    return load_project_global(path)[0]


# ── 读取 CSV ──────────────────────────────────────────────────────────────────

def _fallback_fmt(hostname):
    """无 type 列时的兜底判断：主机名以 ib 开头 → ib，否则 → eth。"""
    return "ib" if hostname.strip().lower().startswith("ib") else "eth"

def load_csv(path, schema_version=1):
    """
    统一读取 devices_config CSV，每行按 type 列判断 eth/eth_spx/spx/air/ib/nvl；
    server/server_mgmt 供 infra 使用、server_ufm 供 ufm-setup-upgrade 使用，均跳过。
    无 type 列时用表头兜底（lo_ip 存在 → eth，否则 ib）。
    支持 sn / config_method 注册扩展列置于表头任意合法单值列位置（含第 2 列 hostname,sn,type,...）。
    """
    records = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.reader(f)
        header = next(reader, [])
        h_lower  = [c.strip().lower() for c in header]
        if schema_version == 2:
            parse_device_csv_layout(h_lower, schema_version)
        hdr_ctx = parse_device_base_header(h_lower, min_base_columns=11)
        bidx = hdr_ctx["base_indices"]
        ext_idx = hdr_ctx["extension_indices"]
        hn_col = bidx["hostname"]
        type_col = bidx.get("type")
        eth0_ip_col = bidx["eth0_ip"]
        eth0_nm_col = bidx["eth0_netmask"]
        eth0_mac_col = bidx["eth0_mac"]
        eth1_ip_col = bidx["eth1_ip"]
        eth1_nm_col = bidx["eth1_netmask"]
        eth1_mac_col = bidx["eth1_mac"]
        min_switch_width = eth1_mac_col + 1
        method_col = ext_idx.get("config_method")
        sn_col = ext_idx.get("sn")
        has_source_meta = bool(hdr_ctx["has_source_metadata"])
        seen_csv_sns = {}

        for lineno, raw in enumerate(reader, start=2):
            row = [c.strip() for c in raw]
            if not any(row):
                continue
            raw_hn = row[hn_col] if hn_col < len(row) else ""
            early_fmt = (
                row[type_col].strip().lower()
                if type_col is not None and len(row) > type_col
                else _fallback_fmt(raw_hn)
            )
            if early_fmt in _SERVER_TYPES and not has_source_meta and len(raw) < len(header):
                raw = list(raw) + [""] * (len(header) - len(raw))
                row = [c.strip() for c in raw]
            require_device_csv_row_width(
                raw, len(header), schema_version, lineno=lineno,
            )
            raw_hn = row[hn_col] if hn_col < len(row) else ""
            row_sn = ""
            if sn_col is not None and sn_col < len(row):
                try:
                    row_sn = device_identity.normalize_sn(row[sn_col], allow_empty=True)
                except ValueError as exc:
                    raise ValueError(
                        f"{os.path.basename(path)} 第 {lineno} 行 {raw_hn} sn 无效：{exc}"
                    ) from exc
                if row_sn:
                    if row_sn in seen_csv_sns:
                        prev_line, prev_host = seen_csv_sns[row_sn]
                        raise ValueError(
                            f"{os.path.basename(path)} 第 {lineno} 行 {raw_hn} sn={row_sn!r} "
                            f"与第 {prev_line} 行 {prev_host} 重复"
                        )
                    seen_csv_sns[row_sn] = (lineno, raw_hn)
            if type_col is not None and len(row) > type_col:
                fmt = row[type_col].strip().lower()
                if fmt not in _CSV_TYPES:
                    raise ValueError(
                        f"{os.path.basename(path)} 第 {lineno} 行 type={fmt!r} 无效"
                    )
            else:
                fmt = _fallback_fmt(raw_hn)
            # server_ufm 只填到 eth0_mac，也没有 infra 执行者：在列数与
            # config_method 检查之前跳过。
            if fmt == "server_ufm" or fmt in device_identity.MONITOR_SERVER_TYPES:
                continue
            if len(row) < min_switch_width:
                raise ValueError(
                    f"{os.path.basename(path)} 第 {lineno} 行列数不足（{len(row)} < {min_switch_width}）"
                )
            method = None
            if method_col is not None:
                if len(row) <= method_col:
                    if fmt == "eth_jump":
                        method = ""
                    else:
                        raise ValueError(
                            f"{os.path.basename(path)} 第 {lineno} 行 config_method 列缺失"
                        )
                elif fmt == "eth_jump" and row[method_col].strip().casefold() in {"", "na", "n/a", "-"}:
                    method = ""
                else:
                    try:
                        method = validate_device_config_method(fmt, row[method_col])
                    except ValueError as exc:
                        raise ValueError(
                            f"{os.path.basename(path)} 第 {lineno} 行 {raw_hn} {exc}"
                        ) from exc
            elif fmt != "eth_jump":
                try:
                    method = resolve_device_config_method(fmt)
                except ValueError as exc:
                    raise ValueError(
                        f"{os.path.basename(path)} 第 {lineno} 行 {raw_hn} {exc}"
                    ) from exc
            if fmt in _SERVER_TYPES or fmt == "eth_jump":
                continue

            records.append({
                "src":      f"{os.path.basename(path)}:{lineno}",
                "hostname": raw_hn,
                "ip":       row[eth0_ip_col],
                "mac":      row[eth0_mac_col],
                "sn":       row_sn,
                "type":     fmt,
                "config_method": method,
                "iface":    "eth0",
                "netmask":  row[eth0_nm_col],
            })
            if row[eth1_mac_col] and row[eth1_mac_col].upper() != "NA":
                records.append({
                    "src":      f"{os.path.basename(path)}:{lineno}",
                    "hostname": raw_hn,
                    "ip":       row[eth1_ip_col],
                    "mac":      row[eth1_mac_col],
                    "sn":       "",
                    "type":     fmt,
                    "config_method": method,
                    "iface":    "eth1",
                    "netmask":  row[eth1_nm_col],
                })
    return records


def load_p2p_air_json(path):
    """读取 AIR JSON 中需要 ZTP 配置的网络节点 eth0 IP/MAC。

    AIR 导出文件的节点通常位于 ``content.nodes``；同时兼容直接位于
    顶层 ``nodes`` 的结构。``os`` 以 ``cumulus`` 开头或等于
    ``oob-mgmt-switch`` 即视为网络设备；``oob-mgmt-server`` 等 server
    节点跳过。
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取 {os.path.basename(path)}：{exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"{os.path.basename(path)} 顶层必须是 JSON object")
    container = data.get("content", data)
    if not isinstance(container, dict) or not isinstance(container.get("nodes"), dict):
        raise ValueError(f"{os.path.basename(path)} 缺少 object 类型的 content.nodes")

    air_networks = []
    oob = container.get("oob") if isinstance(container.get("oob"), dict) else {}
    oob_subnets = oob.get("subnets") if isinstance(oob.get("subnets"), dict) else {}
    for subnet in oob_subnets:
        try:
            air_networks.append(ipaddress.ip_network(str(subnet), strict=False))
        except ValueError as exc:
            raise ValueError(f"AIR JSON OOB subnet 无效：{subnet!r}") from exc

    records = []
    for hostname, node in container["nodes"].items():
        if not isinstance(node, dict):
            continue
        os_name = str(node.get("os") or "").strip().casefold()
        if not (
            os_name.startswith("cumulus") or os_name == "oob-mgmt-switch"
        ):
            continue
        interfaces = node.get("management_interfaces")
        eth0 = interfaces.get("eth0", {}) if isinstance(interfaces, dict) else {}
        if not isinstance(eth0, dict):
            eth0 = {}
        ip_value = str(eth0.get("ip") or "").strip()
        matching_networks = []
        if ip_value:
            try:
                address = ipaddress.ip_address(ip_value)
            except ValueError:
                address = None
            if address is not None:
                matching_networks = [network for network in air_networks if address in network]
        records.append({
            "src":      f"{os.path.basename(path)}:content.nodes.{hostname}",
            "hostname": str(hostname).strip(),
            "ip":       ip_value,
            "mac":      str(eth0.get("mac_address") or eth0.get("mac") or "").strip(),
            "type":     "eth",
            "iface":    "eth0",
            # AIR's own OOB subnet is authoritative for its management
            # addresses and need not also appear in the production DHCP CSV.
            "netmask":  str(max(network.prefixlen for network in matching_networks))
                        if matching_networks else "",
        })
    return records


def _network_domain(device_type):
    """Map CSV/record `type` to authoritative network domain (`eth`, `ib`, `nvl`, `server`)."""
    return device_identity.device_network_from_type(str(device_type or "eth"))


def merge_air_records(existing_records, air_records):
    """合并 AIR 记录；同网络规范短名 + 接口且 IP/MAC 完全相同的记录只保留一份。

    如果同名接口的 IP 或 MAC 不同，则保留 AIR 记录交由统一验证逻辑报告
    冲突，避免悄悄使用错误数据。
    """
    merged = list(existing_records)
    existing = {
        (
            _network_domain(r.get("type", "eth")),
            device_identity.short_key(r["hostname"]),
            r["iface"].strip().casefold(),
        ): r
        for r in existing_records
    }
    skipped = []
    for rec in air_records:
        key = (
            _network_domain(rec.get("type", "air")),
            device_identity.short_key(rec["hostname"]),
            rec["iface"].strip().casefold(),
        )
        previous = existing.get(key)
        if previous is not None:
            same_ip = previous["ip"].strip() == rec["ip"].strip()
            same_mac = normalize_mac(previous["mac"] or "") == normalize_mac(rec["mac"] or "")
            if same_ip and same_mac:
                skipped.append(rec)
                continue
        merged.append(rec)
        existing.setdefault(key, rec)
    return merged, skipped


def _match_air_production_device(air_hostname, production_items):
    """1A: Match an AIR-* node name against `(prod_hostname, item)` pairs."""
    raw_air = str(air_hostname or "").strip()
    if (
        not raw_air.casefold().startswith("air-")
        or device_identity.short_key(raw_air) == "air-host"
    ):
        return None
    air_skey = device_identity.short_key(raw_air[4:])
    if not air_skey:
        return None
    exact = [
        item for item in production_items
        if device_identity.short_key(item[0]) == air_skey
    ]
    if exact:
        candidates = exact
    else:
        suffix_candidates = [
            item for item in production_items
            if (ps := device_identity.short_key(item[0]))
            and len(air_skey) > len(ps) + 1
            and air_skey.endswith(f"-{ps}")
        ]
        if not suffix_candidates:
            return None
        most_specific_length = max(
            len(device_identity.short_key(item[0]))
            for item in suffix_candidates
        )
        candidates = [
            item for item in suffix_candidates
            if len(device_identity.short_key(item[0])) == most_specific_length
        ]
    if len(candidates) > 1:
        names = ", ".join(sorted(item[0] for item in candidates))
        raise ValueError(f"AIR 设备 {raw_air} 匹配到多个 production 设备：{names}")
    return candidates[0]


def inherit_air_records_from_production(path, air_records, *, skip_missing=False):
    """Fill AIR management fields from the corresponding production CSV row.

    ``AIR-<hostname>`` first matches production ``short_key(<hostname>)``
    exactly.  A one-way suffix match is accepted for site-prefixed AIR names
    only when the production ``short_key`` starts immediately after a ``-``
    separator; when several production names are suffixes, the longest (most
    specific) ``short_key`` wins.  AIR rows are never used as their own
    production source.
    """
    target = os.path.realpath(path)
    with open(target, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))
    if not rows:
        raise ValueError(f"{os.path.basename(path)} 是空文件")

    header = [column.strip().lower() for column in rows[0]]
    required = ("hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw")
    missing = [column for column in required if column not in header]
    if missing:
        raise ValueError(f"{os.path.basename(path)} 缺少列：{missing}")
    indexes = {column: header.index(column) for column in required}
    if indexes["eth0_ip"] + 1 < len(header) and header[indexes["eth0_ip"] + 1] == "netmask":
        indexes["netmask"] = indexes["eth0_ip"] + 1

    production = []
    for row in rows[1:]:
        if len(row) < len(header):
            row = row + [""] * (len(header) - len(row))
        hostname = row[indexes["hostname"]].strip()
        row_type = row[indexes["type"]].strip().casefold()
        # Only Cumulus Production rows can be cloned into AIR Cumulus
        # reservations/configs.  A coincidentally named server/IB/NVL row must
        # never make a dynamic AIR node look statically provisionable.
        if hostname and row_type in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}:
            production.append((hostname, row))

    resolved = []
    for rec in air_records:
        air_hostname = rec["hostname"].strip()
        matched = _match_air_production_device(air_hostname, production)
        if matched is None:
            if skip_missing:
                rec["production_missing"] = True
                print(
                    f"  [INFO] {air_hostname} 没有同名 Production 设备；"
                    "不写入静态 CSV、不生成 fixed-address，将作为动态 known host "
                    "从 range 获取地址；后续生成阶段会依据 AIR JSON 的 MAC "
                    "发布 hostname baseline 与专属 MAC 链接"
                )
                continue
            raise ValueError(f"AIR 设备 {air_hostname} 找不到同名 production 设备")

        production_hostname, row = matched
        values = {
            column: row[indexes[column]].strip()
            for column in ("template", "eth0_ip", "netmask", "eth0_gw")
        }
        rec["production_hostname"] = production_hostname
        rec["production_values"] = values
        rec["type"] = "air"
        rec["ip"] = values["eth0_ip"]
        rec["netmask"] = values["netmask"]
        resolved.append(rec)
    return resolved


def exclude_all_air_records(existing_records):
    """Remove the previous generated AIR inventory before applying current JSON.

    ``type=air`` rows are generated state maintained from ``p2p-air.json``.
    A reduced topology (for example ``--mini``) therefore replaces, rather
    than overlays, the previous full AIR set.  Production and NVOS records are
    retained byte-for-byte in memory.
    """
    filtered = []
    removed = 0
    for rec in existing_records:
        if rec.get("type", "").strip().casefold() == "air":
            removed += 1
            continue
        filtered.append(rec)
    return filtered, removed


def _production_air_pair(left, right, *, production_records=None):
    """True when two records are AIR/prod variants of the same Ethernet switch."""
    left_type = str(left.get("type") or "").strip().casefold()
    right_type = str(right.get("type") or "").strip().casefold()
    left_air = left_type == "air"
    right_air = right_type == "air"
    if left_air == right_air:
        return False

    air_record, production_record = (left, right) if left_air else (right, left)
    prod_type = str(production_record.get("type") or "eth").strip().casefold()
    if prod_type not in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}:
        return False
    prod_host = str(production_record.get("hostname") or "").strip()
    if not prod_host:
        return False
    # inherit_air_records_from_production() has already resolved exact and
    # site-prefixed AIR names to one unambiguous Production row. Reuse that
    # identity here; when absent (for example direct CSV validation), apply
    # the identical 1A pairing rule against known production Ethernet switches.
    production_name = str(air_record.get("production_hostname") or "").strip()
    if production_name:
        return device_identity.same_device(production_name, prod_host)

    if production_records is not None:
        seen_prod = set()
        prod_items = []
        for candidate in production_records:
            cand_type = str(candidate.get("type") or "eth").strip().casefold()
            cand_host = str(candidate.get("hostname") or "").strip()
            if cand_type not in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"} or not cand_host:
                continue
            skey = device_identity.short_key(cand_host)
            if skey and skey not in seen_prod:
                seen_prod.add(skey)
                prod_items.append((cand_host, candidate))
    else:
        prod_items = [(prod_host, production_record)]
    try:
        matched = _match_air_production_device(
            air_record.get("hostname", ""), prod_items,
        )
    except ValueError:
        return False
    return matched is not None and device_identity.same_device(matched[0], prod_host)


def _prefix_length_for_ip(ip, subnets, fallback_prefix=""):
    """按 subnet 配置查找 IP，并返回 0–32 的 IPv4 前缀长度字符串。"""
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise ValueError(f"AIR IP 格式无效：{ip!r}") from exc

    matches = []
    for subnet in subnets:
        try:
            network = ipaddress.ip_network(
                f"{subnet['subnet']}/{subnet['netmask']}", strict=False
            )
        except (KeyError, ValueError) as exc:
            raise ValueError(f"subnet 配置无效：{subnet}") from exc
        if address in network:
            matches.append(network)
    if not matches:
        if str(fallback_prefix).strip():
            try:
                prefix = int(str(fallback_prefix).strip())
            except ValueError as exc:
                raise ValueError(f"AIR netmask 无效：{fallback_prefix!r}") from exc
            if 0 <= prefix <= 32:
                return str(prefix)
            raise ValueError(f"AIR netmask 必须是 0-32：{fallback_prefix!r}")
        raise ValueError(f"AIR IP {ip} 未匹配到 02-subnet_config.csv 中的 subnet")
    # 存在嵌套 subnet 时使用最具体的网络；同等精度仍必须唯一。
    return str(max(network.prefixlen for network in matches))


def append_air_records_to_csv(path, air_records, subnets, production_path=None):
    """Atomically replace all type=air rows and append the new set at EOF."""
    target = os.path.realpath(path)
    production = os.path.realpath(production_path or target)
    if not os.path.isfile(production):
        raise ValueError(f"找不到 production CSV：{production}")
    with open(target, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))
    new_rows, counts = _updated_air_inventory_rows(rows, air_records, production)
    if new_rows == rows:
        return counts
    target_dir = os.path.dirname(target)
    fd, temporary = tempfile.mkstemp(
        prefix=f".{os.path.basename(target)}.", suffix=".tmp", dir=target_dir
    )
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows(new_rows)
        if os.path.isfile(target):
            shutil.copymode(target, temporary)
        else:
            os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
    return counts


def _updated_air_inventory_rows(rows, air_records, production):
    """Render rows with read-only production inheritance; never publish files."""
    if not rows:
        raise ValueError(f"{os.path.basename(production)} 是空文件")

    header = [column.strip().lower() for column in rows[0]]
    required = (
        "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
        "eth0_mac",
    )
    missing = [column for column in required if column not in header]
    if missing:
        raise ValueError(f"{os.path.basename(production)} 缺少列：{missing}")
    indexes = {column: header.index(column) for column in required}
    if indexes["eth0_ip"] + 1 < len(header) and header[indexes["eth0_ip"] + 1] == "netmask":
        indexes["netmask"] = indexes["eth0_ip"] + 1
    method_idx = header.index("config_method") if "config_method" in header else None
    sn_idx = header.index("sn") if "sn" in header else None
    column_count = len(rows[0])

    inherit_air_records_from_production(production, air_records)

    previous_air = {}
    non_air_rows = []
    for original in rows[1:]:
        row = original + [""] * max(0, column_count - len(original))
        row = row[:column_count]
        hostname = row[indexes["hostname"]].strip()
        row_type = row[indexes["type"]].strip().casefold()
        if row_type == "air":
            if hostname:
                previous_air[device_identity.short_key(hostname)] = row
            continue
        non_air_rows.append(original)

    generated_rows = []
    added = updated = already_exists = 0
    for rec in air_records:
        hostname = rec["hostname"].strip()
        key = device_identity.short_key(hostname)
        production_values = rec["production_values"]
        row = [""] * column_count
        row[indexes["hostname"]] = hostname
        row[indexes["type"]] = "air"
        for column in ("template", "eth0_ip", "netmask", "eth0_gw"):
            row[indexes[column]] = production_values[column]
        row[indexes["eth0_mac"]] = rec.get("mac_norm") or normalize_mac(rec["mac"]) or rec["mac"].strip()
        if method_idx is not None:
            row[method_idx] = "ztp"
        if sn_idx is not None and rec.get("sn"):
            row[sn_idx] = device_identity.normalize_sn(rec["sn"], allow_empty=True)
        generated_rows.append(row)
        previous = previous_air.get(key)
        if previous is None:
            added += 1
        elif previous == row:
            already_exists += 1
        else:
            updated += 1

    new_rows = [rows[0], *non_air_rows, *generated_rows]
    return new_rows, (added, updated, already_exists)


def write_private_inventory(destination, source, air_records=None):
    """Publish only a new, project-private preparation file, never live output."""
    source = os.path.realpath(source)
    parent, filename = os.path.split(destination)
    prefix = ".load-inventory-"
    if (not os.path.isabs(destination) or os.path.normpath(destination) != destination
            or "\\" in destination or filename != "02-devices_config.csv"
            or os.path.dirname(parent) != os.path.dirname(source)
            or not os.path.basename(parent).startswith(prefix)
            or len(os.path.basename(parent)) == len(prefix)
            or os.path.realpath(parent) != parent):
        raise ValueError("private inventory destination is outside its authority")
    identity = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_uid)
    def read_source():
        descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or not 0 < before.st_size <= 64 * 1024 * 1024):
                raise ValueError("private inventory source is not a bounded regular file")
            content = stream.read(64 * 1024 * 1024 + 1)
            after = os.fstat(stream.fileno())
        fingerprint = lambda item: (identity(item), item.st_size, item.st_mtime_ns,
                                     item.st_ctime_ns, item.st_nlink)
        if (len(content) != before.st_size or fingerprint(before) != fingerprint(after)
                or fingerprint(after) != fingerprint(os.lstat(source))):
            raise ValueError("private inventory source changed while reading")
        return content, fingerprint(after)
    metadata = os.lstat(parent)
    if (not stat.S_ISDIR(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o700
            or metadata.st_uid != os.geteuid()):
        raise ValueError("private inventory directory must be owned 0700")
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temporary = ".inventory-" + secrets.token_hex(12)
    created = False
    published = False
    held = None
    try:
        if identity(os.fstat(directory)) != identity(metadata):
            raise ValueError("private inventory directory changed")
        try:
            os.stat(filename, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("private inventory destination already exists")
        payload, source_identity = read_source()
        original = payload
        if air_records is not None:
            rows = list(csv.reader(io.StringIO(payload.decode("utf-8-sig"))))
            updated, _counts = _updated_air_inventory_rows(rows, air_records, source)
            if updated != rows:
                rendered = io.StringIO(newline="")
                csv.writer(rendered).writerows(updated)
                payload = rendered.getvalue().encode("utf-8")
        if read_source() != (original, source_identity):
            raise ValueError("private inventory customer source changed")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
        created = True
        held = os.fstat(descriptor)
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            held = os.fstat(stream.fileno())
        if identity(os.lstat(parent)) != identity(metadata) or os.path.realpath(parent) != parent:
            raise ValueError("private inventory directory changed before publication")
        os.link(temporary, filename, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        published = True
        os.unlink(temporary, dir_fd=directory)
        created = False
        final = os.stat(filename, dir_fd=directory, follow_symlinks=False)
        if (identity(final) != identity(held) or final.st_nlink != 1
                or final.st_size != len(payload)
                or identity(os.lstat(parent)) != identity(metadata)):
            raise ValueError("private inventory publication identity changed")
    except BaseException:
        for name, owned in ((temporary, created), (filename, published)):
            if owned:
                try:
                    present = os.stat(name, dir_fd=directory, follow_symlinks=False)
                    if held is not None and (present.st_dev, present.st_ino) == (held.st_dev, held.st_ino):
                        os.unlink(name, dir_fd=directory)
                except FileNotFoundError:
                    pass
        raise
    finally:
        os.close(directory)

# ── 验证 ──────────────────────────────────────────────────────────────────────

def validate(all_records):
    errors           = []
    seen_full_iface  = {}
    seen_full_device = {}
    seen_hn_iface    = {}
    seen_ips         = {}
    seen_macs        = {}
    seen_sns         = {}
    valid            = []
    eth_prod_records = [
        r for r in all_records
        if str(r.get("type") or "eth").strip().casefold() in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}
        and r.get("hostname")
    ]

    for rec in all_records:
        src, hostname, ip, mac_raw = rec["src"], rec["hostname"], rec["ip"], rec["mac"]
        iface = rec["iface"]

        hostname_clean = str(hostname or "").strip()
        if not hostname_clean:
            errors.append(f"  {src}：hostname 为空")
            continue
        if not _SAFE_DHCP_NAME_RE.fullmatch(hostname_clean):
            errors.append(
                f"  {src}：hostname 含不安全字符，不能写入 DHCP 配置：{hostname!r}"
            )
            continue
        rec_type = str(rec.get("type") or "eth").strip().casefold()
        iface_key = iface.strip().casefold()
        full_hn_key = hostname_clean.casefold()
        full_iface_key = (full_hn_key, iface_key)
        if full_iface_key in seen_full_iface:
            errors.append(
                f"  {src} [{hostname_clean}/{iface}]：与 {seen_full_iface[full_iface_key]} hostname 重复"
            )
            continue
        if full_hn_key in seen_full_device:
            prev_type, prev_src = seen_full_device[full_hn_key]
            if rec_type != prev_type or src != prev_src:
                errors.append(
                    f"  {src} [{hostname_clean}/{iface}]：与 {prev_src} hostname 重复"
                )
                continue
        seen_full_iface[full_iface_key] = src
        seen_full_device.setdefault(full_hn_key, (rec_type, src))
        hn_key = (
            f"{_network_domain(rec.get('type', 'eth'))}|"
            f"{device_identity.short_key(hostname_clean)}|"
            f"{iface_key}"
        )
        if hn_key in seen_hn_iface:
            errors.append(f"  {src} [{hostname_clean}/{iface}]：与 {seen_hn_iface[hn_key]} 重复")
            continue
        seen_hn_iface[hn_key] = src
        dynamic = bool(rec.get("dynamic"))
        ip_missing = not ip or ip.upper() == "NA"
        mac = normalize_mac(mac_raw or "")
        mac_missing = mac == ""
        if not ip_missing and not valid_ip(ip):
            errors.append(f"  {src} [{hostname}]：IP 格式无效 '{ip}'")
            continue
        if not dynamic and not ip_missing:
            ip_key = ip.strip()
            if ip_key in seen_ips:
                previous = seen_ips[ip_key]
                if not _production_air_pair(
                    previous, rec, production_records=eth_prod_records,
                ):
                    errors.append(
                        f"  {src} [{hostname}]：IP {ip_key} 与 {previous['src']} 重复"
                    )
                    continue
            else:
                seen_ips[ip_key] = rec

        sn_raw = str(rec.get("sn") or "").strip()
        sn_norm = ""
        if sn_raw:
            try:
                sn_norm = device_identity.normalize_sn(sn_raw, allow_empty=True)
            except ValueError as exc:
                errors.append(f"  {src} [{hostname}]：SN 格式无效 {sn_raw!r} ({exc})")
                continue
            if sn_norm and iface_key == "eth0":
                if sn_norm in seen_sns:
                    errors.append(
                        f"  {src} [{hostname}]：SN {sn_norm} 与 {seen_sns[sn_norm]} 重复"
                    )
                    continue
                seen_sns[sn_norm] = src

        # MAC 未知且无 SN 时是受支持的 staged-onboarding 状态；
        # 若填写了有效 SN（REQ24），设备进入 identified 状态（NVOS 走 Option 61，Cumulus 走子网 range）。
        if mac_missing:
            rec["mac_norm"] = ""
            rec["sn_norm"] = sn_norm
            if sn_norm and iface_key == "eth0":
                rec["identity_pending"] = False
                rec["sn_only"] = True
            else:
                rec["identity_pending"] = True
                rec["pending_reason"] = "mac_missing"
            valid.append(rec)
            continue

        if mac is None:
            errors.append(f"  {src} [{hostname}]：MAC 格式无效 '{mac_raw}'")
            continue

        if mac in seen_macs:
            errors.append(f"  {src} [{hostname}]：MAC {mac} 与 {seen_macs[mac]} 重复")
            continue
        seen_macs[mac] = src

        rec["mac_norm"] = mac
        rec["sn_norm"] = sn_norm
        rec["sn_only"] = False
        valid.append(rec)

    return valid, errors


def validate_records_against_subnets(records, subnets):
    """Require in-scope static reservations to match a declared DHCP network.

    Merely checking that an address is contained by a broad subnet is unsafe:
    a /26 device can appear to belong to a mistakenly declared /25 pool while
    using a different broadcast address and gateway.  Compare the complete
    interface network instead.
    """
    declared = [item["_network"] for item in subnets]
    errors = []
    for rec in records:
        if rec.get("dynamic"):
            continue
        ip_text = str(rec.get("ip") or "").strip()
        mask_text = str(rec.get("netmask") or "").strip()
        context = f"{rec['src']} [{rec['hostname']}/{rec['iface']}]"
        if not ip_text or ip_text.upper() == "NA":
            continue
        try:
            address = ipaddress.ip_address(ip_text)
        except ValueError:
            # validate() reports this with the original CSV context.
            continue
        containing = [network for network in declared if address in network]
        # An address outside every subnet served by this dhcpd is a planned
        # *final* management address.  It deliberately receives a transit
        # dynamic lease here, so its final netmask is not a DHCP reservation
        # gate in this generator.
        if not containing:
            continue
        if not mask_text or mask_text.upper() == "NA":
            errors.append(f"  {context}：缺少 netmask，无法确认 DHCP subnet")
            continue
        try:
            planned = ipaddress.ip_interface(f"{ip_text}/{mask_text}").network
        except ValueError as exc:
            errors.append(f"  {context}：IP/netmask 无效 {ip_text}/{mask_text} ({exc})")
            continue
        if planned not in containing:
            errors.append(
                f"  {context}：设备网络 {planned} 与已声明的 "
                f"{', '.join(str(item) for item in containing)} 掩码不一致"
            )
    return errors


def plan_dhcp_assignments(records, subnets, *, versions=None):
    """Select fixed, transit-dynamic, SN-dynamic, or pending behavior for each interface."""
    errors = []
    subnet_by_net = {str(item["_network"]): item for item in subnets if "_network" in item}
    spx_diff = _spx_version_differs_from_eth(versions or {})

    for rec in records:
        rec.pop("served_subnet", None)
        rec.pop("option61_sn", None)
        rec.pop("_host_provision_url", None)
        rec.pop("_host_bootfile_name", None)
        ip_text = str(rec.get("ip") or "").strip()
        address = None
        if ip_text and ip_text.upper() != "NA" and valid_ip(ip_text):
            address = ipaddress.ip_address(ip_text)
        matches = [item for item in subnets
                   if address is not None and address in item["_network"]]
        if len(matches) > 1:
            errors.append(
                f"  {rec['src']} [{rec['hostname']}/{rec['iface']}]："
                f"计划 IP {ip_text} 同时匹配多个 DHCP subnet"
            )
            continue
        if matches:
            subnet = matches[0]
            rec["served_subnet"] = str(subnet["_network"])
            if not rec.get("dynamic"):
                start = ipaddress.ip_address(subnet["range_start"])
                end = ipaddress.ip_address(subnet["range_end"])
                if start <= address <= end:
                    errors.append(
                        f"  {rec['src']} [{rec['hostname']}/{rec['iface']}]："
                        f"计划静态 IP {ip_text} 落入 {subnet['_network']} 的动态 range "
                        f"{start}-{end}"
                    )
                    continue

        rec_type = str(rec.get("type") or "").strip().casefold()
        if rec.get("identity_pending"):
            rec["dhcp_assignment"] = "identity_pending"
        elif rec.get("sn_only"):
            if rec_type in {"ib", "nvl"}:
                rec["option61_sn"] = rec["sn_norm"]
                if not matches:
                    rec["dhcp_assignment"] = "transit_dynamic"
                    rec["transit_reason"] = (
                        "planned_ip_missing" if address is None
                        else "planned_ip_outside_served_subnets"
                    )
                else:
                    rec["dhcp_assignment"] = "fixed"
                    rec["_host_bootfile_name"] = matches[0].get("bootfile_name") or ""
            else:
                if not matches or not str(matches[0].get("range_start") or "").strip() or not str(matches[0].get("range_end") or "").strip():
                    errors.append(
                        f"  {rec['src']} [{rec['hostname']}/{rec['iface']}]："
                        "纯 SN Cumulus 设备需通过所属 DHCP 子网动态池 range 获取临时引导 IP，"
                        "但计划 IP 未匹配到含有效动态 range 的 DHCP 子网"
                    )
                    continue
                rec["dhcp_assignment"] = "dynamic_range"
        elif rec.get("dynamic"):
            rec["dhcp_assignment"] = "dynamic_known"
        elif not matches:
            rec["dhcp_assignment"] = "transit_dynamic"
            rec["transit_reason"] = (
                "planned_ip_missing" if address is None
                else "planned_ip_outside_served_subnets"
            )
        else:
            rec["dhcp_assignment"] = "fixed"

    # Evaluate per-subnet ETH vs SPX version mixing & REQ24 pure-SN Cumulus hard gate.
    for subnet in subnets:
        net_str = str(subnet.get("_network") or "")
        if not net_str:
            continue
        sub_recs = [r for r in records if r.get("served_subnet") == net_str]
        has_eth = any(str(r.get("type") or "").casefold() in {"eth", "eth_spx"} for r in sub_recs)
        has_spx = any(str(r.get("type") or "").casefold() in device_identity.SPX_TYPES for r in sub_recs)
        mixed_ver = bool(has_eth and has_spx and spx_diff)
        subnet["_mixed_cumulus_versions"] = mixed_ver
        subnet["_spx_only_distinct_version"] = bool(has_spx and not has_eth and spx_diff)

        if mixed_ver:
            for r in sub_recs:
                rtype = str(r.get("type") or "").casefold()
                if rtype in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"} and r.get("sn_only"):
                    errors.append(
                        f"  {r['src']} [{r['hostname']}/{r['iface']}]："
                        f"生产子网 {net_str} 同时包含不同目标 Cumulus 版本的 eth({versions['eth']}) "
                        f"与 spx({versions['spx']}) 设备（未知 MAC 不下发默认启动 URL），"
                        "硬门禁拒绝未填 eth0_mac 的纯 SN Cumulus 设备；请补齐 eth0_mac，或拆分子网/统一版本"
                    )

    if spx_diff:
        for rec in records:
            if not _is_host_declared(rec):
                continue
            rtype = str(rec.get("type") or "").casefold()
            sub = subnet_by_net.get(rec.get("served_subnet") or "")
            if sub is None:
                continue
            if rtype in device_identity.SPX_TYPES and sub.get("spx_provision_url"):
                rec["_host_provision_url"] = sub["spx_provision_url"]
            elif rtype in {"eth", "eth_spx"} and sub.get("_mixed_cumulus_versions") and sub.get("cumulus_provision_url"):
                rec["_host_provision_url"] = sub["cumulus_provision_url"]

    return errors


def records_for_deployment_scope(records, deployment_scope):
    """Return the exact device-interface inventory published for one scope."""
    scope = str(deployment_scope or "").strip().casefold()
    if scope == "all":
        return list(records)
    if scope == "air":
        return [
            item for item in records
            if str(item.get("type") or "").strip().casefold() == "air"
        ]
    if scope == "prod":
        return [
            item for item in records
            if str(item.get("type") or "").strip().casefold() != "air"
        ]
    raise ValueError(f"unsupported deployment scope: {deployment_scope!r}")


def records_for_release_scope(
    records, *, deployment_scope="all", switch_scope="all",
):
    """Filter DHCP inventory by environment and selected switch family."""
    scoped = records_for_deployment_scope(records, deployment_scope)
    families = {
        "all": {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air", "ib", "nvl"},
        "eth": {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air"},
        "ib": {"ib"},
        "nvl": {"nvl"},
    }
    allowed = families.get(str(switch_scope or "").strip().casefold())
    if allowed is None:
        raise ValueError(f"unsupported switch scope: {switch_scope!r}")
    return [
        item for item in scoped
        if str(item.get("type") or "").strip().casefold() in allowed
    ]

# ── 生成输出文件 ──────────────────────────────────────────────────────────────

@contextmanager
def _text_output(path, *, directory_fd=None):
    if directory_fd is None:
        with open(path, "w", encoding="utf-8") as stream:
            yield stream
        return
    descriptor = os.open(
        os.path.basename(path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600, dir_fd=directory_fd,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        yield stream
        stream.flush()
        os.fsync(stream.fileno())


def _default_dhcp_label(rec):
    """Return the single-family ISC DHCP host declaration label for `rec`."""
    hostname = str(rec.get("hostname") or "").strip()
    iface = str(rec.get("iface") or "eth0").strip()
    if rec.get("type") in ("ib", "nvl"):
        return f"{hostname}-{iface}"
    return hostname


def _resolve_dhcp_host_labels(declarations, *, peer_declarations=(), reserved_labels=()):
    """Disambiguate global ISC DHCP `host <label>` collisions across families.

    Single-family non-colliding records keep their exact historical label
    (`<hostname>` for eth/air, `<hostname>-<iface>` for ib/nvl).  When two or
    more declarations across `dhcpd_eth.hosts`, `dhcpd_ib.hosts`, and
    `dhcpd_nvl.hosts` (or preserved host files) would emit the same global
    `host <label>`, colliding declarations are prefixed with their network
    domain (`ib-...` / `nvl-...` / `eth-...`) while `option host-name` retains
    the raw CSV hostname unchanged.
    """
    all_decls = list(declarations) + list(peer_declarations)
    reserved_folded = {str(lbl).strip().casefold() for lbl in (reserved_labels or ()) if str(lbl).strip()}
    base_counts = {}
    for rec in all_decls:
        folded = _default_dhcp_label(rec).casefold()
        base_counts[folded] = base_counts.get(folded, 0) + 1

    used_folded = set(reserved_folded)
    for rec in all_decls:
        base = _default_dhcp_label(rec)
        if base_counts[base.casefold()] == 1 and base.casefold() not in reserved_folded:
            used_folded.add(base.casefold())

    sort_key = lambda rec: (
        _network_domain(rec.get("type", "eth")),
        str(rec.get("hostname") or "").casefold(),
        str(rec.get("iface") or "").casefold(),
        str(rec.get("mac_norm") or ""),
    )
    label_by_id = {}
    for rec in sorted(all_decls, key=sort_key):
        preassigned = rec.get("_dhcp_label")
        if preassigned:
            label_by_id[id(rec)] = preassigned
            used_folded.add(preassigned.casefold())
            continue
        base = _default_dhcp_label(rec)
        if base_counts[base.casefold()] == 1 and base.casefold() not in reserved_folded:
            label_by_id[id(rec)] = base
            continue
        net = _network_domain(rec.get("type", "eth"))
        hostname = str(rec.get("hostname") or "").strip()
        iface = str(rec.get("iface") or "eth0").strip()
        if rec.get("type") in ("ib", "nvl"):
            candidate = f"{net}-{hostname}-{iface}"
        else:
            iface_candidate = f"{hostname}-{iface}"
            candidate = (
                iface_candidate
                if iface_candidate.casefold() not in used_folded
                and iface_candidate.casefold() not in base_counts
                else f"{net}-{base}"
            )
        final_label = candidate
        suffix_idx = 2
        while final_label.casefold() in used_folded:
            final_label = f"{candidate}-{suffix_idx}"
            suffix_idx += 1
        used_folded.add(final_label.casefold())
        label_by_id[id(rec)] = final_label
    return label_by_id


def _assign_dhcp_host_labels(family_records, *, owned_families, reserved_labels=()):
    """Return shallow-copied `family_records` with cross-family `_dhcp_label` bound."""
    owned_decls = [
        rec
        for family in ("eth", "ib", "nvl")
        if family in owned_families
        for rec in family_records.get(family, ())
        if _is_host_declared(rec)
    ]
    label_map = _resolve_dhcp_host_labels(
        owned_decls, reserved_labels=reserved_labels,
    )
    assigned = {}
    for family, recs in family_records.items():
        if family not in owned_families:
            assigned[family] = list(recs)
            continue
        assigned[family] = [
            rec if not _is_host_declared(rec)
            else {**rec, "_dhcp_label": label_map[id(rec)]}
            for rec in recs
        ]
    return assigned


def write_hosts(path, records, *, directory_fd=None):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    declarations = [r for r in records if _is_host_declared(r)]
    label_map = _resolve_dhcp_host_labels(declarations)
    order_key = lambda r: (
        str(r.get("hostname") or "").casefold(),
        str(r.get("iface") or "").casefold(),
        str(r.get("mac_norm") or r.get("sn_norm") or ""),
    )
    production = sorted(
        (r for r in declarations if str(r.get("type") or "").casefold() != "air"),
        key=order_key,
    )
    air = sorted(
        (r for r in declarations if str(r.get("type") or "").casefold() == "air"),
        key=order_key,
    )
    with _text_output(path, directory_fd=directory_fd) as f:
        f.write(f"##### Generated at {now}\n\n")
        for label, grouped in (("Production", production), ("AIR", air)):
            if not grouped:
                continue
            f.write(f"##### {label} reservations\n\n")
            for r in grouped:
                dhcp_label = label_map[id(r)]
                f.write(f"host {dhcp_label} {{\n")
                if r.get("mac_norm"):
                    f.write(f"        hardware ethernet {r['mac_norm']};\n")
                elif r.get("option61_sn"):
                    f.write(f'        option dhcp-client-identifier "NVOS##{r["option61_sn"]}";\n')
                if r.get("dhcp_assignment") == "fixed":
                    f.write(f"        fixed-address {r['ip'].strip()};\n")
                f.write(f"        option host-name \"{r['hostname']}\";\n")
                if r.get("_host_provision_url"):
                    f.write('        if substring(option vendor-class-identifier, 0, 7) = "cumulus"\n')
                    f.write('          or substring(option vendor-class-identifier, 0, 7) = "Cumulus" {\n')
                    f.write(f'                option cumulus-provision-url "{r["_host_provision_url"]}";\n')
                    f.write("        }\n")
                if r.get("option61_sn") and r.get("_host_bootfile_name"):
                    f.write(f'        option bootfile-name "{r["_host_bootfile_name"]}";\n')
                f.write("}\n\n")
        f.write(
            f"##### Production {len(production)} entries; "
            f"AIR {len(air)} entries\n"
        )
    pending = sum(1 for r in records if r.get("identity_pending"))
    suffix = f"，identity_pending {pending} 条未声明" if pending else ""
    print(f"[OK] {os.path.basename(path)}：{len(declarations)} 条记录{suffix}")


def _sha256_file(path, *, directory_fd=None):
    digest = hashlib.sha256()
    if directory_fd is None:
        stream = open(path, "rb")
    else:
        descriptor = os.open(
            os.path.basename(path),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=directory_fd,
        )
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            os.close(descriptor)
            raise OSError(f"unsafe DHCP candidate file: {path}")
        stream = os.fdopen(descriptor, "rb")
    with stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_release_manifest(
    path, records, subnets, output_paths, *, deployment_scope="all",
    switch_scope="all", host_declarations_by_family=None, directory_fd=None,
):
    """Atomically publish machine-readable planned identity/DHCP metadata."""
    devices = []
    for rec in sorted(
            records,
            key=lambda item: (
                item["hostname"].casefold(), item["iface"].casefold(),
                item.get("type", ""),
            )):
        device_type = rec.get("type", "").casefold()
        dev_entry = {
            "hostname": rec["hostname"],
            "type": device_type,
            "platform": "nvos" if device_type in {"ib", "nvl"} else "cumulus",
            "interface": rec["iface"],
            "mac": rec.get("mac_norm") or None,
            "planned_ip": (rec.get("ip") or "").strip() or None,
            "planned_netmask": (rec.get("netmask") or "").strip() or None,
            "identity_state": (
                "identity_pending" if rec.get("identity_pending") else "identified"
            ),
            "pending_reason": rec.get("pending_reason"),
            "dhcp_assignment": rec.get("dhcp_assignment"),
            "host_declared": _is_host_declared(rec),
            "fixed_address": (
                (rec.get("ip") or "").strip()
                if rec.get("dhcp_assignment") == "fixed" else None
            ),
            "served_subnet": rec.get("served_subnet"),
            "transit_reason": rec.get("transit_reason"),
            "source": rec.get("src"),
        }
        if rec.get("sn_norm"):
            dev_entry["sn"] = rec["sn_norm"]
        devices.append(dev_entry)
    subnet_items = [{
        "shared_network": item["shared_network"],
        "network": str(item["_network"]),
        "range_start": item["range_start"],
        "range_end": item["range_end"],
        "routers": item["routers"],
        "ztp_service_ip": item.get("ztp_service_ip") or None,
        "cumulus_profile": item.get("cumulus_profile"),
        "nvos_ztp": item.get("nvos_ztp"),
        "cumulus_provision_url": item.get("cumulus_provision_url") or None,
        "nvos_bootfile_name": item.get("bootfile_name") or None,
        "cumulus_ztp_enabled": bool(item.get("cumulus_provision_url")),
        "nvos_ztp_enabled": bool(item.get("bootfile_name")),
    } for item in subnets]
    release_basis = {
        "schema_version": 1,
        "deployment_scope": deployment_scope,
        "switch_scope": switch_scope,
        "subnets": subnet_items,
        "devices": devices,
        "platform_routing": {
            "cumulus": "option60-prefix:cumulus/Cumulus -> option239",
            "nvos": "option61-prefix:NVOS##, option77-fallback:NVOS-ZTP -> option67",
            "unknown": "lease-only-no-ztp",
        },
    }
    canonical = json.dumps(
        release_basis, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    counts = {
        "inventory_interfaces": len(devices),
        "host_declarations": sum(item["host_declared"] for item in devices),
        "identity_pending": sum(
            item["identity_state"] == "identity_pending" for item in devices
        ),
        "fixed": sum(item["dhcp_assignment"] == "fixed" for item in devices),
        "transit_dynamic": sum(
            item["dhcp_assignment"] == "transit_dynamic" for item in devices
        ),
        "dynamic_known": sum(
            item["dhcp_assignment"] == "dynamic_known" for item in devices
        ),
    }
    if host_declarations_by_family is not None:
        counts["host_declarations_by_family"] = {
            family: int(host_declarations_by_family[family])
            for family in ("eth", "ib", "nvl")
        }
    manifest = {
        **release_basis,
        "release_id": hashlib.sha256(canonical).hexdigest()[:20],
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "counts": counts,
        "outputs": {
            os.path.basename(item): {
                "sha256": _sha256_file(item, directory_fd=directory_fd)
            }
            for item in output_paths
        },
    }
    if directory_fd is None:
        directory = os.path.dirname(os.path.realpath(path))
        os.makedirs(directory, exist_ok=True)
        fd, temporary = tempfile.mkstemp(
            prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=directory
        )
    else:
        temporary = f".{os.path.basename(path)}.{secrets.token_hex(16)}.tmp"
        fd = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=directory_fd,
        )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(manifest, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            if directory_fd is not None:
                stream.flush()
                os.fsync(stream.fileno())
        if directory_fd is None:
            os.chmod(temporary, 0o644)
            os.replace(temporary, os.path.realpath(path))
        else:
            os.replace(
                temporary, os.path.basename(path),
                src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
            )
            os.fsync(directory_fd)
    except BaseException:
        if directory_fd is None:
            if os.path.exists(temporary):
                os.unlink(temporary)
        else:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
        raise
    print(
        f"[OK] {os.path.basename(path)}：release_id={manifest['release_id']}，"
        f"identity_pending={counts['identity_pending']}"
    )
    return manifest


_HOST_DECLARATION_RE = re.compile(
    r"(?m)^\s*host\s+([A-Za-z0-9][A-Za-z0-9._-]*)\s*\{\s*$"
)


def _read_preserved_host_labels(path):
    """Return all declared `host <label>` identifiers in a preserved host file."""
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise OSError("platform cannot bind scoped DHCP preserved host file")

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    try:
        info = os.lstat(path)
    except OSError as exc:
        raise OSError(
            f"scoped DHCP generation requires preserved host file {path}: {exc}"
        ) from exc
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise OSError(
            f"scoped DHCP preserved host file must be single-link regular: {path}"
        )
    try:
        descriptor = os.open(
            path, os.O_RDONLY | nofollow | os.O_NONBLOCK | os.O_CLOEXEC,
        )
    except OSError as exc:
        raise OSError(f"scoped DHCP preserved host file changed: {path}: {exc}") from exc
    with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                or identity(opened) != identity(info)):
            raise OSError(f"scoped DHCP preserved host file changed: {path}")
        text = stream.read()
        after = os.fstat(stream.fileno())
        visible = os.lstat(path)
        if (identity(after) != identity(opened)
                or identity(visible) != identity(after)):
            raise OSError(f"scoped DHCP preserved host file changed: {path}")
    return _HOST_DECLARATION_RE.findall(text)


_LAST_PRESERVED_HOST_LABELS = []


def _count_preserved_host_declarations(path):
    """Count declarations in a host file owned by another switch family."""
    labels = _read_preserved_host_labels(path)
    _LAST_PRESERVED_HOST_LABELS.extend(labels)
    return len(labels)


def _candidate_mode(candidate, target, default=0o644):
    """Retain an existing output mode without touching its inode before commit."""
    try:
        current = os.lstat(target)
    except FileNotFoundError:
        mode = default
    else:
        if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1:
            raise OSError(f"DHCP output must be a single-link regular file: {target}")
        mode = stat.S_IMODE(current.st_mode)
    os.chmod(candidate, mode)


def _publish_dhcp_candidates(candidates, transaction_dir, *, parent_fd=None):
    """Publish one set through pinned directories, restoring it on failure."""
    if not candidates:
        raise OSError("DHCP publication has no candidates")
    parent = os.path.dirname(candidates[0][1])
    if (os.path.dirname(transaction_dir) != parent
            or any(os.path.dirname(candidate) != transaction_dir
                   or os.path.dirname(target) != parent
                   for candidate, target in candidates)):
        raise OSError("DHCP publication paths do not share the pinned parent")
    own_parent_fd = parent_fd is None
    if own_parent_fd:
        parent_fd = os.open(
            parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
    transaction_fd = backup_fd = None
    parent_identity = os.fstat(parent_fd)

    def check_visible_parent():
        named = os.lstat(parent)
        if (not stat.S_ISDIR(named.st_mode)
                or (named.st_dev, named.st_ino)
                != (parent_identity.st_dev, parent_identity.st_ino)):
            raise OSError("DHCP publication parent changed during transaction")

    states = []
    try:
        check_visible_parent()
        transaction_fd = os.open(
            os.path.basename(transaction_dir),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent_fd,
        )
        os.mkdir("backup", 0o700, dir_fd=transaction_fd)
        backup_fd = os.open(
            "backup", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=transaction_fd,
        )
        for index, (candidate, target) in enumerate(candidates):
            check_visible_parent()
            candidate_name = os.path.basename(candidate)
            target_name = os.path.basename(target)
            backup_name = f"{index}-{target_name}"
            staged = os.stat(candidate_name, dir_fd=transaction_fd,
                             follow_symlinks=False)
            if not stat.S_ISREG(staged.st_mode) or staged.st_nlink != 1:
                raise OSError(f"unsafe DHCP candidate: {candidate}")
            try:
                previous = os.stat(target_name, dir_fd=parent_fd,
                                   follow_symlinks=False)
            except FileNotFoundError:
                existed = False
            else:
                if not stat.S_ISREG(previous.st_mode) or previous.st_nlink != 1:
                    raise OSError(f"unsafe DHCP output: {target}")
                existed = True
            state = {
                "target": target_name,
                "backup": backup_name,
                "existed": existed,
                "installed": False,
            }
            states.append(state)
            # The held dir_fds, not the visible-path check, prevent a rebound
            # parent pathname from redirecting either half of this rename.
            if existed:
                os.replace(target_name, backup_name,
                           src_dir_fd=parent_fd, dst_dir_fd=backup_fd)
            try:
                os.replace(candidate_name, target_name,
                           src_dir_fd=transaction_fd, dst_dir_fd=parent_fd)
                state["installed"] = True
            except BaseException:
                try:
                    os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError:
                    if existed:
                        os.replace(backup_name, target_name,
                                   src_dir_fd=backup_fd, dst_dir_fd=parent_fd)
                raise
            check_visible_parent()
        os.fsync(parent_fd)
        check_visible_parent()
    except BaseException:
        rollback_errors = []
        for state in reversed(states):
            target = state["target"]
            backup = state["backup"]
            try:
                if state["installed"]:
                    try:
                        os.unlink(target, dir_fd=parent_fd)
                    except FileNotFoundError:
                        pass
                if state["existed"]:
                    try:
                        os.stat(backup, dir_fd=backup_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        os.replace(backup, target,
                                   src_dir_fd=backup_fd, dst_dir_fd=parent_fd)
            except OSError as rollback_exc:
                rollback_errors.append(f"{target}: {rollback_exc}")
        if rollback_errors:
            raise OSError(
                "DHCP candidate publication failed and rollback was incomplete: "
                + "; ".join(rollback_errors)
            )
        raise
    finally:
        if backup_fd is not None:
            os.close(backup_fd)
        if transaction_fd is not None:
            os.close(transaction_fd)
        if own_parent_fd:
            os.close(parent_fd)


def _remove_dhcp_stage(parent_fd, transaction_dir):
    """Remove only the stage beneath the held output parent, never a rebound path."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    def remove_children(directory_fd):
        for name in os.listdir(directory_fd):
            child = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if stat.S_ISDIR(child.st_mode):
                child_fd = os.open(name, flags, dir_fd=directory_fd)
                try:
                    remove_children(child_fd)
                finally:
                    os.close(child_fd)
                os.rmdir(name, dir_fd=directory_fd)
            else:
                os.unlink(name, dir_fd=directory_fd)

    name = os.path.basename(transaction_dir)
    stage_fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        remove_children(stage_fd)
    finally:
        os.close(stage_fd)
    os.rmdir(name, dir_fd=parent_fd)


def _prepare_dhcp_output_transaction(*, family_records, switch_scope):
    """Allocate paths and preserved-family metadata for one generation."""
    targets = {
        "conf": os.path.realpath(OUTPUT_CONF),
        "eth": os.path.realpath(OUTPUT_ETH),
        "ib": os.path.realpath(OUTPUT_IB),
        "nvl": os.path.realpath(OUTPUT_NVL),
        "manifest": os.path.realpath(OUTPUT_MANIFEST),
    }
    parent = os.path.dirname(targets["conf"])
    for target in targets.values():
        if os.path.dirname(target) != parent:
            raise OSError("DHCP outputs must share one transaction directory")
    owned_families = (
        {"eth", "ib", "nvl"} if switch_scope == "all" else {switch_scope}
    )
    declaration_counts = {}
    _LAST_PRESERVED_HOST_LABELS.clear()
    for family in ("eth", "ib", "nvl"):
        if family in owned_families:
            declaration_counts[family] = sum(
                _is_host_declared(item) for item in family_records[family]
            )
        else:
            declaration_counts[family] = _count_preserved_host_declarations(
                targets[family]
            )
    preserved_labels = tuple(_LAST_PRESERVED_HOST_LABELS)

    parent_fd = os.open(
        parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
    )
    try:
        named = os.lstat(parent)
        pinned = os.fstat(parent_fd)
        if (not stat.S_ISDIR(named.st_mode)
                or (named.st_dev, named.st_ino) != (pinned.st_dev, pinned.st_ino)):
            raise OSError("DHCP output parent changed before transaction")
    except BaseException:
        os.close(parent_fd)
        raise
    stage_name = None
    try:
        # Allocate under the held parent: a pathname rebound after the check
        # above must not create even an empty stage in the replacement tree.
        for _ in range(10):
            candidate_name = f".dhcp-generate-{secrets.token_hex(16)}"
            try:
                os.mkdir(candidate_name, 0o700, dir_fd=parent_fd)
            except FileExistsError:
                continue
            stage_name = candidate_name
            break
        if stage_name is None:
            raise OSError("could not allocate DHCP stage directory")
        transaction_dir = os.path.join(parent, stage_name)
        staged = os.stat(stage_name, dir_fd=parent_fd, follow_symlinks=False)
        named = os.lstat(parent)
        pinned = os.fstat(parent_fd)
        if (not stat.S_ISDIR(staged.st_mode)
                or not stat.S_ISDIR(named.st_mode)
                or (named.st_dev, named.st_ino) != (pinned.st_dev, pinned.st_ino)):
            raise OSError("DHCP output parent changed during stage allocation")
    except BaseException:
        try:
            if stage_name is not None:
                _remove_dhcp_stage(parent_fd, os.path.join(parent, stage_name))
        finally:
            os.close(parent_fd)
        raise
    stage = {
        label: os.path.join(transaction_dir, os.path.basename(target))
        for label, target in targets.items()
    }
    manifest_outputs = tuple(
        stage[label] if label == "conf" or label in owned_families
        else targets[label]
        for label in ("conf", "eth", "ib", "nvl")
    )
    publish = [(stage["conf"], targets["conf"])]
    publish.extend(
        (stage[family], targets[family])
        for family in ("eth", "ib", "nvl")
        if family in owned_families
    )
    publish.append((stage["manifest"], targets["manifest"]))
    return {
        "directory": transaction_dir,
        "parent_fd": parent_fd,
        "targets": targets,
        "stage": stage,
        "owned_families": owned_families,
        "declaration_counts": declaration_counts,
        "preserved_labels": preserved_labels,
        "manifest_outputs": manifest_outputs,
        "publish": publish,
    }


_CANDIDATE_FILES = (
    "dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts",
    "dhcpd_nvl.hosts", "dhcp-release-manifest.json",
)


def _private_candidate_location(candidate_dir):
    """Return the canonical project location a LOAD candidate must occupy."""
    if not isinstance(candidate_dir, str) or not os.path.isabs(candidate_dir):
        raise ValueError("--candidate-dir requires an absolute project path")
    candidate_dir = os.path.normpath(candidate_dir)
    project_root = os.path.join(os.path.realpath(HTTP_ROOT), "DAY0-Prepare")
    # R-016 §5.1 (R16-06): the current project is DAY0-Prepare/activate-project's, not the directory of the
    # resolved 01-global.yaml (a user link may take that outside the project, R-014 第 3 条).
    active = active_project_dir(HTTP_ROOT)
    if active is None:
        raise ValueError("DHCP candidate has no canonical current project")
    project = os.fspath(active)
    project_name = os.path.basename(project)
    if os.path.dirname(project) != project_root:
        raise ValueError("DHCP candidate has no canonical current project")
    output = os.path.join(project, "99-output-dhcp")
    candidate_name = os.path.basename(candidate_dir)
    if (not re.fullmatch(r"\.load-dhcp-candidate-[A-Za-z0-9-]{8,64}", candidate_name)
            or os.path.normpath(os.path.dirname(candidate_dir)) !=
            os.path.normpath(os.path.join(
                HTTP_ROOT, "DAY0-Prepare", project_name, "99-output-dhcp",
            ))
            or os.path.realpath(os.path.dirname(candidate_dir)) != output):
        raise ValueError("DHCP candidate must be in current project 99-output-dhcp")
    for label, public in (
        ("conf", OUTPUT_CONF), ("eth", OUTPUT_ETH),
        ("ib", OUTPUT_IB), ("nvl", OUTPUT_NVL),
        ("manifest", OUTPUT_MANIFEST),
    ):
        expected = "dhcp-release-manifest.json" if label == "manifest" else (
            "dhcpd.conf" if label == "conf" else f"dhcpd_{label}.hosts"
        )
        if os.path.realpath(public) != os.path.join(output, expected):
            raise ValueError(f"DHCP {label} publication does not belong to project")
    return candidate_dir, project_root, project_name, candidate_name


def _require_private_candidate_before_inputs(candidate_dir):
    """Exit 2 before any input is read unless the candidate is LOAD-owned.

    The CLI contract: a foreign, alias, non-private, foreign-owned or occupied
    candidate is a usage error (exit 2) that leaves every file untouched.
    """
    try:
        candidate_dir = _private_candidate_location(candidate_dir)[0]
    except ValueError as exc:
        print(f"[ERROR] DHCP candidate directory is not a protected output sibling: {exc}",
              file=sys.stderr)
        sys.exit(2)
    try:
        info = os.lstat(candidate_dir)
        occupied = (stat.S_ISDIR(info.st_mode)
                    and bool(os.listdir(candidate_dir)))
    except OSError as exc:
        print(f"[ERROR] DHCP candidate directory unavailable: {exc}", file=sys.stderr)
        sys.exit(2)
    if (not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.geteuid()
            or occupied):
        print("[ERROR] DHCP candidate directory is not a protected output sibling",
              file=sys.stderr)
        sys.exit(2)


@contextmanager
def _held_private_candidate(candidate_dir):
    """Pin one empty LOAD-owned directory in the current canonical project.

    No path-based output write is allowed after this validation: a same-UID
    rename or symlink rebound can at most detach the held directory, not send
    bytes to the replacement pathname.
    """
    candidate_dir, project_root, project_name, candidate_name = (
        _private_candidate_location(candidate_dir)
    )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as descriptors:
        projects_fd = os.open(project_root, flags)
        descriptors.callback(os.close, projects_fd)
        project_fd = os.open(project_name, flags, dir_fd=projects_fd)
        descriptors.callback(os.close, project_fd)
        output_fd = os.open("99-output-dhcp", flags, dir_fd=project_fd)
        descriptors.callback(os.close, output_fd)
        candidate_fd = os.open(candidate_name, flags, dir_fd=output_fd)
        descriptors.callback(os.close, candidate_fd)
        metadata = os.fstat(candidate_fd)

        def check_visible():
            for visible, held in (
                (os.lstat(project_root), os.fstat(projects_fd)),
                (os.stat(project_name, dir_fd=projects_fd,
                         follow_symlinks=False), os.fstat(project_fd)),
                (os.stat("99-output-dhcp", dir_fd=project_fd,
                         follow_symlinks=False), os.fstat(output_fd)),
                (os.stat(candidate_name, dir_fd=output_fd,
                         follow_symlinks=False), os.fstat(candidate_fd)),
            ):
                if (not stat.S_ISDIR(visible.st_mode)
                        or (visible.st_dev, visible.st_ino) !=
                        (held.st_dev, held.st_ino)):
                    raise OSError("DHCP candidate ancestor changed during generation")

        check_visible()
        if (not stat.S_ISDIR(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) != 0o700
                or os.listdir(candidate_fd)):
            raise OSError("DHCP candidate must be an empty private directory")
        if metadata.st_uid != os.geteuid():
            raise OSError("DHCP candidate directory is not owned by the effective user")
        yield candidate_dir, output_fd, candidate_fd, check_visible


def _candidate_file_bytes(directory_fd, filename):
    descriptor = os.open(
        filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=directory_fd,
    )
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError(f"unsafe DHCP candidate input: {filename}")
        return stream.read()


_PRIOR_OUTPUT_LIMIT = 128 * 1024 * 1024


def _prior_output_bytes(directory_fd, filename):
    """Copy one unselected family's prior hosts from a held regular inode.

    Same rules as the parent load's prior-output copy: single-link regular,
    at most 128 MiB, and the named file must keep one identity from lstat
    through open, every read and the final lstat (A/B/A, growth, rewrite).
    """
    def identity(item):
        return (item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
                item.st_size, item.st_mtime_ns, item.st_ctime_ns)

    info = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_size > _PRIOR_OUTPUT_LIMIT):
        raise OSError(f"unsafe prior DHCP output: {filename}")
    descriptor = os.open(
        filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        dir_fd=directory_fd,
    )
    try:
        if identity(os.fstat(descriptor)) != identity(info):
            raise OSError(f"prior DHCP output changed before copy: {filename}")
        chunks = []
        copied = 0
        while True:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            copied += len(chunk)
            if copied > info.st_size:
                raise OSError(f"prior DHCP output grew during copy: {filename}")
            chunks.append(chunk)
        if (copied != info.st_size
                or identity(os.fstat(descriptor)) != identity(info)
                or identity(os.stat(filename, dir_fd=directory_fd,
                                    follow_symlinks=False)) != identity(info)):
            raise OSError(f"prior DHCP output changed during copy: {filename}")
    finally:
        os.close(descriptor)
    return b"".join(chunks)


def _write_candidate_bytes(directory_fd, filename, content):
    descriptor = os.open(
        filename,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600, dir_fd=directory_fd,
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _prepare_private_dhcp_candidate(
    candidate_dir, *, family_records, scoped_records, subnets,
    deployment_scope, switch_scope,
):
    """Produce a complete, fsynced five-file set without changing flat A."""
    with _held_private_candidate(candidate_dir) as (
        candidate_path, output_fd, candidate_fd, check_visible,
    ):
        try:
            owned = ({"eth", "ib", "nvl"} if switch_scope == "all"
                     else {switch_scope})
            preserved = {}
            preserved_labels = []
            counts = {}
            for family in ("eth", "ib", "nvl"):
                if family in owned:
                    counts[family] = sum(
                        _is_host_declared(row)
                        for row in family_records[family]
                    )
                else:
                    filename = f"dhcpd_{family}.hosts"
                    content = _prior_output_bytes(output_fd, filename)
                    preserved[family] = content
                    prior_labels = _HOST_DECLARATION_RE.findall(
                        content.decode("utf-8")
                    )
                    preserved_labels.extend(prior_labels)
                    counts[family] = len(prior_labels)
            labeled_family_records = _assign_dhcp_host_labels(
                family_records,
                owned_families=owned,
                reserved_labels=preserved_labels,
            )
            nvos_sn_recs = [
                r for r in scoped_records
                if r.get("option61_sn") and r.get("dhcp_assignment") == "fixed"
            ]
            write_dhcpd_conf(
                os.path.join(candidate_path, "dhcpd.conf"), subnets,
                directory_fd=candidate_fd,
                nvos_sn_records=nvos_sn_recs,
            )
            for family in ("eth", "ib", "nvl"):
                filename = f"dhcpd_{family}.hosts"
                path = os.path.join(candidate_path, filename)
                if family in owned:
                    write_hosts(path, labeled_family_records[family],
                                directory_fd=candidate_fd)
                else:
                    _write_candidate_bytes(candidate_fd, filename,
                                           preserved[family])
            manifest_path = os.path.join(
                candidate_path, "dhcp-release-manifest.json",
            )
            manifest = write_release_manifest(
                manifest_path, scoped_records, subnets,
                tuple(os.path.join(candidate_path, name)
                      for name in _CANDIDATE_FILES[:-1]),
                deployment_scope=deployment_scope, switch_scope=switch_scope,
                host_declarations_by_family=counts,
                directory_fd=candidate_fd,
            )
            if set(os.listdir(candidate_fd)) != set(_CANDIDATE_FILES):
                raise OSError("DHCP candidate does not contain exactly five files")
            for filename in _CANDIDATE_FILES[:-1]:
                content = _candidate_file_bytes(candidate_fd, filename)
                if (hashlib.sha256(content).hexdigest()
                        != manifest["outputs"][filename]["sha256"]):
                    raise OSError(f"DHCP candidate hash changed: {filename}")
            receipt = json.loads(_candidate_file_bytes(
                candidate_fd, _CANDIDATE_FILES[-1],
            ))
            if receipt != manifest:
                raise OSError("DHCP candidate manifest changed after generation")
            os.fsync(candidate_fd)
            check_visible()
            print(f"[OK] unpublished DHCP candidate: {candidate_path}")
        except BaseException:
            for filename in os.listdir(candidate_fd):
                if filename in _CANDIDATE_FILES or (
                    filename.startswith(".dhcp-release-manifest.json.")
                    and filename.endswith(".tmp")
                ):
                    try:
                        os.unlink(filename, dir_fd=candidate_fd)
                    except FileNotFoundError:
                        pass
            os.fsync(candidate_fd)
            raise

# ── Subnet 配置 ───────────────────────────────────────────────────────────────

def load_subnet_csv(path, ztp_prefix, port=80, *, http_address=None,
                    ztp_enabled=None, spx_separate_bootstrap=False):
    """Read declarative subnet rows and derive the platform ZTP URLs."""
    if ztp_enabled is not None and type(ztp_enabled) is not bool:
        raise ValueError("global ZTP status must be an explicit boolean")
    ztp_prefix = _validate_ztp_url_prefix(ztp_prefix)
    http_endpoint = (
        validate_service_endpoint(
            http_address, port, field="HTTP service IPv4",
        ) if http_address is not None else None
    )
    required = (
        "shared_network", "subnet", "netmask", "range_start", "range_end",
        "routers", "ztp_service_ip", "cumulus_profile", "nvos_ztp",
    )
    required_values = ("shared_network", "subnet", "netmask", "range_start",
                       "range_end", "routers")
    subnets = []
    errors  = []
    seen_networks = {}
    profile_services = {}
    nvos_service = None
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        reader.fieldnames = [c.strip().lower().replace(" ", "_") for c in (reader.fieldnames or [])]
        duplicate_cols = sorted({c for c in reader.fieldnames if reader.fieldnames.count(c) > 1})
        legacy_cols = sorted(_LEGACY_SUBNET_COLUMNS & set(reader.fieldnames))
        if duplicate_cols:
            print(f"[ERROR] {os.path.basename(path)} 列名重复：{duplicate_cols}")
            sys.exit(1)
        if legacy_cols:
            print(
                f"[ERROR] {os.path.basename(path)} 仍包含已废弃 URL 列：{legacy_cols}；"
                "请改用 ztp_service_ip,cumulus_profile,nvos_ztp"
            )
            sys.exit(1)
        missing_cols = [c for c in required if c not in reader.fieldnames]
        if missing_cols:
            print(f"[ERROR] {os.path.basename(path)} 缺少列：{missing_cols}")
            sys.exit(1)
        for lineno, row in enumerate(reader, start=2):
            row = {k: (v or "").strip() for k, v in row.items()}
            if not any(row.values()):
                continue
            for col in required_values:
                if not row.get(col):
                    errors.append(f"  第 {lineno} 行 {col} 为空")
            profile = row.get("cumulus_profile", "").casefold()
            nvos_ztp = row.get("nvos_ztp", "").casefold()
            service_ip = row.get("ztp_service_ip", "")
            if profile not in {"oob", "oobofoob", "none"}:
                errors.append(
                    f"  第 {lineno} 行 cumulus_profile={profile!r} 无效；"
                    "只允许 oob/oobofoob/none"
                )
            if nvos_ztp not in {"yes", "no"}:
                errors.append(
                    f"  第 {lineno} 行 nvos_ztp={nvos_ztp!r} 无效；只允许 yes/no"
                )
            if ztp_enabled is False and (profile != "none" or nvos_ztp == "yes"):
                errors.append(
                    f"  第 {lineno} 行 cumulus_profile={profile}, "
                    f"nvos_ztp={nvos_ztp} 与 global ZTP disabled 冲突"
                )
            service_address = None
            if service_ip:
                try:
                    endpoint = validate_service_endpoint(
                        service_ip,
                        field=f"第 {lineno} 行 ztp_service_ip",
                    )
                    service_address = endpoint.address
                    service_ip = endpoint.host
                except ValueError:
                    errors.append(
                        f"  第 {lineno} 行 ztp_service_ip={service_ip!r} 不是可用单播地址"
                    )
            if (profile in _CUMULUS_BOOTSTRAP_BY_PROFILE or nvos_ztp == "yes") and not service_ip:
                errors.append(
                    f"  第 {lineno} 行启用了平台 ZTP，但 ztp_service_ip 为空"
                )
            if profile == "none" and nvos_ztp == "no" and service_ip:
                errors.append(
                    f"  第 {lineno} 行未启用任何平台 ZTP，ztp_service_ip 必须为空"
                )
            row["ztp_service_ip"] = service_ip
            row["cumulus_profile"] = profile
            row["nvos_ztp"] = nvos_ztp
            if service_address is not None and (
                profile in _CUMULUS_BOOTSTRAP_BY_PROFILE or nvos_ztp == "yes"
            ) and http_endpoint is None:
                raise ValueError("HTTP service IPv4 must be explicit")
            row["cumulus_provision_url"] = (
                service_url(
                    http_endpoint,
                    f"/{_CUMULUS_BOOTSTRAP_BY_PROFILE[profile]}",
                    prefix=ztp_prefix, channel="dhcp-provision-url",
                )
                if service_address is not None and profile in _CUMULUS_BOOTSTRAP_BY_PROFILE else ""
            )
            row["spx_provision_url"] = (
                service_url(
                    http_endpoint,
                    f"/{_SPX_BOOTSTRAP_BY_PROFILE[profile]}",
                    prefix=ztp_prefix, channel="dhcp-provision-url",
                )
                if spx_separate_bootstrap and service_address is not None and profile in _SPX_BOOTSTRAP_BY_PROFILE else ""
            )
            row["bootfile_name"] = (
                service_url(
                    http_endpoint,
                    "/ztp.json", prefix=ztp_prefix, channel="dhcp-bootfile",
                )
                if service_address is not None and nvos_ztp == "yes" else ""
            )
            if service_ip and profile in _CUMULUS_BOOTSTRAP_BY_PROFILE:
                previous = profile_services.setdefault(profile, (service_ip, lineno))
                if previous[0] != service_ip:
                    errors.append(
                        f"  第 {lineno} 行 cumulus_profile={profile} 使用 {service_ip}，"
                        f"但第 {previous[1]} 行使用 {previous[0]}；同一 profile 只能有一个服务 IP"
                    )
            if service_ip and nvos_ztp == "yes":
                if nvos_service is None:
                    nvos_service = (service_ip, lineno)
                elif nvos_service[0] != service_ip:
                    errors.append(
                        f"  第 {lineno} 行 NVOS ZTP 使用 {service_ip}，但第 "
                        f"{nvos_service[1]} 行使用 {nvos_service[0]}；ztp.json 只能有一个服务 IP"
                    )
            network_name = row.get("shared_network", "")
            if network_name:
                if not _SAFE_DHCP_NAME_RE.fullmatch(network_name):
                    errors.append(
                        f"  第 {lineno} 行 shared_network 含不安全字符："
                        f"{network_name!r}"
                    )
                if network_name in seen_networks:
                    errors.append(
                        f"  第 {lineno} 行 shared_network={network_name} 重复"
                        f"（首次第 {seen_networks[network_name]} 行）；每个三层 subnet "
                        "必须使用独立名称"
                    )
                else:
                    seen_networks[network_name] = lineno
            try:
                network = ipaddress.ip_network(
                    f"{row.get('subnet', '')}/{row.get('netmask', '')}", strict=True
                )
                if network.version != 4:
                    raise ValueError("当前只支持 IPv4")
                row["_network"] = network
                usable = network.hosts()
                first_usable = next(usable, None)
                last_usable = (ipaddress.ip_address(int(network.broadcast_address) - 1)
                               if network.num_addresses > 2 else first_usable)
                start = ipaddress.ip_address(row.get("range_start", ""))
                end = ipaddress.ip_address(row.get("range_end", ""))
                router = ipaddress.ip_address(row.get("routers", ""))
                for label, address in (("range_start", start), ("range_end", end),
                                       ("routers", router)):
                    if address not in network or address in (
                            network.network_address, network.broadcast_address):
                        errors.append(
                            f"  第 {lineno} 行 {label}={address} 不是 {network} 的可用主机地址"
                        )
                if start > end:
                    errors.append(f"  第 {lineno} 行 range_start 大于 range_end")
                elif start <= router <= end:
                    errors.append(
                        f"  第 {lineno} 行 routers={router} 落入动态 range "
                        f"{start}-{end}；网关地址不能分配给客户端"
                    )
                if service_address is not None and service_address in network:
                    if service_address in (network.network_address, network.broadcast_address):
                        errors.append(
                            f"  第 {lineno} 行 ztp_service_ip={service_address} "
                            f"不是 {network} 的可用主机地址"
                        )
                    elif start <= service_address <= end:
                        errors.append(
                            f"  第 {lineno} 行 ztp_service_ip={service_address} 落入动态 "
                            f"range {start}-{end}"
                        )
                if first_usable is None or last_usable is None:
                    errors.append(f"  第 {lineno} 行 subnet={network} 没有可分配主机地址")
            except ValueError as exc:
                errors.append(f"  第 {lineno} 行 subnet/netmask 或地址无效：{exc}")
            subnets.append(row)
    parsed = [(index + 2, item.get("_network")) for index, item in enumerate(subnets)]
    if ztp_enabled is True and not any(
        item.get("cumulus_profile") in _CUMULUS_BOOTSTRAP_BY_PROFILE
        or item.get("nvos_ztp") == "yes"
        for item in subnets
    ):
        errors.append("  global ZTP enabled 但 all rows none/no，未启用任何平台 ZTP")
    for position, (line_a, network_a) in enumerate(parsed):
        if network_a is None:
            continue
        for line_b, network_b in parsed[position + 1:]:
            if network_b is not None and network_a.overlaps(network_b):
                errors.append(
                    f"  第 {line_a}、{line_b} 行 DHCP subnet 重叠：{network_a} / {network_b}"
                )
    if errors:
        print(f"[ERROR] {os.path.basename(path)} 存在问题：")
        for e in errors:
            print(e)
        sys.exit(1)
    return subnets


# ── FB10-D3 / OBS-3 Single-Source ISC-DHCP Fingerprint Log Contract ───────────

ZTP_DHCP_EVENT_CONTRACT = "ZTP_DHCP_EVENT_V1"
ZTP_DHCP_EVENT_MARKER = "ZTP_DHCP_EVENT_V1 "
ZTP_DHCP_OPTION_MAX_BYTES = 128
ZTP_DHCP_ARCH_OPTION_NAME = "client-architecture"
ZTP_DHCP_ARCH_OPTION_CODE = 93
ZTP_DHCP_FINGERPRINT_OPTION_SPECS = (
    (12, "host12_hex", "host-name", "Host Name"),
    (43, "vendor43_hex", "vendor-encapsulated-options", "Vendor Encapsulated Options"),
    (60, "vendor60_hex", "vendor-class-identifier", "Vendor Class Identifier"),
    (61, "client61_hex", "dhcp-client-identifier", "DHCP Client Identifier"),
    (77, "user77_hex", "user-class", "User Class"),
    (93, "arch93_hex", ZTP_DHCP_ARCH_OPTION_NAME, "Client System Architecture"),
)
ZTP_DHCP_FINGERPRINT_FIELD_BY_CODE = {
    code: field_key
    for code, field_key, _opt_name, _label in ZTP_DHCP_FINGERPRINT_OPTION_SPECS
}
ZTP_DHCP_FINGERPRINT_KEYS = tuple(
    field_key for _code, field_key, _opt_name, _label in ZTP_DHCP_FINGERPRINT_OPTION_SPECS
)


def _dhcp_bounded_hex_option_expr(option_name, max_bytes=ZTP_DHCP_OPTION_MAX_BYTES):
    """Build a bounded `<= 128B` ISC-DHCP hex expression defaulting to `"-"` when absent."""
    return (
        'pick-first-value(binary-to-ascii(16, 8, ":", substring('
        f'pick-first-value(option {option_name}, ""), 0, {int(max_bytes)})), "-")'
    )


def _dhcp_fingerprint_concat_fragments():
    """Return ISC `concat(...)` comma-separated fragments for all 6 ZTP options."""
    fragments = []
    for _code, field_key, option_name, _label in ZTP_DHCP_FINGERPRINT_OPTION_SPECS:
        fragments.append(
            f'" {field_key}=", {_dhcp_bounded_hex_option_expr(option_name)}'
        )
    return ", ".join(fragments)


def _dhcp_packet_log_lines(indent="    "):
    """Return a safe, machine-readable request fingerprint log contract (`FB10-D3`).

    DHCP options are arbitrary binary data.  Options 12, 43, 60, 61, 77, and 93
    are capped at 128 bytes and rendered as colon-delimited hexadecimal via
    `binary-to-ascii` instead of being interpolated into syslog as untrusted
    text.  `ztp/tools/ztp_event_timeline.py` decodes printable values, Option 61
    hardware SNs, RFC 3004 user-class, and PXE architecture codes downstream.
    """
    fp_expr = _dhcp_fingerprint_concat_fragments()

    def log_line(known, extra="  "):
        return (
            f'{indent}{extra}log(info, concat('
            f'"{ZTP_DHCP_EVENT_CONTRACT} event=packet msg=", '
            'binary-to-ascii(10, 8, "", option dhcp-message-type), '
            '" mac=", binary-to-ascii(16, 8, ":", substring(hardware, 1, 6)), '
            f'" ip=- known={known}", {fp_expr}));'
        )

    # Avoid `set` here: DHCP variable assignments can be persisted in the
    # lease database.  Two small conditional log expressions keep the lease
    # file clean while still recording whether a host declaration matched.
    return [
        f"{indent}if known {{",
        log_line("1"),
        f"{indent}}} else {{",
        log_line("0"),
        f"{indent}}}",
    ]


def _dhcp_lease_event_lines(indent="    "):
    """Return commit/release/expiry lines used to correlate MAC and lease IP."""
    fp_expr = _dhcp_fingerprint_concat_fragments()
    empty_fp = " ".join(f"{key}=-" for key in ZTP_DHCP_FINGERPRINT_KEYS)
    result = []
    for hook, event, state, msg in (
        ("commit", "commit", "active", "5"),
        ("release", "release", "released", "7"),
        ("expiry", "expiry", "expired", "-"),
    ):
        if hook == "commit":
            log_stmt = (
                f'{indent}  log(info, concat('
                f'"{ZTP_DHCP_EVENT_CONTRACT} event={event} msg={msg} mac=", '
                'binary-to-ascii(16, 8, ":", substring(hardware, 1, 6)), '
                '" ip=", binary-to-ascii(10, 8, ".", leased-address), '
                f'" known=-", {fp_expr}, " lease_state={state}"));'
            )
        else:
            log_stmt = (
                f'{indent}  log(info, concat('
                f'"{ZTP_DHCP_EVENT_CONTRACT} event={event} msg={msg} mac=", '
                'binary-to-ascii(16, 8, ":", substring(hardware, 1, 6)), '
                '" ip=", binary-to-ascii(10, 8, ".", leased-address), '
                f'" known=- {empty_fp} lease_state={state}"));'
            )
        result.extend([
            f"{indent}on {hook} {{",
            log_stmt,
            f"{indent}}}",
        ])
    return result


def write_dhcpd_conf(path, subnets, *, directory_fd=None, nvos_sn_records=()):
    """根据 subnet 列表生成 dhcpd.conf，并按客户端平台互斥下发 ZTP。"""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        f"# dhcpd.conf — Generated at {now}",
        "",
        "default-lease-time 600;",
        "max-lease-time 7200;",
        "ddns-update-style none;",
        "authoritative;",
        "",
        "# RFC 4578 PXE / ZTP client system architecture (Option 93)",
        f"option {ZTP_DHCP_ARCH_OPTION_NAME} code {ZTP_DHCP_ARCH_OPTION_CODE} = string;",
        "",
    ]
    if any(s.get("cumulus_provision_url") or s.get("spx_provision_url") for s in subnets):
        lines.extend([
            "# ZTP of Cumulus switches",
            "option cumulus-provision-url code 239 = text;",
            "",
        ])

    # REQ24: NVOS pure-SN Option 61 (`NVOS##<Product>##<SN>`) class declarations
    nvos_sn_by_subnet = {}
    for rec in sorted(nvos_sn_records or (), key=lambda r: str(r.get("sn_norm") or "")):
        sn_val = str(rec.get("sn_norm") or "").strip().upper()
        served = str(rec.get("served_subnet") or "")
        if not sn_val or not served:
            continue
        cls_name = f"nvos-sn-{sn_val}"
        sfx = f"##{sn_val}"
        lines.extend([
            f'class "{cls_name}" {{',
            '  match if (substring(option dhcp-client-identifier, 0, 6) = "NVOS##"',
            '            or substring(option dhcp-client-identifier, 1, 6) = "NVOS##")',
            f'       and suffix(option dhcp-client-identifier, {len(sfx)}) = "{sfx}";',
            "}",
            "",
        ])
        nvos_sn_by_subnet.setdefault(served, []).append((cls_name, rec))

    # 每个三层 subnet 使用独立的 shared-network。禁止名称重复，避免 ISC DHCP
    # 把多个地址池视为同一二层广播域并跨 subnet 分配地址。
    seen_networks = set()
    for s in subnets:
        network_name = s["shared_network"]
        if network_name in seen_networks:
            raise ValueError(
                f"shared_network={network_name} 重复；每个三层 subnet 必须使用独立名称"
            )
        seen_networks.add(network_name)
        net_key = str(s.get("_network") or "")
        sn_entries = nvos_sn_by_subnet.get(net_key, ())
        lines.append(f"shared-network {network_name} {{")
        lines.append(f"  subnet {s['subnet']} netmask {s['netmask']} {{")
        if sn_entries:
            lines.append("    pool {")
            for cls_name, _rec in sn_entries:
                lines.append(f'      deny members of "{cls_name}";')
            lines.append(f"      range {s['range_start']} {s['range_end']};")
            lines.append("    }")
            for cls_name, rec in sn_entries:
                ip_fixed = rec["ip"].strip()
                lines.append("    pool {")
                lines.append(f'      allow members of "{cls_name}";')
                lines.append(f"      range {ip_fixed} {ip_fixed};")
                lines.append(f'      option host-name "{rec["hostname"]}";')
                if s.get("bootfile_name"):
                    lines.append(f'      option bootfile-name "{s["bootfile_name"]}";')
                lines.append("    }")
        else:
            lines.append(f"    range {s['range_start']} {s['range_end']};")
        lines.append(f"    option routers {s['routers']};")
        lines.extend(_dhcp_packet_log_lines())
        lines.extend(_dhcp_lease_event_lines())
        if s.get("_mixed_cumulus_versions"):
            # P1: Mixed ETH + SPX subnet with different Cumulus versions:
            # known MACs get per-host URLs in dhcpd_eth.hosts; unknown MACs get lease WITHOUT default-url.
            cumulus_url = ""
        elif s.get("_spx_only_distinct_version") and s.get("spx_provision_url"):
            cumulus_url = s["spx_provision_url"]
        else:
            cumulus_url = s.get("cumulus_provision_url", "")
        nvos_bootfile = s.get("bootfile_name", "")
        # Platform branches are mutually exclusive.  Unknown fingerprints get
        # a normal lease but no ZTP boot instruction.  Identity (known/unknown)
        # deliberately does not decide the platform.
        # Keep option 61 and option 77 in separate branches: ISC propagates a
        # missing option as null through `or`, which could hide a valid match.
        if cumulus_url:
            lines.append(
                '    if substring(option vendor-class-identifier, 0, 7) = "cumulus"'
            )
            lines.append(
                '      or substring(option vendor-class-identifier, 0, 7) = "Cumulus" {'
            )
            lines.append(f'      option cumulus-provision-url "{cumulus_url}";')
            if nvos_bootfile:
                lines.append(
                    '    } elsif substring(option dhcp-client-identifier, 0, 6) = "NVOS##" {'
                )
                lines.append(f'      option bootfile-name "{nvos_bootfile}";')
                lines.append(
                    '    } elsif substring(option user-class, 0, 8) = "NVOS-ZTP"'
                )
                lines.append(
                    '      or substring(option user-class, 1, 8) = "NVOS-ZTP" {'
                )
                lines.append(f'      option bootfile-name "{nvos_bootfile}";')
            lines.append("    }")
        elif nvos_bootfile:
            lines.append(
                '    if substring(option dhcp-client-identifier, 0, 6) = "NVOS##" {'
            )
            lines.append(f'      option bootfile-name "{nvos_bootfile}";')
            lines.append(
                '    } elsif substring(option user-class, 0, 8) = "NVOS-ZTP"'
            )
            lines.append(
                '      or substring(option user-class, 1, 8) = "NVOS-ZTP" {'
            )
            lines.append(f'      option bootfile-name "{nvos_bootfile}";')
            lines.append("    }")
        lines.append("  }")
        lines.append("}")
        lines.append("")

    lines += [
        'include "/etc/dhcp/dhcpd_eth.hosts";',
        'include "/etc/dhcp/dhcpd_ib.hosts";',
        'include "/etc/dhcp/dhcpd_nvl.hosts";',
        "",
    ]

    with _text_output(path, directory_fd=directory_fd) as f:
        f.write("\n".join(lines))
    print(f"[OK] {os.path.basename(path)}：{len(subnets)} 条 subnet")


# ── 入口 ──────────────────────────────────────────────────────────────────────

def _production_handoff_text():
    """Return runtime-neutral guidance after standalone candidate generation."""
    return (
        "[NEXT] 已生成项目内 DHCP 候选；独立生成仅用于开发预览，不构成生产发布\n"
        "[NEXT] Native/systemd：sudo python3 DAY0-Prepare/11-load.py "
        "DAY0-Prepare/<project> --host-role=management-server\n"
        "[NEXT] Docker/Supervisor 首次部署或 source write 后："
        "sudo ./infra/docker/deploy.sh deploy\n"
        "[NEXT] 已有与 live 来源身份链匹配且经验证的镜像："
        "sudo ./infra/docker/deploy.sh deploy-preloaded <IMAGE_ID>\n"
        "[NEXT] 没有 source write 且已有运行中的 inactive 控制容器："
        "sudo ./infra/docker/deploy.sh load"
    )


def main():
    global _AUTO_YES
    args = sys.argv[1:]
    if any(arg in ("-h", "--help") for arg in args):
        print(__doc__.strip())
        return
    if "-y" in args or "--yes" in args:
        _AUTO_YES = True
        args = [a for a in args if a not in ("-y", "--yes")]
    deployment_scope = "all"
    switch_scope = "all"
    inventory_output = None
    inventory_only = False
    preserve_input_csv = False
    candidate_dir = None
    explicit_devices_csv = None
    remaining = []
    index = 0
    while index < len(args):
        argument = args[index]
        if argument == "--inventory-output":
            index += 1
            if index >= len(args):
                raise ValueError("--inventory-output requires a new file path")
            inventory_output = args[index]
        elif argument.startswith("--devices-file=") or argument.startswith("--csv="):
            explicit_devices_csv = argument.split("=", 1)[1]
        elif argument in ("--devices-file", "--csv"):
            index += 1
            if index >= len(args):
                print("[ERROR] --devices-file requires a CSV path", file=sys.stderr)
                sys.exit(2)
            explicit_devices_csv = args[index]
        elif argument == "--inventory-only":
            inventory_only = True
        elif argument == "--preserve-input-csv":
            preserve_input_csv = True
        elif argument == "--candidate-dir":
            index += 1
            if index >= len(args):
                print("[ERROR] --candidate-dir requires an absolute project path",
                      file=sys.stderr)
                sys.exit(2)
            candidate_dir = args[index]
        elif argument.startswith("--deployment-scope="):
            deployment_scope = argument.split("=", 1)[1]
        elif argument == "--deployment-scope":
            index += 1
            if index >= len(args):
                print("[ERROR] --deployment-scope requires all, prod, or air", file=sys.stderr)
                sys.exit(2)
            deployment_scope = args[index]
        elif argument.startswith("--switch="):
            switch_scope = argument.split("=", 1)[1]
        elif argument == "--switch":
            index += 1
            if index >= len(args):
                print("[ERROR] --switch requires eth, ib, or nvl", file=sys.stderr)
                sys.exit(2)
            switch_scope = args[index]
        else:
            remaining.append(argument)
        index += 1
    args = remaining
    if inventory_only and inventory_output is None:
        raise ValueError("--inventory-only requires --inventory-output")
    if inventory_only and candidate_dir is not None:
        raise ValueError("--candidate-dir cannot be combined with --inventory-only")
    if deployment_scope not in {"all", "prod", "air"}:
        print(
            f"[ERROR] unsupported deployment scope: {deployment_scope!r}",
            file=sys.stderr,
        )
        sys.exit(2)
    if switch_scope not in {"all", "eth", "ib", "nvl"}:
        print(
            f"[ERROR] unsupported switch scope: {switch_scope!r}",
            file=sys.stderr,
        )
        sys.exit(2)
    if deployment_scope == "air" and switch_scope not in {"all", "eth"}:
        print("[ERROR] AIR environment requires --switch eth", file=sys.stderr)
        sys.exit(2)
    if deployment_scope == "air" and switch_scope == "all":
        switch_scope = "eth"
    if args:
        print(f"[ERROR] 不支持的参数：{' '.join(args)}", file=sys.stderr)
        print("使用 -h 或 --help 查看用法", file=sys.stderr)
        sys.exit(2)

    try:
        import exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            sys.argv[1:],
            http_root=HTTP_ROOT,
        )
    except Exception:
        pass

    if candidate_dir is not None:
        # Reject a foreign or invalid candidate before reading any input
        # (CLI exit 2).  _held_private_candidate re-validates the same
        # directory through held descriptors before the first write.
        _require_private_candidate_before_inputs(candidate_dir)

    if not os.path.isfile(SUBNET_CSV):
        print(f"[ERROR] 找不到 {os.path.basename(SUBNET_CSV)}")
        sys.exit(1)
    try:
        ztp_prefix, schema_version, http_port, http_address, ztp_enabled, dhcp_enabled, global_versions = (
            load_project_global(
                GLOBAL_YAML, include_ztp_status=True, include_dhcp_status=True,
                include_versions=True,
            )
        )
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        sys.exit(1)
    if dhcp_enabled is False and not inventory_only:
        print("[ERROR] DHCP disabled：独立 DHCP 生成器不得写入本地 DHCP 制品")
        sys.exit(1)
    print(f"读取：{os.path.basename(GLOBAL_YAML)}（ztp_url_prefix={ztp_prefix}）")
    print(f"读取：{os.path.basename(SUBNET_CSV)}")
    subnets = load_subnet_csv(
        SUBNET_CSV, ztp_prefix, port=http_port, http_address=http_address,
        ztp_enabled=ztp_enabled,
        spx_separate_bootstrap=_spx_version_differs_from_eth(global_versions),
    )
    if dhcp_enabled is True and not subnets:
        print("[ERROR] DHCP enabled 但 subnet CSV 是空表；不得生成空 DHCP 配置")
        sys.exit(1)
    print(f"  已加载 {len(subnets)} 条 subnet 配置\n")

    active_devices_csv = explicit_devices_csv or DEVICES_CSV
    csv_files = [active_devices_csv]
    if not os.path.isfile(active_devices_csv):
        print("[ERROR] 当前目录下未找到 02-devices_config.csv 文件")
        sys.exit(1)

    all_records = []
    air_records = []
    for path in csv_files:
        print(f"读取：{os.path.basename(path)}")
        try:
            recs = load_csv(path, schema_version=schema_version)
        except (OSError, ValueError, csv.Error) as exc:
            print(f"[ERROR] 设备 CSV 无法安全读取：{exc}")
            sys.exit(1)
        eth_n = sum(1 for r in recs if r["type"] in ("eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air") and r["iface"] == "eth0")
        ib_n  = sum(1 for r in recs if r["type"] == "ib"  and r["iface"] == "eth0")
        nvl_n = sum(1 for r in recs if r["type"] == "nvl" and r["iface"] == "eth0")
        print(f"  eth/eth_spx/spx/air {eth_n} 台，ib {ib_n} 台，nvl {nvl_n} 台，"
              f"共 {len(recs)} 条记录（含 eth1）")
        all_records.extend(recs)

    if (
        switch_scope in {"all", "eth"}
        and deployment_scope != "prod"
        and os.path.isfile(P2P_AIR_JSON)
    ):
        print(f"读取：{os.path.basename(P2P_AIR_JSON)}")
        try:
            raw_air_records = load_p2p_air_json(P2P_AIR_JSON)
            air_records = inherit_air_records_from_production(
                DEVICES_CSV, raw_air_records, skip_missing=True
            )
            all_records, previous_air = exclude_all_air_records(all_records)
            if previous_air:
                print(
                    f"  [INFO] 当前 AIR JSON 作为权威清单；从内存移除 "
                    f"{previous_air} 条上一轮 type=air 记录后重建"
                )
            unresolved_air = {
                rec["hostname"] for rec in raw_air_records
                if rec.get("production_missing")
            }
            dynamic_air_records = []
            for rec in raw_air_records:
                if not rec.get("production_missing"):
                    continue
                rec["type"] = "air"
                rec["dynamic"] = True
                dynamic_air_records.append(rec)
            if unresolved_air:
                print(
                    f"  [INFO] {len(unresolved_air)} 台 AIR 设备改用动态 DHCP range；"
                    "不写入静态 AIR CSV 行"
                )
        except ValueError as exc:
            print(f"[ERROR] {exc}")
            sys.exit(1)
        print(
            f"  AIR Cumulus 静态 {len(air_records)} 台、动态 "
            f"{len(dynamic_air_records)} 台，共 "
            f"{len(air_records) + len(dynamic_air_records)} 条 eth0 记录"
        )
        all_records, air_existing = merge_air_records(all_records, air_records)
        all_records, dynamic_existing = merge_air_records(
            all_records, dynamic_air_records
        )
        if air_existing:
            print(f"  其中 {len(air_existing)} 条已存在于 devices_config，DHCP 输出不重复添加")
        if dynamic_air_records:
            print(
                f"  另有 {len(dynamic_air_records)} 条动态 AIR known host："
                "仅写 MAC，不写 fixed-address"
            )
    else:
        print(f"[INFO] 当前目录未找到 {os.path.basename(P2P_AIR_JSON)}，跳过 AIR 节点")

    if inventory_output is not None:
        # This intentionally precedes quiesce: only held private authority is
        # written. The live CSV and five DHCP outputs remain below quiesce.
        write_private_inventory(inventory_output, DEVICES_CSV,
            air_records if (switch_scope in {"all", "eth"} and deployment_scope != "prod"
                            and os.path.isfile(P2P_AIR_JSON)) else None)
        if inventory_only:
            return

    selected_records = records_for_release_scope(
        all_records,
        deployment_scope=deployment_scope,
        switch_scope=switch_scope,
    )
    valid_records, errors = validate(selected_records)
    errors.extend(validate_records_against_subnets(valid_records, subnets))
    errors.extend(plan_dhcp_assignments(valid_records, subnets, versions=global_versions))

    if errors:
        print("\n[ERROR] 发现以下问题，请修正后重新运行：")
        for e in errors:
            print(e)
        sys.exit(1)

    scoped_records = valid_records
    if not scoped_records:
        print(
            f"[ERROR] deployment scope={deployment_scope}, "
            f"switch scope={switch_scope} 没有可生成的设备记录"
        )
        sys.exit(1)
    eth_records = [r for r in scoped_records if r["type"] in ("eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air")]
    ib_records  = [r for r in scoped_records if r["type"] == "ib"]
    nvl_records = [r for r in scoped_records if r["type"] == "nvl"]

    print(f"\n验证通过：eth/eth_spx/spx/air {len(eth_records)} 条，ib {len(ib_records)} 条，"
          f"nvl {len(nvl_records)} 条")
    pending_records = [r for r in valid_records if r.get("identity_pending")]
    transit_records = [
        r for r in valid_records if r.get("dhcp_assignment") == "transit_dynamic"
    ]
    if pending_records:
        print(
            f"  identity_pending {len(pending_records)} 条：保留在发布清单，"
            "不生成 host declaration"
        )
    if transit_records:
        print(
            f"  transit_dynamic {len(transit_records)} 条：计划 IP 不属于本机服务 subnet，"
            "生成已知 MAC host 但不写 fixed-address"
        )
    if not _confirm("[Y/n] 是否生成配置文件？"):
        print("已取消")
        sys.exit(0)

    try:
        with deployment_lock(HTTP_ROOT):
            if candidate_dir is not None:
                _prepare_private_dhcp_candidate(
                    candidate_dir,
                    family_records={
                        "eth": eth_records,
                        "ib": ib_records,
                        "nvl": nvl_records,
                    },
                    scoped_records=scoped_records,
                    subnets=subnets,
                    deployment_scope=deployment_scope,
                    switch_scope=switch_scope,
                )
                # The caller owns the unpublished directory.  In particular,
                # do not quiesce monitors, rewrite customer CSV, or publish
                # any flat DHCP authority from this private prepare step.
                return
            stop_native_ztp_monitors(HTTP_ROOT)
            print()
            transaction = _prepare_dhcp_output_transaction(
                family_records={
                    "eth": eth_records,
                    "ib": ib_records,
                    "nvl": nvl_records,
                },
                switch_scope=switch_scope,
            )
            try:
                stage = transaction["stage"]
                targets = transaction["targets"]
                nvos_sn_recs = [
                    r for r in scoped_records
                    if r.get("option61_sn") and r.get("dhcp_assignment") == "fixed"
                ]
                write_dhcpd_conf(stage["conf"], subnets, nvos_sn_records=nvos_sn_recs)
                _candidate_mode(stage["conf"], targets["conf"])
                family_records = _assign_dhcp_host_labels(
                    {
                        "eth": eth_records,
                        "ib": ib_records,
                        "nvl": nvl_records,
                    },
                    owned_families=transaction["owned_families"],
                    reserved_labels=transaction.get("preserved_labels", ()),
                )
                for family in ("eth", "ib", "nvl"):
                    if family in transaction["owned_families"]:
                        write_hosts(stage[family], family_records[family])
                        _candidate_mode(stage[family], targets[family])
                write_release_manifest(
                    stage["manifest"], scoped_records, subnets,
                    transaction["manifest_outputs"],
                    deployment_scope=deployment_scope,
                    switch_scope=switch_scope,
                    host_declarations_by_family=(
                        transaction["declaration_counts"]
                    ),
                )
                _candidate_mode(stage["manifest"], targets["manifest"])
                _publish_dhcp_candidates(
                    transaction["publish"], transaction["directory"],
                    parent_fd=transaction["parent_fd"],
                )
            finally:
                primary_error = sys.exc_info()[1]
                try:
                    _remove_dhcp_stage(
                        transaction["parent_fd"], transaction["directory"],
                    )
                except OSError as cleanup_error:
                    if primary_error is None:
                        raise
                    print(
                        f"[ERROR] DHCP stage cleanup failed after primary error: "
                        f"{cleanup_error}", file=sys.stderr,
                    )
                finally:
                    os.close(transaction["parent_fd"])

            print("\n" + _production_handoff_text())

            generated_air = {
                (
                    r["hostname"].strip().casefold(),
                    r["ip"].strip(),
                    r.get("mac_norm") or normalize_mac(r["mac"]) or "",
                )
                for r in air_records
            } & {
                (
                    r["hostname"].strip().casefold(), r["ip"].strip(),
                    r.get("mac_norm") or "",
                )
                for r in eth_records if not r.get("identity_pending")
            }
            if (not preserve_input_csv and inventory_output is None and deployment_scope != "prod"
                    and os.path.isfile(P2P_AIR_JSON)):
                print(
                    f"\n检测到 {len(generated_air)} 台 AIR Cumulus 设备已写入 "
                    "dhcpd_eth.hosts。"
                )
                if _confirm(
                    "[Y/n] 是否原子重建 02-devices_config.csv 末尾的 type=air 行？",
                ):
                    try:
                        added, updated, existed = append_air_records_to_csv(
                            DEVICES_CSV, air_records, subnets,
                        )
                    except (OSError, ValueError) as exc:
                        print(
                            "[ERROR] 更新 02-devices_config.csv 的 AIR 行失败："
                            f"{exc}"
                        )
                        sys.exit(1)
                    print(
                        f"[OK] 02-devices_config.csv 末尾 AIR 行：新增 {added} 台，"
                        f"更新 {updated} 台，内容不变 {existed} 台"
                    )
                else:
                    print("跳过更新 02-devices_config.csv 的 AIR 行")
    except (DeploymentLockError, RuntimeContractError) as exc:
        print(f"[ERROR] 部署/Monitor 写前保护失败：{exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
