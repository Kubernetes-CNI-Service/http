#!/usr/bin/env python3
"""
将 yaml 配置目录中的主机名文件创建 MAC 地址软链接，并更新两级发布指针。
支持 eth/eth_spx/spx/air/ib/nvl；NVOS 输出统一位于 99-output-ib_nvl，目录名带网络类型。

用法（在 cumulus/ 或 nvos/ 目录下执行，两处均可，nvos/d-hostname2mac.py 是软链接）：
  python3 d-hostname2mac.py [-y] <yaml目录>
  python3 d-hostname2mac.py [-y] <时间戳-ib目录> <同时间戳-nvl目录>

输出：
  <yaml目录>/<mac>.yaml  → <hostname>.yaml  软链接
  template/99-output/latest          → Cumulus 当前发布目录
  cumulus/latest_yaml                → template/99-output/latest（固定）
  template/99-output-ib_nvl/latest   → NVOS 当前发布目录
  nvos/latest_yaml                   → template/99-output-ib_nvl/latest（固定）

Cumulus 规则：同时间戳存在 _with_desc 时优先使用；Production 与 AIR 分别使用
独立 YAML。full profile 的 AIR 文件仅允许 system.hostname 与配对的 Production 文件不同；
baseline profile 只允许 effective default、hostname 与 manifest 声明的受管模板接口片段。
最终发布为 *_combine，生成源目录归档为 *_combine_sources.tar.gz 后删除。

CSV 格式（含表头，11 列）：
  hostname, type, template, eth0_ip, netmask, eth0_gw, eth0_mac,
  eth1_ip,  netmask, eth1_gw, eth1_mac
"""

import argparse
import csv
import copy
import glob
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shutil
import stat
import sys
import tarfile
import tempfile

# M4 is imported by package name from the repository root (P3b :162; v3.1.7 H10a-O9 (a)).
_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[3])
if _REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, _REPOSITORY_ROOT)
import tools.device_identity as device_identity
from tools.project_contract import parse_device_base_header


def _compress_hostnames(names):
    """Compress human-readable host lists via R-002 helper (lazy for isolated preflight copies)."""
    from tools.hostname_ranges import compress
    return compress(names)

AIR_EFFECTIVE_DEFAULT_ARTIFACT = "effective-default.runtime"
MAX_EFFECTIVE_DEFAULT_BYTES = 1024 * 1024

try:
    import yaml
except ImportError:
    print("[ERROR] 缺少依赖：请先执行 pip install pyyaml")
    sys.exit(1)

from tools.cumulus_aaa import normalized_eth_users
from tools.ntp_servers import nvue_server_mapping, parse_ntp_servers


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys instead of overwriting them."""


class _CumulusSelectionError(ValueError):
    """Known selection refusal; only the CLI boundary formats this error."""


def _construct_strict_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark,
                "found an unhashable key", key_node.start_mark,
            ) from exc
        if duplicate:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark,
                f"found duplicate key {key!r}", key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_strict_mapping
)


def _strict_yaml_load(stream):
    try:
        return yaml.load(stream, Loader=_StrictSafeLoader)
    except RecursionError as exc:
        raise yaml.YAMLError("YAML 嵌套层级超过支持上限") from exc

# CSV 列索引
_COL_HOSTNAME = 0
# col 1 = type, col 2 = template（均跳过）
_COL_ETH0_IP  = 3
_COL_ETH0_PFX = 4
_COL_ETH0_GW  = 5
_COL_ETH0_MAC = 6
_COL_ETH1_IP  = 7
_COL_ETH1_PFX = 8
_COL_ETH1_GW  = 9
_COL_ETH1_MAC = 10
_NCOLS        = 11
# 服务器行不是交换机，直接跳过：server_mgmt 是 server 的新写法；server_ufm 是 UFM，
# 只填前 7 列，由 ufm-setup-upgrade 处理（owner 2026-10-19..22）。
_SERVER_TYPES = frozenset({"server", "server_mgmt", "server_ufm", "server_bcm", "server_minerva"})
_EXPECTED_HEADER_PREFIX = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac",
)

_AUTO_YES  = False
_CONFIRM_TIMEOUT = 15
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))  # 保留通过软链接调用时的逻辑位置
_HTTP_ROOT = Path(_SCRIPT_DIR).resolve().parents[2]
_DAY0_ROOT = _HTTP_ROOT / "DAY0-Prepare"
_OPTIMIZE_DIR = _HTTP_ROOT / "ztp" / "optimize"
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")


# ── 交互 ──────────────────────────────────────────────────────────────────────

def _confirm(path):
    print(f"找到 CSV 文件：{path}")
    if _AUTO_YES:
        print("是否使用？[Y/n] y（-y 模式自动确认）")
        return True
    print(f"是否使用？[Y/n]（{_CONFIRM_TIMEOUT} 秒后自动确认）", end=" ", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], _CONFIRM_TIMEOUT)
    if ready:
        ans = sys.stdin.readline().strip().lower()
        return ans not in ("n", "no")
    print("y")
    return True


def find_csv(explicit=None, yaml_dir=None):
    """
    查找设备 CSV 文件。
    1. 若 explicit 不为 None，直接返回（来自 --csv 参数）。
    2. 否则从脚本目录的 template/ 子目录搜索 *devices_config*.csv。
    """
    if explicit is not None:
        return explicit

    # 优先从 yaml 输出目录对应的 template/ 查找，兼容共享脚本处理 NVOS 输出。
    search_dirs = []
    if yaml_dir:
        output_root = os.path.dirname(os.path.abspath(yaml_dir))
        if os.path.basename(output_root).startswith("99-output"):
            search_dirs.append(os.path.dirname(output_root))
    search_dirs.append(os.path.join(_SCRIPT_DIR, "template"))

    candidates = []
    for search_dir in search_dirs:
        preferred = os.path.join(search_dir, "02-devices_config.csv")
        matches = ([preferred] if os.path.isfile(preferred) else
                   sorted(glob.glob(os.path.join(search_dir, "*devices_config*.csv"))))
        for candidate in matches:
            if candidate not in candidates:
                candidates.append(candidate)
    for candidate in candidates:
        if _confirm(candidate):
            return candidate

    path = input("请输入 CSV 文件路径：").strip()
    if not path:
        print("[ERROR] 未指定 CSV 文件，退出")
        sys.exit(1)
    return path


# ── CSV 解析 ──────────────────────────────────────────────────────────────────

def _na(val):
    return not val or val.strip().upper() == "NA"

def _csv_mac(value, lineno, field):
    """CSV 的 MAC 按 M4 规整成小写冒号写法（I-018）：缺（空或 NA 词）为 ""，认不出按 load_csv 的写法逐行报错。"""
    try:
        return device_identity.normalize_mac(value)
    except ValueError:
        raise ValueError(f"第 {lineno} 行 {field} 无效：{value!r}") from None

def _row_type(row, type_col, hn_col=0):
    """按 type 列判断设备类型；无 type 列时按主机名兜底。"""
    if type_col is not None and len(row) > type_col:
        kind = row[type_col].strip().lower()
        return "spx" if kind in device_identity.SPX_TYPES else kind
    raw_hn = row[hn_col] if hn_col < len(row) else ""
    return "ib" if raw_hn.strip().lower().startswith("ib") else "eth"

def load_csv(csv_file, *, switch_scope="all"):
    """Return only devices belonging to the selected publication family."""
    selected = str(switch_scope or "").strip().casefold()
    families = {
        "all": {"eth", "eth_spx", "spx", "air", "ib", "nvl"},
        "eth": {"eth", "eth_spx", "spx", "air"},
        "ib": {"ib"},
        "nvl": {"nvl"},
    }
    allowed = families.get(selected)
    if allowed is None:
        raise ValueError(f"unsupported switch scope: {switch_scope!r}")
    devices = {}
    seen_full_hostnames = {}
    seen_scoped = set()
    with open(csv_file, newline="", encoding="utf-8-sig") as f:
        reader  = csv.reader(f)
        header  = next(reader, [])
        h_lower = [c.strip().lower() for c in header]
        hdr_ctx = parse_device_base_header(h_lower, min_base_columns=11)
        bidx = hdr_ctx["base_indices"]
        ext_idx = hdr_ctx["extension_indices"]
        hn_col = bidx["hostname"]
        type_col = bidx.get("type")
        tmpl_col = bidx["template"]
        eth0_ip_col = bidx["eth0_ip"]
        eth0_pfx_col = bidx["eth0_netmask"]
        eth0_gw_col = bidx["eth0_gw"]
        eth0_mac_col = bidx["eth0_mac"]
        eth1_ip_col = bidx["eth1_ip"]
        eth1_pfx_col = bidx["eth1_netmask"]
        eth1_gw_col = bidx["eth1_gw"]
        eth1_mac_col = bidx["eth1_mac"]
        min_ncols = eth1_mac_col + 1
        sn_col = ext_idx.get("sn")
        seen_sns = {}

        for lineno, raw in enumerate(reader, start=2):
            row = [c.strip() for c in raw]
            if not any(row):
                continue
            raw_hostname = row[hn_col] if hn_col < len(row) else ""
            if sn_col is not None and sn_col < len(row):
                try:
                    row_sn = device_identity.normalize_sn(row[sn_col], allow_empty=True)
                except ValueError as exc:
                    raise ValueError(f"第 {lineno} 行 sn 无效：{exc}") from None
                if row_sn:
                    if row_sn in seen_sns:
                        prev_sn_line, prev_sn_host = seen_sns[row_sn]
                        raise ValueError(
                            f"第 {lineno} 行 sn={row_sn!r} 重复"
                            f"（与第 {prev_sn_line} 行 {prev_sn_host!r} 冲突）"
                        )
                    seen_sns[row_sn] = (lineno, raw_hostname)
            else:
                row_sn = ""
            if raw_hostname:
                full_hostname_key = raw_hostname.casefold()
                if full_hostname_key in seen_full_hostnames:
                    prev_lineno, prev_hostname = seen_full_hostnames[full_hostname_key]
                    raise ValueError(
                        f"第 {lineno} 行 hostname 重复"
                        f"（与第 {prev_lineno} 行 {prev_hostname!r} 冲突）：{raw_hostname!r}"
                    )
                seen_full_hostnames[full_hostname_key] = (lineno, raw_hostname)
            dev_type = _row_type(row, type_col, hn_col)
            # 服务器行（server_ufm 可能只到 eth0_mac）先跳过，再检查交换机行的列数。
            if dev_type in _SERVER_TYPES:
                continue
            if len(row) < min_ncols:
                raise ValueError(
                    f"第 {lineno} 行列数不足（{len(row)} < {min_ncols}）"
                )
            if dev_type == "eth_jump":
                continue
            if dev_type not in {"eth", "eth_spx", "spx", "air", "ib", "nvl"}:
                raise ValueError(f"第 {lineno} 行 type={dev_type!r} 无效")
            if dev_type not in allowed:
                continue
            hostname = raw_hostname
            eth0_ip  = row[eth0_ip_col]
            eth0_pfx = row[eth0_pfx_col]
            if not hostname or _na(eth0_ip) or _na(eth0_pfx):
                raise ValueError(
                    f"第 {lineno} 行缺少必填字段（hostname/eth0_ip/netmask）"
                )
            if not _SAFE_HOSTNAME_RE.fullmatch(hostname):
                raise ValueError(
                    f"第 {lineno} 行 hostname 含不安全字符：{hostname!r}"
                )
            scoped_key = (
                device_identity.device_network_from_type(dev_type),
                device_identity.short_key(hostname),
            )
            if scoped_key in seen_scoped:
                raise ValueError(f"第 {lineno} 行 hostname 重复：{hostname!r}")
            seen_scoped.add(scoped_key)
            hostname_key = hostname.casefold()
            eth0_mac = _csv_mac(row[eth0_mac_col], lineno, "eth0_mac")
            identity_pending = not (eth0_mac or row_sn)
            if identity_pending and dev_type not in {"eth", "eth_spx", "spx", "ib", "nvl"}:
                print(f"[WARN] 第 {lineno} 行 {dev_type} 设备 eth0_mac/sn 为空，跳过")
                continue
            if identity_pending:
                print(
                    f"[PENDING] 第 {lineno} 行 {hostname} 暂无 eth0_mac/sn；"
                    "保留 hostname YAML，但不发布 MAC/SN 链接"
                )
            eth1_valid = (not _na(row[eth1_ip_col])
                          and not _na(row[eth1_pfx_col])
                          and not _na(row[eth1_gw_col]))
            eth1_mac = _csv_mac(row[eth1_mac_col], lineno, "eth1_mac")
            devices[hostname_key] = {
                "hostname":     hostname,
                "dev_type":     dev_type,
                "template":     row[tmpl_col],
                "eth0_ip_cidr": f"{eth0_ip}/{eth0_pfx}",
                "eth0_gw":      row[eth0_gw_col],
                "eth0_mac":     eth0_mac,
                "has_eth1":     eth1_valid,
                "eth1_ip_cidr": f"{row[eth1_ip_col]}/{row[eth1_pfx_col]}" if eth1_valid else "",
                "eth1_gw":      row[eth1_gw_col] if eth1_valid else "",
                "eth1_mac":     eth1_mac,
                "sn":           row_sn,
                "identity_pending": identity_pending,
            }
    return devices


# ── Cumulus 默认配置同步 ──────────────────────────────────────────────────────

def _deep_merge(base, override):
    """递归合并 mapping；override 中的值优先。"""
    result = dict(base) if isinstance(base, dict) else {}
    for key, value in (override.items() if isinstance(override, dict) else []):
        if isinstance(result.get(key), dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _global_system(global_data, section):
    """Extract common.switch plus exactly one requested switch family system."""
    if not isinstance(global_data, dict):
        raise ValueError("01-global.yaml 顶层必须是 mapping")

    if "switches" not in global_data:
        system = global_data.get("system")
        if not isinstance(system, dict):
            raise ValueError("01-global.yaml 缺少 system 配置")
        return system

    common = global_data.get("common", {}).get("switch", {})
    switches = global_data.get("switches")
    if not isinstance(switches, list):
        raise ValueError("01-global.yaml 的 switches 必须是 list")
    matches = [
        item[section] for item in switches
        if isinstance(item, dict) and section in item
        and isinstance(item.get(section), dict)
    ]
    if len(matches) != 1:
        raise ValueError(
            f"01-global.yaml 的 switches 必须恰好包含一个 {section} 配置，"
            f"实际为 {len(matches)}"
        )
    merged = _deep_merge(common, matches[0])
    system = merged.get("system")
    if not isinstance(system, dict):
        raise ValueError(f"01-global.yaml 的 {section} 配置缺少 system")
    return system


def _normalize_default_system(base_system, global_system, *, section="eth"):
    """合并 system，并把全局 DNS/NTP server 列表转换为 NVUE mapping。"""
    result = _deep_merge(base_system, global_system)
    aaa = result.get("aaa")
    if section == "eth" and isinstance(aaa, dict) and "user" in aaa:
        result["aaa"] = {**aaa, "user": normalized_eth_users(aaa["user"])}

    dns = result.get("dns")
    if isinstance(dns, dict) and "server" in dns:
        servers = dns["server"]
        if isinstance(servers, list):
            servers = {str(host): {} for host in servers}
        if isinstance(servers, dict):
            # A global VRF (even an empty one) wins; otherwise preserve an
            # inherited per-server VRF. NVUE has no DNS-level vrf field.
            dns = dict(dns)
            vrf = dns.pop("vrf", None)
            has_vrf = "vrf" in result["dns"]
            def dns_options(options):
                value = vrf if has_vrf else options.get("vrf")
                if value or section == "eth":
                    return {**options, "vrf": value or "mgmt"}
                return {key: item for key, item in options.items() if key != "vrf"}

            dns["server"] = {host: dns_options(options) for host, options in servers.items()}
            result["dns"] = dns

    ntp = result.get("ntp")
    if isinstance(ntp, dict) and "server" in ntp:
        site_ntp = global_system.get("ntp", {})
        if isinstance(site_ntp, dict) and "server" in site_ntp:
            servers = site_ntp["server"]  # The site contract requires a list.
        else:
            servers = ntp["server"]
            if isinstance(servers, dict):  # The neutral NVUE document is already a host map.
                servers = [{host: options} for host, options in servers.items()]
        ntp = {**ntp, "server": nvue_server_mapping(parse_ntp_servers(servers))}
        if section == "eth":
            ntp["vrf"] = ntp.get("vrf") or "mgmt"
        result["ntp"] = ntp

    return result


def _default_document_with_global(default_data, global_system, *, section="eth"):
    """返回更新后的 default YAML 文档，不修改输入对象。"""
    if not isinstance(default_data, list):
        raise ValueError("default YAML 顶层必须是 list")
    updated = copy.deepcopy(default_data)
    allowed = {"aaa", "config", "date-time", "dns", "ntp"}
    if section in {"ib", "nvl"}:
        allowed.update(("security", "ztp"))
    for doc in updated:
        if not isinstance(doc, dict):
            raise ValueError("default YAML 条目必须是 set 映射")
        for key in doc:
            if key != "set":
                raise ValueError(f"default YAML 不允许路径 {key}")
        block = doc.get("set")
        if not isinstance(block, dict):
            raise ValueError("default YAML 缺少 set.system")
        for key in block:
            if key != "system":
                raise ValueError(f"default YAML 不允许路径 set.{key}")
        if not isinstance(block.get("system"), dict):
            raise ValueError("default YAML 缺少 set.system")
        system = _normalize_default_system(block["system"], global_system, section=section)
        for key in system:
            if key not in allowed:
                message = f"default YAML 不允许路径 set.system.{key}"
                if isinstance(global_system, dict) and key in global_system:
                    message += f"；请从 01-global.yaml 中适用于 {section} 的 system 配置移除该键后重新 load"
                raise ValueError(message)
        block["system"] = system
    if len(updated) != 1:
        raise ValueError("default YAML 必须恰有一个 set.system")
    return updated


def _render_service_defaults(service_dir, section, global_file=None):
    """Render site defaults in memory; never mutate neutral source files."""
    service_dir = os.path.abspath(service_dir)
    global_file = os.path.abspath(
        global_file or os.path.join(service_dir, "template", "01-global.yaml")
    )
    defaults = sorted(glob.glob(os.path.join(service_dir, "default*.yaml")))
    if not defaults:
        raise ValueError(f"未找到默认配置：{service_dir}/default*.yaml")
    if not os.path.isfile(global_file):
        raise ValueError(f"未找到全局配置：{global_file}")

    with open(global_file, encoding="utf-8") as stream:
        global_data = _strict_yaml_load(stream)
    global_system = _global_system(global_data, section)
    rendered = {}
    for default_file in defaults:
        with open(default_file, encoding="utf-8") as stream:
            default_data = _strict_yaml_load(stream)
        updated = _default_document_with_global(default_data, global_system, section=section)
        rendered[os.path.basename(default_file)] = yaml.safe_dump(
            updated, allow_unicode=True, sort_keys=False,
            default_flow_style=False, width=120,
        )
    return rendered


# ── YAML 验证 ─────────────────────────────────────────────────────────────────

def validate_yaml(yaml_path):
    try:
        with open(yaml_path, encoding="utf-8") as f:
            data = _strict_yaml_load(f)
        invalid = []

        def walk(value, path="$"):
            if value is None:
                invalid.append(path)
                return
            if isinstance(value, dict):
                for key, child in value.items():
                    key_text = str(key)
                    if key is None or key_text.casefold() in {"none", "null", "vlannone"}:
                        invalid.append(f"{path}.<key:{key_text}>")
                    walk(child, f"{path}.{key_text}")
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    walk(child, f"{path}[{index}]")

        walk(data)
        if invalid:
            return False, data, "NVUE 不允许 null：" + ", ".join(invalid[:8])
        return True, data, ""
    except yaml.YAMLError as e:
        return False, None, str(e)


def _get_iface_ip(data, iface):
    for doc in (data if isinstance(data, list) else [data]):
        try:
            block = doc.get("set") or doc
            addr_dict = block["interface"][iface]["ipv4"]["address"]
            if addr_dict:
                return next(iter(addr_dict))
        except (KeyError, TypeError, AttributeError):
            continue
    return None


def _get_iface_gw(data, iface):
    for doc in (data if isinstance(data, list) else [data]):
        try:
            block = doc.get("set") or doc
            gw_dict = block["interface"][iface]["ipv4"]["gateway"]
            if gw_dict:
                return next(iter(gw_dict))
        except (KeyError, TypeError, AttributeError):
            continue
    return None


def _ips_match(csv_cidr, yaml_cidr):
    def norm(s):
        parts = s.replace(" ", "").split("/")
        return parts[0], parts[1] if len(parts) > 1 else ""
    return norm(csv_cidr) == norm(yaml_cidr)


def _check_iface(data, basename, iface, csv_ip_cidr, csv_gw):
    yaml_ip = _get_iface_ip(data, iface)
    if yaml_ip is None:
        print(f"[WARN] {basename} 中未找到 {iface} IP 地址，跳过")
        return False
    if not _ips_match(csv_ip_cidr, yaml_ip):
        print(f"[IP不符] {basename} {iface}：CSV={csv_ip_cidr.replace(' ','')}  YAML={yaml_ip}")
        return False
    if _na(csv_gw):
        return True
    yaml_gw = _get_iface_gw(data, iface)
    if yaml_gw is None:
        print(f"[WARN] {basename} 中未找到 {iface} gateway，跳过")
        return False
    if csv_gw.strip() != (yaml_gw or "").strip():
        print(f"[GW不符] {basename} {iface}：CSV={csv_gw}  YAML={yaml_gw}")
        return False
    return True


def _make_stem_symlink(yaml_dir, stem, host_name, label_hint):
    link            = os.path.join(yaml_dir, f"{stem}.yaml")
    expected_target = f"{host_name}.yaml"
    if os.path.islink(link):
        existing_target = os.readlink(link)
        if existing_target == expected_target:
            return "skipped"
        print(f"[WARN] {os.path.basename(link)} 已存在但目标不符："
              f" 当前={existing_target}  期望={expected_target}")
        return "warned"
    if os.path.lexists(link):
        print(f"[WARN] {os.path.basename(link)} 已存在且不是软链接，无法创建身份链接")
        return "warned"
    os.symlink(expected_target, link)
    return "linked"


def _make_symlink(yaml_dir, mac, host_name, iface, ip_cidr):
    mac_plain = mac.replace(":", "")  # mac is already the M4 lowercase colon form (load_csv)
    return _make_stem_symlink(
        yaml_dir, mac_plain, host_name, f"{iface} {ip_cidr.replace(' ', '')}",
    )


def _make_sn_symlink(yaml_dir, sn, host_name, ip_cidr):
    sn_upper = device_identity.validate_serial_number(sn)
    return _make_stem_symlink(
        yaml_dir, f"sn-{sn_upper}", host_name, f"sn={sn_upper} {ip_cidr.replace(' ', '')}",
    )


def _match_air_production_device(air_hostname, devices, *, allow_missing=False):
    """Match an AIR-* hostname to one unambiguous production Ethernet switch (1A).

    Requires a case-insensitive ``AIR-`` prefix (excluding placeholder
    ``AIR-host``), prioritizes an exact ``short_key`` match after stripping
    ``AIR-``, and otherwise selects the longest ``-``-bounded suffix match on
    ``short_key``. Raises ``ValueError`` when ambiguous, or when missing unless
    ``allow_missing=True``.
    """
    raw_air = str(air_hostname or "").strip()
    air_skey = (
        device_identity.short_key(raw_air[4:])
        if raw_air.casefold().startswith("air-")
        and device_identity.short_key(raw_air) != "air-host"
        else ""
    )
    if not air_skey:
        if allow_missing:
            return None
        raise ValueError(
            f"AIR 设备 {air_hostname} 找不到对应 production 设备"
        )

    prod_candidates = [
        candidate for candidate in devices.values()
        if candidate.get("dev_type") in {"eth", "eth_spx", "spx"}
        and str(candidate.get("hostname") or "").strip()
    ]
    exact = [
        candidate for candidate in prod_candidates
        if device_identity.short_key(candidate["hostname"]) == air_skey
    ]
    if exact:
        best = exact
    else:
        suffix = [
            candidate for candidate in prod_candidates
            if (ps := device_identity.short_key(candidate["hostname"]))
            and len(air_skey) > len(ps) + 1
            and air_skey.endswith(f"-{ps}")
        ]
        if not suffix:
            if allow_missing:
                return None
            raise ValueError(
                f"AIR 设备 {air_hostname} 找不到对应 production 设备"
            )
        longest = max(
            len(device_identity.short_key(item["hostname"]))
            for item in suffix
        )
        best = [
            item for item in suffix
            if len(device_identity.short_key(item["hostname"])) == longest
        ]
    if len(best) != 1:
        names = ", ".join(sorted(item.get("hostname", "") for item in best))
        raise ValueError(
            f"AIR 设备 {air_hostname} 对应多个 production 设备：{names}"
        )
    return best[0]


def _effective_cumulus_type(dev, devices):
    """Return eth/eth_spx/spx for production and AIR devices via 1A pairing."""
    dev_type = dev.get("dev_type", "")
    if dev_type != "air":
        return dev_type
    matched = _match_air_production_device(
        dev.get("hostname", ""), devices, allow_missing=True,
    )
    if matched is None:
        return "air"
    return matched.get("dev_type") or "air"


def _production_for_air_device(air_dev, devices):
    """Return the one production device represented by an AIR CSV row."""
    return _match_air_production_device(air_dev.get("hostname", ""), devices)


def _sync_spx_marker_stem(yaml_dir, stem, host_name, effective_type):
    """Publish a per-identity `.spx` marker consumed by bootstrap before installing AR."""
    marker = os.path.join(yaml_dir, f"{stem}.spx")
    if effective_type in {"eth_spx", "spx"}:
        expected = f"{effective_type} {host_name}\n"
        current = ""
        if os.path.isfile(marker) and not os.path.islink(marker):
            with open(marker, encoding="utf-8") as stream:
                current = stream.read()
        if current != expected:
            with open(marker, "w", encoding="utf-8") as stream:
                stream.write(expected)
            return "spx_written"
    elif os.path.lexists(marker):
        os.unlink(marker)
        return "spx_removed"
    return None


def _sync_spx_marker(yaml_dir, mac, host_name, effective_type):
    """Publish a per-MAC marker consumed by bootstrap before installing AR."""
    mac_plain = mac.replace(":", "").replace("-", "").lower()
    return _sync_spx_marker_stem(yaml_dir, mac_plain, host_name, effective_type)


def _atomic_symlink(link_path, target, label):
    """Atomically create or replace one relative symlink."""
    if os.path.lexists(link_path) and not os.path.islink(link_path):
        print(f"[ERROR] {label} 是实际文件或目录，无法更新软链接")
        return False
    if os.path.islink(link_path) and os.readlink(link_path) == target:
        print(f"[SKIP] {label} 已指向 {target}")
        return True

    tmp_link = os.path.join(
        os.path.dirname(link_path), f".{os.path.basename(link_path)}.tmp.{os.getpid()}"
    )
    try:
        if os.path.lexists(tmp_link):
            os.remove(tmp_link)
        os.symlink(target, tmp_link)
        os.replace(tmp_link, link_path)
    finally:
        if os.path.lexists(tmp_link):
            os.remove(tmp_link)
    print(f"[LINK] {label} -> {target}")
    return True


def _day0_project_for_cumulus_publish(target_dir, day0_root=None):
    """Return the DAY0 project owning a physical 99-output-eth publish path."""
    published = Path(target_dir).resolve()
    output_root = published.parent
    root = Path(day0_root or _DAY0_ROOT).resolve()
    project = output_root.parent
    if output_root.name != "99-output-eth" or project.parent != root:
        return None
    return project


def _refresh_optimize_sample_links(target_dir):
    """Refresh <project>-sample links after a successful Cumulus publish."""
    project = _day0_project_for_cumulus_publish(target_dir)
    if project is None:
        return True  # NVOS or a standalone/test output outside DAY0-Prepare.

    module_path = _HTTP_ROOT / "ztp" / "tools" / "sample_links.py"
    if not module_path.is_file():
        print(f"[ERROR] 已发布配置，但找不到 optimize 链接模块：{module_path}")
        return False
    try:
        spec = importlib.util.spec_from_file_location(
            "hostname2mac_sample_links", module_path
        )
        module = importlib.util.module_from_spec(spec)
        if spec.loader is None:
            raise ImportError(f"无法加载 {module_path}")
        spec.loader.exec_module(module)
        sample = module.update_sample_links(_OPTIMIZE_DIR, project)
    except (ImportError, OSError, ValueError) as exc:
        print(f"[ERROR] 配置已发布，但刷新 optimize sample 链接失败：{exc}")
        return False
    print(f"[OK] optimize sample 链接已刷新：{sample}")
    return True


_IDENTITY_ARTIFACT_RE = re.compile(
    r"^(?:([0-9a-fA-F]{12})|(sn-[A-Za-z0-9_-]+))\.(yaml|mode|spx|id)$"
)


def _collect_identity_artifact_names(directory):
    if not directory or not os.path.isdir(directory):
        return set()
    found = set()
    try:
        for entry in os.listdir(directory):
            if entry in {"release.id", "fabricstudio_web.id"}:
                continue
            m = _IDENTITY_ARTIFACT_RE.fullmatch(entry)
            if m is None:
                continue
            if entry.endswith(".yaml") and not os.path.islink(os.path.join(directory, entry)):
                continue
            found.add(entry)
    except OSError:
        return set()
    return found


def prune_stale_identity_artifacts(yaml_dir, devices, allowed_types=None):
    """Remove stale `<old_mac>.{yaml,mode,spx,id}` and `sn-<OLD_SN>.{yaml,mode,spx,id}` from `yaml_dir` (`DYN-2`)."""
    expected_stems = set()
    for dev in devices.values():
        if allowed_types is not None and dev.get("dev_type") not in allowed_types:
            continue
        for mac_key in ("eth0_mac", "eth1_mac"):
            mac = str(dev.get(mac_key) or "").strip()
            if mac:
                expected_stems.add(mac.replace(":", "").replace("-", "").lower())
        sn_val = str(dev.get("sn") or "").strip().upper()
        if sn_val:
            expected_stems.add(f"sn-{sn_val}")

    pruned = []
    if not os.path.isdir(yaml_dir):
        return pruned
    for name in sorted(os.listdir(yaml_dir)):
        if name in {"release.id", "fabricstudio_web.id"}:
            continue
        match = _IDENTITY_ARTIFACT_RE.fullmatch(name)
        if match is None:
            continue
        mac_stem, sn_stem, ext = match.groups()
        stem = mac_stem.lower() if mac_stem else sn_stem
        full_path = os.path.join(yaml_dir, name)
        if ext == "yaml" and not os.path.islink(full_path):
            continue
        if stem not in expected_stems or (mac_stem and mac_stem != mac_stem.lower()):
            try:
                os.unlink(full_path)
                pruned.append(name)
            except FileNotFoundError:
                pass
    if pruned:
        print(f"[CLEAN] 已清理 {len(pruned)} 个退役身份映射文件：{', '.join(pruned[:8])}"
              + (f" (+{len(pruned) - 8} more)" if len(pruned) > 8 else ""))
    return pruned


def _set_latest_yaml(service_dir, target_dir):
    """Publish through a project-local ``latest`` and stable HTTP entry.

    ``template/99-output*`` is the logical link to the active project's output
    root.  Keep ``service/latest_yaml`` fixed on ``template/99-output*/latest``
    and atomically move only the project-local ``latest`` pointer.
    """
    service_dir = os.path.abspath(service_dir)
    target_dir = os.path.abspath(target_dir)
    output_root = os.path.dirname(target_dir)
    marker = os.path.join(target_dir, ".published-complete")
    if not os.path.isfile(marker):
        print(f"[ERROR] 发布目录缺少 .published-complete：{target_dir}")
        return False

    output_latest = os.path.join(output_root, "latest")
    target_name = os.path.basename(target_dir)
    service_latest = os.path.join(service_dir, "latest_yaml")
    for path, label in (
        (output_latest, os.path.relpath(output_latest, service_dir)),
        (service_latest, "latest_yaml"),
    ):
        if os.path.lexists(path) and not os.path.islink(path):
            print(f"[ERROR] {label} 是实际文件或目录，无法更新软链接")
            return False

    prev_artifacts = set()
    if os.path.islink(output_latest) and os.path.isdir(output_latest):
        prev_artifacts = _collect_identity_artifact_names(os.path.realpath(output_latest))
    next_artifacts = _collect_identity_artifact_names(target_dir)
    retired_across_gen = sorted(prev_artifacts - next_artifacts)

    if not _atomic_symlink(output_latest, target_name, os.path.relpath(output_latest, service_dir)):
        return False

    stable_target = os.path.relpath(output_latest, service_dir)
    if not _atomic_symlink(service_latest, stable_target, "latest_yaml"):
        return False
    if retired_across_gen:
        print(
            f"[CLEAN] latest_yaml 切代已剔除 {len(retired_across_gen)} 个旧 MAC/SN 映射："
            + ", ".join(retired_across_gen[:8])
            + (f" (+{len(retired_across_gen) - 8} more)" if len(retired_across_gen) > 8 else "")
        )
    return _refresh_optimize_sample_links(target_dir)


def _update_latest_yaml(yaml_dir):
    """更新项目输出的 latest，并保证 latest_yaml 使用固定入口。"""
    abs_yaml_dir = os.path.abspath(yaml_dir)
    output_root = os.path.dirname(abs_yaml_dir)
    if os.path.basename(output_root) in ("99-output", "99-output-ib_nvl"):
        service_dir = os.path.dirname(os.path.dirname(output_root))
        logical_target = abs_yaml_dir
    else:
        # 调用方可能传入项目真实的 99-output-* 路径。发布指针仍必须写入
        # 当前服务的 template/99-output* 逻辑入口，不能让 latest_yaml 直接
        # 指向项目物理路径。
        service_dir = _SCRIPT_DIR
        output_name = (
            "99-output-ib_nvl" if os.path.basename(service_dir) == "nvos"
            else "99-output"
        )
        logical_root = os.path.join(service_dir, "template", output_name)
        if os.path.realpath(logical_root) != os.path.realpath(output_root):
            print(
                "[ERROR] 指定目录不属于当前活动项目输出根："
                f"{abs_yaml_dir}（当前：{logical_root}）"
            )
            return False
        logical_target = os.path.join(logical_root, os.path.basename(abs_yaml_dir))
    return _set_latest_yaml(service_dir, logical_target)


def _mac_filename(mac):
    return mac.replace(":", "") + ".yaml"  # mac is already the M4 lowercase colon form (load_csv)


def _nvos_dir_context(yaml_dir):
    """识别 template/99-output-ib_nvl/<timestamp>-{ib,nvl} 输入目录。"""
    abs_yaml_dir = os.path.abspath(yaml_dir)
    output_root = os.path.dirname(abs_yaml_dir)
    if os.path.basename(output_root) != "99-output-ib_nvl":
        return None
    match = re.fullmatch(r"(\d{8}_\d{6})-(ib|nvl)", os.path.basename(abs_yaml_dir))
    if not match:
        return None
    timestamp, kind = match.groups()
    template_dir = os.path.dirname(output_root)
    return {
        "path": abs_yaml_dir,
        "kind": kind,
        "timestamp": timestamp,
        "template_dir": template_dir,
        "service_dir": os.path.dirname(template_dir),
        "published_root": output_root,
        "combine_dir": os.path.join(output_root, f"{timestamp}-combine"),
    }


def _cumulus_dir_context(yaml_dir):
    """识别 99-output/<timestamp>、_with_desc 和 _air 输入目录。"""
    abs_yaml_dir = os.path.abspath(yaml_dir)
    output_root = os.path.dirname(abs_yaml_dir)
    if os.path.basename(output_root) != "99-output":
        return None
    match = re.fullmatch(
        r"(\d{8}_\d{6})(?:_(with_desc|air))?",
        os.path.basename(abs_yaml_dir),
        re.IGNORECASE,
    )
    if not match:
        return None
    timestamp, suffix = match.groups()
    kind = "air" if suffix and suffix.lower() == "air" else "production"
    return {
        "path": abs_yaml_dir,
        "kind": kind,
        "timestamp": timestamp,
        "service_dir": os.path.dirname(os.path.dirname(output_root)),
        "published_root": output_root,
        "combine_dir": os.path.join(output_root, f"{timestamp}_combine"),
    }


def _preferred_cumulus_contexts(contexts, *, require_descriptions=False):
    """Return the effective Cumulus publish inputs for one timestamp.

    A confirmed description patch takes precedence over the plain production
    directory. When ``require_descriptions`` is True, when an explicit
    ``*_with_desc`` path is passed, or when ``*_with_desc`` exists on disk as a
    symlink or non-directory, refuse immediately rather than silently falling
    back to ``base_path``.
    """
    valid = [ctx for ctx in contexts if ctx is not None]
    if not valid:
        return contexts
    for ctx in valid:
        if os.path.basename(ctx["path"]).lower().endswith("_with_desc"):
            if not os.path.lexists(ctx["path"]) or not stat.S_ISDIR(os.lstat(ctx["path"]).st_mode):
                raise ValueError(f"要求的描述补丁配置目录不存在或无效：{ctx['path']}")
    timestamps = {ctx["timestamp"] for ctx in valid}
    roots = {ctx["published_root"] for ctx in valid}
    if len(timestamps) != 1 or len(roots) != 1:
        if require_descriptions:
            raise ValueError("Cumulus 描述补丁选择要求同一时间戳与输出根目录")
        return contexts

    timestamp = valid[0]["timestamp"]
    output_root = valid[0]["published_root"]
    pointer_path = os.path.join(output_root, f"{timestamp}_with_desc_current")
    if os.path.lexists(pointer_path):
        if not stat.S_ISLNK(os.lstat(pointer_path).st_mode):
            raise ValueError(f"Cumulus description pointer is not a symlink: {pointer_path}")
        resolved_pointer = os.path.realpath(pointer_path)
        if (
            not os.path.isdir(resolved_pointer)
            or os.path.dirname(resolved_pointer) != os.path.realpath(output_root)
        ):
            raise ValueError(f"Cumulus description pointer is invalid: {pointer_path}")

    base_path = os.path.join(output_root, timestamp)
    patched_path = os.path.join(output_root, f"{timestamp}_with_desc")
    explicit_patched = any(
        os.path.basename(ctx["path"]).lower().endswith("_with_desc")
        for ctx in valid
    )
    patched_exists = os.path.lexists(patched_path)
    if patched_exists:
        if not stat.S_ISDIR(os.lstat(patched_path).st_mode):
            raise ValueError(f"要求的描述补丁配置目录不存在或无效：{patched_path}")
    elif require_descriptions or explicit_patched:
        raise ValueError(f"要求的描述补丁配置目录不存在或无效：{patched_path}")
    elif os.path.lexists(base_path) and not stat.S_ISDIR(os.lstat(base_path).st_mode):
        raise ValueError(f"Cumulus 基础配置目录不存在或无效：{base_path}")

    production_path = patched_path if patched_exists else base_path

    air_path = os.path.join(output_root, f"{timestamp}_air")
    if os.path.lexists(air_path) and not stat.S_ISDIR(os.lstat(air_path).st_mode):
        raise ValueError(f"Cumulus AIR 配置目录不存在或无效：{air_path}")
    if os.path.isdir(production_path):
        selected = _cumulus_dir_context(production_path)
        if valid[0]["path"] != selected["path"]:
            print(f"[INFO] 检测到 patch 配置，改用：{production_path}")
        if os.path.isdir(air_path):
            return [selected, _cumulus_dir_context(air_path)]
        return [selected]
    return contexts


def _normalized_cumulus_without_hostname(path):
    """Return canonical YAML after removing the sole allowed environment delta."""
    with open(path, encoding="utf-8") as stream:
        document = _strict_yaml_load(stream)
    normalized = copy.deepcopy(document)
    replaced = 0
    for item in normalized if isinstance(normalized, list) else [normalized]:
        block = item.get("set") if isinstance(item, dict) else None
        system = block.get("system") if isinstance(block, dict) else None
        if isinstance(system, dict) and "hostname" in system:
            del system["hostname"]
            replaced += 1
    if replaced != 1:
        raise ValueError(f"{path}: 期望一个 set.system.hostname，实际 {replaced}")
    return yaml.safe_dump(normalized, sort_keys=True, allow_unicode=True)


def _canonical_yaml(path):
    """Return one strict, canonical representation used by release gates."""
    with open(path, encoding="utf-8") as stream:
        document = _strict_yaml_load(stream)
    return yaml.safe_dump(document, sort_keys=True, allow_unicode=True)


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_effective_default_artifact(path):
    """Read one stable, bounded generated default without following aliases."""
    descriptor = -1
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0),
        )
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size <= 0
            or before.st_size > MAX_EFFECTIVE_DEFAULT_BYTES
        ):
            raise ValueError(
                "AIR effective default artifact 必须是非空 single-link 普通文件"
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
        if remaining or identity(before) != identity(after):
            raise ValueError("AIR effective default artifact 在读取期间发生变化")
        return b"".join(chunks)
    except OSError as exc:
        raise ValueError(
            f"无法安全读取 AIR effective default artifact {path}: {exc}"
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _target_cumulus_version(global_file):
    with open(global_file, encoding="utf-8") as stream:
        data = _strict_yaml_load(stream)
    if not isinstance(data, dict):
        raise ValueError(f"{global_file}: 顶层必须是 mapping")
    if "switches" not in data:
        return str(data.get("version") or "").strip()
    eth = next(
        (item.get("eth") for item in data.get("switches", [])
         if isinstance(item, dict) and isinstance(item.get("eth"), dict)),
        None,
    )
    if eth is None:
        raise ValueError(f"{global_file}: switches 中缺少 eth")
    return str(eth.get("version") or "").strip()


def _effective_cumulus_default(service_dir, *, version=None):
    """Select exactly the same version/default fallback used by bootstrap."""
    if version is None:
        global_file = os.path.join(service_dir, "template", "01-global.yaml")
        version = _target_cumulus_version(global_file)
    version = str(version or "").strip()
    version_path = os.path.join(service_dir, f"default_{version}.yaml")
    default_path = os.path.join(service_dir, "default.yaml")
    selected = version_path if version and os.path.isfile(version_path) else default_path
    if not os.path.isfile(selected):
        raise ValueError(f"未找到有效 Cumulus default YAML: {selected}")
    return selected, version


def _rendered_effective_cumulus_default(service_dir):
    """Return the site-rendered default bytes without mutating neutral input."""
    default_path, version = _effective_cumulus_default(service_dir)
    rendered_defaults = _render_service_defaults(service_dir, "eth")
    default_name = os.path.basename(default_path)
    try:
        default_text = rendered_defaults[default_name]
    except KeyError as exc:
        raise ValueError(
            f"站点 effective default 未生成：{default_name}"
        ) from exc
    document = _strict_yaml_load(default_text)
    if not isinstance(document, list):
        raise ValueError(
            f"站点 effective default 顶层必须是 list：{default_name}"
        )
    return default_name, default_text.encode("utf-8"), version


_NVOS_RELEASE_DEFAULT_NAMES = {
    "ib": "default_ib.yaml",
    "nvl": "default_nvl.yaml",
}


def _rendered_nvos_release_defaults(service_dir, kinds):
    """Return fixed-name, family-specific NVOS defaults and manifest rows."""
    unknown = set(kinds) - set(_NVOS_RELEASE_DEFAULT_NAMES)
    if unknown:
        raise ValueError(f"未知 NVOS default family: {sorted(unknown)}")
    defaults = {}
    for family in sorted(kinds):
        rendered = _render_service_defaults(service_dir, family)
        try:
            text = rendered["default.yaml"]
        except KeyError as exc:
            raise ValueError("NVOS neutral default.yaml 未生成") from exc
        document = _strict_yaml_load(text)
        if not isinstance(document, list):
            raise ValueError(f"NVOS {family} default 顶层必须是 list")
        def contains_null(value):
            if value is None:
                return True
            if isinstance(value, dict):
                return any(
                    key is None or contains_null(child)
                    for key, child in value.items()
                )
            if isinstance(value, list):
                return any(contains_null(child) for child in value)
            return False
        if contains_null(document):
            raise ValueError(f"NVOS {family} default 不允许 null")
        data = text.encode("utf-8")
        if not data:
            raise ValueError(f"NVOS {family} default 不能为空")
        name = _NVOS_RELEASE_DEFAULT_NAMES[family]
        defaults[family] = {
            "name": name,
            "bytes": data,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        }
    return defaults


def _write_nvos_release_defaults(directory, defaults):
    """Write rendered defaults without following or overwriting release entries."""
    for row in defaults.values():
        destination = os.path.join(directory, row["name"])
        if os.path.lexists(destination):
            raise ValueError(
                f"release 默认文件名与设备配置冲突：{row['name']}"
            )
    for row in defaults.values():
        destination = os.path.join(directory, row["name"])
        temporary = f"{destination}.tmp.{os.getpid()}"
        try:
            with open(temporary, "xb") as stream:
                stream.write(row["bytes"])
            os.chmod(temporary, 0o644)
            os.replace(temporary, destination)
        finally:
            if os.path.lexists(temporary):
                os.unlink(temporary)


def _load_air_generation_manifest(air_context):
    """Load identities/profile modes produced atomically with the AIR YAML set."""
    path = os.path.join(air_context["path"], "air-config-manifest.json")
    try:
        with open(path, encoding="utf-8") as stream:
            manifest = json.load(stream)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"AIR 配置缺少有效 air-config-manifest.json: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("AIR 配置 manifest schema_version 必须为 1")
    rows = manifest.get("devices")
    if not isinstance(rows, list) or not rows:
        raise ValueError("AIR 配置 manifest.devices 必须是非空 list")
    by_host = {}
    mac_owners = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("AIR 配置 manifest.devices 元素必须是 object")
        hostname = str(row.get("hostname") or "").strip()
        profile = str(row.get("profile") or "").strip().lower()
        mode = str(row.get("apply_mode") or "").strip().lower()
        mac = str(row.get("mac") or "").strip().lower()
        if not hostname or profile not in {"full", "baseline"}:
            raise ValueError(f"AIR manifest 设备字段无效: {row!r}")
        if not _SAFE_HOSTNAME_RE.fullmatch(hostname):
            raise ValueError(f"AIR manifest hostname 含不安全字符: {hostname!r}")
        expected_mode = "replace" if profile == "full" else "patch"
        if mode != expected_mode:
            raise ValueError(
                f"AIR manifest {hostname}: profile={profile} 必须使用 {expected_mode}"
            )
        if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac):
            raise ValueError(f"AIR manifest {hostname}: eth0 MAC 无效 {mac!r}")
        key = hostname.casefold()
        mac_key = mac.replace(":", "")
        if key in by_host:
            raise ValueError(f"AIR manifest hostname 重复: {hostname}")
        if mac_key in mac_owners:
            raise ValueError(
                f"AIR manifest MAC 重复: {mac} 属于 {mac_owners[mac_key]} / {hostname}"
            )
        mac_owners[mac_key] = hostname
        normalized = dict(row)
        normalized.update({
            "hostname": hostname, "profile": profile,
            "apply_mode": mode, "mac": mac,
        })
        template = str(row.get("template") or "").strip().casefold()
        ports = row.get("topology_ports", [])
        if not isinstance(ports, list) or any(
                not isinstance(port, str)
                or not re.fullmatch(r"swp\d+(?:s\d+)?", port)
                for port in ports):
            raise ValueError(f"AIR manifest {hostname}: topology_ports 无效")
        if len(set(ports)) != len(ports):
            raise ValueError(f"AIR manifest {hostname}: topology_ports 重复")
        if template != "fw" and ports:
            raise ValueError(
                f"AIR manifest {hostname}: template={template or '空'} 不得声明 topology_ports"
            )
        normalized.update({"template": template, "topology_ports": ports})
        by_host[key] = normalized
    return manifest, by_host


def _configured_cumulus_hostname(path):
    with open(path, encoding="utf-8") as stream:
        document = _strict_yaml_load(stream)
    values = []
    for item in document if isinstance(document, list) else [document]:
        block = item.get("set") if isinstance(item, dict) else None
        system = block.get("system") if isinstance(block, dict) else None
        if isinstance(system, dict) and "hostname" in system:
            values.append(str(system["hostname"]))
    if len(values) != 1:
        raise ValueError(f"{path}: 期望一个 set.system.hostname，实际 {len(values)}")
    return values[0]


def _validate_air_production_yaml_pairs(staging_dir, devices, profiles=None):
    """Require every AIR YAML to equal its Production pair except hostname."""
    checked = 0
    air_devices = sorted(
        (dev for dev in devices.values() if dev.get("dev_type") == "air"),
        key=lambda dev: dev["hostname"].casefold(),
    )
    for air_dev in air_devices:
        profile = (profiles or {}).get(air_dev["hostname"].casefold())
        if profile is not None and profile.get("profile") != "full":
            continue
        if profile and profile.get("source_hostname"):
            source_name = str(profile["source_hostname"]).strip()
            prod_matches = [
                cand for cand in devices.values()
                if cand.get("dev_type") in {"eth", "eth_spx", "spx"}
                and cand.get("hostname", "").strip().casefold() == source_name.casefold()
            ]
            if len(prod_matches) != 1:
                prod_matches = [
                    cand for cand in devices.values()
                    if cand.get("dev_type") in {"eth", "eth_spx", "spx"}
                    and device_identity.same_device(cand.get("hostname", ""), source_name)
                ]
            production = prod_matches[0] if len(prod_matches) == 1 else None
            if production is None:
                raise ValueError(
                    f"AIR 设备 {air_dev['hostname']} 的 source_hostname 无效: "
                    f"{profile['source_hostname']}"
                )
        else:
            production = _production_for_air_device(air_dev, devices)
        air_path = os.path.join(staging_dir, f"{air_dev['hostname']}.yaml")
        production_path = os.path.join(staging_dir, f"{production['hostname']}.yaml")
        if not os.path.isfile(air_path) or not os.path.isfile(production_path):
            raise ValueError(
                f"配置配对缺失：{production['hostname']}.yaml / {air_dev['hostname']}.yaml"
            )
        for path, expected in (
            (production_path, production["hostname"]),
            (air_path, air_dev["hostname"]),
        ):
            configured = _configured_cumulus_hostname(path)
            if configured.casefold() != expected.casefold():
                raise ValueError(
                    f"{path}: set.system.hostname={configured!r}，应为 {expected!r}"
                )
        if (_normalized_cumulus_without_hostname(air_path)
                != _normalized_cumulus_without_hostname(production_path)):
            raise ValueError(
                f"AIR 配置除 hostname 外发生漂移：{air_dev['hostname']}.yaml "
                f"!= {production['hostname']}.yaml"
            )
        checked += 1
    return checked


def _validate_air_baselines(staging_dir, profiles, default_text, default_name):
    """Require every baseline YAML to equal effective default plus hostname."""
    document = _strict_yaml_load(default_text)
    checked = 0
    for profile in sorted(profiles.values(), key=lambda item: item["hostname"].casefold()):
        if profile.get("profile") != "baseline":
            continue
        path = os.path.join(staging_dir, f"{profile['hostname']}.yaml")
        if not os.path.isfile(path):
            raise ValueError(f"AIR baseline 配置缺失: {profile['hostname']}.yaml")
        configured = _configured_cumulus_hostname(path)
        if configured.casefold() != profile["hostname"].casefold():
            raise ValueError(
                f"{path}: set.system.hostname={configured!r}，应为 {profile['hostname']!r}"
            )
        expected = copy.deepcopy(document)
        template_renderers = {
            "fw": lambda ports: [{"set": {"interface": {
                port: {"link": {"state": {"up": {}}}, "type": "swp"}
                for port in sorted(ports)
            }}}] if ports else [],
        }
        renderer = template_renderers.get(profile.get("template", ""))
        if renderer is not None:
            expected.extend(renderer(profile.get("topology_ports", [])))
        canonical_expected = yaml.safe_dump(
            expected, sort_keys=True, allow_unicode=True,
        )
        if _normalized_cumulus_without_hostname(path) != canonical_expected:
            raise ValueError(
                f"AIR baseline 除 hostname/受管模板接口外发生漂移: "
                f"{profile['hostname']}.yaml != {default_name}"
            )
        checked += 1
    return checked


def _archive_combined_sources(contexts):
    """Archive successful Cumulus publish inputs, then remove the directories."""
    sources = [os.path.abspath(ctx["path"]) for ctx in contexts]
    if not sources or len(sources) > 2 or len(set(sources)) != len(sources):
        raise ValueError("combine 归档必须包含一到两个不同的源目录")
    output_root = os.path.abspath(contexts[0]["published_root"])
    if any(os.path.dirname(path) != output_root for path in sources):
        raise ValueError("combine 源目录必须直接位于同一个 99-output 目录")
    if any(not os.path.isdir(path) or os.path.islink(path) for path in sources):
        raise ValueError("combine 源目录不存在或不是实际目录")

    archive_path = os.path.join(
        output_root, f"{contexts[0]['timestamp']}_combine_sources.tar.gz"
    )
    fd, temp_path = tempfile.mkstemp(
        prefix=f".{contexts[0]['timestamp']}_combine_sources.",
        suffix=".tar.gz.tmp",
        dir=output_root,
    )
    os.close(fd)
    try:
        with tarfile.open(temp_path, "w:gz", dereference=False) as archive:
            for source in sources:
                archive.add(source, arcname=os.path.basename(source))
        expected_roots = {os.path.basename(path) for path in sources}
        with tarfile.open(temp_path, "r:gz") as archive:
            archived_roots = {
                member.name.split("/", 1)[0] for member in archive.getmembers()
            }
        if not expected_roots.issubset(archived_roots):
            raise ValueError("combine 源目录归档校验失败")
        os.replace(temp_path, archive_path)
        for source in sources:
            shutil.rmtree(source)
            print(f"[CLEAN] 已归档并删除 combine 源目录：{source}")
        print(f"[OK] combine 源目录归档：{archive_path}")
        return archive_path
    finally:
        if os.path.lexists(temp_path):
            os.unlink(temp_path)


def _remove_superseded_cumulus_base(contexts):
    """Delete the unpatched base after a patched production publish succeeds."""
    production = next(
        (ctx for ctx in contexts if ctx and ctx.get("kind") == "production"), None
    )
    if production is None or not production["path"].endswith("_with_desc"):
        return False
    base_path = os.path.join(
        production["published_root"], production["timestamp"]
    )
    if not os.path.lexists(base_path):
        return False
    if os.path.islink(base_path) or not os.path.isdir(base_path):
        raise ValueError(f"patch 原配置路径不是实际目录，拒绝删除：{base_path}")
    shutil.rmtree(base_path)
    print(f"[CLEAN] patch 已取代原配置，直接删除且不归档：{base_path}")
    return True


def _validate_publish_names(devices):
    """跨 IB/NVL 检查 published 目录中的 hostname/MAC 文件名冲突。"""
    owners = {}
    errors = []
    for dev in devices.values():
        if dev["dev_type"] not in ("ib", "nvl"):
            continue
        dev_id = (dev["dev_type"], dev["hostname"].casefold())
        names = [f"{dev['hostname']}.yaml"]
        if dev["eth0_mac"]:
            names.append(_mac_filename(dev["eth0_mac"]))
        if dev["eth1_mac"]:
            names.append(_mac_filename(dev["eth1_mac"]))
        if dev.get("sn"):
            names.append(f"sn-{dev['sn']}.yaml")
        for name in names:
            key = name.lower()
            owner = owners.get(key)
            if owner and owner[0] != dev_id:
                errors.append(
                    f"发布文件名冲突：{name} 同时属于 {owner[1]} 和 {dev['hostname']}"
                )
            else:
                owners[key] = (dev_id, dev["hostname"])
    return errors


def _lookup_device_for_yaml(devices, host_name, allowed_types=None):
    """Resolve one YAML stem against loaded inventory, preferring `allowed_types`."""
    folded = str(host_name or "").casefold()
    if allowed_types:
        for dev in devices.values():
            if dev.get("dev_type") in allowed_types and dev["hostname"].casefold() == folded:
                return dev
    direct = devices.get(folded)
    if direct is not None:
        return direct
    for dev in devices.values():
        if dev["hostname"].casefold() == folded:
            return dev
    return None


def _process_yaml_files(yaml_dir, devices, allowed_types=None, profiles=None):
    """验证目录中的主机配置并创建 MAC 链接，返回 (ok, counters, hosts)。"""
    counters = {
        "linked": 0, "skipped": 0, "pending": 0,
        "warned": 0, "yaml_error": 0,
        "spx_written": 0, "spx_removed": 0,
    }
    hosts = set()
    hostname_yamls = [
        p for p in sorted(glob.glob(os.path.join(yaml_dir, "*.yaml")))
        if not os.path.islink(p)
    ]
    for yaml_path in hostname_yamls:
        basename = os.path.basename(yaml_path)
        host_name = os.path.splitext(basename)[0]
        dev = _lookup_device_for_yaml(devices, host_name, allowed_types)
        if dev is None:
            print(f"[WARN] {basename} 在 CSV 中未找到对应记录")
            counters["warned"] += 1
            continue
        if allowed_types and dev["dev_type"] not in allowed_types:
            print(f"[WARN] {basename} 类型为 {dev['dev_type']}，与输入目录类型不符")
            counters["warned"] += 1
            continue
        hosts.add(host_name.lower())
        ok, data, err = validate_yaml(yaml_path)
        if not ok:
            print(f"[YAML错误] {basename}：{err}")
            counters["yaml_error"] += 1
            continue
        profile = (profiles or {}).get(host_name.lower(), {})
        if profile.get("profile") == "baseline":
            configured = _configured_cumulus_hostname(yaml_path)
            if configured.casefold() != host_name.casefold():
                print(
                    f"[HOSTNAME不符] {basename}: YAML={configured!r} 期望={host_name!r}"
                )
                counters["warned"] += 1
                continue
            result = _make_symlink(
                yaml_dir, dev["eth0_mac"], host_name, "eth0", "dynamic"
            )
            counters[result] += 1
            continue
        is_cumulus_family = dev.get("dev_type") in {"eth", "eth_spx", "spx", "air"}
        dev_sn = str(dev.get("sn") or "").strip()
        if not dev.get("eth0_mac") and not dev_sn:
            # Hostname YAML remains part of the atomic release so it is ready
            # as soon as inventory learns the MAC/SN.  Until then it must never
            # acquire an empty-name `.yaml` link.
            if not _check_iface(
                data, basename, "eth0", dev["eth0_ip_cidr"], dev["eth0_gw"]
            ):
                counters["warned"] += 1
                continue
            counters["pending"] += 1
            print(f"[PENDING] {basename}: identity_pending，未创建 MAC/SN 链接")
            continue
        if not dev.get("eth0_mac") and dev_sn:
            if not _check_iface(
                data, basename, "eth0", dev["eth0_ip_cidr"], dev["eth0_gw"]
            ):
                counters["warned"] += 1
                continue
            sn_res = _make_sn_symlink(yaml_dir, dev_sn, host_name, dev["eth0_ip_cidr"])
            counters[sn_res] += 1
            if sn_res in {"linked", "skipped"} and is_cumulus_family:
                marker_result = _sync_spx_marker_stem(
                    yaml_dir, f"sn-{dev_sn}", host_name,
                    _effective_cumulus_type(dev, devices),
                )
                if marker_result is not None:
                    counters[marker_result] += 1
            continue
        checks = [("eth0", dev["eth0_mac"], dev["eth0_ip_cidr"], dev["eth0_gw"])]
        if dev["eth1_mac"]:
            checks.append(("eth1", dev["eth1_mac"], dev["eth1_ip_cidr"], dev["eth1_gw"]))
        eth0_ok = False
        for iface, mac, ip_cidr, gateway in checks:
            if not _check_iface(data, basename, iface, ip_cidr, gateway):
                counters["warned"] += 1
                continue
            if iface == "eth0":
                eth0_ok = True
            result = _make_symlink(yaml_dir, mac, host_name, iface, ip_cidr)
            counters[result] += 1
            if result in {"linked", "skipped"} and is_cumulus_family:
                marker_result = _sync_spx_marker(
                    yaml_dir, mac, host_name,
                    _effective_cumulus_type(dev, devices),
                )
                if marker_result is not None:
                    counters[marker_result] += 1
        if dev_sn and eth0_ok:
            sn_res = _make_sn_symlink(yaml_dir, dev_sn, host_name, dev["eth0_ip_cidr"])
            counters[sn_res] += 1
            if sn_res in {"linked", "skipped"} and is_cumulus_family:
                marker_result = _sync_spx_marker_stem(
                    yaml_dir, f"sn-{dev_sn}", host_name,
                    _effective_cumulus_type(dev, devices),
                )
                if marker_result is not None:
                    counters[marker_result] += 1
    ok = counters["warned"] == 0 and counters["yaml_error"] == 0
    if ok:
        pruned = prune_stale_identity_artifacts(yaml_dir, devices, allowed_types=allowed_types)
        counters["stale_identity_pruned"] = len(pruned)
    return ok, counters, hosts


def _write_cumulus_mode_sidecars(yaml_dir, devices, profiles, *, generation=None, allowed_types=None):
    """Write MAC/SN-addressed apply-mode (and `.id` when `generation` is given) beside every YAML link."""
    written = 0
    for hostname_key, profile in sorted(profiles.items()):
        dev = _lookup_device_for_yaml(
            devices, profile.get("hostname") or hostname_key,
            {"eth", "eth_spx", "spx", "air"},
        )
        if dev is None:
            raise ValueError(f"apply mode 找不到设备: {profile.get('hostname')}")
        mode = profile.get("apply_mode")
        if mode not in {"replace", "patch"}:
            raise ValueError(f"{dev['hostname']}: 无效 apply mode {mode!r}")
        stems = [
            mac.replace(":", "").replace("-", "").lower()
            for mac in (dev.get("eth0_mac"), dev.get("eth1_mac"))
            if mac
        ]
        if dev.get("sn"):
            stems.append(f"sn-{dev['sn']}")
        for stem in stems:
            yaml_link = os.path.join(yaml_dir, f"{stem}.yaml")
            if not os.path.islink(yaml_link):
                raise ValueError(f"{dev['hostname']}: 身份 YAML 链接缺失 {stem}.yaml")
            if os.readlink(yaml_link) != f"{dev['hostname']}.yaml":
                raise ValueError(f"{dev['hostname']}: 身份 YAML 链接目标错误 {yaml_link}")
            mode_path = os.path.join(yaml_dir, f"{stem}.mode")
            with open(mode_path, "w", encoding="ascii") as stream:
                stream.write(mode + "\n")
            written += 1
    if generation is not None:
        _write_identity_sidecars(
            yaml_dir, devices, set(profiles.keys()),
            generation=generation,
            allowed_types=allowed_types or {"eth", "eth_spx", "spx", "air"},
            profiles=profiles,
        )
    return written


def _write_identity_sidecars(
    yaml_dir, devices, processed_hosts, *, generation, allowed_types=None, profiles=None,
):
    """Write `.id` sidecars binding `expected_mac`, `expected_sn`, `hostname`, `generation`, and `yaml_sha256`."""
    gen_str = str(generation or "").strip()
    if not gen_str:
        raise ValueError("identity sidecar generation 不能为空")
    written = 0
    release_id_payload = json.dumps(
        {"generation": gen_str, "schema_version": 1},
        ensure_ascii=True, sort_keys=True, separators=(",", ":"),
    ) + "\n"
    rel_id_path = os.path.join(yaml_dir, "release.id")
    with open(rel_id_path, "w", encoding="ascii") as stream:
        stream.write(release_id_payload)
    os.chmod(rel_id_path, 0o644)

    for hostname_key in sorted(processed_hosts):
        dev = _lookup_device_for_yaml(devices, hostname_key, allowed_types)
        if dev is None:
            continue
        eth0_mac = str(dev.get("eth0_mac") or "").strip().lower()
        eth1_mac = str(dev.get("eth1_mac") or "").strip().lower()
        sn_val = str(dev.get("sn") or "").strip().upper()
        if not eth0_mac and not eth1_mac and not sn_val:
            continue
        target_yaml = os.path.join(yaml_dir, f"{dev['hostname']}.yaml")
        if os.path.islink(target_yaml) or not os.path.isfile(target_yaml):
            raise ValueError(f"{dev['hostname']}: 目标 YAML 缺失或不是普通文件：{target_yaml}")
        yaml_sha256 = _sha256_file(target_yaml)
        stems = []
        if eth0_mac:
            stems.append(eth0_mac.replace(":", ""))
        if eth1_mac:
            stems.append(eth1_mac.replace(":", ""))
        if sn_val:
            stems.append(f"sn-{sn_val}")

        profile = (profiles or {}).get(hostname_key) if isinstance(profiles, dict) else None
        apply_mode = None
        if isinstance(profile, dict) and profile.get("apply_mode") in {"replace", "patch"}:
            apply_mode = profile["apply_mode"]
        elif dev.get("dev_type") in {"ib", "nvl"}:
            apply_mode = "replace"
        elif stems:
            cand_mode = os.path.join(yaml_dir, f"{stems[0]}.mode")
            if os.path.isfile(cand_mode) and not os.path.islink(cand_mode):
                with open(cand_mode, "r", encoding="ascii") as m_fh:
                    m_txt = m_fh.read(32).strip()
                if m_txt in {"replace", "patch"}:
                    apply_mode = m_txt

        sidecar_doc = {
            "expected_mac": eth0_mac,
            "expected_sn": sn_val,
            "generation": gen_str,
            "hostname": dev["hostname"],
            "schema_version": 1,
            "yaml_sha256": yaml_sha256,
        }
        if apply_mode in {"replace", "patch"}:
            sidecar_doc["apply_mode"] = apply_mode
        sidecar_body = json.dumps(
            sidecar_doc,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ) + "\n"
        for stem in stems:
            yaml_link = os.path.join(yaml_dir, f"{stem}.yaml")
            if not os.path.islink(yaml_link) or os.readlink(yaml_link) != f"{dev['hostname']}.yaml":
                raise ValueError(f"{dev['hostname']}: 身份链接无效，无法生成 {stem}.id")
            id_path = os.path.join(yaml_dir, f"{stem}.id")
            with open(id_path, "w", encoding="ascii") as stream:
                stream.write(sidecar_body)
            os.chmod(id_path, 0o644)
            written += 1
    return written


def _missing_expected_hosts(devices, kinds, hosts):
    return sorted(
        dev["hostname"] for dev in devices.values()
        if dev["dev_type"] in kinds and dev["hostname"].lower() not in hosts
    )


def scope_cumulus_publish_inventory(
    devices, profiles, *, deployment_scope="all",
):
    """Return exact child-release inventory for one deployment scope."""
    if deployment_scope == "all":
        allowed = {"eth", "eth_spx", "spx", "air"}
    elif deployment_scope == "prod":
        allowed = {"eth", "eth_spx", "spx"}
    elif deployment_scope == "air":
        allowed = {"air"}
    else:
        raise ValueError(f"unsupported deployment scope: {deployment_scope!r}")
    scoped_devices = {
        value["hostname"].casefold(): value
        for value in devices.values()
        if value.get("dev_type") in allowed
    }
    scoped_profiles = {
        key: value for key, value in profiles.items() if key in scoped_devices
    }
    return scoped_devices, scoped_profiles


def missing_expected_hosts_text(missing, *, limit=None):
    """Explain a closed completeness gate without flooding the terminal."""
    ordered = sorted(str(hostname) for hostname in missing)
    lines = [
        f"[ERROR] 以下 {len(ordered)} 台 Cumulus/AIR 设备缺少 hostname YAML；"
        "即使 identity_pending 也必须先生成可审核配置，拒绝切换 latest：",
    ]
    if limit is None:
        lines.extend(f"  {item}.yaml" for item in _compress_hostnames(ordered))
    else:
        shown = ordered[:max(0, limit)]
        lines.extend(f"  {hostname}.yaml" for hostname in shown)
        remaining = len(ordered) - len(shown)
        if remaining:
            lines.append(f"  (+{remaining} more)")
    lines.append(
        "[NEXT] 先不带 HOSTNAME 重新运行 90-c2-generate_configs.py，"
        "完整生成全部配置后再运行 d-hostname2mac.py。"
    )
    return "\n".join(lines)


def print_missing_expected_hosts(missing, *, limit=None):
    print(missing_expected_hosts_text(missing, limit=limit))


def _confirm_replace(path):
    if not os.path.exists(path):
        return True
    if _AUTO_YES:
        print(f"[REPLACE] {path} 已存在，-y 模式将替换")
        return True
    print(f"发布目录已存在：{path}")
    print(f"是否替换？[y/N]（{_CONFIRM_TIMEOUT} 秒后默认不替换）", end=" ", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], _CONFIRM_TIMEOUT)
    answer = sys.stdin.readline().strip().lower() if ready else ""
    if not ready:
        print("n")
    return answer in ("y", "yes")


def _write_nvos_release_manifest(
    directory, timestamp, devices, hosts, kinds, effective_defaults, *, deployment_scope="all",
    switch_scope="all",
):
    release_devices = []
    for hostname_key in sorted(hosts):
        dev = _lookup_device_for_yaml(devices, hostname_key, kinds)
        if dev is None or dev.get("dev_type") not in kinds:
            continue
        config_path = os.path.join(directory, f"{dev['hostname']}.yaml")
        entry = {
            "hostname": dev["hostname"],
            "type": dev["dev_type"],
            "config": os.path.basename(config_path),
            "config_sha256": _sha256_file(config_path),
            "macs": [
                mac for mac in (dev.get("eth0_mac"), dev.get("eth1_mac")) if mac
            ],
            "identity_state": (
                "identity_pending" if dev.get("identity_pending") else "managed"
            ),
        }
        if dev.get("sn"):
            entry["sn"] = dev["sn"]
        release_devices.append(entry)
    id_count = _write_identity_sidecars(
        directory, devices, hosts,
        generation=f"{timestamp}-nvos", allowed_types=kinds,
    )
    pending = sum(
        item["identity_state"] == "identity_pending" for item in release_devices
    )
    manifest = {
        "schema_version": 1,
        "deployment_scope": deployment_scope,
        "switch_scope": switch_scope,
        "release_id": f"{timestamp}-nvos",
        "types": sorted(kinds),
        "effective_defaults": {
            family: {
                "name": row["name"],
                "sha256": row["sha256"],
                "size": row["size"],
            }
            for family, row in sorted(effective_defaults.items())
        },
        "id_sidecars": id_count,
        "identity_pending": pending,
        "devices": release_devices,
    }
    with open(
        os.path.join(directory, "release-manifest.json"),
        "w", encoding="utf-8",
    ) as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return pending


def _publish_single_nvos(
    ctx, devices, *, deployment_scope="all", switch_scope="all",
):
    if switch_scope not in {"all", ctx["kind"]}:
        print(
            f"[ERROR] --switch {switch_scope} 与 {ctx['kind'].upper()} 发布目录冲突"
        )
        return False
    print(f"处理目录：{ctx['path']}\n")
    ok, counters, hosts = _process_yaml_files(ctx["path"], devices, {ctx["kind"]})
    missing = _missing_expected_hosts(devices, {ctx["kind"]}, hosts)
    if missing:
        print(f"[ERROR] 缺少 {len(missing)} 台 {ctx['kind'].upper()} 设备配置：")
        for hostname in missing:
            print(f"  {hostname}.yaml")
        ok = False
    _print_process_summary(counters)
    if not ok:
        print("[ERROR] 输入目录校验失败，latest_yaml 保持不变")
        return False
    try:
        defaults = _rendered_nvos_release_defaults(
            ctx["service_dir"], {ctx["kind"]},
        )
        _write_nvos_release_defaults(ctx["path"], defaults)
        pending = _write_nvos_release_manifest(
            ctx["path"], ctx["timestamp"], devices, hosts, {ctx["kind"]},
            defaults, deployment_scope=deployment_scope,
            switch_scope=switch_scope,
        )
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] NVOS 默认配置校验失败：{exc}")
        return False
    marker = os.path.join(ctx["path"], ".published-complete")
    with open(marker, "w", encoding="utf-8") as f:
        f.write(
            f"{ctx['timestamp']} {ctx['kind']}\n"
            f"identity_pending={pending}\n"
        )
    print(f"[OK] NVOS {ctx['kind'].upper()} 发布完整：{len(hosts)} 台设备")
    return _set_latest_yaml(ctx["service_dir"], ctx["path"])


def _publish_combined_nvos(
    contexts, devices, *, deployment_scope="all", switch_scope="all",
):
    if switch_scope != "all":
        print("[ERROR] IB+NVL 合并发布只接受 switch scope=all")
        return False
    timestamps = {ctx["timestamp"] for ctx in contexts}
    kinds = {ctx["kind"] for ctx in contexts}
    roots = {ctx["published_root"] for ctx in contexts}
    if len(timestamps) != 1:
        print("[ERROR] 两个输入目录的时间戳必须完全相同")
        return False
    if kinds != {"ib", "nvl"}:
        print("[ERROR] 两个输入目录必须分别为 -ib 和 -nvl，不能重复")
        return False
    if len(roots) != 1:
        print("[ERROR] 两个输入目录必须位于同一个 99-output-ib_nvl 目录")
        return False
    name_errors = _validate_publish_names(devices)
    if name_errors:
        print("[ERROR] NVOS 合并发布文件名检查失败：")
        for error in name_errors:
            print(f"  {error}")
        return False

    timestamp = contexts[0]["timestamp"]
    final_dir = contexts[0]["combine_dir"]
    staging_dir = os.path.join(contexts[0]["published_root"], f".{timestamp}-combine.tmp.{os.getpid()}")
    if os.path.lexists(staging_dir):
        shutil.rmtree(staging_dir)
    os.makedirs(staging_dir)
    try:
        copied_hosts = set()
        for ctx in sorted(contexts, key=lambda item: item["kind"]):
            print(f"复制 {ctx['kind'].upper()} 配置：{ctx['path']}")
            for src in sorted(glob.glob(os.path.join(ctx["path"], "*.yaml"))):
                if os.path.islink(src):
                    continue
                basename = os.path.basename(src)
                hostname = os.path.splitext(basename)[0]
                dev = _lookup_device_for_yaml(devices, hostname, {ctx["kind"]})
                if dev is None or dev["dev_type"] != ctx["kind"]:
                    print(f"[ERROR] {src} 在 CSV 中不存在或类型与目录不符")
                    return False
                dest = os.path.join(staging_dir, basename)
                if os.path.lexists(dest):
                    print(f"[ERROR] 两个输入目录存在同名配置：{basename}")
                    return False
                shutil.copy2(src, dest)
                copied_hosts.add(hostname.lower())

        missing = _missing_expected_hosts(devices, kinds, copied_hosts)
        if missing:
            print(f"[ERROR] 合并输入缺少 {len(missing)} 台设备配置：")
            for hostname in missing:
                print(f"  {hostname}.yaml")
            return False

        print(f"\n在合并目录中校验配置并创建 MAC 链接：{staging_dir}\n")
        ok, counters, processed_hosts = _process_yaml_files(staging_dir, devices, kinds)
        _print_process_summary(counters)
        if not ok or processed_hosts != copied_hosts:
            print("[ERROR] 合并目录校验失败，latest_yaml 保持不变")
            return False

        try:
            defaults = _rendered_nvos_release_defaults(
                contexts[0]["service_dir"], kinds,
            )
            _write_nvos_release_defaults(staging_dir, defaults)
            pending = _write_nvos_release_manifest(
                staging_dir, timestamp, devices, processed_hosts, kinds,
                defaults, deployment_scope=deployment_scope,
                switch_scope=switch_scope,
            )
        except (OSError, ValueError, yaml.YAMLError) as exc:
            print(f"[ERROR] NVOS 默认配置校验失败：{exc}")
            return False
        with open(os.path.join(staging_dir, ".published-complete"), "w", encoding="utf-8") as f:
            f.write(
                f"{timestamp} combine\n"
                f"identity_pending={pending}\n"
            )
        if not _confirm_replace(final_dir):
            print("[SKIP] 保留现有发布目录和 latest_yaml")
            return False

        backup_dir = None
        if os.path.exists(final_dir):
            backup_dir = f"{final_dir}.old.{os.getpid()}"
            if os.path.lexists(backup_dir):
                shutil.rmtree(backup_dir)
            os.replace(final_dir, backup_dir)
        try:
            os.replace(staging_dir, final_dir)
        except Exception:
            if backup_dir and os.path.exists(backup_dir) and not os.path.exists(final_dir):
                os.replace(backup_dir, final_dir)
            raise
        if backup_dir:
            shutil.rmtree(backup_dir)
        print(f"[OK] 合并发布目录：{final_dir}（{len(processed_hosts)} 台设备）")
        return _set_latest_yaml(contexts[0]["service_dir"], final_dir)
    finally:
        if os.path.lexists(staging_dir):
            shutil.rmtree(staging_dir)


def _publish_production_cumulus(ctx, devices, *, switch_scope="all"):
    """Atomically publish a Production-only Cumulus child release."""
    scoped_devices, profiles = scope_cumulus_publish_inventory(
        devices,
        {
            dev["hostname"].casefold(): {
                "hostname": dev["hostname"],
                "environment": "production",
                "profile": "full",
                "apply_mode": "replace",
                "source_hostname": dev["hostname"],
            }
            for dev in devices.values()
            if dev.get("dev_type") in {"eth", "eth_spx", "spx"}
        },
        deployment_scope="prod",
    )
    final_dir = ctx["combine_dir"]
    staging_dir = os.path.join(
        ctx["published_root"], f".{ctx['timestamp']}_combine.tmp.{os.getpid()}"
    )
    if os.path.lexists(staging_dir):
        shutil.rmtree(staging_dir)
    os.makedirs(staging_dir)
    try:
        copied_hosts = set()
        for src in sorted(glob.glob(os.path.join(ctx["path"], "*.yaml"))):
            if os.path.islink(src):
                continue
            hostname = os.path.splitext(os.path.basename(src))[0]
            key = hostname.casefold()
            device = scoped_devices.get(key)
            if device is None:
                print(f"[ERROR] {src} 不属于 Production deployment scope")
                return False
            shutil.copy2(src, os.path.join(staging_dir, os.path.basename(src)))
            copied_hosts.add(key)
        missing = _missing_expected_hosts(
            scoped_devices, {"eth", "eth_spx", "spx"}, copied_hosts,
        )
        if missing:
            print_missing_expected_hosts(missing)
            return False
        ok, counters, processed_hosts = _process_yaml_files(
            staging_dir, scoped_devices, {"eth", "eth_spx", "spx"},
            profiles=profiles,
        )
        _print_process_summary(counters)
        if not ok or processed_hosts != copied_hosts:
            print("[ERROR] Production Cumulus 发布目录校验失败")
            return False
        try:
            default_name, default_bytes, target_version = (
                _rendered_effective_cumulus_default(
                    ctx["service_dir"]
                )
            )
            _strict_yaml_load(default_bytes.decode("utf-8"))
            default_hash = hashlib.sha256(default_bytes).hexdigest()
            destination = os.path.join(staging_dir, default_name)
            if os.path.lexists(destination):
                raise ValueError(
                    f"release 默认文件名与设备配置冲突：{default_name}"
                )
            Path(destination).write_bytes(default_bytes)
            os.chmod(destination, 0o644)
            mode_count = _write_cumulus_mode_sidecars(
                staging_dir, scoped_devices, profiles,
                generation=f"{ctx['timestamp']}-cumulus-prod",
                allowed_types={"eth", "eth_spx", "spx"},
            )
            id_count = mode_count
        except (OSError, ValueError, yaml.YAMLError) as exc:
            print(f"[ERROR] Production Cumulus 默认配置校验失败：{exc}")
            return False
        release_devices = []
        for key in sorted(processed_hosts):
            device = scoped_devices[key]
            config_name = f"{device['hostname']}.yaml"
            entry = {
                "hostname": device["hostname"],
                "environment": "production",
                "profile": "full",
                "apply_mode": "replace",
                "macs": [
                    value for value in (
                        device.get("eth0_mac"), device.get("eth1_mac")
                    ) if value
                ],
                "config": config_name,
                "config_sha256": _sha256_file(
                    os.path.join(staging_dir, config_name)
                ),
                "source_hostname": device["hostname"],
                "source_default": None,
                "identity_state": (
                    "identity_pending"
                    if device.get("identity_pending") else "managed"
                ),
            }
            if device.get("sn"):
                entry["sn"] = device["sn"]
            release_devices.append(entry)
        release_manifest = {
            "schema_version": 1,
            "deployment_scope": "prod",
            "switch_scope": switch_scope,
            "release_id": f"{ctx['timestamp']}-cumulus-prod",
            "target_cumulus_version": target_version,
            "effective_default": default_name,
            "effective_default_sha256": default_hash,
            "mode_sidecars": mode_count,
            "id_sidecars": id_count,
            "identity_pending": sum(
                item["identity_state"] == "identity_pending"
                for item in release_devices
            ),
            "devices": release_devices,
        }
        with open(
            os.path.join(staging_dir, "release-manifest.json"),
            "w", encoding="utf-8",
        ) as stream:
            json.dump(release_manifest, stream, indent=2, sort_keys=True)
            stream.write("\n")
        with open(
            os.path.join(staging_dir, ".published-complete"),
            "w", encoding="utf-8",
        ) as stream:
            stream.write(
                f"{ctx['timestamp']} cumulus-prod\n"
                f"production_yaml={len(release_devices)}\n"
                f"mode_sidecars={mode_count}\n"
                f"effective_default={default_name}\n"
            )
        if not _confirm_replace(final_dir):
            return False
        backup_dir = None
        if os.path.exists(final_dir):
            backup_dir = f"{final_dir}.old.{os.getpid()}"
            if os.path.lexists(backup_dir):
                shutil.rmtree(backup_dir)
            os.replace(final_dir, backup_dir)
        try:
            os.replace(staging_dir, final_dir)
        except Exception:
            if backup_dir and os.path.exists(backup_dir) and not os.path.exists(final_dir):
                os.replace(backup_dir, final_dir)
            raise
        if backup_dir:
            shutil.rmtree(backup_dir)
        if not _set_latest_yaml(ctx["service_dir"], final_dir):
            return False
        try:
            _archive_combined_sources([ctx])
        except (OSError, ValueError, tarfile.TarError) as exc:
            print(f"[ERROR] Production 发布后源目录归档失败：{exc}")
            return False
        print(
            f"[OK] Production Cumulus 发布目录：{final_dir}"
            f"（{len(release_devices)} 台设备）"
        )
        return True
    finally:
        if os.path.lexists(staging_dir):
            shutil.rmtree(staging_dir)


def _publish_combined_cumulus(
    contexts, devices, *, deployment_scope="all", switch_scope="all",
):
    """Stage and atomically publish Production/full and AIR full/baseline YAML."""
    timestamps = {ctx["timestamp"] for ctx in contexts}
    kinds = {ctx["kind"] for ctx in contexts}
    roots = {ctx["published_root"] for ctx in contexts}
    if len(timestamps) != 1:
        print("[ERROR] Cumulus 与 AIR 输入目录的时间戳必须完全相同")
        return False
    if kinds != {"production", "air"}:
        print("[ERROR] 两个 Cumulus 输入目录必须分别为普通目录和 _air 目录")
        return False
    if len(roots) != 1:
        print("[ERROR] 两个 Cumulus 输入目录必须位于同一个 99-output 目录")
        return False

    timestamp = contexts[0]["timestamp"]
    service_dir = contexts[0]["service_dir"]
    air_context = next(ctx for ctx in contexts if ctx["kind"] == "air")
    try:
        generation_manifest, air_profiles = _load_air_generation_manifest(air_context)
        neutral_default, target_version = _effective_cumulus_default(service_dir)
        default_name = str(
            generation_manifest.get("effective_default") or ""
        ).strip()
        if default_name != os.path.basename(neutral_default):
            raise ValueError(
                "AIR manifest effective_default 与当前目标版本基线不一致"
            )
        artifact_name = str(
            generation_manifest.get("effective_default_artifact") or ""
        ).strip()
        if artifact_name != AIR_EFFECTIVE_DEFAULT_ARTIFACT:
            raise ValueError("AIR manifest effective_default_artifact 无效")
        default_bytes = _read_effective_default_artifact(
            os.path.join(air_context["path"], artifact_name)
        )
        default_text = default_bytes.decode("utf-8")
        _strict_yaml_load(default_text)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] Cumulus release 输入校验失败：{exc}")
        return False

    expected_default_hash = str(
        generation_manifest.get("effective_default_sha256") or ""
    ).strip().lower()
    current_default_hash = hashlib.sha256(default_bytes).hexdigest()
    if expected_default_hash != current_default_hash:
        print(
            "[ERROR] AIR baseline 生成后 effective default 已变化；"
            "请重新运行配置生成器再发布\n"
            f"        manifest={expected_default_hash or 'missing'}\n"
            f"        current ={current_default_hash} ({artifact_name})"
        )
        return False
    manifest_version = str(
        generation_manifest.get("target_cumulus_version") or ""
    ).strip()
    if manifest_version != target_version:
        print(
            f"[ERROR] AIR manifest 目标版本 {manifest_version!r} 与当前 "
            f"{target_version!r} 不一致"
        )
        return False

    publish_devices = {
        dev["hostname"].casefold(): copy.deepcopy(dev)
        for dev in devices.values()
        if dev.get("dev_type") in {"eth", "eth_spx", "spx", "air"}
    }
    profiles = {}
    for dev in publish_devices.values():
        if dev.get("dev_type") in {"eth", "eth_spx", "spx"}:
            profiles[dev["hostname"].casefold()] = {
                "hostname": dev["hostname"],
                "environment": "production",
                "profile": "full",
                "apply_mode": "replace",
                "source_hostname": dev["hostname"],
            }
    for hostname_key, profile in air_profiles.items():
        existing = publish_devices.get(hostname_key)
        if existing is not None:
            if existing.get("dev_type") != "air":
                print(f"[ERROR] AIR manifest hostname 与非 AIR CSV 行冲突: {profile['hostname']}")
                return False
            if existing.get("eth0_mac", "").lower() != profile["mac"]:
                print(
                    f"[ERROR] AIR manifest/CSV MAC 不一致: {profile['hostname']} "
                    f"manifest={profile['mac']} CSV={existing.get('eth0_mac')}"
                )
                return False
        else:
            # AIR-only identities are authoritative in AIR JSON and intentionally
            # have no synthetic static management address.
            publish_devices[hostname_key] = {
                "hostname": profile["hostname"],
                "dev_type": "air",
                "template": "default",
                "eth0_ip_cidr": "dynamic",
                "eth0_gw": "",
                "eth0_mac": profile["mac"],
                "has_eth1": False,
                "eth1_ip_cidr": "",
                "eth1_gw": "",
                "eth1_mac": "",
            }
        normalized = dict(profile)
        normalized["environment"] = "air"
        profiles[hostname_key] = normalized

    final_dir = contexts[0]["combine_dir"]
    staging_dir = os.path.join(
        contexts[0]["published_root"], f".{timestamp}_combine.tmp.{os.getpid()}"
    )
    if os.path.lexists(staging_dir):
        shutil.rmtree(staging_dir)
    os.makedirs(staging_dir)
    allowed_by_kind = {"production": {"eth", "eth_spx", "spx"}, "air": {"air"}}
    expected_types = (
        {"air"} if deployment_scope == "air"
        else {"eth", "eth_spx", "spx", "air"}
    )
    try:
        copied_hosts = set()
        for ctx in sorted(contexts, key=lambda item: item["kind"]):
            allowed = allowed_by_kind[ctx["kind"]]
            print(f"复制 {ctx['kind'].upper()} 配置：{ctx['path']}")
            for src in sorted(glob.glob(os.path.join(ctx["path"], "*.yaml"))):
                if os.path.islink(src):
                    continue
                basename = os.path.basename(src)
                hostname = os.path.splitext(basename)[0]
                dev = publish_devices.get(hostname.lower())
                if dev is None or dev["dev_type"] not in allowed:
                    print(f"[ERROR] {src} 在 release inventory 中不存在或类型与目录不符")
                    return False
                if ctx["kind"] == "air" and hostname.lower() not in air_profiles:
                    print(f"[ERROR] {src} 不在 air-config-manifest.json")
                    return False
                dest = os.path.join(staging_dir, basename)
                if os.path.lexists(dest):
                    print(f"[ERROR] 两个输入目录存在同名配置：{basename}")
                    return False
                shutil.copy2(src, dest)
                copied_hosts.add(hostname.lower())

        air_yaml_hosts = {
            host for host in copied_hosts
            if publish_devices[host].get("dev_type") == "air"
        }
        if air_yaml_hosts != set(air_profiles):
            print(
                "[ERROR] AIR manifest/YAML hostname 集合不一致："
                f"缺少={sorted(set(air_profiles) - air_yaml_hosts) or '无'}，"
                f"多余={sorted(air_yaml_hosts - set(air_profiles)) or '无'}"
            )
            return False

        try:
            pair_count = _validate_air_production_yaml_pairs(
                staging_dir, publish_devices, profiles
            )
            baseline_count = _validate_air_baselines(
                staging_dir, profiles, default_text, default_name
            )
        except ValueError as exc:
            print(f"[ERROR] {exc}")
            return False
        print(f"[OK] Production/AIR 配置一致性：{pair_count} 对，仅 hostname 不同")
        print(
            f"[OK] AIR baseline 一致性：{baseline_count} 份，仅在 "
            f"{default_name} 上增加 hostname/受管模板接口"
        )

        if deployment_scope == "air":
            for hostname_key, device in list(publish_devices.items()):
                if device.get("dev_type") not in {"eth", "eth_spx", "spx"}:
                    continue
                path = os.path.join(
                    staging_dir, f"{device['hostname']}.yaml",
                )
                if os.path.lexists(path):
                    os.unlink(path)
                copied_hosts.discard(hostname_key)
            publish_devices, profiles = scope_cumulus_publish_inventory(
                publish_devices, profiles, deployment_scope="air",
            )

        print(f"\n在合并目录中校验配置并创建 MAC 链接：{staging_dir}\n")
        ok, counters, processed_hosts = _process_yaml_files(
            staging_dir, publish_devices, expected_types, profiles=profiles
        )
        _print_process_summary(counters)
        if not ok or processed_hosts != copied_hosts:
            print("[ERROR] Cumulus 合并目录校验失败，latest_yaml 保持不变")
            return False

        missing = _missing_expected_hosts(publish_devices, expected_types, processed_hosts)
        if missing:
            print_missing_expected_hosts(missing)
            return False

        try:
            mode_count = _write_cumulus_mode_sidecars(
                staging_dir, publish_devices, profiles,
                generation=f"{timestamp}-cumulus-air",
                allowed_types=expected_types,
            )
            id_count = mode_count
        except ValueError as exc:
            print(f"[ERROR] apply-mode/id sidecar 校验失败：{exc}")
            return False

        release_default = os.path.join(staging_dir, default_name)
        if os.path.lexists(release_default):
            print(f"[ERROR] release 默认文件名与设备配置冲突：{release_default}")
            return False
        Path(release_default).write_bytes(default_bytes)
        os.chmod(release_default, 0o644)
        if _sha256_file(release_default) != current_default_hash:
            print("[ERROR] release 默认配置复制校验失败")
            return False

        production_count = sum(
            dev.get("dev_type") in {"eth", "eth_spx", "spx"}
            for dev in publish_devices.values()
        )
        air_count = sum(dev.get("dev_type") == "air" for dev in publish_devices.values())
        production_mac_count = sum(
            bool(dev.get("eth0_mac")) + bool(dev.get("eth1_mac"))
            for dev in publish_devices.values()
            if dev.get("dev_type") in {"eth", "eth_spx", "spx"}
        )
        air_mac_count = sum(
            bool(dev.get("eth0_mac")) + bool(dev.get("eth1_mac"))
            for dev in publish_devices.values() if dev.get("dev_type") == "air"
        )
        release_devices = []
        for hostname_key in sorted(processed_hosts):
            dev = publish_devices[hostname_key]
            profile = profiles[hostname_key]
            config_path = os.path.join(staging_dir, f"{dev['hostname']}.yaml")
            entry = {
                "hostname": dev["hostname"],
                "environment": profile["environment"],
                "profile": profile["profile"],
                "apply_mode": profile["apply_mode"],
                "macs": [
                    mac for mac in (dev.get("eth0_mac"), dev.get("eth1_mac")) if mac
                ],
                "config": os.path.basename(config_path),
                "config_sha256": _sha256_file(config_path),
                "source_hostname": profile.get("source_hostname"),
                "source_default": profile.get("source_default"),
                "identity_state": (
                    "identity_pending" if dev.get("identity_pending") else "managed"
                ),
            }
            if dev.get("sn"):
                entry["sn"] = dev["sn"]
            release_devices.append(entry)
        identity_pending_count = sum(
            item["identity_state"] == "identity_pending"
            for item in release_devices
        )
        release_manifest = {
            "schema_version": 1,
            "deployment_scope": deployment_scope,
            "switch_scope": switch_scope,
            "release_id": f"{timestamp}-cumulus-air",
            "target_cumulus_version": target_version,
            "effective_default": os.path.basename(release_default),
            "effective_default_sha256": current_default_hash,
            "mode_sidecars": mode_count,
            "id_sidecars": id_count,
            "identity_pending": identity_pending_count,
            "devices": release_devices,
        }
        with open(
            os.path.join(staging_dir, "release-manifest.json"),
            "w", encoding="utf-8",
        ) as stream:
            json.dump(release_manifest, stream, indent=2, sort_keys=True)
            stream.write("\n")
        with open(os.path.join(staging_dir, ".published-complete"), "w", encoding="utf-8") as f:
            f.write(
                f"{timestamp} cumulus+air\n"
                f"production_yaml={production_count}\n"
                f"air_yaml={air_count}\n"
                f"production_mac_links={production_mac_count}\n"
                f"air_mac_links={air_mac_count}\n"
                f"mode_sidecars={mode_count}\n"
                f"effective_default={os.path.basename(release_default)}\n"
                f"identity_pending={identity_pending_count}\n"
            )
        if not _confirm_replace(final_dir):
            print("[SKIP] 保留现有发布目录和 latest_yaml")
            return False

        backup_dir = None
        if os.path.exists(final_dir):
            backup_dir = f"{final_dir}.old.{os.getpid()}"
            if os.path.lexists(backup_dir):
                shutil.rmtree(backup_dir)
            os.replace(final_dir, backup_dir)
        try:
            os.replace(staging_dir, final_dir)
        except Exception:
            if backup_dir and os.path.exists(backup_dir) and not os.path.exists(final_dir):
                os.replace(backup_dir, final_dir)
            raise
        if backup_dir:
            shutil.rmtree(backup_dir)
        print(f"[OK] Cumulus/AIR 合并发布目录：{final_dir}（{len(processed_hosts)} 台设备）")
        if not _set_latest_yaml(contexts[0]["service_dir"], final_dir):
            return False
        try:
            _archive_combined_sources(contexts)
            _remove_superseded_cumulus_base(contexts)
        except (OSError, ValueError, tarfile.TarError) as exc:
            print(f"[ERROR] combine 已发布，但源目录归档清理失败：{exc}")
            return False
        return True
    finally:
        if os.path.lexists(staging_dir):
            shutil.rmtree(staging_dir)


def _print_process_summary(counters):
    print(
        f"\n候选链接检查：创建 {counters['linked']} 个链接，跳过 {counters['skipped']} 个，"
        f"identity pending {counters.get('pending', 0)} 台，"
        f"yaml 错误 {counters['yaml_error']} 个，其他警告 {counters['warned']} 个，"
        f"SPX 标记创建/更新 {counters.get('spx_written', 0)} 个，"
        f"过期标记清理 {counters.get('spx_removed', 0)} 个"
    )


def _cumulus_publish_context(yaml_dir):
    """返回普通/AIR Cumulus 输出目录的发布规则。"""
    name = os.path.basename(os.path.abspath(yaml_dir))
    if re.search(r"(?:_|-)air$", name, re.IGNORECASE):
        return {
            "types": {"air"}, "label": "AIR", "report_missing": True,
            "missing_is_error": False,
        }
    return {
        "types": {"eth", "eth_spx", "spx"}, "label": "Cumulus", "report_missing": True,
        "missing_is_error": False,
    }


# ── 默认目录解析 ──────────────────────────────────────────────────────────────

def _resolve_logical_link(path):
    """Resolve trailing symlinks without collapsing linked parent directories.

    Keeping ``template/99-output`` in the returned path is important because it
    identifies the owning Cumulus/NVOS service.  ``realpath`` is used only by
    callers when comparing destinations.
    """
    current = os.path.normpath(os.path.abspath(path))
    seen = set()
    for _ in range(16):
        if current in seen:
            raise RuntimeError(f"软链接形成循环：{path}")
        seen.add(current)
        if not os.path.islink(current):
            return current
        target = os.readlink(current)
        current = os.path.normpath(
            target if os.path.isabs(target)
            else os.path.join(os.path.dirname(current), target)
        )
    raise RuntimeError(f"软链接层级过深：{path}")

def _resolve_yaml_dir():
    """
    未指定目录时自动确定 yaml_dir：
    1. 找当前分支输出根目录下最新的待处理子目录（latest_on_disk）
    2. 读取 latest_yaml 软链接当前指向（latest_link）
    3. 若两者相同（或 latest_on_disk 不存在）→ 直接用 latest_yaml
    4. 若不同 → 提示用户选择
    """
    cwd         = os.getcwd()
    is_nvos     = os.path.basename(cwd) == "nvos"
    output_name = "99-output-ib_nvl" if is_nvos else "99-output"
    out_base    = os.path.join(cwd, "template", output_name)
    link_path   = os.path.join(cwd, "latest_yaml")

    # 找 template/99-output/ 下最新子目录（排除软链接本身）
    latest_on_disk = None
    if os.path.isdir(out_base):
        subs = [
            d for d in glob.glob(os.path.join(out_base, "*"))
            if os.path.isdir(d) and not os.path.islink(d)
        ]
        if is_nvos:
            # 合并目录是发布结果，不是下一次 hostname2mac 的输入。
            subs = [
                d for d in subs
                if re.fullmatch(r"\d{8}_\d{6}-(?:ib|nvl)", os.path.basename(d))
            ]
            subs.sort(
                key=lambda d: os.path.basename(d).rsplit("-", 1)[-1],
                reverse=True,
            )
        else:
            # combine 是发布结果，归档文件不是目录；只把尚未发布的三类
            # 生成目录作为 hostname2mac 的候选输入。
            completed_timestamps = {
                match.group(1)
                for directory in glob.glob(os.path.join(out_base, "*_combine"))
                for match in [re.fullmatch(
                    r"(\d{8}_\d{6})_combine", os.path.basename(directory)
                )]
                if match and os.path.isfile(
                    os.path.join(directory, ".published-complete")
                )
            }
            subs = [
                d for d in subs
                if (
                    (match := re.fullmatch(
                        r"(\d{8}_\d{6})(?:_(?:with_desc|air))?",
                        os.path.basename(d),
                        re.IGNORECASE,
                    ))
                    and match.group(1) not in completed_timestamps
                )
            ]
            subs.sort(reverse=True)
        if subs:
            latest_on_disk = subs[0]

    # latest_yaml 当前最终指向；保留 template/99-output* 逻辑父路径。
    if os.path.islink(link_path):
        latest_link = _resolve_logical_link(link_path)
    else:
        latest_link = None

    # 若 latest_on_disk 不存在，直接用 latest_yaml
    if latest_on_disk is None:
        if latest_link and os.path.isdir(latest_link):
            print(f"未指定目录，使用 latest_yaml：{latest_link}")
            return latest_link
        print("[ERROR] 未找到可用的输出目录，请手动指定")
        sys.exit(1)

    # 比较两者（规范化路径后比较）
    norm_disk = os.path.normpath(latest_on_disk)
    norm_link = os.path.normpath(latest_link) if latest_link else None

    if norm_link and os.path.realpath(norm_disk) == os.path.realpath(norm_link):
        print(f"未指定目录，latest_yaml 已是最新：{os.path.relpath(norm_disk, cwd)}")
        return latest_link

    # 不一致 → 提示用户选择
    print(f"\nlatest_yaml 指向的目录与 template/{output_name}/ 下最新目录不一致：")
    opts = []
    if latest_link and os.path.isdir(latest_link):
        opts.append(("latest_yaml", latest_link,    f"[1] latest_yaml 指向：{os.path.relpath(latest_link, cwd)}"))
    opts.append(("latest_disk", norm_disk,
                 f"[2] template/{output_name}/ 最新：{os.path.relpath(norm_disk, cwd)}"))
    for _, _, label in opts:
        print(f"  {label}")

    if _AUTO_YES or len(opts) == 1:
        chosen = opts[-1][1]
        print(f"自动选择：{os.path.relpath(chosen, cwd)}")
        return chosen

    print(f"请选择（{_CONFIRM_TIMEOUT} 秒内无输入自动选最新目录）：", end=" ", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], _CONFIRM_TIMEOUT)
    if ready:
        ans = sys.stdin.readline().strip()
    else:
        ans = ""
        print()

    if ans == "1" and len(opts) == 2:
        return opts[0][1]
    chosen = opts[-1][1]
    print(f"使用：{os.path.relpath(chosen, cwd)}")
    return chosen


# ── 主流程 ────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="d-hostname2mac.py",
        description=(
            "将 YAML 配置目录中的主机名配置文件创建 MAC/SN 软链接并生成 .mode/.spx/.id 侧车，"
            "原子更新 Cumulus 或 NVOS 的 latest_yaml 发布指针。"
        ),
        epilog=(
            "一个 Cumulus 目录：自动补齐同时间戳 Production 与 _air 两个目录后发布；\n"
            "两个目录：用于同时间戳 Cumulus+AIR 或 -ib 与 -nvl 合并发布。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help=(
            "自动确认覆盖已有合并目录或选择最新待发布目录。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭（交互提示确认，超时自动选最新）。"
            " 约束：仅跳过人工确认，不跳过任何 YAML、MAC/SN 或默认配置安全门禁。"
        ),
    )
    parser.add_argument(
        "--require-descriptions",
        action="store_true",
        help=(
            "强制要求使用带端口描述补丁的 *_with_desc Cumulus 配置目录发布。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭（存在 *_with_desc 时优先自动选用）。"
            " 约束：仅适用于 Cumulus 发布，与 NVOS 发布目录同传时以退出码 2 拒绝。"
        ),
    )
    parser.add_argument(
        "--devices-file",
        dest="explicit_csv",
        metavar="PATH",
        default=None,
        help=(
            "指定设备清单 CSV 文件路径（02-devices_config.csv）。"
            " 取值格式：可读普通文件路径。"
            " 默认行为：自动查找激活项目或 template/02-devices_config.csv。"
            " 约束：文件必须存在且符合设备表头契约。"
        ),
    )
    parser.add_argument(
        "--csv",
        dest="explicit_csv",
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--deployment-scope",
        choices=("all", "prod", "air"),
        default="all",
        help=(
            "控制本次发布的部署环境范围。"
            " 合法取值：all（同时校验并发布生产与 AIR）、prod（仅生产环境）、air（仅 AIR 仿真环境）。"
            " 默认行为：all。"
            " 约束：air 不接受 NVOS（IB/NVL）发布目录。"
        ),
    )
    parser.add_argument(
        "--switch",
        dest="switch_scope",
        choices=("all", "eth", "ib", "nvl"),
        default="all",
        help=(
            "限定加载与校验的交换机网络族。"
            " 合法取值：all（全部交换机族）、eth（Cumulus ETH/SPX）、ib（IB NVOS）、nvl（NVLink NVOS）。"
            " 默认行为：all。"
            " 约束：Cumulus 目录仅接受 all/eth；NVOS 单目录仅接受匹配的 ib/nvl 或 all。"
        ),
    )
    parser.add_argument(
        "--presentation-context",
        choices=("standalone", "load-parent"),
        default="standalone",
        help=(
            "控制运行期提示语上下文。"
            " 合法取值：standalone（手工独立调用）、load-parent（由 11-load.py 父流程调用）。"
            " 默认行为：standalone。"
            " 约束：不影响产物内容与校验门禁。"
        ),
    )
    parser.add_argument(
        "yaml_dirs",
        nargs="*",
        metavar="YAML_DIR",
        help=(
            "待发布的 1 到 2 个生成配置目录路径。"
            " 取值格式：目录路径（最多 2 个）。"
            " 默认行为：省略时自动扫描当前服务 template/99-output* 下最新目录。"
            " 约束：最多接受两个目录。"
        ),
    )
    return parser


def main(argv=None):
    global _AUTO_YES
    raw_args = list(sys.argv[1:] if argv is None else argv)
    for retired, hint in (
        ("--verbose", "-v / --verbose 已退役；标准输出已包含完整发布摘要"),
        ("-v", "-v / --verbose 已退役；标准输出已包含完整发布摘要"),
        ("--type", "--type 已拆分为 --deployment-scope {all,prod,air} 或 --switch {all,eth,ib,nvl}"),
        ("--force", "--force 已退役；请使用 -y / --yes 确认目录替换"),
    ):
        if any(tok == retired or tok.startswith(f"{retired}=") for tok in raw_args):
            print(f"[ERROR] {hint}", file=sys.stderr)
            sys.exit(2)

    parsed = build_parser().parse_args(raw_args)
    try:
        import tools.exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            sys.argv[0] if (argv is None and sys.argv and sys.argv[0]) else __file__,
            raw_args,
            http_root=_REPOSITORY_ROOT,
        )
    except Exception:
        pass
    _AUTO_YES = bool(parsed.yes)
    require_descriptions = bool(parsed.require_descriptions)
    explicit_csv = parsed.explicit_csv
    deployment_scope = parsed.deployment_scope
    switch_scope = parsed.switch_scope
    presentation_context = parsed.presentation_context
    args = list(parsed.yaml_dirs)

    if presentation_context == "load-parent":
        print("[INFO] 当前为统一 load 的 MAC 发布阶段；仅此阶段成功返回后，"
              "父流程才继续 release 校验与服务门禁")
    if args:
        yaml_dirs = [arg.rstrip("/") for arg in args]
    else:
        yaml_dirs = [_resolve_yaml_dir()]
    if len(yaml_dirs) > 2:
        print("[ERROR] 最多接受两个 YAML 输入目录")
        sys.exit(2)
    for yaml_dir in yaml_dirs:
        if os.path.basename(yaml_dir).lower().endswith("_with_desc"):
            if not os.path.lexists(yaml_dir) or not stat.S_ISDIR(os.lstat(yaml_dir).st_mode):
                raise _CumulusSelectionError(
                    f"要求的描述补丁配置目录不存在或无效：{os.path.abspath(yaml_dir)}"
                )
        elif not os.path.isdir(yaml_dir):
            print(f"[ERROR] 目录不存在：{yaml_dir}")
            sys.exit(1)

    csv_file = find_csv(explicit_csv, yaml_dir=yaml_dirs[0])

    if not os.path.isfile(csv_file):
        print(f"[ERROR] CSV 文件不存在：{csv_file}")
        sys.exit(1)

    print(f"\n正在读取 CSV：{csv_file}")
    try:
        devices = load_csv(csv_file, switch_scope=switch_scope)
    except (OSError, ValueError) as exc:
        print(f"[ERROR] 设备 CSV 无法安全读取：{exc}")
        sys.exit(1)
    eth_n = sum(1 for d in devices.values() if d["dev_type"] in ("eth", "eth_spx", "spx"))
    air_n = sum(1 for d in devices.values() if d["dev_type"] == "air")
    ib_n  = sum(1 for d in devices.values() if d["dev_type"] == "ib")
    nvl_n = sum(1 for d in devices.values() if d["dev_type"] == "nvl")
    print(
        f"已加载 {len(devices)} 条设备记录（eth/eth_spx/spx: {eth_n}，air: {air_n}，"
        f"ib: {ib_n}，nvl: {nvl_n}）\n"
    )

    nvos_contexts = [_nvos_dir_context(path) for path in yaml_dirs]
    cumulus_contexts = [_cumulus_dir_context(path) for path in yaml_dirs]
    if require_descriptions and any(ctx is not None for ctx in nvos_contexts):
        print("[ERROR] --require-descriptions 仅适用于 Cumulus 发布", file=sys.stderr)
        sys.exit(2)
    if any(ctx is not None for ctx in cumulus_contexts) and switch_scope not in {
        "all", "eth",
    }:
        print("[ERROR] Cumulus 发布只接受 --switch eth", file=sys.stderr)
        sys.exit(2)
    if any(ctx is not None for ctx in nvos_contexts) and switch_scope == "eth":
        print("[ERROR] NVOS 发布只接受 --switch ib 或 --switch nvl", file=sys.stderr)
        sys.exit(2)
    if any(ctx is not None for ctx in cumulus_contexts):
        try:
            cumulus_contexts = _preferred_cumulus_contexts(
                cumulus_contexts, require_descriptions=require_descriptions,
            )
        except (OSError, ValueError) as exc:
            raise _CumulusSelectionError(str(exc)) from exc
        yaml_dirs = [ctx["path"] for ctx in cumulus_contexts]
    elif require_descriptions and all(ctx is None for ctx in nvos_contexts):
        first_dir = yaml_dirs[0]
        patched_dir = (
            first_dir
            if os.path.basename(first_dir).lower().endswith("_with_desc")
            else f"{first_dir}_with_desc"
        )
        if not os.path.lexists(patched_dir) or not stat.S_ISDIR(os.lstat(patched_dir).st_mode):
            raise _CumulusSelectionError(
                f"要求的描述补丁配置目录不存在或无效：{os.path.abspath(patched_dir)}"
            )
        yaml_dirs = [patched_dir, *yaml_dirs[1:]]
    if deployment_scope == "air" and any(
        ctx is not None for ctx in nvos_contexts
    ):
        print("[ERROR] AIR deployment scope 不接受 NVOS 发布目录")
        sys.exit(1)
    if len(yaml_dirs) == 2:
        if all(ctx is not None for ctx in nvos_contexts):
            published = _publish_combined_nvos(
                nvos_contexts, devices,
                deployment_scope=deployment_scope,
                switch_scope=switch_scope,
            )
        elif all(ctx is not None for ctx in cumulus_contexts):
            published = _publish_combined_cumulus(
                cumulus_contexts, devices,
                deployment_scope=deployment_scope,
                switch_scope=switch_scope,
            )
        else:
            print("[ERROR] 双目录模式只接受同时间戳的 Cumulus+AIR 或 IB+NVL 目录")
            sys.exit(1)
        if not published:
            sys.exit(1)
        return

    yaml_dir = yaml_dirs[0]
    if nvos_contexts[0] is not None:
        if not _publish_single_nvos(
            nvos_contexts[0], devices,
            deployment_scope=deployment_scope,
            switch_scope=switch_scope,
        ):
            sys.exit(1)
        return

    if cumulus_contexts[0] is not None:
        if deployment_scope == "prod":
            if not _publish_production_cumulus(
                cumulus_contexts[0], devices, switch_scope=switch_scope,
            ):
                sys.exit(1)
            return
        print("[ERROR] Cumulus 发布需要同时间戳的 Production 和 _air 两个目录")
        if len(cumulus_contexts) == 1:
            print("        请重新运行配置生成器创建 hostname-only AIR YAML")
            sys.exit(1)
        return

    print(f"处理目录：{yaml_dir}\n")
    publish = _cumulus_publish_context(yaml_dir)
    publish_types = publish["types"]
    ok, counters, hosts = _process_yaml_files(yaml_dir, devices, publish_types)
    missing = (
        _missing_expected_hosts(devices, publish_types, hosts)
        if publish["report_missing"] else []
    )
    if missing and publish["missing_is_error"]:
        ok = False
    _print_process_summary(counters)
    if not ok:
        print("[ERROR] Cumulus 发布目录校验失败，latest_yaml 保持不变")
        if missing:
            print(
                f"[ERROR] CSV 中存在、但 YAML 目录缺少以下 "
                f"{len(missing)} 台 {publish['label']} 设备配置："
            )
            for hostname in missing:
                print(f"  {hostname}.yaml")
        sys.exit(1)
    try:
        _write_identity_sidecars(
            yaml_dir, devices, hosts,
            generation=os.path.basename(yaml_dir),
            allowed_types=publish_types,
        )
    except (OSError, ValueError) as exc:
        print(f"[ERROR] 身份侧车生成失败：{exc}")
        sys.exit(1)
    marker = os.path.join(yaml_dir, ".published-complete")
    with open(marker, "w", encoding="utf-8") as stream:
        stream.write(f"{os.path.basename(yaml_dir)} cumulus\n")
    published = _update_latest_yaml(yaml_dir)
    if published:
        try:
            _remove_superseded_cumulus_base([_cumulus_dir_context(yaml_dir)])
        except (OSError, ValueError) as exc:
            print(f"[ERROR] patch 已发布，但原配置目录清理失败：{exc}")
            published = False
    if missing:
        print(
            f"[WARN] CSV 中存在、但 YAML 目录缺少以下 "
            f"{len(missing)} 台 {publish['label']} 设备配置："
        )
        for hostname in missing:
            print(f"  {hostname}.yaml")
        print("[INFO] 这些设备没有专属 MAC 配置，ZTP 将使用默认配置")
    if not published:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except _CumulusSelectionError as exc:
        print(f"[ERROR] Cumulus 发布输入无法安全选择：{exc}", file=sys.stderr)
        sys.exit(1)
