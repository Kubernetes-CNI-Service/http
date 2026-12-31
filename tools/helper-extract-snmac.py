#!/usr/bin/env python3
"""Extract hardware SN and management MACs (eth0_mac / eth1_mac) from monitor .info snapshots
and backup CSVs to backfill or audit a project's 02-devices_config.csv (v3.1.24 #16).

Complies with repository `helper-*` governance:
1. Standalone operator utility; never called or imported by other repository scripts.
   Imports only Python standard library + pure-stdlib helpers under `tools/`.
2. `--help` returns immediately with `usage:` text and zero filesystem/network side effects.
3. Preserves exact CSV column layout; writes atomically via `tools.fs_atomic` ONLY when
   at least one field is updated (`--check` is strictly read-only).
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass, field
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
from typing import Iterable, Optional, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
HTTP_ROOT = SCRIPT_DIR.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

from tools import cli_args  # noqa: E402
from tools import device_identity  # noqa: E402
from tools import fs_atomic  # noqa: E402

SECTION_SEP_RE = re.compile(r"^#{20,}\s*$")
EXEC_CMD_RE = re.compile(r"^#\s*Execute Command:\s*(.+?)\s*$")
UFM_CMD_RE = re.compile(r"^===\s*CMD:\s*(.+?)\s*===$")
HIC_OUT_RE = re.compile(r"^=====\s*(\S+)\s+\[(.*?)\]\s+rc=(\S+)\s*=====$")
DEVICE_HDR_RE = re.compile(r"^\s*Device:\s*(\S+)\s*$", re.IGNORECASE)
SERIAL_HDR_RE = re.compile(r"^\s*Serial:\s*(.+?)\s*$", re.IGNORECASE)
SWITCH_TYPE_HDR_RE = re.compile(r"^\s*Switch Type:\s*(.+?)\s*$", re.IGNORECASE)
SERVER_TYPE_HDR_RE = re.compile(r"^\s*Server Type:\s*(.+?)\s*$", re.IGNORECASE)
ARCHIVE_DAILY_RE = re.compile(r"-daily\.(?:tar\.gz|tgz)$", re.IGNORECASE)

_EMPTY_CSV_CELL_WORDS: frozenset[str] = frozenset({
    "", "na", "n/a", "none", "null", "tbd", "-",
})
_ZERO_OR_BCAST_MACS: frozenset[str] = frozenset({
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
})
_EXTRA_SN_PLACEHOLDERS: frozenset[str] = frozenset({
    "defaultstring",
    "notspecified",
    "tobefilledbyoem",
    "systemserialnumber",
    "chassisserialnumber",
    "boardserialnumber",
    "0123456789",
    "123456789",
    "1234567890",
})

MONITOR_INFO_SUBDIRS: tuple[str, ...] = (
    "ethernet/eth-info",
    "ethernet/bcm-info",
    "spectrumX/spx-info",
    "spectrumX/minerva-info",
    "infiniband/ib-info",
    "infiniband/ufm-info",
    "nvlink/nvsw-info",
)

HELP_EPILOG = """
示例：
  # 只读预检当前项目（自动发现最新 99-output-monitor/*-info 归档与 99-output-backup/*/devices_config.csv）
  python3 tools/helper-extract-snmac.py -p 2099-example-site --check

  # 回填生产设备空白的 sn / eth0_mac / eth1_mac（有冲突默认保留原值并告警退出 1）
  python3 tools/helper-extract-snmac.py -p 2099-example-site

  # 显式使用实测硬件值覆盖 CSV 冲突字段，并输出 JSON 汇总
  python3 tools/helper-extract-snmac.py -p 2099-example-site --overwrite-conflicts --json
"""


@dataclass
class DeviceFacts:
    hostname: str
    sn: str = ""
    eth0_mac: str = ""
    eth1_mac: str = ""
    source: str = ""
    field_sources: dict[str, str] = field(default_factory=dict)
    ip_to_mac: dict[str, str] = field(default_factory=dict)

    def merge_fallback(self, other: "DeviceFacts") -> None:
        """Fill only missing fields from a lower-priority source (e.g. backup CSV)."""
        for fname in ("sn", "eth0_mac", "eth1_mac"):
            cur = getattr(self, fname, "")
            cand = getattr(other, fname, "")
            if not cur and cand:
                if fname == "eth1_mac" and cand == self.eth0_mac:
                    continue
                setattr(self, fname, cand)
                self.field_sources[fname] = other.field_sources.get(fname, other.source)
        for ip_k, mac_v in other.ip_to_mac.items():
            self.ip_to_mac.setdefault(ip_k, mac_v)


def clean_hardware_mac(raw: str) -> str:
    """Normalize MAC via `device_identity.normalize_mac` and reject zero/broadcast MACs."""
    try:
        norm = device_identity.normalize_mac(str(raw or ""))
    except ValueError:
        return ""
    if not norm or norm in _ZERO_OR_BCAST_MACS:
        return ""
    return norm


def clean_hardware_sn(raw: str, *, is_virtual_vx: bool = False) -> str:
    """Normalize SN via `device_identity.normalize_sn` and reject VX/DMI placeholders."""
    if is_virtual_vx:
        return ""
    text = str(raw or "").strip()
    if not text:
        return ""
    collapsed = re.sub(r"[^a-z0-9]", "", text.casefold())
    if not collapsed or collapsed in _EXTRA_SN_PLACEHOLDERS:
        return ""
    try:
        return device_identity.normalize_sn(text, allow_empty=False)
    except ValueError:
        return ""


def load_ufm_interface_aliases(global_yaml: Path) -> dict[str, str]:
    """Parse optional `servers[].ufm.interfaces.alias` (`eth0` / `eth1`) from `01-global.yaml` via stdlib regex."""
    if not global_yaml.is_file():
        return {}
    try:
        text = global_yaml.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}

    aliases: dict[str, str] = {}
    lines = text.splitlines()
    idx = 0
    total = len(lines)
    while idx < total:
        raw_line = lines[idx]
        no_comment = raw_line.split("#", 1)[0].rstrip()
        if not no_comment.strip():
            idx += 1
            continue

        # Inline YAML flow mapping: `alias: {eth0: eno8303, eth1: eno8403}`
        m_inline = re.match(r"^(\s*)alias\s*:\s*\{([^}]*)\}\s*$", no_comment)
        if m_inline:
            for item in m_inline.group(2).split(","):
                if ":" not in item:
                    continue
                k_raw, v_raw = item.split(":", 1)
                k = k_raw.strip().strip("'\"").casefold()
                v = v_raw.strip().strip("'\"")
                if k in {"eth0", "eth1"} and v:
                    aliases[k] = v
            idx += 1
            continue

        # Block YAML mapping:
        #   alias:
        #     eth0: eno8303
        #     eth1: eno8403
        m_block = re.match(r"^(\s*)alias\s*:\s*$", no_comment)
        if m_block:
            base_indent = len(m_block.group(1).expandtabs(2))
            idx += 1
            while idx < total:
                sub_raw = lines[idx]
                sub_clean = sub_raw.split("#", 1)[0].rstrip()
                if not sub_clean.strip():
                    idx += 1
                    continue
                sub_indent = len(re.match(r"^\s*", sub_clean).group(0).expandtabs(2))  # type: ignore[union-attr]
                if sub_indent <= base_indent:
                    break
                m_kv = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*:\s*(.+?)\s*$", sub_clean)
                if m_kv:
                    k = m_kv.group(1).strip().strip("'\"").casefold()
                    v = m_kv.group(2).strip().strip("'\"")
                    if k in {"eth0", "eth1"} and v:
                        aliases[k] = v
                idx += 1
            continue

        idx += 1
    return aliases


def parse_info_sections(text: str) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Parse header metadata and ordered `(cmd, output)` sections from `.info` text."""
    meta: dict[str, str] = {}
    sections: list[tuple[str, str]] = []
    lines = text.splitlines()

    for line in lines[:35]:
        m_dev = DEVICE_HDR_RE.match(line)
        if m_dev and "device" not in meta:
            meta["device"] = m_dev.group(1).strip()
        m_ser = SERIAL_HDR_RE.match(line)
        if m_ser and "serial" not in meta:
            meta["serial"] = m_ser.group(1).strip()
        m_sw = SWITCH_TYPE_HDR_RE.match(line)
        if m_sw and "switch_type" not in meta:
            meta["switch_type"] = m_sw.group(1).strip()
        m_srv = SERVER_TYPE_HDR_RE.match(line)
        if m_srv and "server_type" not in meta:
            meta["server_type"] = m_srv.group(1).strip()
        if line.startswith("HOST="):
            meta.setdefault("device", line.split("=", 1)[1].strip())

    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        if (
            SECTION_SEP_RE.match(line)
            and idx + 2 < total
            and EXEC_CMD_RE.match(lines[idx + 1])
            and SECTION_SEP_RE.match(lines[idx + 2])
        ):
            cmd = EXEC_CMD_RE.match(lines[idx + 1]).group(1).strip()  # type: ignore[union-attr]
            idx += 3
            body: list[str] = []
            while idx < total:
                if (
                    SECTION_SEP_RE.match(lines[idx])
                    and idx + 2 < total
                    and EXEC_CMD_RE.match(lines[idx + 1])
                    and SECTION_SEP_RE.match(lines[idx + 2])
                ):
                    break
                if re.match(r"^={20,}\s*$", lines[idx]) and idx + 1 < total and lines[idx + 1].startswith("# Collect complete"):
                    break
                body.append(lines[idx])
                idx += 1
            sections.append((cmd, "\n".join(body).strip("\n")))
            continue

        m_ufm = UFM_CMD_RE.match(line)
        if m_ufm:
            cmd = m_ufm.group(1).strip()
            idx += 1
            body_ufm: list[str] = []
            while idx < total and not UFM_CMD_RE.match(lines[idx]):
                if not lines[idx].startswith("EXIT_CODE="):
                    body_ufm.append(lines[idx])
                idx += 1
            sections.append((cmd, "\n".join(body_ufm).strip("\n")))
            continue

        m_hic = HIC_OUT_RE.match(line)
        if m_hic:
            key, desc, rc = m_hic.groups()
            idx += 1
            body_hic: list[str] = []
            while idx < total and not HIC_OUT_RE.match(lines[idx]):
                body_hic.append(lines[idx])
                idx += 1
            if rc == "0":
                sections.append((f"{key} {desc}".strip(), "\n".join(body_hic).strip("\n")))
            continue

        idx += 1

    return meta, sections


def _extract_syseeprom_sn(sec_text: str, *, is_virtual_vx: bool) -> str:
    lines = [ln.strip() for ln in sec_text.splitlines() if ln.strip()]
    for ln in lines:
        if re.search(r"\b0x23\b", ln, re.IGNORECASE):
            parts = ln.split()
            if parts:
                cand = clean_hardware_sn(parts[-1], is_virtual_vx=is_virtual_vx)
                if cand:
                    return cand
        m_kv = re.match(
            r"^(?:product\s+)?serial\s+number\s*[:=]?\s*(\S+)\s*$",
            ln,
            re.IGNORECASE,
        )
        if m_kv:
            cand = clean_hardware_sn(m_kv.group(1), is_virtual_vx=is_virtual_vx)
            if cand:
                return cand
    if len(lines) == 1 and not lines[0].startswith("#"):
        return clean_hardware_sn(lines[0], is_virtual_vx=is_virtual_vx)
    return ""


def _extract_nv_platform_sn(sec_text: str, *, is_virtual_vx: bool) -> tuple[str, bool]:
    vx = is_virtual_vx
    for raw in sec_text.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        m_sys = re.match(r"^system-type\b[\s:]+(.+?)\s*$", stripped, re.IGNORECASE)
        if m_sys and re.search(r"\bVX\b", m_sys.group(1), re.IGNORECASE):
            vx = True
    if vx:
        return "", True
    for raw in sec_text.splitlines():
        stripped = raw.strip()
        m_sn = re.match(r"^serial-number\b[\s:]+(\S+)", stripped, re.IGNORECASE)
        if m_sn:
            cand = clean_hardware_sn(m_sn.group(1), is_virtual_vx=vx)
            if cand:
                return cand, vx
    return "", vx


def _extract_dmidecode_sn(cmd_lower: str, sec_text: str) -> str:
    if "system-serial-number" in cmd_lower:
        for raw in sec_text.splitlines():
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            cand = clean_hardware_sn(stripped)
            if cand:
                return cand
        return ""

    # Full `dmidecode` / `dmidecode -t system` / `dmidecode -t 1`:
    # Strictly extract `Serial Number:` inside the `System Information` DMI record.
    in_system_info = False
    for raw in sec_text.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.casefold() == "system information":
            in_system_info = True
            continue
        if in_system_info:
            if not raw[:1].isspace() or stripped.lower().startswith("handle 0x"):
                in_system_info = False
                continue
            m_ser = re.match(r"^serial\s+number\s*:\s*(.+?)\s*$", stripped, re.IGNORECASE)
            if m_ser:
                cand = clean_hardware_sn(m_ser.group(1))
                if cand:
                    return cand
    return ""


def extract_interface_macs(sections: Sequence[tuple[str, str]]) -> dict[str, str]:
    """Extract lowercase `ifname -> colon MAC` across `ip -j`, `ip -br`, `ip -o link`, `ip link`, and `ip addr`."""
    macs: dict[str, str] = {}

    # 1. Structured JSON (`ip -j -d link show`, `ip -j link`, `ip -j addr`)
    for cmd, sec in sections:
        cmd_l = cmd.lower()
        if "ip " not in f"{cmd_l} " or "-j" not in cmd_l or ("link" not in cmd_l and "addr" not in cmd_l):
            continue
        stripped = sec.strip()
        if not stripped.startswith("["):
            continue
        try:
            items = json.loads(stripped)
        except ValueError:
            continue
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            if str(item.get("link_type") or "").lower() == "loopback":
                continue
            ifname = str(item.get("ifname") or "").split("@", 1)[0].strip().lower()
            addr = clean_hardware_mac(str(item.get("address") or ""))
            if ifname and addr:
                macs.setdefault(ifname, addr)
                for alt in item.get("altnames") or ():
                    alt_clean = str(alt or "").strip().lower()
                    if alt_clean:
                        macs.setdefault(alt_clean, addr)

    # 2. Brief link (`ip -br link`, `ip -br link show eth0`, `ip -br link show eth1`)
    for cmd, sec in sections:
        cmd_l = cmd.lower()
        if not re.search(r"\bip\s+-br\s+link\b", cmd_l):
            continue
        for line in sec.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                ifname = parts[0].split("@", 1)[0].strip().lower()
                addr = clean_hardware_mac(parts[2])
                if ifname and addr:
                    macs.setdefault(ifname, addr)

    # 3. Single-line (`ip -o link`) and multi-line (`ip -d link show`, `ip link`, `ip addr`, `ip a`)
    for cmd, sec in sections:
        cmd_l = cmd.lower()
        if "-j" in cmd_l or "-br" in cmd_l:
            continue
        if not re.search(r"\bip\b.*\b(?:link|addr|a)\b", cmd_l):
            continue
        current_if = ""
        for line in sec.splitlines():
            m_if = re.match(r"^\d+:\s+([^:@\s]+)[@:]", line)
            if m_if:
                current_if = m_if.group(1).strip().lower()
            if current_if:
                m_eth = re.search(r"\blink/ether\s+([0-9a-fA-F:.-]{12,17})\b", line)
                if m_eth:
                    addr = clean_hardware_mac(m_eth.group(1))
                    if addr:
                        macs.setdefault(current_if, addr)
                        for m_alt in re.finditer(r"\baltname\s+([A-Za-z0-9_.-]+)", line):
                            macs.setdefault(m_alt.group(1).lower(), addr)

    # 4. Fallback `nv show interface eth0` / `nv show interface eth1`
    for cmd, sec in sections:
        m_nv_if = re.match(r"^\s*nv\s+show\s+interface\s+(eth[01])\s*$", cmd, re.IGNORECASE)
        if not m_nv_if:
            continue
        iface = m_nv_if.group(1).lower()
        if iface in macs:
            continue
        for line in sec.splitlines():
            m_mac = re.match(r"^\s*mac-address\b[\s:]+([0-9a-fA-F:.-]{12,17})\b", line.strip(), re.IGNORECASE)
            if m_mac:
                addr = clean_hardware_mac(m_mac.group(1))
                if addr:
                    macs.setdefault(iface, addr)
                    break

    return macs


def extract_ipv4_interfaces(sections: Sequence[tuple[str, str]]) -> dict[str, str]:
    """Extract `ipv4 -> lowercase_ifname` from `ip -j addr` and `ip addr` / `ip a` sections."""
    ip_to_if: dict[str, str] = {}
    for cmd, sec in sections:
        cmd_l = cmd.lower()
        if "ip " in f"{cmd_l} " and "-j" in cmd_l and "addr" in cmd_l:
            stripped = sec.strip()
            if not stripped.startswith("["):
                continue
            try:
                items = json.loads(stripped)
            except ValueError:
                continue
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                ifname = str(item.get("ifname") or "").split("@", 1)[0].strip().lower()
                if not ifname or ifname == "lo":
                    continue
                for ainfo in item.get("addr_info") or ():
                    if isinstance(ainfo, dict) and str(ainfo.get("family") or "") == "inet":
                        lip = str(ainfo.get("local") or "").strip()
                        if lip and not lip.startswith("127."):
                            ip_to_if.setdefault(lip, ifname)
        elif cmd_l.strip() == "ip -br addr":
            for line in sec.splitlines():
                fields = line.split()
                if len(fields) < 3 or fields[0] == "lo":
                    continue
                for field in fields[2:]:
                    ip = field.partition("/")[0]
                    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip) and not ip.startswith("127."):
                        ip_to_if.setdefault(ip, fields[0].lower())
        elif "-j" not in cmd_l and "-br" not in cmd_l and re.search(r"\bip\b.*\b(?:addr|a)\b", cmd_l):
            current_if = ""
            for line in sec.splitlines():
                m_if = re.match(r"^\d+:\s+([^:@\s]+)[@:]", line)
                if m_if:
                    current_if = m_if.group(1).strip().lower()
                    continue
                if current_if and current_if != "lo":
                    m_inet = re.search(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?\b", line)
                    if m_inet:
                        lip = m_inet.group(1)
                        if not lip.startswith("127."):
                            ip_to_if.setdefault(lip, current_if)
    return ip_to_if


def extract_facts_from_info_text(
    text: str,
    *,
    fallback_hostname: str,
    source_label: str,
    ufm_aliases: dict[str, str],
) -> Optional[DeviceFacts]:
    meta, sections = parse_info_sections(text)
    hostname = (meta.get("device") or fallback_hostname or "").strip().rstrip(".")
    if not hostname:
        return None

    sw_type_hdr = meta.get("switch_type", "")
    srv_type_hdr = meta.get("server_type", "")
    is_vx = bool(re.search(r"\bVX\b", sw_type_hdr, re.IGNORECASE))
    is_ufm = bool(re.search(r"\bUFM\b", srv_type_hdr, re.IGNORECASE))

    for cmd, sec in sections:
        cmd_l = cmd.lower()
        if "nv show platform" in cmd_l and cmd_l.strip() == "nv show platform":
            _, is_vx = _extract_nv_platform_sn(sec, is_virtual_vx=is_vx)
        if "dmidecode" in cmd_l or "ufm-release" in cmd_l or "ufm-enterprise" in cmd_l:
            is_ufm = True

    sn = ""
    # Priority 1: decode-syseeprom
    for cmd, sec in sections:
        if "decode-syseeprom" in cmd.lower():
            sn = _extract_syseeprom_sn(sec, is_virtual_vx=is_vx)
            if sn:
                break

    # Priority 2: nv show platform
    if not sn:
        for cmd, sec in sections:
            cmd_l = cmd.lower().strip()
            if cmd_l in {"nv show platform", "nv show platform hardware"}:
                sn, is_vx = _extract_nv_platform_sn(sec, is_virtual_vx=is_vx)
                if sn:
                    break

    # Priority 3: dmidecode (`dmidecode -s system-serial-number` or `System Information` block)
    if not sn:
        for cmd, sec in sections:
            cmd_l = cmd.lower()
            if "dmidecode" in cmd_l and "system-manufacturer" not in cmd_l and "system-product-name" not in cmd_l and "bios-version" not in cmd_l:
                sn = _extract_dmidecode_sn(cmd_l, sec)
                if sn:
                    break

    # Priority 4: UFM header `Serial:`
    if not sn and meta.get("serial"):
        sn = clean_hardware_sn(meta["serial"], is_virtual_vx=is_vx)

    mac_map = extract_interface_macs(sections)
    ip_to_if = extract_ipv4_interfaces(sections)
    ip_to_mac = {
        ip_s: mac_map[ifn]
        for ip_s, ifn in ip_to_if.items()
        if ifn in mac_map and mac_map[ifn]
    }

    if is_ufm and srv_type_hdr.strip().casefold() not in {"bcm", "minerva"}:
        eth0_cands: list[str] = []
        if "eth0" in ufm_aliases:
            eth0_cands.append(ufm_aliases["eth0"].lower())
        for default_if in ("eth0", "eno8303"):
            if default_if not in eth0_cands:
                eth0_cands.append(default_if)

        eth1_cands: list[str] = []
        if "eth0" in ufm_aliases and "eth1" not in ufm_aliases:
            eth1_cands = []
        else:
            if "eth1" in ufm_aliases:
                eth1_cands.append(ufm_aliases["eth1"].lower())
            for default_if in ("eth1", "eno8403"):
                if default_if not in eth1_cands:
                    eth1_cands.append(default_if)
    else:
        eth0_cands = ["eth0"]
        eth1_cands = ["eth1"]

    eth0_mac = next((mac_map[c] for c in eth0_cands if c in mac_map and mac_map[c]), "")
    eth1_mac = next((mac_map[c] for c in eth1_cands if c in mac_map and mac_map[c]), "")
    if eth1_mac and eth1_mac == eth0_mac:
        eth1_mac = ""

    field_sources: dict[str, str] = {}
    if sn:
        field_sources["sn"] = source_label
    if eth0_mac:
        field_sources["eth0_mac"] = source_label
    if eth1_mac:
        field_sources["eth1_mac"] = source_label

    return DeviceFacts(
        hostname=hostname,
        sn=sn,
        eth0_mac=eth0_mac,
        eth1_mac=eth1_mac,
        source=source_label,
        field_sources=field_sources,
        ip_to_mac=ip_to_mac,
    )


def extract_facts_from_backup_csv(csv_path: Path, *, scope: str) -> list[DeviceFacts]:
    """Read collected `99-output-backup/*-backup/devices_config.csv` as fallback facts."""
    results: list[DeviceFacts] = []
    try:
        raw_text = csv_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return results
    rows = list(csv.reader(io.StringIO(raw_text)))
    if not rows:
        return results
    header = [c.strip().lower() for c in rows[0]]
    if "hostname" not in header:
        return results
    hn_idx = header.index("hostname")
    type_idx = header.index("type") if "type" in header else None
    sn_idx = header.index("sn") if "sn" in header else None
    e0_idx = header.index("eth0_mac") if "eth0_mac" in header else None
    e1_idx = header.index("eth1_mac") if "eth1_mac" in header else None
    label = f"{csv_path.parent.name}/{csv_path.name}"

    for row in rows[1:]:
        if not row or hn_idx >= len(row):
            continue
        hn = row[hn_idx].strip().rstrip(".")
        if not hn or hn.startswith("#"):
            continue
        dtype = row[type_idx].strip().casefold() if (type_idx is not None and type_idx < len(row)) else ""
        if scope == "prod" and dtype == "air":
            continue
        if scope == "air" and dtype and dtype != "air":
            continue
        is_vx = dtype == "air"
        sn = clean_hardware_sn(row[sn_idx], is_virtual_vx=is_vx) if (sn_idx is not None and sn_idx < len(row)) else ""
        e0 = clean_hardware_mac(row[e0_idx]) if (e0_idx is not None and e0_idx < len(row)) else ""
        e1 = clean_hardware_mac(row[e1_idx]) if (e1_idx is not None and e1_idx < len(row)) else ""
        if not (sn or e0 or e1):
            continue
        fs: dict[str, str] = {}
        if sn:
            fs["sn"] = label
        if e0:
            fs["eth0_mac"] = label
        if e1:
            fs["eth1_mac"] = label
        results.append(
            DeviceFacts(
                hostname=hn,
                sn=sn,
                eth0_mac=e0,
                eth1_mac=e1,
                source=label,
                field_sources=fs,
            )
        )
    return results


def select_latest_archive(directory: Path) -> Optional[Path]:
    if not directory.is_dir():
        return None
    all_archives = [
        p
        for p in directory.iterdir()
        if p.is_file() and p.name.lower().endswith((".tar.gz", ".tgz"))
    ]
    if not all_archives:
        return None
    non_daily = [p for p in all_archives if not ARCHIVE_DAILY_RE.search(p.name)]
    pool = non_daily if non_daily else all_archives
    pool.sort(key=lambda p: (p.name, p.stat().st_mtime_ns))
    return pool[-1]


def select_latest_backup_csvs(backup_root: Path, *, scope: str) -> list[Path]:
    """Select newest `<project>/99-output-backup/*-backup/devices_config.csv` matching `scope`."""
    if not backup_root.is_dir():
        return []
    prod_cands: list[Path] = []
    air_cands: list[Path] = []
    for entry in backup_root.iterdir():
        if not entry.is_dir() or not entry.name.endswith("-backup"):
            continue
        csv_file = entry / "devices_config.csv"
        if not csv_file.is_file():
            continue
        if entry.name.endswith("-air-backup"):
            air_cands.append(csv_file)
        else:
            prod_cands.append(csv_file)
    prod_cands.sort(key=lambda p: (p.parent.name, p.stat().st_mtime_ns))
    air_cands.sort(key=lambda p: (p.parent.name, p.stat().st_mtime_ns))

    chosen: list[Path] = []
    if scope in {"prod", "all"} and prod_cands:
        chosen.append(prod_cands[-1])
    if scope in {"air", "all"} and air_cands:
        chosen.append(air_cands[-1])
    return chosen


def iter_info_entries(paths: Iterable[Path]) -> Iterable[tuple[str, str, str]]:
    """Yield `(fallback_hostname, source_label, info_text)` from `.info`, `.tar.gz`/`.tgz`, or directories."""
    for path in paths:
        lower_name = path.name.lower()
        if path.is_file() and lower_name.endswith(".info"):
            yield (
                path.stem,
                str(path),
                path.read_text(encoding="utf-8", errors="replace"),
            )
        elif path.is_file() and lower_name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(path, "r:*") as tf:
                for member in tf:
                    if not member.isfile() or not member.name.lower().endswith(".info"):
                        continue
                    fh = tf.extractfile(member)
                    if fh is None:
                        continue
                    with fh:
                        text = fh.read().decode("utf-8", errors="replace")
                    stem = Path(member.name).stem
                    yield (stem, f"{path.name}:{Path(member.name).name}", text)
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if not child.is_file():
                    continue
                cname = child.name.lower()
                if cname.endswith(".info"):
                    yield (
                        child.stem,
                        str(child),
                        child.read_text(encoding="utf-8", errors="replace"),
                    )
                elif cname.endswith((".tar.gz", ".tgz")) and not ARCHIVE_DAILY_RE.search(child.name):
                    yield from iter_info_entries([child])


def resolve_project_dir(explicit_project: Optional[str]) -> Path:
    if explicit_project:
        cand = Path(explicit_project).expanduser()
        if cand.is_dir():
            return cand.resolve()
        cand_in_day0 = HTTP_ROOT / "DAY0-Prepare" / explicit_project
        if cand_in_day0.is_dir():
            return cand_in_day0.resolve()
        raise FileNotFoundError(f"Project directory not found: {explicit_project}")

    from tools.project_pointer import tools_project_directory
    try:
        return tools_project_directory(HTTP_ROOT)
    except (OSError, ValueError) as exc:
        raise FileNotFoundError(f"{exc}; pass -p/--project or --csv") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        description=(
            "Extract hardware SN and eth0/eth1 MACs from monitor .info archives "
            "(and 99-output-backup CSVs) to backfill or check 02-devices_config.csv."
        ),
        epilog=HELP_EPILOG,
    )
    cli_args.add_project_arg(parser)
    parser.add_argument(
        "--csv", "--devices-file",
        dest="csv_file",
        metavar="FILE",
        help=(
            "显式指定待回填或核验的 02-devices_config.csv 文件路径。"
            " 取值格式：可读 CSV 文件路径。"
            " 未指定项目或文件时，优先读取当前目录 02-devices_config.csv，再读取活动项目同名文件。"
            " 约束：原表头顺序与其余列内容完整保留。"
        ),
    )
    parser.add_argument(
        "--info",
        dest="info_paths",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "显式指定数据源路径（支持 .tar.gz/.tgz 归档、.info 文件、目录或备份 devices_config.csv，可重复传入）。"
            " 取值格式：存在的文件或目录路径。"
            " 默认行为：未传时自动发现 <project>/99-output-monitor/{ethernet/eth-info,ethernet/bcm-info,spectrumX/spx-info,spectrumX/minerva-info,infiniband/ib-info,infiniband/ufm-info,nvlink/nvsw-info} 最新归档及最新 99-output-backup/*-backup/devices_config.csv。"
            " 约束：.info 实测字段优先，备份 CSV 仅补齐缺失字段。"
        ),
    )
    cli_args.add_scope_arg(
        parser,
        choices=("prod", "air", "all"),
        default="prod",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "只读核验与回填预览模式（绝不修改任何文件）。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭（存在空白字段时执行原子写入回填）。"
            " 约束：无冲突时打印 [FILL] 预览并退出 0；存在冲突时退出 1；不可与 --overwrite-conflicts 同传。"
        ),
    )
    parser.add_argument(
        "--overwrite-conflicts",
        action="store_true",
        help=(
            "允许用实测硬件值覆盖 CSV 中与采集结果冲突的 sn / eth0_mac / eth1_mac。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭（遇到非空不一致字段仅输出 [CONFLICT] 告警，绝不覆盖）。"
            " 约束：不可与 --check 同时使用。"
        ),
    )
    cli_args.add_output_file_arg(
        parser,
        help_extra="未传时仅在存在实际更新字段时原地原子回写目标 CSV。",
    )
    cli_args.add_json_arg(parser)
    return parser


def _row_in_scope(row_type: str, scope: str) -> bool:
    folded = row_type.strip().casefold()
    if scope == "prod":
        return folded != "air"
    if scope == "air":
        return folded == "air"
    return True


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.check and args.overwrite_conflicts:
        parser.error("--check 与 --overwrite-conflicts 不能同时使用")

    project_dir: Optional[Path] = None
    if args.project:
        try:
            project_dir = resolve_project_dir(args.project)
        except FileNotFoundError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1

    local_csv = Path.cwd() / "02-devices_config.csv"
    use_local = not args.csv_file and not args.project and local_csv.is_file()
    if args.csv_file or use_local:
        csv_path = Path(args.csv_file).expanduser().resolve() if args.csv_file else local_csv.resolve()
        if not csv_path.is_file():
            print(f"[ERROR] CSV file not found: {csv_path}", file=sys.stderr)
            return 1
        if project_dir is None and (
            (csv_path.parent / "01-global.yaml").is_file()
            or (csv_path.parent / "99-output-monitor").is_dir()
            or (csv_path.parent / "99-output-backup").is_dir()
        ):
            project_dir = csv_path.parent
        if use_local and project_dir is None and not args.info_paths:
            try:
                project_dir = resolve_project_dir(None)
            except FileNotFoundError as exc:
                print(f"[ERROR] {exc}; specify --info for local sources", file=sys.stderr)
                return 1
    else:
        if project_dir is None:
            try:
                project_dir = resolve_project_dir(None)
            except FileNotFoundError as exc:
                print(f"[ERROR] {exc}", file=sys.stderr)
                return 1
        csv_path = project_dir / "02-devices_config.csv"
        if not csv_path.is_file():
            print(f"[ERROR] 02-devices_config.csv not found in project: {project_dir}", file=sys.stderr)
            return 1

    info_sources: list[Path] = []
    backup_csv_sources: list[Path] = []
    if args.info_paths:
        for raw_src in args.info_paths:
            src_path = Path(raw_src).expanduser().resolve()
            if not src_path.exists():
                print(f"[ERROR] --info path does not exist: {src_path}", file=sys.stderr)
                return 1
            if src_path.is_file() and src_path.name.lower().endswith(".csv"):
                backup_csv_sources.append(src_path)
            elif src_path.is_dir() and (src_path / "devices_config.csv").is_file() and not any(src_path.rglob("*.info")):
                backup_csv_sources.append(src_path / "devices_config.csv")
            else:
                info_sources.append(src_path)
    else:
        if project_dir is None:
            print("[ERROR] Pass --info <PATH> when using --csv outside a project directory.", file=sys.stderr)
            return 1
        mon_root = project_dir / "99-output-monitor"
        for sub in MONITOR_INFO_SUBDIRS:
            latest = select_latest_archive(mon_root / sub)
            if latest is not None:
                info_sources.append(latest)
        backup_csv_sources.extend(
            select_latest_backup_csvs(project_dir / "99-output-backup", scope=args.scope)
        )

    if not info_sources and not backup_csv_sources:
        print(
            "[ERROR] No monitor .info archives or backup devices_config.csv found; "
            "run collection first or pass --info <PATH>.",
            file=sys.stderr,
        )
        return 1

    ufm_aliases = load_ufm_interface_aliases(project_dir / "01-global.yaml") if project_dir else {}

    collected_by_exact: dict[str, DeviceFacts] = {}

    def _register_facts(facts: DeviceFacts, *, fallback_only: bool) -> None:
        exact_key = facts.hostname.strip().rstrip(".").casefold()
        if not exact_key:
            return
        existing = collected_by_exact.get(exact_key)
        if existing is None:
            collected_by_exact[exact_key] = facts
            return
        if fallback_only:
            existing.merge_fallback(facts)
        else:
            # Newer/later explicit .info updates missing or newer non-empty fields
            for fname in ("sn", "eth0_mac", "eth1_mac"):
                val = getattr(facts, fname, "")
                if val:
                    setattr(existing, fname, val)
                    existing.field_sources[fname] = facts.field_sources.get(fname, facts.source)
            if existing.eth1_mac and existing.eth1_mac == existing.eth0_mac:
                existing.eth1_mac = ""
            existing.ip_to_mac.update(facts.ip_to_mac)

    for fallback_hn, src_label, info_txt in iter_info_entries(info_sources):
        facts = extract_facts_from_info_text(
            info_txt,
            fallback_hostname=fallback_hn,
            source_label=src_label,
            ufm_aliases=ufm_aliases,
        )
        if facts is not None:
            _register_facts(facts, fallback_only=False)

    # Merge backup CSV facts as fallback (also matches by unambiguous short_key if `.info` used FQDN!)
    short_index_for_merge: dict[str, list[DeviceFacts]] = {}
    for item in collected_by_exact.values():
        short_index_for_merge.setdefault(device_identity.short_key(item.hostname), []).append(item)

    for bcsv in backup_csv_sources:
        for bfacts in extract_facts_from_backup_csv(bcsv, scope=args.scope):
            b_exact = bfacts.hostname.casefold()
            if b_exact in collected_by_exact:
                collected_by_exact[b_exact].merge_fallback(bfacts)
                continue
            b_short = device_identity.short_key(bfacts.hostname)
            short_hits = short_index_for_merge.get(b_short, [])
            if len(short_hits) == 1:
                short_hits[0].merge_fallback(bfacts)
                continue
            _register_facts(bfacts, fallback_only=True)
            short_index_for_merge.setdefault(b_short, []).append(bfacts)

    collected_by_short: dict[str, list[DeviceFacts]] = {}
    for item in collected_by_exact.values():
        collected_by_short.setdefault(device_identity.short_key(item.hostname), []).append(item)

    raw_bytes = csv_path.read_bytes()
    has_utf8_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    lineterminator = "\r\n" if b"\r\n" in raw_bytes else "\n"
    raw_csv_text = raw_bytes.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(raw_csv_text)))
    if not rows:
        print(f"[ERROR] CSV file is empty: {csv_path}", file=sys.stderr)
        return 1

    header = [col.strip().lower() for col in rows[0]]
    if "hostname" not in header:
        print("[ERROR] CSV header is missing required 'hostname' column.", file=sys.stderr)
        return 1
    hn_idx = header.index("hostname")
    type_idx = header.index("type") if "type" in header else None
    eth0_ip_idx = header.index("eth0_ip") if "eth0_ip" in header else None
    eth1_ip_idx = header.index("eth1_ip") if "eth1_ip" in header else None

    col_indices: dict[str, int] = {}
    for col_name in ("sn", "eth0_mac", "eth1_mac"):
        if col_name in header:
            col_indices[col_name] = header.index(col_name)
    if not col_indices:
        print("[ERROR] CSV header has none of: sn, eth0_mac, eth1_mac.", file=sys.stderr)
        return 1
    if "sn" not in col_indices:
        print(f"[WARN] CSV header has no 'sn' column in {csv_path.name}; skipping SN backfill.", file=sys.stderr)

    update_records: list[dict[str, str]] = []
    conflict_records: list[dict[str, str]] = []
    update_lines: list[str] = []
    conflict_lines: list[str] = []
    matched_same = 0
    matched_devices = 0
    uncollected_devices = 0
    skipped_out_of_scope = 0
    filled_count = 0
    overwritten_count = 0
    header_width = len(rows[0])

    for r_idx in range(1, len(rows)):
        row = rows[r_idx]
        if not row or hn_idx >= len(row):
            continue
        csv_hn = row[hn_idx].strip()
        if not csv_hn or csv_hn.startswith("#"):
            continue

        row_type = row[type_idx].strip() if (type_idx is not None and type_idx < len(row)) else ""
        if not _row_in_scope(row_type, args.scope):
            skipped_out_of_scope += 1
            continue

        key_exact = csv_hn.rstrip(".").casefold()
        facts = collected_by_exact.get(key_exact)
        if facts is None:
            cands = collected_by_short.get(device_identity.short_key(csv_hn), [])
            if len(cands) == 1:
                facts = cands[0]

        if facts is None:
            uncollected_devices += 1
            continue
        matched_devices += 1

        eff_eth0_mac = facts.eth0_mac
        eff_eth1_mac = facts.eth1_mac
        if facts.ip_to_mac and row_type.strip().casefold() in {"server_ufm", "server_bcm", "server_minerva"}:
            r_e0_ip = row[eth0_ip_idx].strip() if (eth0_ip_idx is not None and eth0_ip_idx < len(row)) else ""
            r_e1_ip = row[eth1_ip_idx].strip() if (eth1_ip_idx is not None and eth1_ip_idx < len(row)) else ""
            if r_e0_ip and r_e0_ip in facts.ip_to_mac:
                eff_eth0_mac = facts.ip_to_mac[r_e0_ip]
            if r_e1_ip and r_e1_ip in facts.ip_to_mac:
                eff_eth1_mac = facts.ip_to_mac[r_e1_ip]
        if eff_eth1_mac and eff_eth1_mac == eff_eth0_mac:
            eff_eth1_mac = ""
        resolved_fields = {
            "sn": facts.sn,
            "eth0_mac": eff_eth0_mac,
            "eth1_mac": eff_eth1_mac,
        }

        for field_name in ("sn", "eth0_mac", "eth1_mac"):
            if field_name not in col_indices:
                continue
            c_idx = col_indices[field_name]
            new_val = resolved_fields[field_name].strip()
            if not new_val:
                continue
            src_desc = facts.field_sources.get(field_name, facts.source)
            old_val = row[c_idx].strip() if c_idx < len(row) else ""

            if old_val.casefold() in _EMPTY_CSV_CELL_WORDS:
                while len(row) < max(header_width, c_idx + 1):
                    row.append("")
                row[c_idx] = new_val
                filled_count += 1
                update_records.append({
                    "hostname": csv_hn,
                    "field": field_name,
                    "action": "fill",
                    "old": old_val,
                    "new": new_val,
                    "source": src_desc,
                })
                update_lines.append(
                    f"  [FILL]      {csv_hn} {field_name}: {old_val!r} -> {new_val!r} ({src_desc})"
                )
                continue

            if field_name == "sn":
                try:
                    old_norm = device_identity.normalize_sn(old_val, allow_empty=False)
                except ValueError:
                    old_norm = ""
                is_same = bool(old_norm and old_norm == new_val)
            else:
                old_norm = clean_hardware_mac(old_val)
                is_same = bool(old_norm and old_norm == new_val)

            if is_same:
                matched_same += 1
                continue

            if args.overwrite_conflicts:
                while len(row) < max(header_width, c_idx + 1):
                    row.append("")
                row[c_idx] = new_val
                overwritten_count += 1
                update_records.append({
                    "hostname": csv_hn,
                    "field": field_name,
                    "action": "overwrite",
                    "old": old_val,
                    "new": new_val,
                    "source": src_desc,
                })
                update_lines.append(
                    f"  [OVERWRITE] {csv_hn} {field_name}: {old_val!r} -> {new_val!r} ({src_desc})"
                )
            else:
                conflict_records.append({
                    "hostname": csv_hn,
                    "field": field_name,
                    "old": old_val,
                    "observed": new_val,
                    "source": src_desc,
                })
                conflict_lines.append(
                    f"  [CONFLICT]  {csv_hn} {field_name}: CSV={old_val!r} != Observed={new_val!r} ({src_desc}) [NOT updated]"
                )

    target_out = Path(args.output).expanduser().resolve() if args.output else csv_path
    wrote_file = False
    should_write = (not args.check) and (bool(update_records) or (args.output and target_out != csv_path))

    if should_write:
        out_buf = io.StringIO()
        csv.writer(out_buf, lineterminator=lineterminator).writerows(rows)
        payload = (b"\xef\xbb\xbf" if has_utf8_bom else b"") + out_buf.getvalue().encode("utf-8")
        mode = stat.S_IMODE(target_out.stat().st_mode) if target_out.exists() else (
            stat.S_IMODE(csv_path.stat().st_mode) if csv_path.exists() else 0o644
        )
        target_out.parent.mkdir(parents=True, exist_ok=True)
        fs_atomic.atomic_write_bytes(target_out, payload, mode=mode)
        if target_out.name == "02-devices_config.csv":
            from tools.inventory_subset import refresh_classifications
            refresh_classifications(target_out)
        wrote_file = True

    if args.json:
        summary_doc = {
            "schema_version": 1,
            "csv_path": str(csv_path),
            "output_path": str(target_out),
            "scope": args.scope,
            "check_only": bool(args.check),
            "overwrite_conflicts": bool(args.overwrite_conflicts),
            "wrote_file": wrote_file,
            "info_sources": [str(p) for p in info_sources],
            "backup_csv_sources": [str(p) for p in backup_csv_sources],
            "matched_devices": matched_devices,
            "uncollected_devices": uncollected_devices,
            "skipped_out_of_scope": skipped_out_of_scope,
            "already_matching": matched_same,
            "filled_count": filled_count,
            "overwritten_count": overwritten_count,
            "conflict_count": len(conflict_records),
            "updates": update_records,
            "conflicts": conflict_records,
        }
        sys.stdout.write(json.dumps(summary_doc, ensure_ascii=False, indent=2) + "\n")
    else:
        print(f"[INFO] Target CSV : {csv_path}")
        print(f"[INFO] Scope      : {args.scope}")
        print(f"[INFO] Sources    : {len(info_sources)} info source(s), {len(backup_csv_sources)} backup CSV(s)")
        for src in (*info_sources, *backup_csv_sources):
            print(f"  - {src}")
        print(
            f"\n[SUMMARY] matched={matched_devices}, uncollected={uncollected_devices}, "
            f"out_of_scope={skipped_out_of_scope}; "
            f"to_fill={filled_count}, overwritten={overwritten_count}, "
            f"already_matching={matched_same}, conflicts={len(conflict_records)}"
        )
        if update_lines:
            heading = "Preview Updates" if args.check else "Updates"
            print(f"\n── {heading} ({len(update_lines)}) ──")
            for ln in update_lines:
                print(ln)
        if conflict_lines:
            print(f"\n── Conflicts ({len(conflict_lines)}) ──", file=sys.stderr)
            for ln in conflict_lines:
                print(ln, file=sys.stderr)
        if args.check:
            print(f"\n[CHECK] Read-only mode: no file modified (target: {target_out}).")
        elif wrote_file:
            print(f"\n[OK] Wrote {len(update_records)} update(s) to {target_out}")
        else:
            print(f"\n[OK] Nothing to update in {target_out} (0 disk writes)")

    return 1 if conflict_records else 0


if __name__ == "__main__":
    raise SystemExit(main())
