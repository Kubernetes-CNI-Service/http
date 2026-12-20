#!/usr/bin/env python3
"""Per-IP final DHCP lease state auditor & O(records) subnet pool capacity engine (`OBS-2` + `FB10-D2`).

Pure standard-library + repository `tools.*` implementation:
1. Scans `dhcpd.leases` retaining ONLY each IPv4 address's FINAL complete
   `lease <ip> { ... }` block (NEVER collapsing by MAC, so a single MAC holding
   multiple active IPs keeps all active IPs visible).
2. Builds secondary reverse indexes by normalized hardware MAC, normalized
   Option 61 SN (`uid` / `option dhcp-client-identifier` raw hex + safe ASCII),
   and Option 61 raw hex.
3. Detects unclosed/truncated trailing lease records (`truncated_tail_record`)
   instead of silently falling back to an older complete record.
4. Distinguishes exact verification states:
   `verified_clean`, `no_lease_file`, `unverified_non_authoritative`,
   `read_error`, `truncated_tail_record`, `unknown_holder`,
   `released_or_expired`, and `active_conflict`.
5. Computes O(records) per-subnet pool utilization (`pool_total`,
   `reserved_in_pool`, `active_in_pool`, `reserved_outside_pool`,
   `estimated_free = pool_total - len(static_in_pool | active_in_pool)`,
   `utilization_pct`, `high_usage_warning` at `>= 90.0%`).
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import csv
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
for _p in (str(REPO_ROOT), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import cli_args  # noqa: E402
import device_identity  # noqa: E402
import devices_csv  # noqa: E402
import project_loader  # noqa: E402

DEFAULT_LEASES_PATH = Path("/var/lib/dhcp/dhcpd.leases")
HIGH_USAGE_WARN_PCT = 90.0
MAX_LEASE_FILE_BYTES = 128 * 1024 * 1024

LEASE_VERIFICATION_STATES: tuple[str, ...] = (
    "verified_clean",
    "no_lease_file",
    "unverified_non_authoritative",
    "read_error",
    "truncated_tail_record",
    "unknown_holder",
    "released_or_expired",
    "active_conflict",
)
BLOCKING_LEASE_STATES: frozenset[str] = frozenset({
    "active_conflict",
    "read_error",
    "truncated_tail_record",
    "unknown_holder",
})
INACTIVE_BINDING_STATES: frozenset[str] = frozenset({
    "free",
    "released",
    "expired",
    "abandoned",
    "backup",
    "reset",
})

_LEASE_HEADER_RE = re.compile(r"\blease\s+([^\s{]+)\s*\{")
_TRAILING_LEASE_TOKEN_RE = re.compile(r"(?:^|[;\s}])lease(?:\s+[^\s{]+)?\s*\Z")
_HARDWARE_MAC_RE = re.compile(r"(?mi)^\s*hardware\s+ethernet\s+([^;]+);")
_BINDING_STATE_RE = re.compile(r"(?mi)^\s*binding\s+state\s+([^\s;]+)\s*;")
_CLIENT_HOSTNAME_RE = re.compile(r'(?mi)^\s*client-hostname\s+"((?:\\.|[^"\\])*)"\s*;')
_UID_QUOTED_RE = re.compile(r'(?m)^\s*uid\s+"((?:\\.|[^"\\])*)"\s*;')
_UID_HEX_RE = re.compile(r"(?mi)^\s*uid\s+([0-9a-f]{1,2}(?::[0-9a-f]{1,2})+)\s*;")
_OPT61_QUOTED_RE = re.compile(
    r'(?m)^\s*(?:option\s+dhcp-client-identifier|set\s+client61)\s+"((?:\\.|[^"\\])*)"\s*;'
)
_OPT61_HEX_RE = re.compile(
    r"(?mi)^\s*option\s+dhcp-client-identifier\s+([0-9a-f]{1,2}(?::[0-9a-f]{1,2})+)\s*;"
)

HELP_EPILOG = """
示例：
  # 只读查看当前激活项目的 DHCP 子网池容量与租约归属状态
  python3 ztp/tools/dhcp_lease_audit.py

  # 管理服务器切换前严格核验固定保留 IP 是否存在活跃租约冲突（JSON 输出）
  sudo python3 ztp/tools/dhcp_lease_audit.py --host-role management-server --require-clean --json
"""


def _install_trace_fail_open(
    argv: Sequence[str] | None,
    *,
    project_hint: str | Path | None = None,
) -> None:
    try:
        import exec_trace
        exec_trace.activate_for_script_cli(
            __file__,
            argv,
            project_hint=project_hint,
            http_root=REPO_ROOT,
        )
    except Exception:
        pass


def _normalize_mac_lenient(raw: str | None) -> str:
    if not raw:
        return ""
    cleaned = str(raw).strip()
    if not cleaned:
        return ""
    try:
        return device_identity.normalize_mac(cleaned)
    except ValueError:
        pieces = re.split(r"[:-]", cleaned)
        if len(pieces) == 6 and all(re.fullmatch(r"[0-9A-Fa-f]{1,2}", p) for p in pieces):
            return ":".join(p.zfill(2).lower() for p in pieces)
        return ""


def _unescape_isc_quoted(escaped: str) -> bytes:
    out = bytearray()
    idx = 0
    total = len(escaped)
    while idx < total:
        ch = escaped[idx]
        if ch == "\\" and idx + 1 < total:
            nxt = escaped[idx + 1]
            if idx + 3 < total and all(c in "01234567" for c in escaped[idx + 1 : idx + 4]):
                out.append(int(escaped[idx + 1 : idx + 4], 8) & 0xFF)
                idx += 4
                continue
            if nxt in ("x", "X") and idx + 3 < total and all(
                c in "0123456789abcdefABCDEF" for c in escaped[idx + 2 : idx + 4]
            ):
                out.append(int(escaped[idx + 2 : idx + 4], 16))
                idx += 4
                continue
            mapping = {"n": 10, "r": 13, "t": 9, "\\": 92, '"': 34, "0": 0}
            if nxt in mapping:
                out.append(mapping[nxt])
            else:
                out.extend(nxt.encode("utf-8", errors="replace"))
            idx += 2
            continue
        out.extend(ch.encode("utf-8", errors="replace"))
        idx += 1
    return bytes(out)


def _extract_sn_from_option61_bytes(payload: bytes) -> tuple[str, str]:
    """Return `(safe_ascii, normalized_sn)` from raw Option 61 bytes."""
    if not payload:
        return "", ""
    # RFC 2132 type=1 + 6-byte Ethernet MAC client identifier is a hardware address, not an SN.
    if len(payload) == 7 and payload[0] == 1:
        safe = "".join(chr(b) if 32 <= b <= 126 else "." for b in payload)
        return safe, ""

    candidate_bytes = payload[1:] if (len(payload) > 1 and payload[0] in (0, 1) and payload[1:7] == b"NVOS##") else (
        payload[1:] if (len(payload) > 1 and payload[0] == 0) else payload
    )
    safe_ascii = "".join(chr(b) if 32 <= b <= 126 else "" for b in candidate_bytes).strip()
    if not safe_ascii:
        return "", ""

    raw_sn_candidate = ""
    if "NVOS##" in safe_ascii:
        after = safe_ascii.split("NVOS##", 1)[1]
        parts = [p.strip() for p in after.split("##") if p.strip()]
        if parts:
            raw_sn_candidate = parts[-1]
    else:
        token = safe_ascii
        if token.casefold().startswith("sn-"):
            token = token[3:]
        raw_sn_candidate = token

    if raw_sn_candidate:
        try:
            return safe_ascii, device_identity.validate_serial_number(raw_sn_candidate)
        except ValueError:
            return safe_ascii, ""
    return safe_ascii, ""


def decode_isc_option61(
    *,
    quoted_value: str | None = None,
    colon_hex_value: str | None = None,
) -> dict[str, str]:
    """Decode ISC `uid` / `option dhcp-client-identifier` into `raw_hex`, `safe_ascii`, and `sn`."""
    payload = b""
    if quoted_value is not None:
        payload = _unescape_isc_quoted(quoted_value)
    elif colon_hex_value is not None:
        try:
            payload = bytes(int(p, 16) for p in colon_hex_value.split(":") if p)
        except ValueError:
            payload = b""
    if not payload:
        return {"raw_hex": "", "safe_ascii": "", "sn": ""}
    safe_ascii, sn = _extract_sn_from_option61_bytes(payload)
    return {
        "raw_hex": payload.hex(":"),
        "safe_ascii": safe_ascii[:128],
        "sn": sn,
    }


def _strip_isc_comments_preserving_strings(text: str) -> tuple[str, bool]:
    """Strip `#` line comments outside quoted strings; return `(cleaned, unclosed_quote)`."""
    out: list[str] = []
    in_quote = False
    in_comment = False
    idx = 0
    total = len(text)
    while idx < total:
        ch = text[idx]
        if in_comment:
            if ch == "\n":
                in_comment = False
                out.append("\n")
            idx += 1
            continue
        if in_quote:
            out.append(ch)
            if ch == "\\" and idx + 1 < total:
                out.append(text[idx + 1])
                idx += 2
                continue
            if ch == '"':
                in_quote = False
            idx += 1
            continue
        if ch == '"':
            in_quote = True
            out.append(ch)
            idx += 1
            continue
        if ch == "#":
            in_comment = True
            idx += 1
            continue
        out.append(ch)
        idx += 1
    return "".join(out), in_quote


def _parse_isc_lease_timestamp(body: str, field: str) -> tuple[datetime | None, bool]:
    """Parse `starts`/`ends` UTC timestamp or `never` / `epoch <sec>`."""
    if re.search(rf"(?mi)^\s*{re.escape(field)}\s+never\s*;", body):
        return None, True
    epoch_m = re.search(rf"(?mi)^\s*{re.escape(field)}\s+epoch\s+(\d+)\s*;", body)
    if epoch_m:
        try:
            return datetime.fromtimestamp(int(epoch_m.group(1), 10), tz=timezone.utc), False
        except (OSError, OverflowError, ValueError):
            return None, False
    dt_m = re.search(
        rf"(?mi)^\s*{re.escape(field)}\s+\d+\s+(\d{{4}}/\d{{2}}/\d{{2}}\s+\d{{2}}:\d{{2}}:\d{{2}})\s*;",
        body,
    )
    if dt_m:
        try:
            return datetime.strptime(dt_m.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc), False
        except ValueError:
            return None, False
    return None, False


def _parse_single_lease_block(
    ip_str: str,
    body: str,
    *,
    sequence: int,
    ref_utc: datetime,
) -> dict[str, object]:
    hw_match = _HARDWARE_MAC_RE.search(body)
    mac = _normalize_mac_lenient(hw_match.group(1) if hw_match else None)

    st_match = _BINDING_STATE_RE.search(body)
    declared_state = st_match.group(1).strip().casefold() if st_match else "unknown"

    starts_dt, _ = _parse_isc_lease_timestamp(body, "starts")
    ends_dt, ends_never = _parse_isc_lease_timestamp(body, "ends")

    # Decode Option 61 from either `option dhcp-client-identifier` or ISC `uid`
    opt61 = {"raw_hex": "", "safe_ascii": "", "sn": ""}
    q_opt = _OPT61_QUOTED_RE.search(body)
    h_opt = _OPT61_HEX_RE.search(body) if q_opt is None else None
    q_uid = _UID_QUOTED_RE.search(body)
    h_uid = _UID_HEX_RE.search(body) if q_uid is None else None

    for q_m, h_m in ((q_opt, h_opt), (q_uid, h_uid)):
        if q_m is not None:
            cand = decode_isc_option61(quoted_value=q_m.group(1))
        elif h_m is not None:
            cand = decode_isc_option61(colon_hex_value=h_m.group(1))
        else:
            continue
        if cand["raw_hex"]:
            opt61 = cand
            if cand["sn"]:
                break

    hn_match = _CLIENT_HOSTNAME_RE.search(body)
    client_hostname = hn_match.group(1).strip()[:128] if hn_match else ""

    if declared_state in INACTIVE_BINDING_STATES:
        effective_state = declared_state
        is_active = False
    elif declared_state == "active":
        if not ends_never and ends_dt is not None and ends_dt < ref_utc:
            effective_state = "expired"
            is_active = False
        elif not ends_never and ends_dt is not None and ends_dt == ref_utc:
            effective_state = "expired"
            is_active = False
        else:
            effective_state = "active"
            is_active = True
    else:
        effective_state = declared_state
        is_active = False

    return {
        "sequence": sequence,
        "ip": ip_str,
        "declared_state": declared_state,
        "effective_state": effective_state,
        "is_active": is_active,
        "mac": mac,
        "option61_raw_hex": opt61["raw_hex"],
        "option61_ascii": opt61["safe_ascii"],
        "option61_sn": opt61["sn"],
        "client_hostname": client_hostname,
        "starts_utc": starts_dt.isoformat() if starts_dt is not None else None,
        "ends_utc": "never" if ends_never else (ends_dt.isoformat() if ends_dt is not None else None),
    }


def parse_dhcpd_leases_by_ip(
    text: str,
    *,
    reference_utc: datetime | None = None,
) -> dict[str, object]:
    """Scan `dhcpd.leases` retaining ONLY each IPv4 address's final complete block (`FB10-D2`)."""
    ref_utc = (
        reference_utc.astimezone(timezone.utc)
        if reference_utc is not None
        else datetime.now(timezone.utc)
    )
    cleaned, unclosed_quote = _strip_isc_comments_preserving_strings(text or "")

    records_by_ip: dict[str, dict[str, object]] = {}
    has_truncated_tail = False
    truncated_tail_ip: str | None = None
    truncated_tail_detail: str | None = None
    total_complete_blocks = 0

    pos = 0
    total_len = len(cleaned)
    in_quote = False
    brace_depth = 0
    current_lease_ip: str | None = None
    current_body_start = -1

    while pos < total_len:
        ch = cleaned[pos]
        if in_quote:
            if ch == "\\" and pos + 1 < total_len:
                pos += 2
                continue
            if ch == '"':
                in_quote = False
            pos += 1
            continue

        if ch == '"':
            in_quote = True
            pos += 1
            continue

        if brace_depth == 0:
            m_hdr = _LEASE_HEADER_RE.match(cleaned, pos)
            if m_hdr is not None:
                raw_ip = m_hdr.group(1)
                try:
                    norm_ip = str(ipaddress.IPv4Address(raw_ip))
                except ValueError:
                    norm_ip = raw_ip
                current_lease_ip = norm_ip
                brace_depth = 1
                current_body_start = m_hdr.end()
                pos = current_body_start
                continue
            if ch == "{":
                brace_depth = 1
                current_lease_ip = None
                pos += 1
                continue
            pos += 1
            continue

        if ch == "{":
            brace_depth += 1
            pos += 1
            continue
        if ch == "}":
            brace_depth -= 1
            if brace_depth == 0 and current_lease_ip is not None:
                body = cleaned[current_body_start:pos]
                try:
                    valid_ip = str(ipaddress.IPv4Address(current_lease_ip))
                except ValueError:
                    valid_ip = None
                if valid_ip is not None:
                    total_complete_blocks += 1
                    records_by_ip[valid_ip] = _parse_single_lease_block(
                        valid_ip,
                        body,
                        sequence=total_complete_blocks,
                        ref_utc=ref_utc,
                    )
                current_lease_ip = None
                current_body_start = -1
            pos += 1
            continue
        pos += 1

    if brace_depth != 0 or unclosed_quote:
        has_truncated_tail = True
        truncated_tail_ip = current_lease_ip
        truncated_tail_detail = (
            f"unclosed lease block at EOF (ip={current_lease_ip or 'unknown'}, depth={brace_depth})"
            if brace_depth != 0
            else "unclosed quoted string in dhcpd.leases tail"
        )
    else:
        tail_fragment = cleaned[max(0, total_len - 128) :].strip()
        if _TRAILING_LEASE_TOKEN_RE.search(tail_fragment):
            has_truncated_tail = True
            parts = tail_fragment.split()
            if len(parts) >= 2 and parts[-2] == "lease":
                truncated_tail_ip = parts[-1]
            truncated_tail_detail = f"incomplete trailing lease header: {tail_fragment[-64:]!r}"

    active_ips_by_mac_sets: dict[str, set[str]] = {}
    active_ips_by_sn_sets: dict[str, set[str]] = {}
    active_ips_by_uid_sets: dict[str, set[str]] = {}

    for ip_str, rec in records_by_ip.items():
        if not rec.get("is_active"):
            continue
        mac_val = str(rec.get("mac") or "")
        sn_val = str(rec.get("option61_sn") or "")
        uid_hex = str(rec.get("option61_raw_hex") or "")
        if mac_val:
            active_ips_by_mac_sets.setdefault(mac_val, set()).add(ip_str)
        if sn_val:
            active_ips_by_sn_sets.setdefault(sn_val, set()).add(ip_str)
        if uid_hex:
            active_ips_by_uid_sets.setdefault(uid_hex, set()).add(ip_str)

    def _sort_ips(ips: set[str]) -> list[str]:
        return sorted(ips, key=lambda item: int(ipaddress.IPv4Address(item)))

    return {
        "records_by_ip": records_by_ip,
        "total_complete_blocks": total_complete_blocks,
        "has_truncated_tail": has_truncated_tail,
        "truncated_tail_ip": truncated_tail_ip,
        "truncated_tail_detail": truncated_tail_detail,
        "active_ips_by_mac": {k: _sort_ips(v) for k, v in sorted(active_ips_by_mac_sets.items())},
        "active_ips_by_sn": {k: _sort_ips(v) for k, v in sorted(active_ips_by_sn_sets.items())},
        "active_ips_by_uid_hex": {k: _sort_ips(v) for k, v in sorted(active_ips_by_uid_sets.items())},
    }


def _read_lease_file_strict(leases_path: Path) -> tuple[str, str | None, str | None]:
    """Return `(file_state, content, error_detail)` without following symlinks."""
    try:
        st = leases_path.lstat()
    except FileNotFoundError:
        return "no_lease_file", None, None
    except OSError as exc:
        return "read_error", None, str(exc)

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return "read_error", None, f"dhcpd.leases must be a regular non-symlink file: {leases_path}"
    if st.st_size > MAX_LEASE_FILE_BYTES:
        return "read_error", None, f"dhcpd.leases size {st.st_size} exceeds {MAX_LEASE_FILE_BYTES} bytes"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(leases_path, flags)
    except FileNotFoundError:
        return "no_lease_file", None, None
    except OSError as exc:
        return "read_error", None, str(exc)

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return "read_error", None, f"opened dhcpd.leases descriptor is not regular: {leases_path}"
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_LEASE_FILE_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_LEASE_FILE_BYTES:
            return "read_error", None, f"dhcpd.leases grew beyond {MAX_LEASE_FILE_BYTES} bytes while reading"
        return "ok", b"".join(chunks).decode("utf-8", errors="replace"), None
    except OSError as exc:
        return "read_error", None, str(exc)
    finally:
        os.close(fd)


def _load_subnet_definitions(subnet_file: Path | None) -> list[dict[str, object]]:
    if subnet_file is None or not subnet_file.is_file():
        return []
    out: list[dict[str, object]] = []
    with subnet_file.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            if not row or not any(str(v or "").strip() for v in row.values()):
                continue
            raw_sub = str(row.get("subnet") or "").strip()
            raw_mask = str(row.get("netmask") or "").strip()
            if not raw_sub or not raw_mask:
                continue
            try:
                net = ipaddress.IPv4Network(f"{raw_sub}/{raw_mask}", strict=False)
            except ValueError:
                continue
            raw_start = str(row.get("range_start") or "").strip()
            raw_end = str(row.get("range_end") or "").strip()
            pool_start_int: int | None = None
            pool_end_int: int | None = None
            pool_total = 0
            if raw_start and raw_end and raw_start.casefold() not in {"na", "n/a", "-"}:
                try:
                    s_ip = ipaddress.IPv4Address(raw_start)
                    e_ip = ipaddress.IPv4Address(raw_end)
                    if int(s_ip) <= int(e_ip):
                        pool_start_int = int(s_ip)
                        pool_end_int = int(e_ip)
                        pool_total = pool_end_int - pool_start_int + 1
                except ValueError:
                    pass
            out.append({
                "shared_network": str(row.get("shared_network") or "").strip() or str(net),
                "network": net,
                "net_start": int(net.network_address),
                "net_end": int(net.broadcast_address),
                "prefixlen": net.prefixlen,
                "range_start": raw_start or None,
                "range_end": raw_end or None,
                "pool_start_int": pool_start_int,
                "pool_end_int": pool_end_int,
                "pool_total": pool_total,
            })
    return out


def _load_static_reservations(devices_file: Path | None) -> list[dict[str, str]]:
    if devices_file is None or not devices_file.is_file():
        return []
    try:
        rows = devices_csv.read_columns(
            devices_file,
            columns=(
                "hostname",
                "type",
                "eth0_ip",
                "eth0_mac",
                "eth1_ip",
                "eth1_mac",
                "sn",
                "identity_mode",
            ),
        )
        reservations: list[dict[str, str]] = []
        for r in rows:
            dtype = str(r["type"] or "").strip().casefold()
            if dtype == "air":
                continue
            hn = str(r["hostname"])
            raw_ip0 = str(r["eth0_ip"] or "").strip()
            if raw_ip0 and raw_ip0.casefold() not in {"na", "n/a", "-"}:
                try:
                    norm_ip0 = str(ipaddress.IPv4Address(raw_ip0.split("/", 1)[0]))
                    reservations.append({
                        "hostname": hn,
                        "type": dtype,
                        "interface": "eth0",
                        "ip": norm_ip0,
                        "expected_mac": str(r["eth0_mac"] or "").strip().lower(),
                        "expected_sn": str(r["sn"] or "").strip().upper(),
                        "identity_mode": str(r["identity_mode"] or "pending"),
                    })
                except ValueError:
                    pass
            raw_ip1 = str(r["eth1_ip"] or "").strip()
            eth1_mac = str(r["eth1_mac"] or "").strip().lower()
            if raw_ip1 and raw_ip1.casefold() not in {"na", "n/a", "-"} and eth1_mac:
                try:
                    norm_ip1 = str(ipaddress.IPv4Address(raw_ip1.split("/", 1)[0]))
                    reservations.append({
                        "hostname": hn,
                        "type": dtype,
                        "interface": "eth1",
                        "ip": norm_ip1,
                        "expected_mac": eth1_mac,
                        "expected_sn": "",
                        "identity_mode": "mac",
                    })
                except ValueError:
                    pass
        return reservations
    except Exception:
        # Tolerant fallback for minimal CSVs in read-only doctor checks
        reservations_fb: list[dict[str, str]] = []
        try:
            with devices_file.open("r", encoding="utf-8-sig", newline="") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    if not row:
                        continue
                    hn = str(row.get("hostname") or "").strip()
                    dtype = str(row.get("type") or "eth").strip().casefold()
                    if not hn or dtype == "air":
                        continue
                    raw_ip0 = str(row.get("eth0_ip") or "").strip()
                    mac0 = _normalize_mac_lenient(row.get("eth0_mac"))
                    raw_sn = str(row.get("sn") or "").strip()
                    try:
                        sn = device_identity.normalize_sn(raw_sn, allow_empty=True)
                    except ValueError:
                        sn = ""
                    if raw_ip0 and raw_ip0.casefold() not in {"na", "n/a", "-"}:
                        try:
                            norm_ip0 = str(ipaddress.IPv4Address(raw_ip0.split("/", 1)[0]))
                            mode = "mac+sn" if (mac0 and sn) else ("mac" if mac0 else ("sn" if sn else "pending"))
                            reservations_fb.append({
                                "hostname": hn,
                                "type": dtype,
                                "interface": "eth0",
                                "ip": norm_ip0,
                                "expected_mac": mac0,
                                "expected_sn": sn,
                                "identity_mode": mode,
                            })
                        except ValueError:
                            pass
                    raw_ip1 = str(row.get("eth1_ip") or "").strip()
                    mac1 = _normalize_mac_lenient(row.get("eth1_mac"))
                    if raw_ip1 and raw_ip1.casefold() not in {"na", "n/a", "-"} and mac1:
                        try:
                            norm_ip1 = str(ipaddress.IPv4Address(raw_ip1.split("/", 1)[0]))
                            reservations_fb.append({
                                "hostname": hn,
                                "type": dtype,
                                "interface": "eth1",
                                "ip": norm_ip1,
                                "expected_mac": mac1,
                                "expected_sn": "",
                                "identity_mode": "mac",
                            })
                        except ValueError:
                            pass
        except OSError:
            return []
        return reservations_fb


def _match_subnet_index(ip_int: int, subnets: Sequence[Mapping[str, object]]) -> int | None:
    best_idx: int | None = None
    best_prefix = -1
    for idx, sub in enumerate(subnets):
        if int(sub["net_start"]) <= ip_int <= int(sub["net_end"]):  # type: ignore[arg-type]
            plen = int(sub["prefixlen"])  # type: ignore[arg-type]
            if plen > best_prefix:
                best_prefix = plen
                best_idx = idx
    return best_idx


def _evaluate_reservation_against_lease(
    res: Mapping[str, str],
    lease_rec: Mapping[str, object] | None,
    *,
    mac_to_host: Mapping[str, str],
    sn_to_host: Mapping[str, str],
) -> tuple[str, bool, str]:
    """Return `(verification_state, blocking, detail)` for one static reservation IP."""
    if lease_rec is None:
        return "verified_clean", False, "无历史租约记录"

    if not lease_rec.get("is_active"):
        eff = str(lease_rec.get("effective_state") or "expired")
        return "released_or_expired", False, f"最终租约非活跃 ({eff})"

    holder_mac = str(lease_rec.get("mac") or "").strip().lower()
    holder_sn = str(lease_rec.get("option61_sn") or "").strip().upper()
    holder_uid_hex = str(lease_rec.get("option61_raw_hex") or "")

    if not holder_mac and not holder_sn:
        extra = f" (opaque option61={holder_uid_hex})" if holder_uid_hex else ""
        return (
            "unknown_holder",
            True,
            f"活跃租约缺少硬件 MAC 与可识别 Option 61 SN，无法证明归属{extra}",
        )

    exp_mac = res["expected_mac"]
    exp_sn = res["expected_sn"]
    hostname = res["hostname"]

    if not exp_mac and not exp_sn:
        return (
            "active_conflict",
            True,
            f"目标设备 {hostname} 尚未绑定 MAC/SN (identity_pending)，但静态 IP {res['ip']} 正被活跃占用 "
            f"(mac={holder_mac or '-'}, sn={holder_sn or '-'})",
        )

    # Check explicit mismatch on declared keys (including dual-key MAC vs Option 61 SN mismatch!)
    if exp_mac and holder_mac and holder_mac != exp_mac:
        return (
            "active_conflict",
            True,
            f"静态 IP {res['ip']} 活跃租约 MAC={holder_mac} 与目标 {hostname} 声明 MAC={exp_mac} 冲突",
        )
    if exp_sn and holder_sn and holder_sn != exp_sn:
        return (
            "active_conflict",
            True,
            f"静态 IP {res['ip']} 活跃租约 Option 61 SN={holder_sn} 与目标 {hostname} 声明 SN={exp_sn} 冲突",
        )

    # Cross-check undeclared secondary key against other inventory hosts
    if holder_mac and mac_to_host.get(holder_mac, hostname) != hostname:
        other = mac_to_host[holder_mac]
        return (
            "active_conflict",
            True,
            f"静态 IP {res['ip']} 活跃租约 MAC={holder_mac} 归属另一台登记设备 {other}",
        )
    if holder_sn and sn_to_host.get(holder_sn, hostname) != hostname:
        other = sn_to_host[holder_sn]
        return (
            "active_conflict",
            True,
            f"静态 IP {res['ip']} 活跃租约 Option 61 SN={holder_sn} 归属另一台登记设备 {other}",
        )

    # Ensure the lease actually proves at least one declared identity key of the target device!
    mac_proven = bool(exp_mac and holder_mac == exp_mac)
    sn_proven = bool(exp_sn and holder_sn == exp_sn)
    if not mac_proven and not sn_proven:
        return (
            "active_conflict",
            True,
            f"静态 IP {res['ip']} 活跃租约身份 (mac={holder_mac or '-'}, sn={holder_sn or '-'}) "
            f"无法匹配目标 {hostname} 声明身份 (mac={exp_mac or '-'}, sn={exp_sn or '-'})",
        )

    return "verified_clean", False, "活跃租约持有人与目标设备身份一致"


def audit_project_dhcp_leases(
    *,
    project_dir: Path | str | None = None,
    subnet_file: Path | str | None = None,
    devices_file: Path | str | None = None,
    leases_path: Path | str | None = DEFAULT_LEASES_PATH,
    authoritative: bool = False,
    reference_utc: datetime | None = None,
) -> dict[str, object]:
    """Run O(records) subnet pool utilization + per-IP final lease verification (`OBS-2` + `FB10-D2`)."""
    proj_path = Path(project_dir).resolve() if project_dir is not None else None
    eff_subnet = (
        Path(subnet_file)
        if subnet_file is not None
        else ((proj_path / "02-dhcp-subnet_config.csv") if proj_path is not None else None)
    )
    eff_devices = (
        Path(devices_file)
        if devices_file is not None
        else ((proj_path / "02-devices_config.csv") if proj_path is not None else None)
    )
    eff_leases = Path(leases_path) if leases_path is not None else None

    subnets = _load_subnet_definitions(eff_subnet)
    reservations = _load_static_reservations(eff_devices)

    file_state = "unverified_non_authoritative"
    file_error: str | None = None
    parsed_leases: dict[str, object] = {
        "records_by_ip": {},
        "total_complete_blocks": 0,
        "has_truncated_tail": False,
        "truncated_tail_ip": None,
        "truncated_tail_detail": None,
        "active_ips_by_mac": {},
        "active_ips_by_sn": {},
        "active_ips_by_uid_hex": {},
    }

    if eff_leases is not None:
        raw_state, content, err_msg = _read_lease_file_strict(eff_leases)
        if not authoritative and raw_state == "no_lease_file":
            file_state = "unverified_non_authoritative"
        elif raw_state != "ok":
            file_state = raw_state if authoritative else (
                "read_error" if raw_state == "read_error" else "unverified_non_authoritative"
            )
            file_error = err_msg
        else:
            parsed_leases = parse_dhcpd_leases_by_ip(content or "", reference_utc=reference_utc)
            if parsed_leases["has_truncated_tail"]:
                file_state = "truncated_tail_record"
                file_error = str(parsed_leases["truncated_tail_detail"] or "truncated lease block at EOF")
            else:
                file_state = "ok" if authoritative else "unverified_non_authoritative"

    records_by_ip: Mapping[str, dict[str, object]] = parsed_leases["records_by_ip"]  # type: ignore[assignment]

    # O(subnets + reservations + active_leases) pool capacity calculation
    static_in_pool: list[set[int]] = [set() for _ in subnets]
    static_out_pool: list[set[int]] = [set() for _ in subnets]
    active_in_pool: list[set[int]] = [set() for _ in subnets]

    for res in reservations:
        ip_int = int(ipaddress.IPv4Address(res["ip"]))
        s_idx = _match_subnet_index(ip_int, subnets)
        if s_idx is None:
            continue
        p_start = subnets[s_idx]["pool_start_int"]
        p_end = subnets[s_idx]["pool_end_int"]
        if p_start is not None and p_end is not None and int(p_start) <= ip_int <= int(p_end):  # type: ignore[arg-type]
            static_in_pool[s_idx].add(ip_int)
        else:
            static_out_pool[s_idx].add(ip_int)

    active_lease_count = 0
    for ip_str, rec in records_by_ip.items():
        if not rec.get("is_active"):
            continue
        active_lease_count += 1
        ip_int = int(ipaddress.IPv4Address(ip_str))
        s_idx = _match_subnet_index(ip_int, subnets)
        if s_idx is None:
            continue
        p_start = subnets[s_idx]["pool_start_int"]
        p_end = subnets[s_idx]["pool_end_int"]
        if p_start is not None and p_end is not None and int(p_start) <= ip_int <= int(p_end):  # type: ignore[arg-type]
            active_in_pool[s_idx].add(ip_int)

    subnet_summaries: list[dict[str, object]] = []
    high_usage_subnets: list[str] = []
    for idx, sub in enumerate(subnets):
        pool_total = int(sub["pool_total"])  # type: ignore[arg-type]
        res_in = len(static_in_pool[idx])
        act_in = len(active_in_pool[idx])
        res_out = len(static_out_pool[idx])
        occupied = len(static_in_pool[idx] | active_in_pool[idx])
        est_free = max(0, pool_total - occupied)
        raw_pct = (occupied * 100.0 / pool_total) if pool_total > 0 else 0.0
        util_pct = round(raw_pct, 1)
        warn_high = bool(pool_total > 0 and raw_pct >= HIGH_USAGE_WARN_PCT)
        cidr_str = str(sub["network"])
        if warn_high:
            high_usage_subnets.append(cidr_str)
        subnet_summaries.append({
            "shared_network": sub["shared_network"],
            "subnet": cidr_str,
            "range_start": sub["range_start"],
            "range_end": sub["range_end"],
            "pool_total": pool_total,
            "reserved_in_pool": res_in,
            "active_in_pool": act_in,
            "occupied_in_pool": occupied,
            "reserved_outside_pool": res_out,
            "estimated_free": est_free,
            "utilization_pct": util_pct,
            "high_usage_warning": warn_high,
        })

    mac_to_host = {r["expected_mac"]: r["hostname"] for r in reservations if r["expected_mac"]}
    sn_to_host = {r["expected_sn"]: r["hostname"] for r in reservations if r["expected_sn"]}

    reservation_results: list[dict[str, object]] = []
    conflicts: list[dict[str, object]] = []

    for res in reservations:
        ip_str = res["ip"]
        lease_rec = records_by_ip.get(ip_str)
        if not authoritative:
            v_state = "unverified_non_authoritative"
            blocking = False
            detail = "非权威环境（工作站/预览模式），跳过实时租约冲突门禁"
        elif file_state == "no_lease_file":
            v_state = "no_lease_file"
            blocking = False
            detail = "管理服务器首次部署尚无 dhcpd.leases"
        elif file_state == "read_error":
            v_state = "read_error"
            blocking = True
            detail = f"无法读取权威租约文件：{file_error}"
        elif file_state == "truncated_tail_record":
            v_state = "truncated_tail_record"
            blocking = True
            detail = f"dhcpd.leases 末尾存在未闭合残缺记录：{file_error}"
        else:
            v_state, blocking, detail = _evaluate_reservation_against_lease(
                res,
                lease_rec,
                mac_to_host=mac_to_host,
                sn_to_host=sn_to_host,
            )

        entry = {
            **res,
            "verification_state": v_state,
            "blocking": blocking,
            "holder_mac": lease_rec.get("mac") if lease_rec else None,
            "holder_sn": lease_rec.get("option61_sn") if lease_rec else None,
            "holder_uid_hex": lease_rec.get("option61_raw_hex") if lease_rec else None,
            "holder_uid_ascii": lease_rec.get("option61_ascii") if lease_rec else None,
            "lease_ends": lease_rec.get("ends_utc") if lease_rec else None,
            "detail": detail,
        }
        reservation_results.append(entry)
        if blocking:
            conflicts.append(entry)

    # Determine overall verification_state
    if not authoritative:
        overall_state = "unverified_non_authoritative"
        overall_blocking = False
    elif file_state == "no_lease_file":
        overall_state = "no_lease_file"
        overall_blocking = False
    elif file_state == "read_error":
        overall_state = "read_error"
        overall_blocking = True
        if not conflicts:
            conflicts.append({
                "hostname": None,
                "ip": None,
                "verification_state": "read_error",
                "blocking": True,
                "detail": f"无法安全读取 {eff_leases}：{file_error}",
            })
    elif file_state == "truncated_tail_record":
        overall_state = "truncated_tail_record"
        overall_blocking = True
        if not conflicts:
            conflicts.append({
                "hostname": None,
                "ip": parsed_leases["truncated_tail_ip"],
                "verification_state": "truncated_tail_record",
                "blocking": True,
                "detail": f"dhcpd.leases 存在残缺尾部块：{file_error}",
            })
    elif any(r["verification_state"] == "active_conflict" for r in reservation_results):
        overall_state = "active_conflict"
        overall_blocking = True
    elif any(r["verification_state"] == "unknown_holder" for r in reservation_results):
        overall_state = "unknown_holder"
        overall_blocking = True
    else:
        overall_state = "verified_clean"
        overall_blocking = False

    return {
        "schema_version": 1,
        "authoritative": bool(authoritative),
        "leases_path": str(eff_leases) if eff_leases is not None else None,
        "verification_state": overall_state,
        "blocking": overall_blocking,
        "file_state": file_state,
        "file_error": file_error,
        "truncated_tail_ip": parsed_leases["truncated_tail_ip"],
        "active_lease_count": active_lease_count,
        "active_ips_by_mac": parsed_leases["active_ips_by_mac"],
        "active_ips_by_sn": parsed_leases["active_ips_by_sn"],
        "subnets": subnet_summaries,
        "high_usage_subnets": high_usage_subnets,
        "reservations": reservation_results,
        "conflicts": conflicts,
    }


def render_human_summary(report: Mapping[str, object]) -> str:
    lines = [
        f"=== DHCP 地址池容量与租约核验 (state={report['verification_state']}, "
        f"authoritative={report['authoritative']}) ===",
    ]
    subnets = report.get("subnets")
    if isinstance(subnets, list) and subnets:
        lines.append("子网地址池概览：")
        for sub in subnets:
            if not isinstance(sub, dict):
                continue
            warn_tag = " [WARN >=90%]" if sub.get("high_usage_warning") else ""
            lines.append(
                f"  - {sub['shared_network']} ({sub['subnet']}): "
                f"pool_total={sub['pool_total']}, reserved_in_pool={sub['reserved_in_pool']}, "
                f"active_in_pool={sub['active_in_pool']}, reserved_outside_pool={sub['reserved_outside_pool']}, "
                f"estimated_free={sub['estimated_free']} ({sub['utilization_pct']}%){warn_tag}"
            )
    else:
        lines.append("  (未加载到有效 DHCP 子网配置)")

    conflicts = report.get("conflicts")
    if isinstance(conflicts, list) and conflicts:
        lines.append(f"阻断项/租约冲突 ({len(conflicts)} 项)：")
        for item in conflicts:
            if isinstance(item, dict):
                lines.append(
                    f"  [BLOCK] host={item.get('hostname') or '-'} ip={item.get('ip') or '-'} "
                    f"state={item.get('verification_state')}: {item.get('detail')}"
                )
    return "\n".join(lines) + "\n"


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description="DHCP 单 IP 最终态活跃租约冲突核验与子网地址池容量概览工具（OBS-2 / FB10-D2）。",
        epilog=HELP_EPILOG,
    )
    cli_args.add_project_arg(parser)
    cli_args.add_devices_file_arg(parser)
    parser.add_argument(
        "--subnet-file",
        default=None,
        metavar="PATH",
        help="显式指定 02-dhcp-subnet_config.csv 路径。取值格式：可读 CSV 路径。默认从绑定项目目录读取。约束：只读不修改。",
    )
    parser.add_argument(
        "--leases-file",
        default=str(DEFAULT_LEASES_PATH),
        metavar="PATH",
        help=f"指定 ISC DHCP dhcpd.leases 文件路径。取值格式：文件路径。默认值：{DEFAULT_LEASES_PATH}。约束：禁止符号链接。",
    )
    parser.add_argument(
        "--host-role",
        choices=("auto", "management-server", "workstation"),
        default="auto",
        help="指定主机角色权威度。可选值：auto（Linux 且存在 /etc/dhcp 时按管理服务器，否则工作站）；management-server（权威核验）；workstation（非权威预览）。默认值：auto。约束：权威模式下残缺或跨机冲突可配合 --require-clean 阻断。",
    )
    parser.add_argument(
        "--require-clean",
        action="store_true",
        help="当检测到 active_conflict、read_error、truncated_tail_record 或 unknown_holder 时返回退出码 1。取值格式：布尔开关。默认仅展示状态返回 0。约束：供发布前门禁调用。",
    )
    cli_args.add_json_arg(parser)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    _install_trace_fail_open(argv, project_hint=args.project)
    try:
        proj_dir: Path | None = None
        if args.project is not None or (args.subnet_file is None and args.devices_file is None):
            try:
                proj_dir = project_loader.resolve_project_dir(
                    cli_project=args.project,
                    caller_file=__file__,
                    http_root=REPO_ROOT,
                )
            except project_loader.ProjectResolutionError:
                if args.project is not None:
                    raise
                proj_dir = None

        if args.host_role == "management-server":
            authoritative = True
        elif args.host_role == "workstation":
            authoritative = False
        else:
            authoritative = sys.platform.startswith("linux") and Path("/etc/dhcp").is_dir()

        report = audit_project_dhcp_leases(
            project_dir=proj_dir,
            subnet_file=args.subnet_file,
            devices_file=args.devices_file,
            leases_path=args.leases_file,
            authoritative=authoritative,
        )
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if args.json:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render_human_summary(report))

    if args.require_clean and report.get("blocking"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
