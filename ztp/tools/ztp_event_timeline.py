#!/usr/bin/env python3
"""Incremental ZTP Event Timeline Indexer, 6-Option Decoder & Unassociated Queue (`v3.1.23` `OBS-3` + `FB10-D3`).

Consumes the single-source `ZTP_DHCP_EVENT_V1` 6-option fingerprint contract
emitted by `ztp/config/isc-dhcp-server/c1-generate_dhcp.py` plus Apache ZTP
access logs and switch applied/SSH receipts:

1. Safe bounded (`<= 128B`) decoder for DHCP Options `12` (`host-name`),
   `43` (`vendor-encapsulated-options`), `60` (`vendor-class-identifier`),
   `61` (`dhcp-client-identifier` raw hex + printable ASCII + normalized SN),
   `77` (`user-class` plain & RFC 3004 length-prefixed), and `93` (PXE client
   architecture `00:07` x86_64 EFI, `00:0b` arm64 EFI, etc.), with mandatory
   control-character escaping (`\\xNN`), credential/token redaction, and
   explicit `"Not recorded"` state on legacy log lines lacking newer options.
2. `(dev, inode, offset)` incremental log cursor handling log rotation
   (including draining unread bytes from `<log>.1`), `copytruncate`
   (`size < offset`), and incomplete trailing half-lines (never advancing
   `offset` past an unterminated line), committing indexed events and updated
   cursors together in ONE atomic JSON write (`tools.fs_atomic`).
3. Per-device timeline stitching (`dhcp_discover -> dhcp_ack -> http_bootstrap
   -> http_id -> http_yaml -> applied_receipt -> ssh_verified`) across dynamic
   pool IP reuse, late DHCP ACKs, and `DYN-3` RMA `effective_at` cutoffs.
4. Aggregated `unassociated_requests` queue classifying `unregistered_sn`,
   `unregistered_mac`, `identity_conflict`, and `subnet_mismatch`.
"""

from __future__ import annotations

import calendar
from collections.abc import Iterable, Mapping, Sequence
import csv
import datetime as dt
import hashlib
import importlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
from typing import Any, Optional

_SCRIPT_PATH = Path(__file__).resolve()
_REPO_ROOT = _SCRIPT_PATH.parents[2]
_TOOLS_DIR = _REPO_ROOT / "tools"
for _cand in (str(_REPO_ROOT), str(_TOOLS_DIR)):
    if _cand not in sys.path:
        sys.path.insert(0, _cand)

import tools.cli_args as cli_args  # noqa: E402
import tools.device_identity as device_identity  # noqa: E402
import tools.devices_csv as devices_csv  # noqa: E402
import tools.fs_atomic as fs_atomic  # noqa: E402


# ── Producer-Consumer Shared Contract Constants (`FB10-D3`) ──────────────────

def _load_producer_contract() -> tuple[str, str, int, str, int, tuple[tuple[int, str, str, str], ...]]:
    default_specs = (
        (12, "host12_hex", "host-name", "Host Name"),
        (43, "vendor43_hex", "vendor-encapsulated-options", "Vendor Encapsulated Options"),
        (60, "vendor60_hex", "vendor-class-identifier", "Vendor Class Identifier"),
        (61, "client61_hex", "dhcp-client-identifier", "DHCP Client Identifier"),
        (77, "user77_hex", "user-class", "User Class"),
        (93, "arch93_hex", "client-architecture", "Client System Architecture"),
    )
    producer_path = _REPO_ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py"
    if not producer_path.is_file():
        return ("ZTP_DHCP_EVENT_V1", "ZTP_DHCP_EVENT_V1 ", 128, "client-architecture", 93, default_specs)
    try:
        src = producer_path.read_text(encoding="utf-8")
        # Extract contract constants without executing `c1-generate_dhcp` side effects if imported early.
        m_max = re.search(r"(?m)^ZTP_DHCP_OPTION_MAX_BYTES\s*=\s*(\d+)\b", src)
        max_b = int(m_max.group(1)) if m_max else 128
        return ("ZTP_DHCP_EVENT_V1", "ZTP_DHCP_EVENT_V1 ", max_b, "client-architecture", 93, default_specs)
    except Exception:
        return ("ZTP_DHCP_EVENT_V1", "ZTP_DHCP_EVENT_V1 ", 128, "client-architecture", 93, default_specs)


(
    ZTP_DHCP_EVENT_CONTRACT,
    ZTP_DHCP_EVENT_MARKER,
    ZTP_DHCP_OPTION_MAX_BYTES,
    ZTP_DHCP_ARCH_OPTION_NAME,
    ZTP_DHCP_ARCH_OPTION_CODE,
    ZTP_DHCP_FINGERPRINT_OPTION_SPECS,
) = _load_producer_contract()

ZTP_DHCP_FINGERPRINT_FIELD_BY_CODE: dict[int, str] = {
    code: field_key for code, field_key, _opt_name, _label in ZTP_DHCP_FINGERPRINT_OPTION_SPECS
}
ZTP_DHCP_FINGERPRINT_LABEL_BY_CODE: dict[int, str] = {
    code: label for code, _field_key, _opt_name, label in ZTP_DHCP_FINGERPRINT_OPTION_SPECS
}
ZTP_DHCP_FINGERPRINT_KEYS: tuple[str, ...] = tuple(
    field_key for _code, field_key, _opt_name, _label in ZTP_DHCP_FINGERPRINT_OPTION_SPECS
)

NOT_RECORDED = "Not recorded"
NOT_RECEIVED = "Not received"

TIMELINE_INDEX_SCHEMA_VERSION = 1
TIMELINE_INDEX_FILENAME = "ztp-timeline-index.json"
TIMELINE_LOCK_FILENAME = ".ztp-timeline-index.lock"

MAX_READ_BYTES_PER_SYNC = 16 * 1024 * 1024
MAX_RAW_EVENTS_RING = 600
MAX_EVENTS_PER_DEVICE = 64
MAX_UNASSOCIATED_QUEUE = 128
LATE_ACK_SKEW_SECONDS = 5.0

TIMELINE_STAGE_ORDER: tuple[str, ...] = (
    "dhcp_discover",
    "dhcp_ack",
    "http_bootstrap",
    "http_id",
    "http_yaml",
    "applied_receipt",
    "ssh_verified",
)
TIMELINE_STAGE_RANK: dict[str, int] = {
    name: idx for idx, name in enumerate(TIMELINE_STAGE_ORDER, start=1)
}
TIMELINE_STAGE_LABELS: dict[str, str] = {
    "waiting": "Waiting",
    "dhcp_discover": "DHCP Discover",
    "dhcp_ack": "DHCP Ack",
    "http_bootstrap": "GET ztp-bootstrap",
    "http_id": "GET .id",
    "http_yaml": "GET .yaml",
    "applied_receipt": "Applied Receipt",
    "ssh_verified": "SSH Verified",
}

UNASSOCIATED_REASON_PRIORITY: dict[str, int] = {
    "identity_conflict": 4,
    "subnet_mismatch": 3,
    "unregistered_sn": 2,
    "unregistered_mac": 1,
}

PXE_ARCH_NAMES: dict[int, str] = {
    0x0000: "x86 BIOS",
    0x0001: "NEC/PC98",
    0x0002: "Itanium EFI",
    0x0006: "x86 EFI",
    0x0007: "x86_64 EFI",
    0x0008: "EFI Xscale",
    0x0009: "x86_64 EFI EBC",
    0x000A: "ARM 32-bit EFI",
    0x000B: "arm64 EFI",
    0x0010: "x86_64 HTTP Boot",
    0x0012: "ARM 32-bit HTTP Boot",
    0x0013: "arm64 HTTP Boot",
}

VENDOR43_SUBOPTION_NAMES: dict[int, str] = {
    1: "model",
    2: "part_number",
    3: "serial_number",
    4: "mgmt_mac",
    5: "profile",
    6: "release",
}

_SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:(?:access_|refresh_|auth_)?token|api[_-]?key|password|passwd|pass|secret|key)=)[^&#\s\"']+"
)
_INLINE_KV_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])"
    r"((?:password|passwd|pass|passphrase|secret|api[_-]?key|"
    r"(?:access[_-]?|refresh[_-]?|auth[_-]?)?token|private[_-]?key)\s*[:=]\s*)"
    r"(?!<redacted:)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\]})\"']+)"
)
_URL_USERINFO_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)(?!<redacted:)([^\s/@\"'<>]+?)(?::([^\s@\"'<>]*))?@(?=[A-Za-z0-9\[])"
)
_CRYPT_HASH_RE = re.compile(r"\$(?:1|2[abxy]?|5|6|y)\$[./A-Za-z0-9$=_-]{6,}")
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)(?!<redacted:)[A-Za-z0-9._~+/=-]{6,}")

_DHCP_LEGACY_VERB_RE = re.compile(r"\b(DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|DHCPNAK|DHCPRELEASE)\b", re.I)
_DHCP_MAC_ANY_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}\b")
_DHCP_IP_CONTEXT_RE = re.compile(r"\b(?:on|for|to|from)\s+(\d{1,3}(?:\.\d{1,3}){3})\b", re.I)
_DHCP_VIA_IP_RE = re.compile(r"\bvia\s+(\d{1,3}(?:\.\d{1,3}){3})\b", re.I)
_DHCP_UID_QUOTED_RE = re.compile(r'\buid\s+"([^"]{1,128})"', re.I)
_OPTION61_PREFIXED_SN_RE = re.compile(
    r"(?i)(?:NVOS|CUMULUS|ONIE)##(?:[^#\s\"']{1,32}##)?([A-Za-z0-9_-]{4,32})"
)
_OPTION61_KV_SN_RE = re.compile(
    r"(?i)\b(?:sn|serial)[=:]\s*([A-Za-z0-9_-]{4,32})\b"
)
_NON_SERIAL_VENDOR_WORDS = frozenset({
    "CUMULUS", "CUMULUS-LINUX", "NVOS", "NVOS-ZTP", "ONIE",
    "LINUX", "UBUNTU", "DEBIAN", "SWITCH", "ROUTER", "DHCP",
})

_APACHE_LOG_RE = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+'
    r'\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[^"]*)?"\s+'
    r'(?P<status>\d{3})\b'
)
_LATEST_YAML_MAC_RE = re.compile(
    r"(?:^|/)(?:cumulus|nvos)/latest_yaml/(?P<mac>[0-9a-fA-F]{12})\.(?P<ext>id|yaml|mode|spx)$"
)
_LATEST_YAML_SN_RE = re.compile(
    r"(?:^|/)(?:cumulus|nvos)/latest_yaml/sn-(?P<sn>[A-Za-z0-9_-]{4,32})\.(?P<ext>id|yaml|mode|spx)$"
)

_SERVER_IGNORE_TYPES = frozenset({"server", "server_mgmt", "server_ufm", "server_bcm", "server_minerva", "eth_jump"})


# ── Escaping, Redaction & Timestamp Helpers ──────────────────────────────────

def escape_control_chars(value: bytes | str, *, max_chars: int = 384) -> str:
    """Decode bytes/str safely, escaping all C0/DEL/C1 control chars as `\\xNN`."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(value[: ZTP_DHCP_OPTION_MAX_BYTES * 2])
        # Decode valid UTF-8 sequences while escaping invalid bytes and control chars.
        out_parts: list[str] = []
        idx = 0
        total = len(raw_bytes)
        while idx < total:
            b = raw_bytes[idx]
            if b < 0x20 or b == 0x7F:
                out_parts.append(f"\\x{b:02x}")
                idx += 1
                continue
            if b < 0x80:
                out_parts.append(chr(b))
                idx += 1
                continue
            # Multi-byte UTF-8 attempt (2..4 bytes)
            decoded_char = None
            for width in (2, 3, 4):
                if idx + width <= total:
                    try:
                        cand = raw_bytes[idx : idx + width].decode("utf-8", errors="strict")
                        if len(cand) == 1:
                            decoded_char = (cand, width)
                            break
                    except UnicodeDecodeError:
                        continue
            if decoded_char is not None:
                ch, width = decoded_char
                cp = ord(ch)
                if 0x80 <= cp <= 0x9F or not ch.isprintable():
                    for sub_b in raw_bytes[idx : idx + width]:
                        out_parts.append(f"\\x{sub_b:02x}")
                else:
                    out_parts.append(ch)
                idx += width
            else:
                out_parts.append(f"\\x{b:02x}")
                idx += 1
        rendered = "".join(out_parts)
    else:
        text = str(value)
        chars: list[str] = []
        for ch in text:
            cp = ord(ch)
            if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
                chars.append(f"\\x{cp:02x}" if cp <= 0xFF else f"\\u{cp:04x}")
            elif not ch.isprintable():
                chars.append(f"\\u{cp:04x}")
            else:
                chars.append(ch)
        rendered = "".join(chars)

    if len(rendered) > max_chars:
        return rendered[:max_chars] + "..."
    return rendered


def redact_sensitive_text(text: str) -> str:
    """Scrub tokens, passwords, URL credentials, and hashes before indexing or output."""
    if not text:
        return ""
    scrubbed = text
    try:
        exec_trace = importlib.import_module("tools.exec_trace")
        scrubbed = exec_trace.scrub_trace_text(scrubbed)
    except Exception:
        pass
    scrubbed = _URL_USERINFO_RE.sub(r"\1<redacted:userinfo>@", scrubbed)
    scrubbed = _URL_QUERY_SECRET_RE.sub(r"\1<redacted:secret>", scrubbed)
    scrubbed = _BEARER_RE.sub(r"\1<redacted:token>", scrubbed)
    scrubbed = _CRYPT_HASH_RE.sub("<redacted:password-hash>", scrubbed)
    scrubbed = _INLINE_KV_SECRET_RE.sub(r"\1<redacted:secret>", scrubbed)
    return scrubbed


def _most_recent_leap_year(year: int) -> int:
    while not calendar.isleap(year):
        year -= 1
    return year


def parse_log_timestamp(prefix: str, *, now: Optional[dt.datetime] = None) -> Optional[dt.datetime]:
    """Parse ISO-8601 or traditional syslog timestamp into timezone-aware UTC `datetime`."""
    ref_now = now or dt.datetime.now().astimezone()
    iso = re.search(
        r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)",
        prefix,
    )
    if iso:
        val = iso.group(1).replace(" ", "T", 1)
        if val.endswith(("Z", "z")):
            val = val[:-1] + "+00:00"
        val = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", val)
        val = re.sub(
            r"\.(\d+)(?=(?:[+-]\d{2}:\d{2})?$)",
            lambda m: "." + (m.group(1)[:6]).ljust(6, "0"),
            val,
        )
        try:
            parsed = dt.datetime.fromisoformat(val)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=ref_now.tzinfo or dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc)
        except ValueError:
            pass

    trad = re.search(
        r"(?:^|\s)(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
        r"(\d{1,2})\s+(\d\d:\d\d:\d\d)",
        prefix,
    )
    if trad:
        mon_s, day_s, hms_s = trad.groups()
        month = _SYSLOG_MONTHS[mon_s]
        day = int(day_s)
        try:
            hr, mn, sc = (int(x) for x in hms_s.split(":"))
            yr = _most_recent_leap_year(ref_now.year) if (month, day) == (2, 29) else ref_now.year
            tz = ref_now.tzinfo or dt.timezone.utc
            parsed = dt.datetime(yr, month, day, hr, mn, sc, tzinfo=tz)
            if parsed - ref_now > dt.timedelta(days=2):
                rb_yr = _most_recent_leap_year(parsed.year - 1) if (month, day) == (2, 29) else parsed.year - 1
                parsed = parsed.replace(year=rb_yr)
            return parsed.astimezone(dt.timezone.utc)
        except ValueError:
            pass
    return None


def _aware_utc(value: object) -> Optional[dt.datetime]:
    if isinstance(value, dt.datetime):
        return value.astimezone(dt.timezone.utc) if value.tzinfo else None
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def _iso_utc(value: Optional[dt.datetime]) -> str:
    if value is None:
        return ""
    return value.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def normalize_dhcp_mac(raw_mac: str) -> str:
    """Normalize colon/unpadded ISC hex MAC or standard MAC to `aa:bb:cc:dd:ee:ff` (or `""`)."""
    cleaned = str(raw_mac or "").strip().strip('"')
    if not cleaned or cleaned == "-":
        return ""
    octets = cleaned.split(":")
    if len(octets) == 6 and all(re.fullmatch(r"[0-9a-fA-F]{1,2}", part) for part in octets):
        return ":".join(part.zfill(2).lower() for part in octets)
    try:
        return device_identity.normalize_mac(cleaned)
    except ValueError:
        return ""


# ── 6-Option Decoder (`FB10-D3`: Options 12, 43, 60, 61, 77, 93) ─────────────

def _parse_isc_hex_bytes(raw_hex: str, *, max_bytes: int = ZTP_DHCP_OPTION_MAX_BYTES) -> Optional[bytes]:
    """Parse ISC `binary-to-ascii(16, 8, ":", ...)` octets (padded or unpadded) up to `max_bytes`."""
    cleaned = str(raw_hex or "").strip().strip('"')
    if not cleaned or cleaned == "-":
        return b""
    if ":" in cleaned:
        parts = [p for p in cleaned.split(":") if p != ""]
        if not parts:
            return b""
        try:
            data = bytes(int(p, 16) for p in parts[:max_bytes])
        except ValueError:
            return None
        return data[:max_bytes]
    if len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        try:
            return bytes.fromhex(cleaned)[:max_bytes]
        except ValueError:
            return None
    return None


def extract_option61_sn(raw_or_text: bytes | str) -> tuple[str, str]:
    """Extract `(normalized_sn, product)` from Option 61 raw bytes or ASCII string."""
    has_type0_prefix = False
    if isinstance(raw_or_text, (bytes, bytearray, memoryview)):
        raw_b = bytes(raw_or_text[:ZTP_DHCP_OPTION_MAX_BYTES])
        if not raw_b:
            return "", ""
        if len(raw_b) == 7 and raw_b[0] == 1:
            return "", ""
        if len(raw_b) > 1 and raw_b[0] == 0:
            has_type0_prefix = True
            raw_b = raw_b[1:]
        try:
            text = raw_b.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError:
            text = raw_b.decode("latin-1", errors="ignore").strip()
    else:
        text = str(raw_or_text or "").strip().strip('"')

    if not text:
        return "", ""

    # 1) Explicit `NVOS##<Product>##<SN>` / `NVOS##<SN>` / `CUMULUS##...`
    m_pref = _OPTION61_PREFIXED_SN_RE.search(text)
    if m_pref:
        parts = [p.strip() for p in text.split("##") if p.strip()]
        product = parts[1] if len(parts) >= 3 else ""
        cand_sn = parts[-1] if len(parts) >= 2 else m_pref.group(1)
        try:
            norm = device_identity.normalize_sn(cand_sn, allow_empty=True)
            if norm and norm not in _NON_SERIAL_VENDOR_WORDS:
                return norm, product
        except ValueError:
            pass

    # 2) `sn=<SN>` or `serial=<SN>`
    m_kv = _OPTION61_KV_SN_RE.search(text)
    if m_kv:
        try:
            norm = device_identity.normalize_sn(m_kv.group(1), allow_empty=True)
            if norm and norm not in _NON_SERIAL_VENDOR_WORDS:
                return norm, ""
        except ValueError:
            pass

    # 3) Direct type-0 `\x00<SN>` or bare serial string (must contain digits if no type-0 prefix)
    if text.upper() not in _NON_SERIAL_VENDOR_WORDS and " " not in text and "." not in text:
        if has_type0_prefix or any(ch.isdigit() for ch in text):
            try:
                norm = device_identity.normalize_sn(text, allow_empty=True)
                if norm and norm not in _NON_SERIAL_VENDOR_WORDS:
                    return norm, ""
            except ValueError:
                pass

    return "", ""


def _decode_option43(raw: bytes) -> str:
    """Decode RFC 2132 TLV vendor-encapsulated-options or safe hex fallback."""
    if not raw:
        return ""
    idx = 0
    total = len(raw)
    items: list[str] = []
    valid_tlv = True
    while idx < total:
        sub_code = raw[idx]
        if sub_code == 0x00:
            idx += 1
            continue
        if sub_code == 0xFF:
            break
        if idx + 1 >= total:
            valid_tlv = False
            break
        sub_len = raw[idx + 1]
        if idx + 2 + sub_len > total:
            valid_tlv = False
            break
        val = raw[idx + 2 : idx + 2 + sub_len]
        idx += 2 + sub_len
        sub_name = VENDOR43_SUBOPTION_NAMES.get(sub_code, f"subopt_{sub_code}")
        if sub_code == 4 and len(val) == 6:
            rendered = ":".join(f"{b:02x}" for b in val)
        else:
            rendered = redact_sensitive_text(escape_control_chars(val))
        items.append(f"{sub_name}={rendered}")

    hex_str = ":".join(f"{b:02x}" for b in raw)
    if valid_tlv and items:
        return "; ".join(items) + f" [hex {hex_str}]"
    escaped = redact_sensitive_text(escape_control_chars(raw))
    return f"{escaped} [hex {hex_str}]"


def _decode_option77(raw: bytes) -> tuple[str, str]:
    """Decode Option 77 (`user-class`) supporting RFC 3004 length-prefixed instances and plain ASCII."""
    if not raw:
        return "", ""
    instances: list[str] = []
    # Check exact RFC 3004 length-prefixed sequence: [len1][bytes1][len2][bytes2]...
    pos = 0
    total = len(raw)
    while pos < total:
        ln = raw[pos]
        if ln == 0 or pos + 1 + ln > total:
            instances.clear()
            break
        chunk = raw[pos + 1 : pos + 1 + ln]
        instances.append(redact_sensitive_text(escape_control_chars(chunk)))
        pos += 1 + ln

    if instances:
        decoded = ", ".join(instances)
    elif len(raw) > 1 and raw[0] < 0x20:
        # Single leading length/tag byte before printable class string (e.g. `\x08NVOS-ZTP`)
        decoded = redact_sensitive_text(escape_control_chars(raw[1:]))
    else:
        decoded = redact_sensitive_text(escape_control_chars(raw))

    folded = decoded.casefold()
    if "nvos" in folded:
        vendor_hint = "NVOS"
    elif "cumulus" in folded:
        vendor_hint = "Cumulus"
    elif "onie" in folded:
        vendor_hint = "ONIE"
    else:
        vendor_hint = ""
    return decoded, vendor_hint


def _decode_option93(raw: bytes) -> str:
    """Decode RFC 4578 PXE Client System Architecture (Option 93) 16-bit codes."""
    if not raw:
        return ""
    if len(raw) % 2 == 0:
        labels: list[str] = []
        for (arch_code,) in struct.iter_unpack("!H", raw):
            hi = (arch_code >> 8) & 0xFF
            lo = arch_code & 0xFF
            hex_pair = f"{hi:02x}:{lo:02x}"
            name = PXE_ARCH_NAMES.get(arch_code, f"arch 0x{arch_code:04x}")
            labels.append(f"{name} ({hex_pair})")
        return ", ".join(labels)
    hex_str = ":".join(f"{b:02x}" for b in raw)
    return f"raw arch [hex {hex_str}]"


def decode_dhcp_options(
    fields: Mapping[str, str],
    *,
    is_packet_or_commit: bool = True,
) -> dict[str, dict[str, Any]]:
    """Decode Options `12/43/60/61/77/93` with explicit `"Not recorded"` fallback (`FB10-D3`)."""
    decoded_map: dict[str, dict[str, Any]] = {}
    for code, field_key, _opt_name, label in ZTP_DHCP_FINGERPRINT_OPTION_SPECS:
        code_key = str(code)
        if field_key not in fields:
            decoded_map[code_key] = {
                "code": code,
                "name": label,
                "field": field_key,
                "state": NOT_RECORDED,
                "raw_hex": None,
                "length": None,
                "decoded": NOT_RECORDED,
            }
            continue

        raw_val = str(fields.get(field_key) or "").strip().strip('"')
        if not raw_val or raw_val == "-":
            if not is_packet_or_commit:
                decoded_map[code_key] = {
                    "code": code,
                    "name": label,
                    "field": field_key,
                    "state": NOT_RECORDED,
                    "raw_hex": None,
                    "length": None,
                    "decoded": NOT_RECORDED,
                }
            else:
                decoded_map[code_key] = {
                    "code": code,
                    "name": label,
                    "field": field_key,
                    "state": NOT_RECEIVED,
                    "raw_hex": "",
                    "length": 0,
                    "decoded": NOT_RECEIVED,
                }
            continue

        parsed_bytes = _parse_isc_hex_bytes(raw_val, max_bytes=ZTP_DHCP_OPTION_MAX_BYTES)
        if parsed_bytes is None:
            # Support legacy/test lines that passed plain quoted ASCII (e.g. vendor60="cumulus-linux")
            safe_txt = redact_sensitive_text(escape_control_chars(raw_val[:ZTP_DHCP_OPTION_MAX_BYTES]))
            entry: dict[str, Any] = {
                "code": code,
                "name": label,
                "field": field_key,
                "state": "Received",
                "raw_hex": ":".join(f"{b:02x}" for b in raw_val.encode("utf-8", errors="replace")[:ZTP_DHCP_OPTION_MAX_BYTES]),
                "length": min(len(raw_val.encode("utf-8", errors="replace")), ZTP_DHCP_OPTION_MAX_BYTES),
                "decoded": safe_txt,
            }
            if code == 61:
                sn61, prod61 = extract_option61_sn(raw_val)
                entry["ascii"] = safe_txt
                entry["sn"] = sn61
                entry["product"] = prod61
            decoded_map[code_key] = entry
            continue

        canon_hex = ":".join(f"{b:02x}" for b in parsed_bytes)
        entry = {
            "code": code,
            "name": label,
            "field": field_key,
            "state": "Received",
            "raw_hex": canon_hex,
            "length": len(parsed_bytes),
            "decoded": "",
        }
        if code == 12:
            entry["decoded"] = redact_sensitive_text(escape_control_chars(parsed_bytes))
        elif code == 43:
            entry["decoded"] = _decode_option43(parsed_bytes)
        elif code == 60:
            entry["decoded"] = redact_sensitive_text(escape_control_chars(parsed_bytes))
        elif code == 61:
            sn61, prod61 = extract_option61_sn(parsed_bytes)
            if len(parsed_bytes) == 7 and parsed_bytes[0] == 1:
                eth_m = ":".join(f"{b:02x}" for b in parsed_bytes[1:])
                entry["ascii"] = ""
                entry["decoded"] = f"Ethernet MAC: {eth_m} [hex {canon_hex}]"
            else:
                body = parsed_bytes[1:] if (len(parsed_bytes) > 1 and parsed_bytes[0] == 0) else parsed_bytes
                ascii_s = redact_sensitive_text(escape_control_chars(body))
                entry["ascii"] = ascii_s
                prefix_lbl = "Type 0: " if (len(parsed_bytes) > 1 and parsed_bytes[0] == 0) else ""
                entry["decoded"] = f"{prefix_lbl}{ascii_s} [hex {canon_hex}]"
            entry["sn"] = sn61
            entry["product"] = prod61
        elif code == 77:
            dec77, v77 = _decode_option77(parsed_bytes)
            entry["decoded"] = dec77
            entry["user_class_vendor"] = v77
        elif code == 93:
            entry["decoded"] = _decode_option93(parsed_bytes)
        decoded_map[code_key] = entry

    return decoded_map


def infer_dhcp_vendor(
    options: Mapping[str, Mapping[str, Any]],
    *,
    http_path: str = "",
) -> str:
    """Infer client vendor (`Cumulus` | `NVOS` | `ONIE` | `unknown`)."""
    def _opt_str(code_s: str, key: str = "decoded") -> str:
        item = options.get(code_s) or {}
        if item.get("state") != "Received":
            return ""
        return str(item.get(key) or "")

    v60 = _opt_str("60").casefold()
    c61 = (_opt_str("61", "ascii") or _opt_str("61")).casefold()
    u77 = _opt_str("77").casefold()
    v43 = _opt_str("43").casefold()
    path_low = str(http_path or "").casefold()

    if c61.startswith("nvos##") or "nvos" in u77 or "nvos" in v60 or "mellanox" in v60 or "qm97" in v43:
        return "NVOS"
    if "cumulus" in v60 or "cumulus" in u77 or c61.startswith("cumulus##"):
        return "Cumulus"
    if "onie" in v60 or "onie" in u77 or c61.startswith("onie##"):
        return "ONIE"
    if "/nvos/" in path_low or path_low.endswith("/ztp.json"):
        return "NVOS"
    if "/cumulus/" in path_low or "ztp-bootstrap" in path_low:
        return "Cumulus"
    return "unknown"


# ── DHCP & Apache Log Line Parsers ───────────────────────────────────────────

def parse_dhcp_log_line(
    line: str,
    *,
    now: Optional[dt.datetime] = None,
) -> Optional[dict[str, Any]]:
    """Parse one `ZTP_DHCP_EVENT_V1` or legacy ISC `dhcpd` line without dropping legacy records."""
    raw_stripped = line.rstrip("\r\n")
    if not raw_stripped:
        return None

    if ZTP_DHCP_EVENT_MARKER in raw_stripped:
        prefix, payload = raw_stripped.split(ZTP_DHCP_EVENT_MARKER, 1)
        fields: dict[str, str] = {}
        for key, val in re.findall(r'\b([A-Za-z0-9_]+)=("[^"]*"|[^\s]+)', payload):
            fields[key] = val.strip('"')
        # Support legacy unhashed `vendor60="..."` / `client61="..."` / `user77="..."` keys too
        for legacy_short, hex_key in (
            ("host12", "host12_hex"),
            ("vendor43", "vendor43_hex"),
            ("vendor60", "vendor60_hex"),
            ("client61", "client61_hex"),
            ("user77", "user77_hex"),
            ("arch93", "arch93_hex"),
        ):
            if legacy_short in fields and hex_key not in fields:
                fields[hex_key] = fields[legacy_short]

        mac = normalize_dhcp_mac(fields.get("mac", ""))
        raw_ip = str(fields.get("ip") or "").strip()
        ip = ""
        if raw_ip and raw_ip != "-":
            try:
                ip = str(ipaddress.IPv4Address(raw_ip))
            except ValueError:
                ip = ""
        if not mac and not ip:
            return None

        ev_type = str(fields.get("event") or "packet").strip().casefold()
        msg_code = str(fields.get("msg") or "").strip()
        lease_state = str(fields.get("lease_state") or "").strip().casefold()
        is_pkt_or_commit = ev_type in {"packet", "commit"} and lease_state not in {"released", "expired"}
        options = decode_dhcp_options(fields, is_packet_or_commit=is_pkt_or_commit)

        sn = str((options.get("61") or {}).get("sn") or "")
        if not sn:
            for extra_key in ("sn", "serial", "uid"):
                if extra_key in fields:
                    sn, _ = extract_option61_sn(fields[extra_key])
                    if sn:
                        break

        if ev_type == "commit" or msg_code == "5":
            stage = "dhcp_ack"
            dhcp_kind = "DHCPACK"
        elif ev_type == "release" or msg_code == "7" or lease_state == "released":
            stage = "dhcp_release"
            dhcp_kind = "DHCPRELEASE"
        elif ev_type == "expiry" or lease_state == "expired":
            stage = "dhcp_expiry"
            dhcp_kind = "DHCPEXPIRY"
        elif msg_code == "6":
            stage = "dhcp_nak"
            dhcp_kind = "DHCPNAK"
        elif msg_code in {"1", "2", "3", ""}:
            stage = "dhcp_discover"
            dhcp_kind = {"1": "DHCPDISCOVER", "2": "DHCPOFFER", "3": "DHCPREQUEST"}.get(msg_code, "DHCPDISCOVER")
        else:
            stage = "dhcp_discover"
            dhcp_kind = f"DHCP_MSG_{msg_code}"

        ts_dt = parse_log_timestamp(prefix, now=now)
        vendor = infer_dhcp_vendor(options)
        known_raw = fields.get("known")
        known = True if known_raw == "1" else (False if known_raw == "0" else None)

        return {
            "source": "dhcp",
            "contract": ZTP_DHCP_EVENT_CONTRACT,
            "stage": stage,
            "dhcp_kind": dhcp_kind,
            "timestamp": _iso_utc(ts_dt),
            "mac": mac,
            "sn": sn,
            "ip": ip,
            "giaddr": "",
            "known": known,
            "lease_state": lease_state or ("active" if stage == "dhcp_ack" else "observed"),
            "vendor": vendor,
            "options": options,
            "raw_excerpt": redact_sensitive_text(escape_control_chars(raw_stripped, max_chars=320)),
        }

    # Legacy / standard ISC dhcpd syslog lines (`DHCPDISCOVER`, `DHCPOFFER`, `DHCPREQUEST`, `DHCPACK`, `DHCPNAK`)
    m_verb = _DHCP_LEGACY_VERB_RE.search(raw_stripped)
    if not m_verb:
        return None
    verb = m_verb.group(1).upper()
    m_mac = _DHCP_MAC_ANY_RE.search(raw_stripped)
    mac = normalize_dhcp_mac(m_mac.group(0)) if m_mac else ""
    m_ip = _DHCP_IP_CONTEXT_RE.search(raw_stripped)
    ip = ""
    if m_ip:
        try:
            ip = str(ipaddress.IPv4Address(m_ip.group(1)))
        except ValueError:
            ip = ""
    m_via = _DHCP_VIA_IP_RE.search(raw_stripped)
    giaddr = ""
    if m_via:
        try:
            giaddr = str(ipaddress.IPv4Address(m_via.group(1)))
        except ValueError:
            giaddr = ""
    if not mac and not ip:
        return None

    legacy_fields: dict[str, str] = {}
    m_uid = _DHCP_UID_QUOTED_RE.search(raw_stripped)
    if m_uid:
        legacy_fields["client61_hex"] = m_uid.group(1)
    options = decode_dhcp_options(legacy_fields, is_packet_or_commit=True)
    sn = str((options.get("61") or {}).get("sn") or "")
    if not sn:
        sn, _ = extract_option61_sn(raw_stripped)

    if verb == "DHCPACK":
        stage = "dhcp_ack"
        lease_state = "active"
    elif verb == "DHCPRELEASE":
        stage = "dhcp_release"
        lease_state = "released"
    elif verb == "DHCPNAK":
        stage = "dhcp_nak"
        lease_state = "nak"
    else:
        stage = "dhcp_discover"
        lease_state = "observed"

    ts_dt = parse_log_timestamp(raw_stripped[:64], now=now)
    return {
        "source": "dhcp",
        "contract": "ISC_SYSLOG_LEGACY",
        "stage": stage,
        "dhcp_kind": verb,
        "timestamp": _iso_utc(ts_dt),
        "mac": mac,
        "sn": sn,
        "ip": ip,
        "giaddr": giaddr,
        "known": None,
        "lease_state": lease_state,
        "vendor": infer_dhcp_vendor(options),
        "options": options,
        "raw_excerpt": redact_sensitive_text(escape_control_chars(raw_stripped, max_chars=320)),
    }


def parse_apache_ztp_line(line: str) -> Optional[dict[str, Any]]:
    """Parse one Apache access log line targeting ZTP bootstrap, `.id`, `.yaml`, or receipt endpoints."""
    raw_stripped = line.rstrip("\r\n")
    if not raw_stripped:
        return None
    m = _APACHE_LOG_RE.search(raw_stripped)
    if not m:
        return None
    try:
        ip = str(ipaddress.IPv4Address(m.group("ip")))
    except ValueError:
        return None
    method = m.group("method").upper()
    raw_path = m.group("path")
    clean_path = redact_sensitive_text(escape_control_chars(raw_path, max_chars=256))
    bare_path = raw_path.split("?", 1)[0]

    # Filter strictly to ZTP-related HTTP endpoints
    low_bare = bare_path.casefold()
    is_ztp_hit = (
        "/ztp" in low_bare
        or "ztp-bootstrap" in low_bare
        or "/latest_yaml/" in low_bare
        or low_bare.endswith("/ztp.json")
    )
    if not is_ztp_hit:
        return None

    try:
        status = int(m.group("status"))
    except ValueError:
        return None
    try:
        ts_dt = dt.datetime.strptime(m.group("time"), "%d/%b/%Y:%H:%M:%S %z").astimezone(dt.timezone.utc)
        ts_iso = _iso_utc(ts_dt)
    except ValueError:
        ts_iso = ""

    url_mac = ""
    url_sn = ""
    m_mac = _LATEST_YAML_MAC_RE.search(bare_path)
    m_sn = _LATEST_YAML_SN_RE.search(bare_path) if m_mac is None else None
    if m_mac:
        raw_m12 = m_mac.group("mac").lower()
        url_mac = ":".join(raw_m12[i : i + 2] for i in range(0, 12, 2))
    elif m_sn:
        try:
            url_sn = device_identity.normalize_sn(m_sn.group("sn"), allow_empty=True)
        except ValueError:
            url_sn = ""

    if method == "POST" or "receipt" in low_bare:
        stage = "applied_receipt"
    elif "ztp-bootstrap" in low_bare or low_bare.endswith("/ztp.json"):
        stage = "http_bootstrap"
    elif "/latest_yaml/" in low_bare and bare_path.endswith(".id"):
        stage = "http_id"
    elif "/latest_yaml/" in low_bare and bare_path.endswith((".yaml", ".mode", ".spx")):
        stage = "http_yaml"
    else:
        stage = "http_other"

    return {
        "source": "apache",
        "stage": stage,
        "method": method,
        "path": clean_path,
        "bare_path": bare_path,
        "status": status,
        "timestamp": ts_iso,
        "ip": ip,
        "url_mac": url_mac,
        "url_sn": url_sn,
        "vendor": infer_dhcp_vendor({}, http_path=bare_path),
        "raw_excerpt": redact_sensitive_text(escape_control_chars(raw_stripped, max_chars=320)),
    }


# ── Incremental `(dev, inode, offset)` Reader ────────────────────────────────

def _read_complete_lines_from_fd(
    fd: int,
    start_offset: int,
    *,
    max_bytes: int = MAX_READ_BYTES_PER_SYNC,
) -> tuple[list[tuple[int, int, str]], int]:
    """Read complete `\\n`-terminated lines starting at `start_offset`; never consume trailing half-lines."""
    st = os.fstat(fd)
    if st.st_size <= start_offset:
        return [], start_offset
    os.lseek(fd, start_offset, os.SEEK_SET)
    remaining = min(max_bytes, st.st_size - start_offset)
    chunks: list[bytes] = []
    while remaining > 0:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    last_nl = data.rfind(b"\n")
    if last_nl < 0:
        # Unterminated half-line only: do NOT advance offset!
        return [], start_offset

    complete_bytes = data[: last_nl + 1]
    records: list[tuple[int, int, str]] = []
    cursor = start_offset
    for raw_line in complete_bytes.splitlines(keepends=True):
        nxt = cursor + len(raw_line)
        decoded_line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        records.append((cursor, nxt, decoded_line))
        cursor = nxt
    return records, cursor


def _ingest_single_log_file(
    path: Path,
    *,
    kind: str,
    saved_cursor: Optional[Mapping[str, Any]],
    parse_fn,
) -> tuple[list[dict[str, Any]], Optional[dict[str, Any]], dict[str, Any]]:
    """Incrementally read new complete lines from `path`, handling rotation & copytruncate."""
    diag: dict[str, Any] = {
        "path": str(path),
        "kind": kind,
        "lines_read": 0,
        "events_parsed": 0,
        "rotated": False,
        "copytruncated": False,
        "error": "",
    }
    if not path:
        return [], None, diag

    open_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    parsed_events: list[dict[str, Any]] = []

    prev_dev = int(saved_cursor["dev"]) if saved_cursor and saved_cursor.get("dev") is not None else None
    prev_ino = int(saved_cursor["inode"]) if saved_cursor and saved_cursor.get("inode") is not None else None
    prev_off = int(saved_cursor.get("offset") or 0) if saved_cursor else 0
    rotations = int(saved_cursor.get("rotations") or 0) if saved_cursor else 0
    copytruncate_resets = int(saved_cursor.get("copytruncate_resets") or 0) if saved_cursor else 0

    try:
        fd = os.open(os.fspath(path), open_flags)
    except FileNotFoundError:
        return [], dict(saved_cursor) if saved_cursor else None, diag
    except OSError as exc:
        diag["error"] = str(exc)
        return [], dict(saved_cursor) if saved_cursor else None, diag

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            diag["error"] = "not a regular file"
            return [], dict(saved_cursor) if saved_cursor else None, diag

        cur_dev, cur_ino, cur_size = int(st.st_dev), int(st.st_ino), int(st.st_size)

        if prev_ino is not None and (cur_dev, cur_ino) != (prev_dev, prev_ino):
            # Log rotated! Check if `<path>.1` holds the previous `(dev, inode)` with unread tail bytes.
            diag["rotated"] = True
            rotations += 1
            rotated_cand = Path(f"{os.fspath(path)}.1")
            try:
                rfd = os.open(os.fspath(rotated_cand), open_flags)
                try:
                    rst = os.fstat(rfd)
                    if (
                        stat.S_ISREG(rst.st_mode)
                        and (int(rst.st_dev), int(rst.st_ino)) == (prev_dev, prev_ino)
                        and int(rst.st_size) > prev_off
                    ):
                        old_lines, _ = _read_complete_lines_from_fd(rfd, prev_off)
                        diag["lines_read"] += len(old_lines)
                        for l_start, l_end, l_text in old_lines:
                            ev = parse_fn(l_text)
                            if ev is not None:
                                ev_id = hashlib.sha256(
                                    f"{kind}:{prev_dev}:{prev_ino}:{l_start}:{l_text}".encode("utf-8", errors="replace")
                                ).hexdigest()[:24]
                                ev["event_id"] = ev_id
                                ev["source_offset"] = l_start
                                ev["source_end"] = l_end
                                parsed_events.append(ev)
                finally:
                    os.close(rfd)
            except OSError:
                pass
            read_offset = 0
        elif prev_ino is not None and cur_size < prev_off:
            # Copytruncate (`size < offset` on the same inode): reset offset to 0!
            diag["copytruncated"] = True
            copytruncate_resets += 1
            read_offset = 0
        else:
            read_offset = prev_off if prev_ino is not None else 0
            if prev_ino is None and cur_size > MAX_READ_BYTES_PER_SYNC:
                # Bound initial cold-start tail on giant logs while aligning to complete line boundary.
                jump = cur_size - MAX_READ_BYTES_PER_SYNC
                os.lseek(fd, jump, os.SEEK_SET)
                probe = os.read(fd, 65536)
                nl_pos = probe.find(b"\n")
                read_offset = (jump + nl_pos + 1) if nl_pos >= 0 else cur_size

        new_lines, next_offset = _read_complete_lines_from_fd(fd, read_offset)
        diag["lines_read"] += len(new_lines)
        for l_start, l_end, l_text in new_lines:
            ev = parse_fn(l_text)
            if ev is not None:
                ev_id = hashlib.sha256(
                    f"{kind}:{cur_dev}:{cur_ino}:{l_start}:{l_text}".encode("utf-8", errors="replace")
                ).hexdigest()[:24]
                ev["event_id"] = ev_id
                ev["source_offset"] = l_start
                ev["source_end"] = l_end
                parsed_events.append(ev)

        diag["events_parsed"] = len(parsed_events)
        updated_cursor = {
            "kind": kind,
            "path": str(path),
            "dev": cur_dev,
            "inode": cur_ino,
            "offset": next_offset,
            "rotations": rotations,
            "copytruncate_resets": copytruncate_resets,
            "updated_at": _iso_utc(dt.datetime.now(dt.timezone.utc)),
        }
        return parsed_events, updated_cursor, diag
    finally:
        os.close(fd)


# ── Inventory, Subnets & `DYN-3` RMA Cutoff Readers ──────────────────────────

def load_project_devices(
    csv_path: Path,
    *,
    scope: str = "all",
    devices_selector: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Load registered ZTP devices from `02-devices_config.csv`."""
    if not csv_path or not csv_path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        rows = devices_csv.read_columns(csv_path, strict_config_method=False)
        for r in rows:
            if r.type in _SERVER_IGNORE_TYPES:
                continue
            if scope == "air" and r.type != "air":
                continue
            if scope == "prod" and r.type == "air":
                continue
            out.append({
                "hostname": r.hostname,
                "short_key": device_identity.short_key(r.hostname),
                "type": r.type,
                "eth0_ip": r.eth0_ip,
                "eth0_netmask": r.eth0_netmask,
                "eth0_mac": r.eth0_mac,
                "eth1_mac": r.eth1_mac,
                "sn": r.sn,
                "identity_mode": r.identity_mode,
            })
    except ValueError:
        # Fallback for abbreviated custom test CSV headers
        with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                host = str((row or {}).get("hostname") or "").strip()
                dtype = str((row or {}).get("type") or "eth").strip().casefold() or "eth"
                if not host or dtype in _SERVER_IGNORE_TYPES:
                    continue
                if scope == "air" and dtype != "air":
                    continue
                if scope == "prod" and dtype == "air":
                    continue
                try:
                    mac0 = device_identity.normalize_mac(str(row.get("eth0_mac") or ""))
                except ValueError:
                    mac0 = ""
                try:
                    mac1 = device_identity.normalize_mac(str(row.get("eth1_mac") or ""))
                except ValueError:
                    mac1 = ""
                try:
                    sn_val = device_identity.normalize_sn(str(row.get("sn") or ""), allow_empty=True)
                except ValueError:
                    sn_val = ""
                out.append({
                    "hostname": host,
                    "short_key": device_identity.short_key(host),
                    "type": dtype,
                    "eth0_ip": str(row.get("eth0_ip") or "").strip(),
                    "eth0_netmask": str(row.get("netmask") or "").strip(),
                    "eth0_mac": mac0,
                    "eth1_mac": mac1,
                    "sn": sn_val,
                    "identity_mode": (
                        "mac+sn" if (mac0 and sn_val) else "mac" if mac0 else "sn" if sn_val else "pending"
                    ),
                })

    if devices_selector:
        from tools import hostname_ranges as hr

        try:
            parsed_sel = hr.parse_selector(devices_selector, option="--devices")
            matched_names = set(hr.select(parsed_sel, [str(d["hostname"]) for d in out]))
        except hr.SelectorError as exc:
            raise ValueError(str(exc)) from exc
        out = [d for d in out if str(d["hostname"]) in matched_names]
    return out


def load_project_subnets(
    project_dir: Optional[Path],
    *,
    subnet_file: Optional[Path] = None,
    devices: Sequence[Mapping[str, Any]] = (),
) -> list[ipaddress.IPv4Network]:
    """Load configured IPv4 management/ZTP subnets for `subnet_mismatch` classification."""
    networks: list[ipaddress.IPv4Network] = []
    seen: set[str] = set()
    candidates: list[Path] = []
    if subnet_file is not None:
        candidates.append(subnet_file)
    if project_dir is not None:
        candidates.extend([
            project_dir / "02-subnet_config.csv",
            project_dir / "02-dhcp-subnet_config.csv",
        ])

    for cand in candidates:
        if not cand.is_file():
            continue
        try:
            with cand.open("r", encoding="utf-8-sig", newline="") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    sub = str((row or {}).get("subnet") or "").strip()
                    mask = str((row or {}).get("netmask") or "").strip()
                    if not sub or not mask:
                        continue
                    try:
                        net = ipaddress.IPv4Network(f"{sub}/{mask}", strict=False)
                    except ValueError:
                        continue
                    key = str(net)
                    if key not in seen:
                        seen.add(key)
                        networks.append(net)
            if networks:
                break
        except OSError:
            continue

    if not networks:
        for dev in devices:
            ip_s = str(dev.get("eth0_ip") or "").strip()
            nm_s = str(dev.get("eth0_netmask") or "").strip()
            if not ip_s or not nm_s:
                continue
            try:
                net = ipaddress.IPv4Interface(f"{ip_s}/{nm_s}").network
            except ValueError:
                continue
            key = str(net)
            if key not in seen:
                seen.add(key)
                networks.append(net)
    return networks


def read_target_config_digests(project_dir: Optional[Path]) -> dict[str, str]:
    """Read per-hostname expected `config_sha256` from child `release-manifest.json` files."""
    if project_dir is None:
        return {}
    digests: dict[str, str] = {}
    for sub in ("99-output-eth/latest/release-manifest.json", "99-output-ib_nvl/latest/release-manifest.json"):
        mpath = project_dir / sub
        if not mpath.is_file():
            continue
        try:
            doc = json.loads(mpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for entry in doc.get("devices") or ():
            if not isinstance(entry, dict):
                continue
            host = str(entry.get("hostname") or "").strip()
            sha = str(entry.get("config_sha256") or "").strip().lower()
            if host and sha:
                digests[host.casefold()] = sha
    return digests


def _extract_replacement_entry(raw_entry: Mapping[str, Any], fallback_host: str = "") -> Optional[dict[str, Any]]:
    host = str(raw_entry.get("hostname") or fallback_host or "").strip()
    if not host:
        devs = raw_entry.get("devices")
        if isinstance(devs, list) and len(devs) == 1 and isinstance(devs[0], str):
            host = devs[0].strip()
    if not host:
        return None

    target_block = raw_entry.get("target") if isinstance(raw_entry.get("target"), Mapping) else {}
    orig_block = raw_entry.get("original") if isinstance(raw_entry.get("original"), Mapping) else {}

    eff_raw = (
        raw_entry.get("effective_at")
        or target_block.get("effective_at")  # type: ignore[union-attr]
        or raw_entry.get("switched_at")
        or raw_entry.get("completed_at")
    )
    eff_dt = _aware_utc(eff_raw)
    if eff_dt is None:
        return None

    def _m(val: object) -> str:
        try:
            return device_identity.normalize_mac(str(val or ""))
        except ValueError:
            return ""

    def _s(val: object) -> str:
        try:
            return device_identity.normalize_sn(str(val or ""), allow_empty=True)
        except ValueError:
            return ""

    return {
        "hostname": host,
        "short_key": device_identity.short_key(host),
        "effective_at": _iso_utc(eff_dt),
        "effective_dt": eff_dt,
        "old_mac": _m(raw_entry.get("old_mac") or orig_block.get("old_mac")),  # type: ignore[union-attr]
        "old_sn": _s(raw_entry.get("old_sn") or orig_block.get("old_sn")),  # type: ignore[union-attr]
        "new_mac": _m(raw_entry.get("new_mac") or target_block.get("new_mac")),  # type: ignore[union-attr]
        "new_sn": _s(raw_entry.get("new_sn") or target_block.get("new_sn")),  # type: ignore[union-attr]
    }


def load_rma_cutoffs(
    project_dir: Optional[Path],
    *,
    devices: Sequence[Mapping[str, Any]] = (),
) -> dict[str, dict[str, Any]]:
    """Read `DYN-3` RMA `effective_at` cutoffs from `device-replacements.json` & `replaced-history/*/replace-journal.json`."""
    if project_dir is None:
        return {}
    ztp_out = project_dir / "99-output-ztp"
    if not ztp_out.is_dir():
        return {}

    dev_by_skey = {
        device_identity.short_key(str(d.get("hostname") or "")): d
        for d in devices
        if d.get("hostname")
    }
    candidates: list[dict[str, Any]] = []

    rep_file = ztp_out / "device-replacements.json"
    if rep_file.is_file() and not rep_file.is_symlink():
        try:
            doc = json.loads(rep_file.read_text(encoding="utf-8"))
            if isinstance(doc, Mapping):
                devs_map = doc.get("devices")
                if isinstance(devs_map, Mapping):
                    for k_host, item in devs_map.items():
                        if isinstance(item, Mapping):
                            parsed = _extract_replacement_entry(item, fallback_host=str(k_host))
                            if parsed is not None:
                                candidates.append(parsed)
                elif isinstance(doc.get("replacements"), list):
                    for item in doc["replacements"]:
                        if isinstance(item, Mapping):
                            parsed = _extract_replacement_entry(item)
                            if parsed is not None:
                                candidates.append(parsed)
                else:
                    for k_host, item in doc.items():
                        if isinstance(item, Mapping):
                            parsed = _extract_replacement_entry(item, fallback_host=str(k_host))
                            if parsed is not None:
                                candidates.append(parsed)
        except (OSError, ValueError):
            pass

    hist_root = ztp_out / "replaced-history"
    if hist_root.is_dir() and not hist_root.is_symlink():
        for jpath in sorted(hist_root.glob("*/replace-journal.json")):
            if jpath.is_symlink() or not jpath.is_file():
                continue
            try:
                jdoc = json.loads(jpath.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(jdoc, Mapping):
                continue
            # Ignore aborted/superseded journals that never reached local switch publication if explicitly marked
            if jdoc.get("status") in {"aborted", "superseded", "cancelled"}:
                continue
            parsed = _extract_replacement_entry(jdoc)
            if parsed is not None:
                candidates.append(parsed)

    cutoffs: dict[str, dict[str, Any]] = {}
    for item in candidates:
        skey = item["short_key"]
        cur_dev = dev_by_skey.get(skey)
        if cur_dev is not None:
            cur_mac = str(cur_dev.get("eth0_mac") or "")
            cur_sn = str(cur_dev.get("sn") or "")
            # `FB10-D4`: if journal froze a target `(new_mac, new_sn)` that conflicts with current CSV, skip stale target
            if item["new_mac"] and cur_mac and item["new_mac"] != cur_mac:
                continue
            if item["new_sn"] and cur_sn and item["new_sn"] != cur_sn:
                continue
        prev = cutoffs.get(skey)
        if prev is None or item["effective_dt"] >= prev["effective_dt"]:
            cutoffs[skey] = item
    return cutoffs


# ── Core Attribution & Unassociated Queue Engine ─────────────────────────────

def _subnet_label_for_ip(ip_str: str, subnets: Sequence[ipaddress.IPv4Network]) -> tuple[str, bool]:
    """Return `(matched_cidr_or_empty, is_mismatch)` for `ip_str` against configured subnets."""
    if not ip_str:
        return "", False
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return "", False
    for net in subnets:
        if addr in net:
            return str(net), False
    return ("outside_configured_subnets", True) if subnets else ("", False)


def _evaluate_timeline_and_unassociated(
    *,
    raw_events: Sequence[Mapping[str, Any]],
    devices: Sequence[Mapping[str, Any]],
    subnets: Sequence[ipaddress.IPv4Network],
    rma_cutoffs: Mapping[str, Mapping[str, Any]],
    device_observations: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Correlate retained raw DHCP + HTTP events + receipts into per-device timelines & unassociated queue."""
    dev_by_host: dict[str, Mapping[str, Any]] = {}
    dev_by_skey: dict[str, Mapping[str, Any]] = {}
    dev_by_mac: dict[str, Mapping[str, Any]] = {}
    dev_by_sn: dict[str, Mapping[str, Any]] = {}
    dev_by_static_ip: dict[str, list[Mapping[str, Any]]] = {}

    for dev in devices:
        host = str(dev["hostname"])
        skey = str(dev.get("short_key") or device_identity.short_key(host))
        dev_by_host[host] = dev
        dev_by_skey[skey] = dev
        for mfield in ("eth0_mac", "eth1_mac"):
            mval = str(dev.get(mfield) or "").strip().lower()
            if mval:
                dev_by_mac[mval] = dev
        snval = str(dev.get("sn") or "").strip().upper()
        if snval:
            dev_by_sn[snval] = dev
        ipval = str(dev.get("eth0_ip") or "").strip()
        if ipval:
            dev_by_static_ip.setdefault(ipval, []).append(dev)

    # Track retired `(old_mac, old_sn)` identities before `effective_at` so pre-RMA traffic doesn't pollute unassociated
    retired_mac_cutoff: dict[str, dt.datetime] = {}
    retired_sn_cutoff: dict[str, dt.datetime] = {}
    for skey, rma in rma_cutoffs.items():
        eff_dt = rma["effective_dt"]
        if rma.get("old_mac"):
            retired_mac_cutoff[str(rma["old_mac"])] = eff_dt
        if rma.get("old_sn"):
            retired_sn_cutoff[str(rma["old_sn"])] = eff_dt

    # Sort events chronologically (`dhcp` before `apache` on identical second timestamp)
    indexed_events: list[tuple[float, int, int, Mapping[str, Any], Optional[dt.datetime]]] = []
    for idx, ev in enumerate(raw_events):
        ev_dt = _aware_utc(ev.get("timestamp"))
        sort_ts = ev_dt.timestamp() if ev_dt is not None else float("inf")
        src_prio = 0 if ev.get("source") == "dhcp" else 1
        indexed_events.append((sort_ts, src_prio, idx, ev, ev_dt))
    indexed_events.sort(key=lambda t: (t[0], t[1], t[2]))

    # Step 1: Build IP lease epochs from DHCP ACK/commit/release/expiry + packet MAC observations
    epochs_by_ip: dict[str, list[dict[str, Any]]] = {}
    latest_dhcp_by_mac: dict[str, dict[str, Any]] = {}

    def _match_identity(mac: str, sn: str) -> tuple[Optional[Mapping[str, Any]], Optional[str]]:
        """Return `(matched_device, conflict_reason_or_None)`."""
        m_dev = dev_by_mac.get(mac) if mac else None
        s_dev = dev_by_sn.get(sn) if sn else None
        if m_dev is not None and s_dev is not None:
            if m_dev["hostname"] != s_dev["hostname"]:
                return None, "identity_conflict"
            return m_dev, None
        if m_dev is not None:
            expected_sn = str(m_dev.get("sn") or "").strip().upper()
            if sn and expected_sn and sn != expected_sn:
                return None, "identity_conflict"
            return m_dev, None
        if s_dev is not None:
            expected_mac0 = str(s_dev.get("eth0_mac") or "").strip().lower()
            expected_mac1 = str(s_dev.get("eth1_mac") or "").strip().lower()
            if mac and expected_mac0 and mac not in {expected_mac0, expected_mac1}:
                return None, "identity_conflict"
            return s_dev, None
        return None, None

    for _sort_ts, _prio, _idx, ev, ev_dt in indexed_events:
        if ev.get("source") != "dhcp":
            continue
        mac = str(ev.get("mac") or "")
        sn = str(ev.get("sn") or "")
        ip = str(ev.get("ip") or "")
        stage = str(ev.get("stage") or "")

        if mac:
            prev_m = latest_dhcp_by_mac.get(mac)
            merged_opts = dict(prev_m["options"]) if prev_m else {}
            for k_opt, v_opt in (ev.get("options") or {}).items():
                if isinstance(v_opt, Mapping) and (
                    v_opt.get("state") == "Received" or k_opt not in merged_opts
                ):
                    merged_opts[k_opt] = dict(v_opt)
            latest_dhcp_by_mac[mac] = {
                "mac": mac,
                "sn": sn or (prev_m["sn"] if prev_m else ""),
                "vendor": (
                    ev.get("vendor")
                    if ev.get("vendor") and ev.get("vendor") != "unknown"
                    else (prev_m["vendor"] if prev_m else "unknown")
                ),
                "options": merged_opts,
                "last_dt": ev_dt,
            }

        if not ip:
            continue

        ip_list = epochs_by_ip.setdefault(ip, [])
        if stage in {"dhcp_release", "dhcp_expiry", "dhcp_nak"}:
            if ip_list and ip_list[-1]["end_dt"] is None:
                ip_list[-1]["end_dt"] = ev_dt
            continue

        if stage == "dhcp_ack":
            eff_sn = sn or (latest_dhcp_by_mac.get(mac, {}).get("sn") if mac else "") or ""
            eff_vendor = str(ev.get("vendor") or "unknown")
            if eff_vendor == "unknown" and mac and latest_dhcp_by_mac.get(mac):
                eff_vendor = str(latest_dhcp_by_mac[mac].get("vendor") or "unknown")
            eff_opts = (
                latest_dhcp_by_mac[mac]["options"]
                if mac and mac in latest_dhcp_by_mac
                else dict(ev.get("options") or {})
            )
            if (
                ip_list
                and ip_list[-1]["end_dt"] is None
                and ip_list[-1]["mac"] == mac
                and (not eff_sn or not ip_list[-1]["sn"] or ip_list[-1]["sn"] == eff_sn)
            ):
                if eff_sn and not ip_list[-1]["sn"]:
                    ip_list[-1]["sn"] = eff_sn
                if eff_vendor != "unknown":
                    ip_list[-1]["vendor"] = eff_vendor
                ip_list[-1]["options"] = eff_opts
                ip_list[-1]["ack_events"].append((ev, ev_dt))
            else:
                if ip_list and ip_list[-1]["end_dt"] is None:
                    ip_list[-1]["end_dt"] = ev_dt
                matched_dev, conflict = _match_identity(mac, eff_sn)
                ip_list.append({
                    "ip": ip,
                    "mac": mac,
                    "sn": eff_sn,
                    "vendor": eff_vendor,
                    "options": eff_opts,
                    "start_dt": ev_dt,
                    "end_dt": None,
                    "bound_host": matched_dev["hostname"] if matched_dev else None,
                    "conflict": conflict,
                    "ack_events": [(ev, ev_dt)],
                    "discover_events": [],
                })

    # Attach pre-ACK DHCP discover packets by MAC to the matching epoch (within 120s before ACK)
    epochs_by_mac: dict[str, list[dict[str, Any]]] = {}
    for ep_list in epochs_by_ip.values():
        for ep in ep_list:
            if ep["mac"]:
                epochs_by_mac.setdefault(ep["mac"], []).append(ep)

    def _find_epoch_for_http(ip: str, ev_dt: Optional[dt.datetime]) -> Optional[dict[str, Any]]:
        candidates = epochs_by_ip.get(ip) or []
        if not candidates:
            return None
        if ev_dt is None:
            return candidates[-1] if candidates[-1]["end_dt"] is None else None
        skew = dt.timedelta(seconds=LATE_ACK_SKEW_SECONDS)
        matched_ep = None
        for ep in candidates:
            st = ep["start_dt"]
            en = ep["end_dt"]
            if st is not None and ev_dt < st - skew:
                continue
            if en is not None and ev_dt > en:
                continue
            matched_ep = ep
        return matched_ep

    # Step 2: Pre-scan HTTP `.id` / `.yaml` hits to bind pure-SN / front-panel epochs (`lease_epoch` retroactive binding)
    for _sort_ts, _prio, _idx, ev, ev_dt in indexed_events:
        if ev.get("source") != "apache":
            continue
        ip = str(ev.get("ip") or "")
        url_mac = str(ev.get("url_mac") or "")
        url_sn = str(ev.get("url_sn") or "")
        status = int(ev.get("status") or 0)
        if not (url_mac or url_sn):
            continue
        ep = _find_epoch_for_http(ip, ev_dt)
        if ep is None:
            continue
        if url_sn and not ep["sn"]:
            ep["sn"] = url_sn
        if ep["vendor"] == "unknown" and ev.get("vendor") != "unknown":
            ep["vendor"] = str(ev["vendor"])
        if 200 <= status < 400:
            eff_mac = url_mac or ep["mac"]
            eff_sn = url_sn or ep["sn"]
            # For pure-SN Cumulus switches booting on a dynamic pool IP, `ep["mac"]` is observed eth0 MAC while CSV `eth0_mac` is empty:
            if url_sn and not url_mac and url_sn in dev_by_sn:
                cand_dev = dev_by_sn[url_sn]
                csv_m0 = str(cand_dev.get("eth0_mac") or "")
                if not csv_m0:
                    if ep["bound_host"] is None and ep["conflict"] is None:
                        ep["bound_host"] = cand_dev["hostname"]
                    elif ep["bound_host"] not in {None, cand_dev["hostname"]}:
                        ep["conflict"] = "identity_conflict"
                        ep["bound_host"] = None
                    continue
            matched_dev, conflict = _match_identity(eff_mac, eff_sn)
            if conflict:
                ep["conflict"] = conflict
                ep["bound_host"] = None
            elif matched_dev is not None:
                if ep["bound_host"] is None:
                    ep["bound_host"] = matched_dev["hostname"]
                elif ep["bound_host"] != matched_dev["hostname"]:
                    ep["conflict"] = "identity_conflict"
                    ep["bound_host"] = None

    # Step 3: Attribute each event to a registered device (applying RMA `effective_at` cutoff) or `unassociated`!
    per_device_events: dict[str, list[dict[str, Any]]] = {str(d["hostname"]): [] for d in devices}
    per_device_pre_rma_ignored: dict[str, int] = {str(d["hostname"]): 0 for d in devices}
    per_device_options: dict[str, dict[str, Any]] = {}
    unassoc_buckets: dict[str, dict[str, Any]] = {}

    def _is_pre_rma_for_device(dev: Mapping[str, Any], ev_dt: Optional[dt.datetime]) -> bool:
        skey = str(dev.get("short_key") or device_identity.short_key(str(dev["hostname"])))
        rma = rma_cutoffs.get(skey)
        if rma is None:
            return False
        if ev_dt is None:
            return True
        return ev_dt < rma["effective_dt"]

    def _is_retired_old_hardware(mac: str, sn: str, ev_dt: Optional[dt.datetime]) -> bool:
        if ev_dt is None:
            return False
        if mac and mac in retired_mac_cutoff and ev_dt < retired_mac_cutoff[mac]:
            return True
        if sn and sn in retired_sn_cutoff and ev_dt < retired_sn_cutoff[sn]:
            return True
        return False

    def _record_unassociated(
        *,
        mac: str,
        sn: str,
        vendor: str,
        ip: str,
        reason: str,
        timestamp: str,
        source: str,
        event_desc: str,
        options: Mapping[str, Any],
    ) -> None:
        key = mac or (f"sn:{sn}" if sn else "") or (f"ip:{ip}" if ip else "unknown")
        subnet_cidr, _ = _subnet_label_for_ip(ip, subnets)
        existing = unassoc_buckets.get(key)
        if existing is None:
            unassoc_buckets[key] = {
                "client_key": key,
                "mac": mac,
                "sn": sn,
                "vendor": vendor or "unknown",
                "ip": ip,
                "subnet": subnet_cidr,
                "reason": reason,
                "hit_count": 1,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "last_event": event_desc,
                "sources": [source],
                "options": dict(options) if options else {},
            }
            return
        existing["hit_count"] += 1
        if sn and not existing["sn"]:
            existing["sn"] = sn
        if mac and not existing["mac"]:
            existing["mac"] = mac
        if ip:
            existing["ip"] = ip
            existing["subnet"] = subnet_cidr
        if vendor and vendor != "unknown":
            existing["vendor"] = vendor
        if UNASSOCIATED_REASON_PRIORITY.get(reason, 0) > UNASSOCIATED_REASON_PRIORITY.get(existing["reason"], 0):
            existing["reason"] = reason
        if timestamp and (not existing["last_seen"] or timestamp >= existing["last_seen"]):
            existing["last_seen"] = timestamp
            existing["last_event"] = event_desc
        if timestamp and (not existing["first_seen"] or timestamp < existing["first_seen"]):
            existing["first_seen"] = timestamp
        if source not in existing["sources"]:
            existing["sources"].append(source)
        for opt_k, opt_v in (options or {}).items():
            if isinstance(opt_v, Mapping) and (
                opt_v.get("state") == "Received" or opt_k not in existing["options"]
            ):
                existing["options"][opt_k] = dict(opt_v)

    for _sort_ts, _prio, _idx, ev, ev_dt in indexed_events:
        src = str(ev.get("source") or "")
        if src == "dhcp":
            stage = str(ev.get("stage") or "")
            if stage in {"dhcp_release", "dhcp_expiry"}:
                continue
            mac = str(ev.get("mac") or "")
            sn = str(ev.get("sn") or "")
            ip = str(ev.get("ip") or "")
            giaddr = str(ev.get("giaddr") or "")
            probe_ip = ip or giaddr
            opts = ev.get("options") or {}
            vendor = str(ev.get("vendor") or "unknown")

            matched_dev, conflict = _match_identity(mac, sn)
            if matched_dev is None and not conflict and mac and mac in epochs_by_mac:
                # Check if a dynamic pool epoch for this MAC was bound via subsequent `GET sn-<SN>.id/.yaml`!
                for ep in epochs_by_mac[mac]:
                    st = ep["start_dt"]
                    en = ep["end_dt"]
                    if ev_dt is not None and st is not None:
                        if ev_dt < st - dt.timedelta(seconds=120):
                            continue
                        if en is not None and ev_dt > en:
                            continue
                    if ep["conflict"]:
                        conflict = ep["conflict"]
                    elif ep["bound_host"]:
                        matched_dev = dev_by_host.get(ep["bound_host"])
                        break

            _, ip_outside_subnets = _subnet_label_for_ip(probe_ip, subnets)

            if conflict:
                _record_unassociated(
                    mac=mac, sn=sn, vendor=vendor, ip=probe_ip,
                    reason="identity_conflict",
                    timestamp=str(ev.get("timestamp") or ""),
                    source="dhcp",
                    event_desc=f"{ev.get('dhcp_kind', 'DHCP')} {probe_ip}".strip(),
                    options=opts,
                )
                continue

            if matched_dev is not None:
                if stage == "dhcp_nak" or ip_outside_subnets:
                    _record_unassociated(
                        mac=mac, sn=sn, vendor=vendor, ip=probe_ip,
                        reason="subnet_mismatch",
                        timestamp=str(ev.get("timestamp") or ""),
                        source="dhcp",
                        event_desc=f"{ev.get('dhcp_kind', 'DHCP')} {probe_ip}".strip(),
                        options=opts,
                    )
                    continue
                host = str(matched_dev["hostname"])
                if _is_pre_rma_for_device(matched_dev, ev_dt):
                    per_device_pre_rma_ignored[host] += 1
                    continue
                if stage in TIMELINE_STAGE_RANK:
                    per_device_events[host].append({
                        "stage": stage,
                        "label": TIMELINE_STAGE_LABELS[stage],
                        "source": "dhcp",
                        "timestamp": str(ev.get("timestamp") or ""),
                        "ip": ip,
                        "mac": mac,
                        "sn": sn,
                        "detail": f"{ev.get('dhcp_kind', 'DHCP')} {ip}".strip(),
                    })
                    if opts:
                        cur_opts = per_device_options.setdefault(host, {})
                        for ok, ov in opts.items():
                            if isinstance(ov, Mapping) and (ov.get("state") == "Received" or ok not in cur_opts):
                                cur_opts[ok] = dict(ov)
                continue

            # Unmatched DHCP event: skip if pre-RMA retired hardware
            if _is_retired_old_hardware(mac, sn, ev_dt):
                continue

            if stage == "dhcp_nak" or ip_outside_subnets:
                reason = "subnet_mismatch"
            elif sn:
                reason = "unregistered_sn"
            else:
                reason = "unregistered_mac"
            _record_unassociated(
                mac=mac, sn=sn, vendor=vendor, ip=probe_ip,
                reason=reason,
                timestamp=str(ev.get("timestamp") or ""),
                source="dhcp",
                event_desc=f"{ev.get('dhcp_kind', 'DHCP')} {probe_ip}".strip(),
                options=opts,
            )

        elif src == "apache":
            stage = str(ev.get("stage") or "")
            ip = str(ev.get("ip") or "")
            url_mac = str(ev.get("url_mac") or "")
            url_sn = str(ev.get("url_sn") or "")
            status = int(ev.get("status") or 0)
            path = str(ev.get("path") or "")

            ep = _find_epoch_for_http(ip, ev_dt)
            ep_mac = ep["mac"] if ep else ""
            ep_sn = ep["sn"] if ep else ""
            eff_mac = url_mac or ep_mac
            eff_sn = url_sn or ep_sn
            eff_opts = ep["options"] if ep else {}
            eff_vendor = (
                ep["vendor"]
                if (ep and ep["vendor"] != "unknown")
                else str(ev.get("vendor") or "unknown")
            )

            conflict = ep["conflict"] if ep else None
            matched_dev = None
            if not conflict:
                if ep and ep["bound_host"]:
                    matched_dev = dev_by_host.get(ep["bound_host"])
                if matched_dev is None and (url_mac or url_sn):
                    if url_sn and not url_mac and url_sn in dev_by_sn and not dev_by_sn[url_sn].get("eth0_mac"):
                        matched_dev = dev_by_sn[url_sn]
                    else:
                        matched_dev, conflict = _match_identity(eff_mac, eff_sn)
                if matched_dev is None and not conflict and not ep and not url_mac and not url_sn:
                    # Static IP direct HTTP fallback when unambiguous in CSV
                    static_cands = dev_by_static_ip.get(ip) or []
                    if len(static_cands) == 1:
                        matched_dev = static_cands[0]

            _, ip_outside_subnets = _subnet_label_for_ip(ip, subnets)

            if conflict:
                _record_unassociated(
                    mac=eff_mac, sn=eff_sn, vendor=eff_vendor, ip=ip,
                    reason="identity_conflict",
                    timestamp=str(ev.get("timestamp") or ""),
                    source="apache",
                    event_desc=f"{ev.get('method', 'GET')} {path} ({status})",
                    options=eff_opts,
                )
                continue

            if matched_dev is not None and 200 <= status < 400:
                host = str(matched_dev["hostname"])
                if _is_pre_rma_for_device(matched_dev, ev_dt):
                    per_device_pre_rma_ignored[host] += 1
                    continue
                if stage in TIMELINE_STAGE_RANK:
                    per_device_events[host].append({
                        "stage": stage,
                        "label": TIMELINE_STAGE_LABELS[stage],
                        "source": "apache",
                        "timestamp": str(ev.get("timestamp") or ""),
                        "ip": ip,
                        "mac": eff_mac,
                        "sn": eff_sn,
                        "detail": f"{ev.get('method', 'GET')} {path} ({status})",
                    })
                continue

            if matched_dev is not None and status >= 400:
                # Registered device got 404/error on an optional probe (e.g., pure-SN probing `<mac>.id` before `sn-<SN>.id`):
                # do not pollute unassociated_requests when the epoch is already bound to a valid CSV device!
                continue

            if _is_retired_old_hardware(eff_mac, eff_sn, ev_dt):
                continue

            if ip_outside_subnets:
                reason = "subnet_mismatch"
            elif eff_sn:
                reason = "unregistered_sn"
            else:
                reason = "unregistered_mac"
            _record_unassociated(
                mac=eff_mac, sn=eff_sn, vendor=eff_vendor, ip=ip,
                reason=reason,
                timestamp=str(ev.get("timestamp") or ""),
                source="apache",
                event_desc=f"{ev.get('method', 'GET')} {path} ({status})",
                options=eff_opts,
            )

    # Step 4: Stitch switch-side `applied_receipt` and `ssh_verified` observations (respecting RMA `effective_at`!)
    observations = device_observations or {}
    for dev in devices:
        host = str(dev["hostname"])
        obs = observations.get(host) or observations.get(host.casefold()) or {}
        if not obs:
            continue
        applied_at = str(obs.get("applied_at") or "").strip()
        if applied_at:
            app_dt = _aware_utc(applied_at)
            if _is_pre_rma_for_device(dev, app_dt):
                per_device_pre_rma_ignored[host] += 1
            else:
                src_lbl = str(obs.get("applied_source") or "dedicated").strip()
                per_device_events[host].append({
                    "stage": "applied_receipt",
                    "label": TIMELINE_STAGE_LABELS["applied_receipt"],
                    "source": "switch_receipt",
                    "timestamp": _iso_utc(app_dt) if app_dt else applied_at,
                    "ip": str(dev.get("eth0_ip") or ""),
                    "mac": str(dev.get("eth0_mac") or ""),
                    "sn": str(dev.get("sn") or ""),
                    "detail": f"Applied receipt ({src_lbl})",
                })
        ssh_at = str(obs.get("ssh_verified_at") or "").strip()
        if ssh_at:
            ssh_dt = _aware_utc(ssh_at)
            if _is_pre_rma_for_device(dev, ssh_dt):
                per_device_pre_rma_ignored[host] += 1
            else:
                per_device_events[host].append({
                    "stage": "ssh_verified",
                    "label": TIMELINE_STAGE_LABELS["ssh_verified"],
                    "source": "monitor_ssh",
                    "timestamp": _iso_utc(ssh_dt) if ssh_dt else ssh_at,
                    "ip": str(dev.get("eth0_ip") or ""),
                    "mac": str(dev.get("eth0_mac") or ""),
                    "sn": str(dev.get("sn") or ""),
                    "detail": "SSH live & ZTP completion verified",
                })

    # Finalize per-device compact timeline summaries
    devices_summary: dict[str, dict[str, Any]] = {}
    for dev in devices:
        host = str(dev["hostname"])
        skey = str(dev.get("short_key") or device_identity.short_key(host))
        rma = rma_cutoffs.get(skey)
        raw_dev_evs = per_device_events.get(host, [])
        # Order by `(timestamp, stage_rank)` and collapse consecutive identical stages to keep bounded clarity
        raw_dev_evs.sort(
            key=lambda e: (
                (_aware_utc(e.get("timestamp")).timestamp() if _aware_utc(e.get("timestamp")) else 0.0),
                TIMELINE_STAGE_RANK.get(str(e.get("stage") or ""), 0),
            )
        )
        dedup_evs: list[dict[str, Any]] = []
        seen_stage_ts: set[tuple[str, str]] = set()
        for item in raw_dev_evs:
            sig = (item["stage"], item["timestamp"])
            if sig in seen_stage_ts:
                continue
            seen_stage_ts.add(sig)
            dedup_evs.append(item)
        bounded_evs = dedup_evs[-MAX_EVENTS_PER_DEVICE:]
        if bounded_evs:
            # Latest stage reflects the highest stage reached in the current post-RMA boot progression
            latest_ev = max(
                bounded_evs,
                key=lambda e: (
                    TIMELINE_STAGE_RANK.get(str(e.get("stage") or ""), 0),
                    str(e.get("timestamp") or ""),
                ),
            )
            latest_stage = str(latest_ev["stage"])
            latest_ts = str(latest_ev.get("timestamp") or "")
        else:
            latest_stage = "waiting"
            latest_ts = ""

        devices_summary[host] = {
            "hostname": host,
            "type": dev["type"],
            "identity_mode": dev["identity_mode"],
            "eth0_ip": dev["eth0_ip"],
            "eth0_mac": dev["eth0_mac"],
            "sn": dev["sn"],
            "rma_effective_at": rma["effective_at"] if rma else None,
            "pre_rma_ignored_count": per_device_pre_rma_ignored.get(host, 0),
            "latest_stage": latest_stage,
            "latest_stage_label": TIMELINE_STAGE_LABELS.get(latest_stage, latest_stage),
            "latest_timestamp": latest_ts,
            "events": bounded_evs,
            "dhcp_options": per_device_options.get(host, {}),
        }

    unassociated_list = sorted(
        unassoc_buckets.values(),
        key=lambda u: (
            str(u.get("last_seen") or ""),
            UNASSOCIATED_REASON_PRIORITY.get(str(u.get("reason") or ""), 0),
            str(u.get("client_key") or ""),
        ),
        reverse=True,
    )[:MAX_UNASSOCIATED_QUEUE]

    return devices_summary, unassociated_list


# ── Public Sync & Atomic Index Persistence API ───────────────────────────────

def _load_existing_index(index_path: Optional[Path]) -> dict[str, Any]:
    empty = {
        "schema_version": TIMELINE_INDEX_SCHEMA_VERSION,
        "contract": ZTP_DHCP_EVENT_CONTRACT,
        "cursors": {},
        "raw_events": [],
    }
    if index_path is None or not index_path.is_file() or index_path.is_symlink():
        return empty
    try:
        doc = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty
    if not isinstance(doc, dict) or doc.get("schema_version") != TIMELINE_INDEX_SCHEMA_VERSION:
        return empty
    if not isinstance(doc.get("cursors"), dict) or not isinstance(doc.get("raw_events"), list):
        return empty
    return doc


def sync_timeline_index(
    *,
    project_dir: Optional[Path] = None,
    devices_file: Optional[Path] = None,
    subnet_file: Optional[Path] = None,
    dhcp_log_paths: Sequence[Path] = (),
    dhcp_inline_text: Optional[str] = None,
    apache_log_path: Optional[Path] = None,
    apache_inline_text: Optional[str] = None,
    index_path: Optional[Path] = None,
    scope: str = "all",
    devices_selector: Optional[str] = None,
    device_observations: Optional[Mapping[str, Mapping[str, Any]]] = None,
    persist: bool = True,
    owner_uid_gid: Optional[tuple[int, int]] = None,
) -> dict[str, Any]:
    """Incrementally ingest DHCP & Apache ZTP logs, correlate timelines, and atomically commit state."""
    eff_csv = devices_file or (project_dir / "02-devices_config.csv" if project_dir is not None else None)
    eff_index = index_path
    if eff_index is None and project_dir is not None and persist:
        eff_index = project_dir / "99-output-ztp" / TIMELINE_INDEX_FILENAME

    def _run_sync() -> dict[str, Any]:
        prior = _load_existing_index(eff_index)
        cursors: dict[str, Any] = dict(prior.get("cursors") or {})
        existing_raw: list[dict[str, Any]] = [
            dict(item) for item in (prior.get("raw_events") or ()) if isinstance(item, Mapping)
        ]
        seen_ids: set[str] = {
            str(item.get("event_id") or "") for item in existing_raw if item.get("event_id")
        }
        source_diags: list[dict[str, Any]] = []

        for dpath in dhcp_log_paths or ():
            if dpath is None:
                continue
            key = str(Path(dpath).resolve(strict=False))
            new_evs, new_cur, diag = _ingest_single_log_file(
                Path(dpath),
                kind="dhcp",
                saved_cursor=cursors.get(key),
                parse_fn=parse_dhcp_log_line,
            )
            source_diags.append(diag)
            if new_cur is not None:
                cursors[key] = new_cur
            for ev in new_evs:
                eid = str(ev.get("event_id") or "")
                if eid and eid not in seen_ids:
                    seen_ids.add(eid)
                    existing_raw.append(ev)

        if dhcp_inline_text:
            for raw_ln in dhcp_inline_text.splitlines():
                ev = parse_dhcp_log_line(raw_ln)
                if ev is not None:
                    eid = hashlib.sha256(f"dhcp-inline:{raw_ln}".encode("utf-8", errors="replace")).hexdigest()[:24]
                    if eid not in seen_ids:
                        seen_ids.add(eid)
                        ev["event_id"] = eid
                        existing_raw.append(ev)

        if apache_log_path is not None:
            akey = str(Path(apache_log_path).resolve(strict=False))
            new_aevs, new_acur, adiag = _ingest_single_log_file(
                Path(apache_log_path),
                kind="apache",
                saved_cursor=cursors.get(akey),
                parse_fn=parse_apache_ztp_line,
            )
            source_diags.append(adiag)
            if new_acur is not None:
                cursors[akey] = new_acur
            for ev in new_aevs:
                eid = str(ev.get("event_id") or "")
                if eid and eid not in seen_ids:
                    seen_ids.add(eid)
                    existing_raw.append(ev)

        if apache_inline_text:
            for raw_ln in apache_inline_text.splitlines():
                ev = parse_apache_ztp_line(raw_ln)
                if ev is not None:
                    eid = hashlib.sha256(f"apache-inline:{raw_ln}".encode("utf-8", errors="replace")).hexdigest()[:24]
                    if eid not in seen_ids:
                        seen_ids.add(eid)
                        ev["event_id"] = eid
                        existing_raw.append(ev)

        bounded_raw = existing_raw[-MAX_RAW_EVENTS_RING:]

        # Always correlate over full inventory first so cross-device conflicts are caught before `--devices` filter
        all_devices = load_project_devices(eff_csv, scope=scope) if eff_csv else []
        subnets = load_project_subnets(project_dir, subnet_file=subnet_file, devices=all_devices)
        rma_cutoffs = load_rma_cutoffs(project_dir, devices=all_devices)

        devices_map, unassociated = _evaluate_timeline_and_unassociated(
            raw_events=bounded_raw,
            devices=all_devices,
            subnets=subnets,
            rma_cutoffs=rma_cutoffs,
            device_observations=device_observations,
        )

        if devices_selector and eff_csv:
            selected_hosts = {
                str(d["hostname"])
                for d in load_project_devices(eff_csv, scope=scope, devices_selector=devices_selector)
            }
            devices_map = {h: v for h, v in devices_map.items() if h in selected_hosts}

        updated_at = _iso_utc(dt.datetime.now(dt.timezone.utc))
        persisted_doc = {
            "schema_version": TIMELINE_INDEX_SCHEMA_VERSION,
            "contract": ZTP_DHCP_EVENT_CONTRACT,
            "updated_at": updated_at,
            "project": project_dir.name if project_dir is not None else "",
            "scope": scope,
            "cursors": cursors,
            "raw_events": bounded_raw,
            "devices": devices_map,
            "unassociated_requests": unassociated,
        }

        if persist and eff_index is not None:
            eff_index.parent.mkdir(parents=True, exist_ok=True)
            # Atomic commit of BOTH indexed events AND `(dev, inode, offset)` cursors together!
            fs_atomic.atomic_write_json(eff_index, persisted_doc, mode=0o644)
            if owner_uid_gid is not None:
                uid, gid = owner_uid_gid
                try:
                    ifd = os.open(
                        os.fspath(eff_index),
                        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                    )
                    try:
                        os.fchown(ifd, uid, gid)
                    finally:
                        os.close(ifd)
                except OSError:
                    pass

        return {
            **persisted_doc,
            "index_path": str(eff_index) if (persist and eff_index is not None) else None,
            "sources": source_diags,
        }

    if persist and eff_index is not None:
        eff_index.parent.mkdir(parents=True, exist_ok=True)
        lock_file = eff_index.parent / TIMELINE_LOCK_FILENAME
        with fs_atomic.exclusive_flock(lock_file) as lock_fd:
            if owner_uid_gid is not None:
                try:
                    os.fchown(lock_fd, owner_uid_gid[0], owner_uid_gid[1])
                except OSError:
                    pass
            return _run_sync()
    return _run_sync()


# ── Human Formatter & Unified CLI (`tools.cli_args`) ─────────────────────────

def render_timeline_text(payload: Mapping[str, Any]) -> str:
    lines = [
        f"=== ZTP Event Timeline ({payload.get('project') or 'standalone'}, scope={payload.get('scope', 'all')}) ===",
        f"Updated: {payload.get('updated_at', '')} | Contract: {payload.get('contract', ZTP_DHCP_EVENT_CONTRACT)}",
        "",
        "[Per-Device Timeline]",
    ]
    devices_map = payload.get("devices") or {}
    if not devices_map:
        lines.append("  (无匹配已登记设备)")
    else:
        for host, info in devices_map.items():
            id_desc = info.get("eth0_mac") or info.get("sn") or "pending"
            if info.get("eth0_mac") and info.get("sn"):
                id_desc = f"{info['eth0_mac']} / {info['sn']}"
            rma_note = f" [RMA cutoff >= {info['rma_effective_at']}]" if info.get("rma_effective_at") else ""
            lines.append(
                f"  - {host} ({info.get('type')}, {id_desc}): "
                f"stage={info.get('latest_stage_label', 'Waiting')}{rma_note}"
            )
            for ev in info.get("events") or ():
                lines.append(f"      {ev.get('timestamp') or '-'}  {ev.get('label'):<18}  {ev.get('detail')}")

    unassoc = payload.get("unassociated_requests") or []
    lines.append("")
    lines.append(f"[Unassociated Requests ({len(unassoc)})]")
    if not unassoc:
        lines.append("  (无未认领 ZTP 请求)")
    else:
        for item in unassoc:
            lines.append(
                f"  - reason={item.get('reason')} vendor={item.get('vendor')} "
                f"mac={item.get('mac') or '-'} sn={item.get('sn') or '-'} "
                f"ip={item.get('ip') or '-'} subnet={item.get('subnet') or '-'} "
                f"hits={item.get('hit_count', 0)} last_seen={item.get('last_seen') or '-'}"
            )
    return "\n".join(lines) + "\n"


def build_parser():
    p = cli_args.create_parser(
        prog="python3 ztp/tools/ztp_event_timeline.py",
        description=(
            "增量索引 ISC-DHCP 六项指纹日志与 Apache ZTP 访问日志，"
            "输出逐设备 ZTP 时间线与未认领请求队列（OBS-3 / FB10-D3）。"
        ),
    )
    proj_grp = p.add_mutually_exclusive_group()
    cli_args.add_project_arg(p, mutex_group=proj_grp)
    cli_args.add_project_dir_arg(p, mutex_group=proj_grp)
    cli_args.add_devices_file_arg(p)
    cli_args.add_devices_arg(p)
    cli_args.add_scope_arg(p, default="all")
    p.add_argument(
        "--dhcp-log",
        action="append",
        default=[],
        metavar="PATH",
        help="指定要增量读取的 ISC-DHCP 日志文件路径（可多次传入）。取值格式：普通文件路径。默认自动探测系统 syslog/daemon.log。约束：只读打开。",
    )
    p.add_argument(
        "--apache-log",
        type=Path,
        default=None,
        metavar="PATH",
        help="指定要增量读取的 Apache 访问日志文件路径。取值格式：普通文件路径。默认 /var/log/apache2/access.log（存在时）。约束：只读打开。",
    )
    p.add_argument(
        "--subnet-file",
        type=Path,
        default=None,
        metavar="CSV",
        help="指定 DHCP 子网配置 CSV 路径（用于判定 subnet_mismatch）。取值格式：可读 CSV 路径。默认读取项目 02-subnet_config.csv。约束：只读。",
    )
    p.add_argument(
        "--index-file",
        type=Path,
        default=None,
        metavar="JSON",
        help=f"指定时间线状态与偏移索引文件路径。取值格式：JSON 文件路径。默认写入 <project>/99-output-ztp/{TIMELINE_INDEX_FILENAME}。约束：事件与偏移同批原子提交。",
    )
    p.add_argument(
        "--read-only",
        action="store_true",
        help="仅在内存计算时间线与未认领请求，不更新磁盘索引文件。取值格式：布尔开关。默认关闭。约束：零文件写入副作用。",
    )
    cli_args.add_output_file_arg(p)
    cli_args.add_json_arg(p)
    return p


def _install_exec_trace_lazy(
    argv: Sequence[str],
    *,
    project_hint: Optional[str | Path] = None,
) -> None:
    try:
        exec_trace = importlib.import_module("tools.exec_trace")
        exec_trace.activate_for_script_cli(
            __file__,
            argv,
            project_hint=project_hint,
            http_root=_REPO_ROOT,
        )
    except Exception:
        pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    eff_argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(eff_argv)
    _install_exec_trace_lazy(
        [__file__, *eff_argv],
        project_hint=args.project_dir or args.project,
    )

    try:
        proj_dir: Optional[Path] = None
        if args.project_dir:
            proj_dir = Path(args.project_dir).expanduser().resolve()
        elif args.project:
            pl = importlib.import_module("tools.project_loader")
            proj_dir = pl.resolve_project_dir(cli_project=args.project, http_root=_REPO_ROOT)
        elif not args.devices_file:
            try:
                pl = importlib.import_module("tools.project_loader")
                proj_dir = pl.resolve_project_dir(caller_file=__file__, http_root=_REPO_ROOT)
            except Exception:
                proj_dir = None

        dhcp_logs = [Path(x) for x in (args.dhcp_log or ())]
        if not dhcp_logs:
            dhcp_logs = [
                Path(cand)
                for cand in ("/var/log/syslog", "/var/log/daemon.log")
                if os.path.isfile(cand)
            ]

        apache_log = args.apache_log
        if apache_log is None and os.path.isfile("/var/log/apache2/access.log"):
            apache_log = Path("/var/log/apache2/access.log")

        eff_scope = "all" if args.scope in {None, "auto"} else str(args.scope)
        result = sync_timeline_index(
            project_dir=proj_dir,
            devices_file=Path(args.devices_file) if args.devices_file else None,
            subnet_file=args.subnet_file,
            dhcp_log_paths=dhcp_logs,
            apache_log_path=apache_log,
            index_path=args.index_file,
            scope=eff_scope,
            devices_selector=args.devices,
            persist=not bool(args.read_only),
        )

        rendered = (
            json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            if args.json
            else render_timeline_text(result)
        )
        if args.output:
            out_path = Path(args.output).expanduser().resolve(strict=False)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            fs_atomic.atomic_write_text(out_path, rendered, mode=0o644)
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
