"""Pure-stdlib Switch Status XLSX exporter with 100% text cells and formula neutralization.

Implements `.17 E2 XLSX` (`R-009` / `#21`):
- Exports Switch Status devices using the shared 5-state model (`Category` + 21 columns = 22 columns).
- Every cell (header and data) is written strictly as `inlineStr` with built-in text number format
  `@` (`numFmtId="49"`), preventing Excel scientific-notation mangling (`15E-255`), version number
  coercion (`25.03.1014`), and leading-zero stripping (`000123`).
- Values whose leading non-whitespace character is `=`, `+`, `-`, or `@` (or tab/CR/LF) remain
  literal text (`inlineStr`, zero `<f>` formula nodes) and additionally carry `quotePrefix="1"` in
  `xl/styles.xml` so spreadsheet applications never evaluate them as formulas.
- Freezes row 1 (`topLeftCell="A2"`) and enables `autoFilter` across all columns.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
import importlib.util
import io
from pathlib import Path
import re
import sys
from typing import Optional
import zipfile

try:
    from monitor.tools.health_classifier import (
        _is_psu_only_reason as _hc_is_psu_only_reason,
        compute_effective_switch_health,
        is_sn2201_m_model,
    )
except ModuleNotFoundError:
    _hc_path = Path(__file__).resolve().parent / "health_classifier.py"
    _hc_spec = importlib.util.spec_from_file_location("monitor.tools.health_classifier", _hc_path)
    assert _hc_spec is not None and _hc_spec.loader is not None
    _hc_mod = importlib.util.module_from_spec(_hc_spec)
    sys.modules.setdefault("monitor.tools.health_classifier", _hc_mod)
    _hc_spec.loader.exec_module(_hc_mod)
    _hc_is_psu_only_reason = _hc_mod._is_psu_only_reason
    compute_effective_switch_health = _hc_mod.compute_effective_switch_health
    is_sn2201_m_model = _hc_mod.is_sn2201_m_model


def _is_psu_only_health_reason(sw: object) -> bool:
    """Delegate PSU-only reason check to `health_classifier._is_psu_only_reason` (`R25-04`)."""
    reason = str(sw.get("system_health_reason") or "") if isinstance(sw, dict) else str(sw or "")
    return _hc_is_psu_only_reason(reason)

SHEET_NAME = "Switch Status"

SWITCH_STATUS_21_COLUMNS: tuple[str, ...] = (
    "Hostname",
    "SN",
    "Model",
    "SW Version",
    "BIOS Version",
    "SSD Version",
    "ASIC Version",
    "ASIC Temp",
    "PSU Temp",
    "PSU",
    "FAN",
    "CPU Use",
    "Disk Use",
    "Mem Use",
    "NTP Sync",
    "Interfaces",
    "BGP",
    "HA",
    "Health",
    "Uptime",
    "Collection",
)

DEFAULT_XLSX_HEADERS: tuple[str, ...] = ("Category", *SWITCH_STATUS_21_COLUMNS)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)


def _nat_parts(text: str) -> list:
    return [int(c) if c.isdigit() else c.lower() for c in re.split(r"(\d+)", text)]


def col_index_to_letters(col_idx: int) -> str:
    """Convert 0-based column index to Excel column letters (0 -> 'A', 21 -> 'V')."""
    if col_idx < 0:
        raise ValueError(f"column index must be >= 0, got {col_idx}")
    letters = ""
    n = col_idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def sanitize_xlsx_text(value: object) -> str:
    """Convert arbitrary display value to XML-1.0-safe text without stripping content."""
    if value is None:
        return ""
    return _ILLEGAL_XML_CHARS_RE.sub("", str(value))


def requires_quote_prefix(text: str) -> bool:
    """Return True if *text* begins with a spreadsheet formula-trigger character."""
    if not text:
        return False
    if text[0] in _FORMULA_PREFIXES:
        return True
    stripped = text.lstrip(" ")
    return bool(stripped and stripped[0] in _FORMULA_PREFIXES)


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def build_switch_xlsx_filename(
    scope: str,
    gen_time_slug: str,
    *,
    export_range: str = "",
) -> str:
    """Return canonical filename `switch-status-<prod|air|all>[-<attention|filtered>]-YYYYMMDD-HHMM.xlsx`."""
    normalized_scope = scope if scope in {"prod", "air", "all"} else "all"
    clean_slug = re.sub(r"[^0-9-]", "", str(gen_time_slug or "")).strip("-") or "00000000-0000"
    norm_range = str(export_range or "").strip().casefold()
    if norm_range in {"attention", "filtered"}:
        return f"switch-status-{normalized_scope}-{norm_range}-{clean_slug}.xlsx"
    return f"switch-status-{normalized_scope}-{clean_slug}.xlsx"


def filter_switch_xlsx_rows_by_range(
    rows: Iterable[Sequence[object]],
    *,
    export_range: str = "all",
    is_good_flags: Optional[Sequence[object]] = None,
    verdicts: Optional[Sequence[int]] = None,
    matched_indices: Optional[Iterable[int]] = None,
) -> list[list[str]]:
    """Filter 22-column Switch Status XLSX rows for `all`, `attention`, or `filtered` scopes (`R26-04`)."""
    materialized = [[sanitize_xlsx_text(c) for c in r] for r in rows]
    norm_range = str(export_range or "all").strip().casefold()
    if norm_range in {"", "all"}:
        return materialized
    if norm_range == "filtered":
        if matched_indices is None:
            return materialized
        keep = set(int(i) for i in matched_indices)
        return [r for idx, r in enumerate(materialized) if idx in keep]
    if norm_range == "attention":
        if is_good_flags is not None and len(is_good_flags) == len(materialized):
            return [r for r, g in zip(materialized, is_good_flags) if not bool(g)]
        if verdicts is not None and len(verdicts) == len(materialized):
            return [r for r, v in zip(materialized, verdicts) if int(v) != 0]
        return [
            r for r in materialized
            if (len(r) > 19 and r[19] != "OK") or (len(r) > 21 and not r[21].startswith("OK |"))
        ]
    raise ValueError(f"unsupported Switch Status XLSX export_range: {export_range!r}")


def _plain_temperature_text(details: list[dict], values: list[float]) -> str:
    sensors = details or [{"current": v} for v in values]
    return "/".join(f"{float(s['current']):.0f}C" for s in sensors) if sensors else "-"


def _plain_component_summary(sw: dict, comp_type: str) -> str:
    ok_cnt = int(sw.get(f"{comp_type}_ok", 0) or 0)
    fail_cnt = int(sw.get(f"{comp_type}_fail", 0) or 0)
    total = ok_cnt + fail_cnt
    if not total:
        return "-"
    text = f"{ok_cnt}/{total}"
    if fail_cnt:
        text += f" ({fail_cnt} down)"
        failed_names = [
            f"{comp.get('name')} ({str(comp.get('state')).casefold()})"
            for comp in (sw.get("inventory_components") or [])
            if isinstance(comp, dict)
            and str(comp.get("type") or "").casefold() == comp_type
            and str(comp.get("state") or "").casefold() not in {"", "ok"}
            and comp.get("name")
        ]
        if failed_names:
            text += " " + " / ".join(failed_names)
    return text


def _plain_disk_text(disk_use: object) -> str:
    if not isinstance(disk_use, dict) or not disk_use:
        return "-"
    paths = sorted(disk_use, key=lambda p: (p != "/", p.count("/"), _nat_parts(p)))
    return "  ".join(f"{{ {p}: {float(disk_use[p]):.0f}% }}" for p in paths)


def _plain_bgp_text(sw: dict) -> str:
    if sw.get("device_kind") == "bcm":
        counts = sw.get("managed_nodes")
        return f'{counts["up"]}/{counts["total"]}/*' if counts else "N/A"
    if sw.get("sw_type") not in {"ETH", "SPX"}:
        return "N/A"
    total = int(sw.get("bgp_total") or 0)
    if not total:
        return "-"
    est = int(sw.get("bgp_established") or 0)
    down = max(0, total - est)
    return f"{est}/{total} ({down} down)" if down else f"{est}/{total}"


_UNICODE_HEX_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_NON_ASCII_RUN_RE = re.compile(r"[^\x00-\x7f]+")
_PAGE_RED_WITHOUT_THRESHOLD_C = 85.0

_REASON_ASCII_SUBS: tuple[tuple[str, str], ...] = (
    ("\uff08\u65e0\u6570\u636e\uff09", "(No Data)"),
    ("\uff08\u8bfb\u53d6\u5931\u8d25\uff09", "(Read Error)"),
    ("\uff08\u5f53\u524d\u73af\u5883\u672a\u9009\u62e9\uff09", "(Not Selected)"),
    ("\u672c\u6279\u6b21\u672a\u8fd4\u56de UFM \u91c7\u96c6\u6587\u4ef6", "No UFM snapshot returned in current batch"),
    ("\u672c\u6279\u6b21\u672a\u8fd4\u56de\u91c7\u96c6\u6587\u4ef6", "No snapshot returned in current batch"),
    ("\u672c\u8f6e\u672a\u8fd4\u56de\u91c7\u96c6\u6570\u636e", "No snapshot returned in current round"),
    ("\u672c\u8f6e\u672a\u9009\u4e2d\u91c7\u96c6\u4e14\u8bb0\u5f55\u671f\u5185\u5c1a\u65e0\u6210\u529f\u91c7\u96c6", "Not selected in current round; no prior successful snapshot"),
    ("\u672c\u8f6e\u672a\u9009\u4e2d\u91c7\u96c6\uff1b\u4fdd\u7559\u4e0a\u6b21\u79bb\u7ebf\u8bb0\u5f55", "Not selected in current round; keeping last offline state"),
    ("\u672c\u8f6e\u672a\u9009\u4e2d\u91c7\u96c6", "Not selected in current round"),
    ("\u6e05\u5355\u91cc\u6ca1\u6709\u8fd9\u7c7b\u8bbe\u5907", "No devices of this type in inventory"),
    ("bringup \u8fd0\u884c\u4e2d\u4e14\u72b6\u6001\u4e0d\u53ef\u8bfb\uff0c\u6682\u7f13\u672c\u8f6e IB \u91c7\u96c6", "Bringup in progress (state unreadable); IB collection deferred"),
    ("bringup \u8fd0\u884c\u4e2d\uff0c\u5f53\u524d\u65e0\u53ef\u91c7\u96c6 IB/UFM \u8bbe\u5907", "Bringup in progress; no eligible IB/UFM devices to collect"),
    ("bringup \u8fd0\u884c\u4e2d\uff0c\u5f53\u524d\u65e0\u53ef\u91c7\u96c6 IB \u8bbe\u5907", "Bringup in progress; no eligible IB devices to collect"),
    ("bringup \u8fd0\u884c\u4e2d", "Bringup in progress"),
    ("\u62d3\u6251\u6821\u9a8c\u672a\u901a\u8fc7\u6216\u7f3a\u5c11\u9884\u671f DOT", "Topology check failed or expected DOT is missing"),
    ("\u5c1a\u672a\u5b8c\u6210 SSH \u8eab\u4efd\u6821\u9a8c", "SSH identity verification pending"),
    ("\u5c1a\u672a\u53d6\u5f97\u53ef\u9a8c\u8bc1\u7684 SSH \u5730\u5740", "Verified SSH address unavailable"),
    ("\u5c1a\u672a\u901a\u8fc7 SSH \u8eab\u4efd\u6821\u9a8c\uff0c\u4e0d\u80fd\u4fe1\u4efb\u8fdc\u7aef\u65f6\u95f4", "SSH identity not yet verified; remote clock untrusted"),
    ("SSH \u8eab\u4efd\u5df2\u9a8c\u8bc1\uff0c\u4f46\u8fdc\u7aef\u672a\u8fd4\u56de\u6709\u6548\u65f6\u95f4\u6233", "SSH identity verified, but remote host returned no valid timestamp"),
    ("eth0(DHCP\u8fc7\u6e21)", "eth0(DHCP-transit)"),
    ("(DHCP\u8fc7\u6e21)", "(DHCP-transit)"),
    ("DHCP\u52a8\u6001", "DHCP-dynamic"),
    ("IP=\u672a\u5206\u914d", "IP=Unassigned"),
    ("\u5df2\u6536\u5230 DHCP \u8bf7\u6c42\uff0c\u7b49\u5f85\u5730\u5740\u5206\u914d", "DHCP request received; awaiting IP lease"),
    ("\u52a8\u6001 DHCP \u5730\u5740 ", "Dynamic DHCP IP "),
    ("\u6536\u5230 DHCPNAK", "Received DHCPNAK"),
    ("\u8bbe\u5907\u8eab\u4efd\u6821\u9a8c\u5931\u8d25", "Device identity verification failed"),
    ("\u5df2\u7531\u4ea4\u6362\u673a ZTP \u65e5\u5fd7\u786e\u8ba4 bootstrap \u6267\u884c", "Bootstrap confirmed via switch ZTP log"),
    ("ZTP \u7f51\u7edc\u68c0\u67e5\u901a\u8fc7", "ZTP network check passed"),
    ("ZTP \u65e0\u6cd5\u8bbf\u95ee\u7ba1\u7406\u670d\u52a1\u5668", "ZTP cannot reach management server"),
    ("\u8fd0\u884c\u7248\u672c\u5339\u914d", "Running OS version matches target"),
    ("\u7248\u672c\u4e0d\u5339\u914d\uff0c\u5df2\u6309 no-upgrade \u7ee7\u7eed", "OS version mismatch; continuing per no-upgrade"),
    ("\u6b63\u5728\u5b89\u88c5\u76ee\u6807\u955c\u50cf", "Installing target OS image"),
    ("\u4ea4\u6362\u673a\u5df2\u4e0b\u8f7d\u4e13\u7528 YAML", "Dedicated YAML fetched"),
    ("\u4e13\u7528 YAML apply/save \u6210\u529f", "Dedicated YAML applied & saved"),
    ("\u672a\u5b89\u88c5\u6709\u6548\u516c\u94a5", "No valid SSH public key installed"),
    ("eth0_mac \u683c\u5f0f\u65e0\u6548", "Invalid eth0_mac format"),
    ("sn \u683c\u5f0f\u65e0\u6548", "Invalid serial number format"),
    ("MAC \u4e0d\u7b26", "MAC mismatch"),
    ("SN \u4e0d\u7b26", "Serial number mismatch"),
    ("hostname \u4e0d\u7b26", "Hostname mismatch"),
    ("\u5feb\u7167\u8eab\u4efd\u6838\u9a8c\u5931\u8d25", "Snapshot identity verification failed"),
    ("\u6ca1\u6709\u53d6\u56de\u4efb\u4f55 UFM \u5feb\u7167", "No UFM snapshot retrieved"),
    ("\u6ca1\u6709\u751f\u6210 ufm-info \u5feb\u7167", "No ufm-info snapshot generated"),
    ("\u6ca1\u6709\u751f\u6210 HA \u72b6\u6001", "No UFM HA status generated"),
    ("\u53d6\u56de HA \u72b6\u6001\u5931\u8d25\u6216\u4e0d\u5b8c\u6574", "Failed to retrieve complete UFM HA status"),
    ("\u53d6\u56de ufm-info \u5feb\u7167\u5931\u8d25", "Failed to retrieve ufm-info snapshot"),
    ("\u767b\u5f55 VIP ", "SSH login to VIP "),
    ("\u767b\u5f55\u5931\u8d25", "SSH login failed"),
    ("\u8ba4\u8bc1\u5931\u8d25", "Authentication failed"),
    ("\u8fde\u63a5\u8d85\u65f6", "Connection timed out"),
    ("\u8d85\u65f6\uff0c\u90e8\u5206\u7ed3\u679c", "timed out, partial output"),
    ("\u8d85\u65f6", "timed out"),
    ("\u65e0\u5e94\u7b54", "no response"),
    ("\u672a\u77e5\u9519\u8bef", "Unknown error"),
    ("\u4e0d\u5728\u96c6\u7fa4", "Not in Cluster"),
    ("\u672a\u5c31\u7eea", "Not Ready"),
    ("\u4e3b \u00b7 \u5728\u7ebf", "Primary | Online"),
    ("\u5907 \u00b7 \u5728\u7ebf", "Standby | Online"),
    ("\u79bb\u7ebf", "Offline"),
    ("\u5728\u7ebf", "Online"),
    ("\u4e3b", "Primary"),
    ("\u5907", "Standby"),
    ("\u5931\u8d25", "failed"),
    (" \u00b7 ", " | "),
    ("\u00b7", "|"),
    ("\u2014", "-"),
    ("\u2013", "-"),
    ("\u2193", " down"),
    ("\u2191", " up"),
    ("\u2192", "->"),
    ("\u2190", "<-"),
    ("\u2194", "<->"),
    ("\u00d7", "x"),
    ("\u00b1", "+/-"),
    ("\u00b0C", "C"),
    ("\u00b0", " deg"),
    ("\uff08", " ("),
    ("\uff09", ")"),
    ("\uff1a", ": "),
    ("\uff1b", "; "),
    ("\uff0c", ", "),
    ("\u3002", "."),
    ("\u3001", ", "),
    ("\u2026", "..."),
)


def normalize_switch_reason_ascii(raw: object, default: str = "") -> str:
    """Normalize collection/status reason text into clean English ASCII (`R25-05/11`)."""
    txt = str(raw or "").strip()
    if not txt:
        return default
    if txt.isascii() and "\\u" not in txt:
        return txt
    if "\\u" in txt:
        txt = _UNICODE_HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), txt)
    for src, dst in _REASON_ASCII_SUBS:
        if src in txt:
            txt = txt.replace(src, dst)
    if not txt.isascii():
        txt = _NON_ASCII_RUN_RE.sub(" ", txt)
        txt = re.sub(r"\s+([,;:.)\]])", r"\1", txt)
        txt = re.sub(r"([(\[])\s+", r"\1", txt)
        txt = re.sub(r"(?:^[;:,|\-\s]+|[;:,|\-\s]+$)", "", txt)
    txt = re.sub(r" {2,}", " ", txt).strip()
    return txt or default


def _ascii_cell_text(raw: object, default: str = "-") -> str:
    txt = str(raw or "").strip()
    if not txt:
        return default
    if txt.isascii() and "\\u" not in txt:
        return txt
    return normalize_switch_reason_ascii(txt, default)


def _normalize_ufm_ha_text(raw: object) -> str:
    txt = str(raw or "").strip()
    if not txt or txt in {"\u672a\u5c31\u7eea", "Not Ready", "-"}:
        return "Not Ready"
    norm = normalize_switch_reason_ascii(txt, "Not Ready")
    return norm if norm and norm != "-" else "Not Ready"


def _sensor_has_fault(sensor: object) -> bool:
    if not isinstance(sensor, dict):
        return False
    state = str(sensor.get("state") or "").strip().casefold()
    if state and state not in {"ok", "normal"}:
        return True
    try:
        cur = None if sensor.get("current") is None else float(sensor["current"])
    except (TypeError, ValueError):
        cur = None
    try:
        crit = None if sensor.get("critical") is None else float(sensor["critical"])
    except (TypeError, ValueError):
        crit = None
    try:
        max_t = None if sensor.get("maximum") is None else float(sensor["maximum"])
    except (TypeError, ValueError):
        max_t = None
    if cur is not None and crit is not None and cur >= crit:
        return True
    if cur is not None and max_t is not None and cur >= max_t:
        return True
    if cur is not None and max_t is None and crit is None and cur >= _PAGE_RED_WITHOUT_THRESHOLD_C:
        return True
    return False


def _resolve_nvl_ha_text(sw: dict) -> str:
    """Resolve NVLink `HA` text (`nmx-c/nmx-t`, `nmx-c`, `nmx-t`, or `-`) (`#20`)."""
    c_flag, t_flag = sw.get("nmx_c"), sw.get("nmx_t")
    if isinstance(c_flag, bool) or isinstance(t_flag, bool):
        c_on, t_on = bool(c_flag), bool(t_flag)
        return "nmx-c/nmx-t" if (c_on and t_on) else ("nmx-c" if c_on else ("nmx-t" if t_on else "-"))
    nmx_ha = str(sw.get("nmx_ha") or "").strip()
    if nmx_ha in {"nmx-c/nmx-t", "nmx-c", "nmx-t", "-"}:
        return nmx_ha
    raw_st = str(sw.get("nmx_status") or "-").replace("\u2014", "-").strip()
    if raw_st in {"nmx-c/nmx-t", "nmx-c", "nmx-t"}:
        return raw_st
    if raw_st == "No":
        return "-"
    detail = str(sw.get("nmx_detail") or "")
    c_on = bool(
        re.search(r"\bnmx[-_](?:controller|c)=(?:ok|running|active)\b", detail, re.IGNORECASE)
        and "control_plane_state_unconfigured" not in detail.casefold()
    )
    t_on = bool(re.search(r"\bnmx[-_](?:telemetry|t)=(?:ok|running|active)\b", detail, re.IGNORECASE))
    if c_on or t_on:
        return "nmx-c/nmx-t" if (c_on and t_on) else ("nmx-c" if c_on else "nmx-t")
    return "nmx-c/nmx-t" if raw_st == "Yes" else "-"


def _plain_bond_text(sw: dict) -> str:
    if sw.get("device_kind") == "bcm":
        return _ascii_cell_text(sw.get("ha_summary"), "N/A")
    if sw.get("device_kind") == "ufm":
        return _normalize_ufm_ha_text(sw.get("ha_summary"))
    if sw.get("sw_type") == "NVL":
        return _resolve_nvl_ha_text(sw)
    if sw.get("sw_type") not in {"ETH", "SPX"}:
        return "N/A"
    parts = [
        f"{label} {int(sw.get(f'{prefix}_bond_up') or 0)}/{int(sw.get(f'{prefix}_bond_total') or 0)}"
        for prefix, label in (("evpn", "EVPN"), ("mlag", "MLAG"))
        if int(sw.get(f"{prefix}_bond_total") or 0)
    ]
    return " / ".join(parts) if parts else "-"


def _norm_reason(raw: object, default: str) -> str:
    return normalize_switch_reason_ascii(raw, default)


def format_switch_xlsx_row(
    sw: dict,
    *,
    category_label: str,
    family: str,
    plans: Optional[dict] = None,
    planned_ports_fn: Optional[Callable[[dict, str, Optional[dict]], tuple[Optional[int], str]]] = None,
) -> list[str]:
    """Format one Switch Status 5-state device dict into its 22 plain-text XLSX cells."""
    avail = str(
        sw.get("availability_state")
        or ("MISSING" if str(sw.get("health") or "").casefold() == "missing" else "Online")
    )
    h = str(sw.get("health") or "").lower()
    is_missing = h == "missing" and avail != "Offline"
    hostname = _ascii_cell_text(sw.get("hostname"), "-")
    serial = _ascii_cell_text(sw.get("serial"), "-")
    uptime = _ascii_cell_text(sw.get("uptime"), "-")
    c_time = _ascii_cell_text(sw.get("collect_time") or sw.get("collection_attempt_time"), "-")

    sn2201_m = sw.get("sw_type") != "UFM" and is_sn2201_m_model(sw)
    psu_cell = "-" if sn2201_m else _plain_component_summary(sw, "psu")
    fan_cell = _plain_component_summary(sw, "fan")
    temp_sensors = list(sw.get("asic_temperature_details") or []) + (
        [] if sn2201_m else list(sw.get("psu_temperature_details") or [])
    )
    has_temp_fault = any(_sensor_has_fault(s) for s in temp_sensors)

    if avail == "Offline":
        health_text = "Offline"
        last_disp = _ascii_cell_text(sw.get("last_success_display") or sw.get("collect_time"), "-")
        elapsed_raw = _ascii_cell_text(sw.get("offline_elapsed_text"), "")
        elapsed_part = f" ({elapsed_raw} ago)" if elapsed_raw else ""
        reason_disp = _norm_reason(sw.get("collection_error"), "No snapshot returned in current round")
        collect_text = f"Offline | Last OK {last_disp}{elapsed_part} (Cached; missed: {reason_disp})"
    elif is_missing:
        health_text = "MISSING" if sw.get("sw_type") == "UFM" else "NOT OK"
        attempted = bool(sw.get("collection_attempted", True))
        reason_disp = _norm_reason(sw.get("collection_error"), "No snapshot returned in current batch")
        collect_text = f"{'Failed' if attempted else 'Not Started'} | {c_time} (MISSING: {reason_disp})"
    elif sw.get("sw_type") == "UFM":
        health_text = h.upper() if h else "N/A"
        collect_text = f"OK | {c_time}"
    else:
        eff_res = compute_effective_switch_health(
            sw.get("health"),
            model=sw,
            psu=psu_cell,
            fan=fan_cell,
            temp="crit" if has_temp_fault else "ok",
            leaking=str(sw.get("leakage_status") or ""),
            system_health_reason=str(sw.get("system_health_reason") or ""),
        )
        eff_ok = eff_res.effective_health_ok and not (not sn2201_m and int(sw.get("psu_fail") or 0) > 0)
        health_text = "OK" if eff_ok else "NOT OK"
        collect_text = f"OK | {c_time}"

    if is_missing:
        return [
            _ascii_cell_text(category_label, "-"), hostname, serial,
            *(["-"] * 16),
            health_text, uptime, collect_text,
        ]

    if sw.get("interfaces_total"):
        up = int(sw.get("interfaces_up") or 0)
        total = int(sw.get("interfaces_total") or 0)
        downs = list(sw.get("interfaces_down_all") or sw.get("interfaces_down") or [])
        raw_down_cnt = int(sw.get("interfaces_down_count", len(downs)) or 0)
        planned = planned_ports_fn(sw, family, plans)[0] if planned_ports_fn is not None else None
        skey = str(sw.get("hostname") or "").strip().rstrip(".").split(".", 1)[0].casefold()
        plan_ports_map = ((plans or {}).get(family) or {}).get("ports") if isinstance(plans, dict) and family in {"eth", "spx", "ib"} else None
        raw_dev_plan = plan_ports_map.get(skey) if isinstance(plan_ports_map, dict) else None
        dev_plan_set = set(raw_dev_plan) if raw_dev_plan else None
        if dev_plan_set and planned is not None and len(downs) == raw_down_cnt:
            down_count = sum(1 for p in downs if str(p).split()[0].strip().casefold() in dev_plan_set)
        elif dev_plan_set and planned is not None:
            down_count = max(
                sum(1 for p in downs if str(p).split()[0].strip().casefold() in dev_plan_set),
                max(0, int(planned) - up),
            )
        else:
            down_count = raw_down_cnt
        if_text = f"{up}/{'-' if planned is None else planned}/{total}"
        if down_count:
            if_text += f" ({down_count} down)"
    else:
        if_text = "-"

    ubuntu = sw.get("device_kind") in {"bcm", "minerva"}
    if ubuntu:
        psu_cell = "N/A" if psu_cell == "-" else psu_cell
        fan_cell = "N/A" if fan_cell == "-" else fan_cell
    cpu_val = sw.get("cpu_use")
    mem_val = sw.get("mem_use")
    ntp_val = sw.get("ntp_sync")
    return [
        _ascii_cell_text(category_label, "-"),
        hostname,
        serial,
        _ascii_cell_text(sw.get("model") or sw.get("system_type"), "-"),
        _ascii_cell_text(sw.get("version"), "-"),
        _ascii_cell_text(sw.get("bios_version"), "-"),
        _ascii_cell_text(sw.get("ssd_version"), "-"),
        _ascii_cell_text(sw.get("asic_version"), "-"),
        _plain_temperature_text(sw.get("asic_temperature_details", []), sw.get("asic_temperatures", []))
        if not ubuntu or sw.get("asic_temperature_details") or sw.get("asic_temperatures") else "N/A",
        "N/A" if ubuntu and not sw.get("psu_temperature_details") and not sw.get("psu_temperatures") else
        "-" if sn2201_m else _plain_temperature_text(sw.get("psu_temperature_details", []), sw.get("psu_temperatures", [])),
        psu_cell,
        fan_cell,
        f"{float(cpu_val):.0f}%" if cpu_val is not None else "-",
        _plain_disk_text(sw.get("disk_use", {})),
        f"{float(mem_val):.0f}%" if mem_val is not None else "-",
        "Yes" if ntp_val is True else ("No" if ntp_val is False else "-"),
        if_text,
        _plain_bgp_text(sw),
        _plain_bond_text(sw),
        health_text,
        uptime,
        collect_text,
    ]


def _styles_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
        '  <fonts count="2">\n'
        '    <font><sz val="11"/><name val="Calibri"/></font>\n'
        '    <font><b/><sz val="11"/><name val="Calibri"/></font>\n'
        "  </fonts>\n"
        '  <fills count="2">\n'
        '    <fill><patternFill patternType="none"/></fill>\n'
        '    <fill><patternFill patternType="gray125"/></fill>\n'
        "  </fills>\n"
        '  <borders count="1">\n'
        '    <border><left/><right/><top/><bottom/><diagonal/></border>\n'
        "  </borders>\n"
        '  <cellStyleXfs count="1">\n'
        '    <xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>\n'
        "  </cellStyleXfs>\n"
        '  <cellXfs count="3">\n'
        '    <xf numFmtId="49" fontId="1" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1"/>\n'
        '    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>\n'
        '    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" quotePrefix="1"/>\n'
        "  </cellXfs>\n"
        '  <cellStyles count="1">\n'
        '    <cellStyle name="Normal" xfId="0" builtinId="0"/>\n'
        "  </cellStyles>\n"
        "</styleSheet>\n"
    )


def build_switch_xlsx_bytes(
    rows: Iterable[Sequence[object]],
    *,
    headers: Sequence[str] = DEFAULT_XLSX_HEADERS,
    sheet_name: str = SHEET_NAME,
) -> bytes:
    """Serialize Switch Status rows into an in-memory `.xlsx` archive with 100% text cells."""
    hdr_list = [sanitize_xlsx_text(h) for h in headers]
    if not hdr_list:
        raise ValueError("headers must not be empty")
    col_count = len(hdr_list)

    normalized_rows: list[list[str]] = []
    for raw_row in rows:
        cells = [sanitize_xlsx_text(val) for val in raw_row]
        if len(cells) < col_count:
            cells.extend(["-"] * (col_count - len(cells)))
        elif len(cells) > col_count:
            cells = cells[:col_count]
        normalized_rows.append(cells)

    all_rows = [hdr_list, *normalized_rows]
    total_rows = len(all_rows)
    last_col = col_index_to_letters(col_count - 1)
    dimension_ref = f"A1:{last_col}{total_rows}"

    sheet_rows_xml: list[str] = []
    for row_num, row_values in enumerate(all_rows, start=1):
        is_header = row_num == 1
        cell_xml_parts: list[str] = []
        for col_idx, raw_val in enumerate(row_values):
            text_val = raw_val if raw_val != "" else ("-" if not is_header else "")
            if is_header:
                style_idx = 0
            elif requires_quote_prefix(text_val):
                style_idx = 2
            else:
                style_idx = 1
            ref = f"{col_index_to_letters(col_idx)}{row_num}"
            cell_xml_parts.append(
                f'<c r="{ref}" s="{style_idx}" t="inlineStr">'
                f'<is><t xml:space="preserve">{_xml_escape(text_val)}</t></is></c>'
            )
        sheet_rows_xml.append(f'    <row r="{row_num}">{"".join(cell_xml_parts)}</row>')

    worksheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
        f'  <dimension ref="{dimension_ref}"/>\n'
        "  <sheetViews>\n"
        '    <sheetView workbookViewId="0">\n'
        '      <pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>\n'
        '      <selection pane="bottomLeft" activeCell="A2" sqref="A2"/>\n'
        "    </sheetView>\n"
        "  </sheetViews>\n"
        "  <sheetData>\n"
        + "\n".join(sheet_rows_xml)
        + "\n  </sheetData>\n"
        f'  <autoFilter ref="{dimension_ref}"/>\n'
        "</worksheet>\n"
    )

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
        '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>\n'
        '  <Default Extension="xml" ContentType="application/xml"/>\n'
        '  <Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>\n'
        '  <Override PartName="/xl/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>\n'
        '  <Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>\n'
        "</Types>\n"
    )

    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>\n'
        "</Relationships>\n"
    )

    safe_sheet_name = _xml_escape(sanitize_xlsx_text(sheet_name)[:31] or SHEET_NAME)
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
        "  <sheets>\n"
        f'    <sheet name="{safe_sheet_name}" sheetId="1" r:id="rId1"/>\n'
        "  </sheets>\n"
        "</workbook>\n"
    )

    workbook_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>\n'
        '  <Relationship Id="rId2" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>\n'
        "</Relationships>\n"
    )

    buffer = io.BytesIO()
    members = (
        ("[Content_Types].xml", content_types_xml),
        ("_rels/.rels", root_rels_xml),
        ("xl/workbook.xml", workbook_xml),
        ("xl/_rels/workbook.xml.rels", workbook_rels_xml),
        ("xl/styles.xml", _styles_xml()),
        ("xl/worksheets/sheet1.xml", worksheet_xml),
    )
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, xml_text in members:
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_DT)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o644 << 16
            zf.writestr(zinfo, xml_text.encode("utf-8"))
    return buffer.getvalue()


def write_switch_xlsx(
    path: str | Path,
    rows: Iterable[Sequence[object]],
    *,
    headers: Sequence[str] = DEFAULT_XLSX_HEADERS,
    sheet_name: str = SHEET_NAME,
) -> Path:
    """Write Switch Status `.xlsx` file to *path* and return `Path(path)`."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(
        build_switch_xlsx_bytes(rows, headers=headers, sheet_name=sheet_name)
    )
    return destination
