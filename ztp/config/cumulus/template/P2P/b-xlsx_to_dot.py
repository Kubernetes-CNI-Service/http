#!/usr/bin/env python3
"""
Usage: python3 b-xlsx_to_dot.py [-y] [--project ABSOLUTE_PROJECT_DIR] [--deployment-scope all|prod|air]
                                    [--air-template FILE] [--os-version VERSION] [--mini]
                                    [--air-link-policy FILE] [--legacy-columns]

The inventory and port mapping come from p2p-rules in the explicitly selected
project, or the active project when --project is omitted. Breakout fanout is inferred globally from all P2P
link rows, including rows whose peer device is ``NA``.

Reads TAN/OOB/SPX sheets from the P2P xlsx file, resolves device ports via the
inventory / port-mapping files plus global splitter inference, and writes DOT topologies plus
an NVIDIA AIR import JSON file under the project's fixed name 99-output-p2p/p2p-air.json (I-031).
The input is always the selected project's p2p.xlsx; its source file may be a link.

Column auto-detection:
  Row 1: section labels (e.g. "Source", "Dest")
  Row 2: column names   (e.g. "name", "port", "HCA/port" …)
  Legacy compatibility: explicit --legacy-columns uses columns 6/7/12/13
  (0-indexed) when detection fails. Without that flag, malformed headers are
  fatal.

Port resolution pipeline per device+port:
  1. Match device name against inventory glob patterns (case-insensitive) → device type
  2. Direct lookup: type+port in port-mapping (e.g. "weka:P2" → "enp13s0np0")
  3. Switch pattern: group every device+base-port globally and infer the
     splitter type (1to1/1to2/1to4/1to8) from all observed suffixes
     → build pattern key (e.g. "1to4#/1/1") → match port-mapping template → substitute "#"
  4. Fallback: return original port label unchanged
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import select
import stat
import sys
import tempfile
from copy import deepcopy
from pathlib import Path

# Resolve the workbook reader before loading project tools. Library callers need
# the actual import failure; the standalone CLI keeps its missing-package message.
try:
    import openpyxl
except ImportError:
    if __name__ != "__main__":
        raise
    print("ERROR: openpyxl not installed. Run: pip3 install openpyxl", file=sys.stderr)
    sys.exit(1)

ZTP_TOOLS_DIR = Path(__file__).resolve().parents[4] / "tools"
if str(ZTP_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(ZTP_TOOLS_DIR))
HTTP_ROOT = Path(__file__).resolve().parents[5]
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))
TOOLS_DIR = HTTP_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from topology_rules import (  # noqa: E402
    load_inventory as _shared_load_inventory,
    resolve_inventory_device_type,
)
from ib_topology_provenance import record_unknown_inventory  # noqa: E402
from device_identity import (  # noqa: E402
    normalize_alias_token as _normalize_alias_token,
    read_device_aliases as _read_device_aliases,
    short_key as _short_key,
)
from deployment_lock import DeploymentLockError, deployment_lock  # noqa: E402
from project_contract import (  # noqa: E402
    AIR_OUTBOUND_ENDPOINT, AIR_UNCONNECTED_ENDPOINT, ActiveProjectPointerError, active_project_dir,
)
from ztp_service_runtime import (  # noqa: E402
    RuntimeContractError,
    stop_native_ztp_monitors,
)

_AUTO_YES = False  # 由 -y 参数设置


def _timed_input(prompt, timeout=10, default=""):
    """Print prompt and wait up to timeout seconds for input.
    Returns default if no input arrives within the timeout.
    -y 模式下直接返回 default，不等待。
    """
    if _AUTO_YES:
        sys.stdout.write(prompt + f"{default}（-y 模式自动确认）\n")
        sys.stdout.flush()
        return default
    sys.stdout.write(prompt)
    sys.stdout.flush()
    try:
        ready, _, _ = select.select([sys.stdin], [], [], timeout)
    except (OSError, ValueError):
        print(f"\n（{timeout}s 内无输入，使用默认值：{default!r}）")
        return default
    if ready:
        try:
            line = sys.stdin.readline()
            return line.rstrip("\n") if line else default
        except EOFError:
            return default
    print(f"\n（{timeout}s 内无输入，使用默认值：{default!r}）")
    return default


# ── xlsx extraction config (delegated to ztp.tools.p2p_standardize) ──────────

SHEET_PREFIXES        = ("TAN", "OOB", "SPX")
FALLBACK_COLS         = [6, 7, 12, 13]
AUXILIARY_SHEET_NAMES = frozenset({"tan fabric", "oob fabric", "oob plan"})
METADATA_SHEET_NAMES  = frozenset({
    "basicdata", "dc floor layout", "nodes", "server profile", "summary", "readme", "cover",
})


def _get_p2p_standardize():
    try:
        from ztp.tools import p2p_standardize
        return p2p_standardize
    except ImportError:
        try:
            import p2p_standardize  # type: ignore[no-redef]
            return p2p_standardize
        except ImportError:
            return None


def _fallback_extract_xlsx_rows(xlsx_path, *, legacy_columns=False):
    """Minimal fallback used only in partial-copy isolated test sandboxes without p2p_standardize."""
    def _cell(row, idx):
        if idx >= len(row) or row[idx] is None:
            return ""
        v = row[idx]
        return str(int(v)) if isinstance(v, float) and v == int(v) else str(v)

    wb = openpyxl.load_workbook(xlsx_path, read_only=True, data_only=True)
    try:
        sheets = [
            s for s in wb.sheetnames
            if s.strip().upper().startswith(SHEET_PREFIXES)
            and s.strip().casefold() not in METADATA_SHEET_NAMES
        ]
        if not sheets:
            print("WARNING: no TAN/OOB sheets found in xlsx", file=sys.stderr)
        records = []
        for sheet_name in sheets:
            ws = wb[sheet_name]
            rows = ws.iter_rows(values_only=True)
            try:
                r1 = [str(c).strip().lower() if c is not None else "" for c in next(rows)]
                r2 = [str(c).strip().lower() if c is not None else "" for c in next(rows)]
            except StopIteration:
                continue
            src_s = next((i for i, v in enumerate(r1) if "source" in v or "src" in v), None)
            dst_s = next((i for i, v in enumerate(r1) if "dest" in v or "dst" in v), None)
            field_cols = None
            header_row_1b = 2
            if src_s is not None and dst_s is not None and src_s < dst_s:
                sn = next((i for i in range(src_s, min(dst_s, len(r2))) if "name" in r2[i] and "port" not in r2[i]), None)
                sp = next((i for i in range(src_s, min(dst_s, len(r2))) if "port" in r2[i]), None)
                dn = next((i for i in range(dst_s, len(r2)) if "name" in r2[i] and "port" not in r2[i]), None)
                dp = next((i for i in range(dst_s, len(r2)) if "port" in r2[i]), None)
                if None not in (sn, sp, dn, dp):
                    field_cols = [sn, sp, dn, dp]
            if field_cols is None:
                # Single-row adjacent (Name, Port, Name, Port) check on row 1
                sides = [i for i, v in enumerate(r1) if "port" in v and i > 0 and "name" in r1[i - 1]]
                if len(sides) >= 2:
                    field_cols = [sides[0] - 1, sides[0], sides[1] - 1, sides[1]]
                    header_row_1b = 1
                    rows = ws.iter_rows(values_only=True)
                    next(rows, None)
            detected_columns = field_cols is not None
            if not detected_columns:
                if sheet_name.strip().casefold() in AUXILIARY_SHEET_NAMES:
                    print(f"INFO: 跳过辅助工作表 {sheet_name}（无 Source/Dest 链路表头）", file=sys.stderr)
                    continue
                if not legacy_columns:
                    raise ValueError(
                        f"sheet {sheet_name}: 表头自动检测失败；仅兼容旧工作簿时显式使用 --legacy-columns"
                    )
                print(f"  WARNING: --legacy-columns 使用固定列 {FALLBACK_COLS}（sheet: {sheet_name}）", file=sys.stderr)
                field_cols = FALLBACK_COLS
            count = 0
            for row_number, row in enumerate(rows, start=header_row_1b + 1):
                if all(v is None for v in row) or (len(row) > 1 and row[1] == "#N/A"):
                    continue
                fields = tuple(_cell(row, i).strip() for i in field_cols)
                if not detected_columns and not all(fields):
                    continue
                s_st = _classify_p2p_endpoint(fields[0], fields[1], context=f"{sheet_name} 第 {row_number} 行 source")
                d_st = _classify_p2p_endpoint(fields[2], fields[3], context=f"{sheet_name} 第 {row_number} 行 destination")
                if s_st == d_st == "empty":
                    continue
                records.append({"sheet": sheet_name, "row": row_number, "fields": fields})
                count += 1
            print(f"  {sheet_name:30s}  {count:4d} rows")
        return records
    finally:
        wb.close()


def _extract_xlsx_rows(xlsx_path, *, legacy_columns=False, devices_csv_path=None, aliases=None):
    """Return validated P2P rows via ztp.tools.p2p_standardize.standardize_p2p_workbook."""
    p2p_std = _get_p2p_standardize()
    if p2p_std is None:
        return _fallback_extract_xlsx_rows(xlsx_path, legacy_columns=legacy_columns)
    model = p2p_std.standardize_p2p_workbook(
        Path(xlsx_path),
        sheet_scope="eth",
        legacy_columns=legacy_columns,
        devices_csv_path=devices_csv_path,
        aliases=aliases,
    )
    for summary in model.sheets:
        if summary.status == "parsed":
            print(f"  {summary.sheet:30s}  {summary.row_count:4d} rows")
    return [
        {
            "sheet": link.sheet,
            "row": link.row,
            "fields": (
                link.src_raw.raw_device,
                link.src_raw.raw_port,
                link.dst_raw.raw_device,
                link.dst_raw.raw_port,
            ),
        }
        for link in model.links
    ]


def extract_xlsx(xlsx_path):
    """Return compatible endpoint tuples while preserving one-sided intent."""
    return [row["fields"] for row in _extract_xlsx_rows(xlsx_path)]


def _scanned_xlsx_sheets(xlsx_path):
    """Return the exact TAN/OOB/SPX sheet names used by extraction diagnostics."""
    workbook = openpyxl.load_workbook(xlsx_path, read_only=True, data_only=True)
    try:
        return [
            name for name in workbook.sheetnames
            if name.strip().upper().startswith(SHEET_PREFIXES)
            and name.strip().casefold() not in METADATA_SHEET_NAMES
        ]
    finally:
        workbook.close()


# ── topology resolution ───────────────────────────────────────────────────────

class _AliasAwareInventoryPatterns(dict):
    """Dict subclass carrying optional `DeviceAliasSnapshot` while preserving `dict` equality."""

    def __init__(self, *args, aliases=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.aliases = aliases


def _alias_equivalents(aliases, raw_dev):
    if aliases is None:
        return ()
    cleaned = str(raw_dev or "").strip()
    norm_tok = _normalize_alias_token(cleaned)
    skey_tok = _short_key(cleaned)
    matched_canonicals = set()
    for tok in (norm_tok, skey_tok):
        if not tok:
            continue
        owner = aliases.alias_to_canonical.get(tok)
        if owner is not None:
            matched_canonicals.add(owner)
        if tok in aliases.canonical_to_aliases:
            matched_canonicals.add(tok)
    if not matched_canonicals and skey_tok:
        for canon, al_set in aliases.canonical_to_aliases.items():
            if _short_key(canon) == skey_tok or any(_short_key(al) == skey_tok for al in al_set):
                matched_canonicals.add(canon)
    equiv = []
    seen = set()
    for canon in sorted(matched_canonicals):
        for item in (canon, *sorted(aliases.canonical_to_aliases.get(canon, ()))):
            if item not in seen:
                seen.add(item)
                equiv.append(item)
    return tuple(equiv)


def load_inventory(path, *, aliases=None):
    patterns, order = _shared_load_inventory(path)
    if aliases is not None:
        patterns = _AliasAwareInventoryPatterns(patterns, aliases=aliases)
    return patterns, order


def load_port_map(path):
    with open(path, encoding="utf-8") as stream:
        return _parse_port_map_rows(stream)


def _parse_port_map_rows(rows):
    direct  = {}
    switch  = {}
    cur_sec = None
    for line in rows:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur_sec = line[1:-1]
            continue
        if cur_sec is None or "," not in line:
            continue
        pattern, os_name = line.split(",", 1)
        pattern, os_name = pattern.strip(), os_name.strip()
        if "#" in pattern:
            switch[f"{cur_sec}:{pattern}"] = os_name
        else:
            direct[f"{cur_sec}:{pattern}"] = os_name
    return direct, switch


def get_device_type(dev, inv_patterns, type_order, *, aliases=None):
    role = resolve_inventory_device_type(dev, inv_patterns, type_order)
    eff_aliases = aliases if aliases is not None else getattr(inv_patterns, "aliases", None)
    if role != "unknown" or eff_aliases is None:
        return role
    for eq in _alias_equivalents(eff_aliases, dev):
        cand_role = resolve_inventory_device_type(eq, inv_patterns, type_order)
        if cand_role != "unknown":
            return cand_role
    return "unknown"


_PLACEHOLDER_DEVICES = {
    "", "-", "na", "n/a", "#n/a", "#ref!", "#value!", "#name?",
    "#div/0!", "#num!", "#null!", "#error!", "#getting_data",
    "none", "null", "empty",
}


def _placeholder_device(name):
    """Return True for peer placeholders that must not enter DOT output."""
    return str(name or "").strip().casefold() in _PLACEHOLDER_DEVICES


def _classify_p2p_endpoint(device, port, *, context):
    """Classify a device+port pair as real or intentionally empty.

    Historical workbooks use blank/blank, Empty/blank, and Empty/Empty.  The
    two cells form one endpoint: mixing a real value with an empty token is an
    incomplete record and must never be silently discarded.
    """
    device_empty = _placeholder_device(device)
    port_empty = _placeholder_device(port)
    if device_empty and port_empty:
        return "empty"
    if not device_empty and not port_empty:
        return "real"
    raise ValueError(
        f"{context} 端点只填写了一部分: device={str(device)!r}, "
        f"port={str(port)!r}"
    )


_VALID_SPLITTER_MODES = {
    "1to1": "1to1",
    "1x": "1to1",
    "1to2": "1to2",
    "2x": "1to2",
    "1to4": "1to4",
    "4x": "1to4",
    "1to8": "1to8",
    "8x": "1to8",
}


def _normalize_splitter_port_tokens(raw_port):
    tok = str(raw_port or "").strip()
    if not tok:
        return ()
    if tok == "*":
        return ("*",)
    m = re.fullmatch(r"(?:swp)?(\d+)(?:-(\d+))?", tok, re.IGNORECASE)
    if m:
        start = int(m.group(1))
        end = int(m.group(2) or m.group(1))
        if start <= end and end - start <= 256:
            return tuple(str(n) for n in range(start, end + 1))
    cleaned = re.sub(r"^swp", "", tok, flags=re.IGNORECASE)
    return (cleaned.casefold(),)


def _load_explicit_splitters(splitter_path):
    """Load `p2p-rules/03-splitter.log` into `(explicit_exact, explicit_default)`."""
    exact = {}
    defaults = {}
    if splitter_path is None or not os.path.isfile(splitter_path):
        return exact, defaults
    with open(splitter_path, encoding="utf-8-sig", newline="") as stream:
        for raw_line in stream:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # Support `device:swp63=2x,swp64=2x` compact form as well as CSV `device,port,1to4`
            if ":" in line and "=" in line and not line.startswith("["):
                dev_part, rest = line.split(":", 1)
                dev_clean = dev_part.strip()
                if not dev_clean:
                    continue
                dev_keys = {dev_clean.casefold(), _short_key(dev_clean)} - {""}
                for assign in rest.split(","):
                    assign = assign.strip()
                    if "=" not in assign:
                        continue
                    p_tok, r_tok = (x.strip() for x in assign.split("=", 1))
                    norm_mode = _VALID_SPLITTER_MODES.get(r_tok.casefold())
                    if norm_mode is None:
                        continue
                    for p_norm in _normalize_splitter_port_tokens(p_tok):
                        for dk in dev_keys:
                            if p_norm == "*":
                                defaults[dk] = norm_mode
                            else:
                                exact[(dk, p_norm)] = norm_mode
                continue
            parts = next(csv.reader([raw_line]))
            if len(parts) < 3:
                continue
            device, port, splitter = (part.strip() for part in parts[:3])
            norm_mode = _VALID_SPLITTER_MODES.get(splitter.casefold())
            if not device or norm_mode is None:
                continue
            dev_keys = {device.casefold(), _short_key(device)} - {""}
            for p_norm in _normalize_splitter_port_tokens(port):
                for dk in dev_keys:
                    if p_norm == "*":
                        defaults[dk] = norm_mode
                    else:
                        exact[(dk, p_norm)] = norm_mode
    return exact, defaults


def _extract_csv_breakout_subports(csv_file):
    """Extract `{hostname: {base_port_str: set_of_sub_indices}}` for Cumulus rows in `02-devices_config.csv`."""
    subports_by_host = {}
    if not csv_file or not os.path.isfile(csv_file):
        return subports_by_host
    try:
        with open(csv_file, newline="", encoding="utf-8-sig") as stream:
            reader = csv.reader(stream)
            header = [str(v).strip().casefold() for v in next(reader, [])]
            if "hostname" not in header or "type" not in header:
                return subports_by_host
            h_idx = header.index("hostname")
            t_idx = header.index("type")
            p_idxs = [
                idx for idx, name in enumerate(header)
                if name in {"bgp_ports", "bond_ports", "peerlink_ports", "vlan_ports"}
            ]
            for row in reader:
                if not row:
                    continue
                host = row[h_idx].strip() if h_idx < len(row) else ""
                dtype = row[t_idx].strip().casefold() if t_idx < len(row) else "eth"
                if not host or dtype not in {"eth", "eth_spx", "spx", "spx_leaf", "spx_spine"}:
                    continue
                host_map = subports_by_host.setdefault(host, {})
                for col_idx in p_idxs:
                    spec = row[col_idx].strip() if col_idx < len(row) else ""
                    if not spec or spec.upper() == "NA":
                        continue
                    for token in re.split(r"[|/]", spec):
                        token = token.strip()
                        if not token:
                            continue
                        if re.fullmatch(r"(?:bond\d+s\d+){2,}", token, re.IGNORECASE):
                            for base_s, sub_s in re.findall(r"bond(\d+)s(\d+)", token, re.IGNORECASE):
                                host_map.setdefault(str(int(base_s)), set()).add(int(sub_s))
                            continue
                        m = re.fullmatch(
                            r"(?:bond|swp)(\d+)(?:-(\d+))?s(\d+)(?:-(\d+))?",
                            token,
                            re.IGNORECASE,
                        )
                        if not m:
                            continue
                        p_start, p_end, s_start, s_end = m.groups()
                        p0, p1 = int(p_start), int(p_end or p_start)
                        s0, s1 = int(s_start), int(s_end or s_start)
                        if p1 < p0 or s1 < s0:
                            continue
                        for p_num in range(p0, p1 + 1):
                            host_map.setdefault(str(p_num), set()).update(range(s0, s1 + 1))
    except Exception:
        return {}
    return subports_by_host


def infer_splitter_profiles(records, inv_patterns, type_order,
                            port_direct, port_switch, *,
                            explicit_exact=None, explicit_default=None,
                            configured_subports=None):
    """Infer breakout fanout for every device/base-port from all P2P rows, `03-splitter.log`, and CSV ranges.

    A breakout is valid even when only some lanes have physical peers in P2P.
    Its notation determines the hardware breakout mode; absent lanes are later
    represented as unconnected AIR interfaces and are not validation errors.
    A row whose peer device is ``NA`` still contributes its real endpoint.
    """
    explicit_exact = dict(explicit_exact or {})
    explicit_default = dict(explicit_default or {})
    configured_subports = dict(configured_subports or {})
    grouped = {}
    unsplit = set()
    display_names = {}
    p2p_switch_keys = set()
    warnings = []
    switch_types = {
        key.split(":", 1)[0] for key in port_switch if ":" in key
    }

    def _lookup_explicit(dev_name, base_port):
        d_cf = str(dev_name).casefold()
        d_sk = _short_key(dev_name)
        b_cf = str(base_port).casefold()
        for dk in (d_cf, d_sk):
            if dk and (dk, b_cf) in explicit_exact:
                return explicit_exact[(dk, b_cf)]
        for dk in (d_cf, d_sk):
            if dk and dk in explicit_default:
                return explicit_default[dk]
        return None

    def _lookup_explicit_exact_only(dev_name, base_port):
        d_cf = str(dev_name).casefold()
        d_sk = _short_key(dev_name)
        b_cf = str(base_port).casefold()
        for dk in (d_cf, d_sk):
            if dk and (dk, b_cf) in explicit_exact:
                return explicit_exact[(dk, b_cf)]
        return None

    profiles = {}

    for record in records:
        for dev, port in ((record[0], record[1]), (record[2], record[3])):
            if _placeholder_device(dev):
                continue
            dev_type = get_device_type(dev, inv_patterns, type_order)
            if dev_type not in switch_types or f"{dev_type}:{port}" in port_direct:
                continue
            dev_cf = str(dev).casefold()
            p2p_switch_keys.add(dev_cf)
            parts = [part.strip() for part in str(port).split("/")]
            base = parts[0]
            key = (dev_cf, base)
            display_names.setdefault(key, str(dev))
            if re.fullmatch(r"\d+", base):
                exp_mode = _lookup_explicit_exact_only(dev, base) if len(parts) == 1 else _lookup_explicit(dev, base)
                if exp_mode is not None:
                    if exp_mode in {"1to2", "1to4", "1to8"}:
                        profiles[key] = exp_mode
                    continue
            if len(parts) == 1:
                unsplit.add(key)
                continue
            suffix = tuple(parts[1:])
            grouped.setdefault(key, set()).add(suffix)

    for key, suffixes in sorted(
        grouped.items(),
        key=lambda item: (_natural_key(item[0][0]), _natural_key(item[0][1])),
    ):
        dev, base = display_names[key], key[1]
        if key in unsplit:
            warnings.append(
                f"{dev}:{base} 同时出现未拆分端口和拆分支路；保留原始端口名"
            )
            continue
        depths = {len(suffix) for suffix in suffixes}
        if len(depths) != 1 or next(iter(depths)) not in {1, 2}:
            pretty = ", ".join("/".join(value) for value in sorted(suffixes))
            warnings.append(
                f"{dev}:{base} 拆分编号层级冲突或不受支持：{pretty}；保留原始端口名"
            )
            continue

        depth = next(iter(depths))
        try:
            numeric = [tuple(int(part) for part in suffix) for suffix in suffixes]
        except ValueError:
            pretty = ", ".join("/".join(value) for value in sorted(suffixes))
            warnings.append(
                f"{dev}:{base} 包含非数字拆分编号：{pretty}；保留原始端口名"
            )
            continue

        if depth == 1:
            splitter_type = "1to2"
            valid = all(1 <= value[0] <= 2 for value in numeric)
        else:
            valid = all(
                1 <= value[0] <= 2 and 1 <= value[1] <= 4
                for value in numeric
            )
            splitter_type = (
                "1to8" if any(value[1] > 2 for value in numeric) else "1to4"
            )
        if not valid:
            pretty = ", ".join("/".join(value) for value in sorted(suffixes))
            warnings.append(
                f"{dev}:{base} 拆分编号超出支持范围：{pretty}；保留原始端口名"
            )
            continue

        profiles[key] = splitter_type
        dev_type = get_device_type(dev, inv_patterns, type_order)
        unsupported = [
            f"{base}/{'/'.join(suffix)}"
            for suffix in sorted(suffixes)
            if f"{dev_type}:{splitter_type}#/{'/'.join(suffix)}" not in port_switch
        ]
        if unsupported:
            warnings.append(
                f"{dev}:{base} 的 {splitter_type} 缺少端口映射："
                + ", ".join(unsupported)
            )

    def _resolve_target_dev_key(raw_host):
        h_cf = str(raw_host).casefold()
        if h_cf in p2p_switch_keys:
            return h_cf
        h_sk = _short_key(raw_host)
        if h_sk:
            matches = [
                pk for pk in sorted(p2p_switch_keys)
                if pk == h_sk or pk.endswith("-" + h_sk) or _short_key(pk) == h_sk
            ]
            if len(matches) == 1:
                return matches[0]
        return h_cf

    # Apply explicit_exact rules on active P2P/CSV Ethernet switches (e.g. `border-01:swp63=2x` with `63s0` P2P rows)
    active_host_tokens = set(p2p_switch_keys) | {h.casefold() for h in configured_subports}
    for (rule_dev_k, rule_base), rule_mode in sorted(explicit_exact.items()):
        if not re.fullmatch(r"\d+", rule_base) or rule_mode not in {"1to2", "1to4", "1to8"}:
            continue
        matched_owners = [
            cand for cand in sorted(active_host_tokens)
            if cand == rule_dev_k or _short_key(cand) == rule_dev_k or cand.endswith("-" + rule_dev_k)
        ]
        for owner_cand in matched_owners:
            target_dk = _resolve_target_dev_key(owner_cand)
            profiles.setdefault((target_dk, rule_base), rule_mode)

    # Supplement uncabled configured breakout ports from `03-splitter.log` or unambiguous full subport ranges (`s0-1`/`s0-3`/`s0-7`)
    for csv_host, port_subs_map in sorted(configured_subports.items(), key=lambda it: _natural_key(it[0])):
        target_dk = _resolve_target_dev_key(csv_host)
        for base_num, subs_set in sorted(port_subs_map.items(), key=lambda it: _natural_key(it[0])):
            if not re.fullmatch(r"\d+", base_num):
                continue
            pkey = (target_dk, base_num)
            if pkey in profiles:
                continue
            exp_m = _lookup_explicit(csv_host, base_num) or _lookup_explicit(target_dk, base_num)
            if exp_m in {"1to2", "1to4", "1to8"}:
                profiles[pkey] = exp_m
                continue
            if pkey in unsplit:
                continue
            if subs_set == {0, 1}:
                profiles[pkey] = "1to2"
            elif subs_set == {0, 1, 2, 3}:
                profiles[pkey] = "1to4"
            elif subs_set == {0, 1, 2, 3, 4, 5, 6, 7}:
                profiles[pkey] = "1to8"

    return profiles, warnings


def resolve_port(dev, port, inv_patterns, type_order, port_direct, port_switch,
                 splitter_profiles):
    dev_type  = get_device_type(dev, inv_patterns, type_order)
    key       = f"{dev_type}:{port}"
    if key in port_direct:
        return port_direct[key]

    base_port = port.split("/")[0]
    splitter_type = splitter_profiles.get((str(dev).casefold(), base_port))
    if "/" in port and splitter_type is None:
        return port
    if splitter_type is None:
        splitter_type = "1to1"

    if "/" in port:
        pattern_key = f"{splitter_type}#/{port.split('/', 1)[1]}"
    else:
        pattern_key = f"{splitter_type}#"

    key = f"{dev_type}:{pattern_key}"
    if key in port_switch:
        return port_switch[key].replace("#", base_port)

    return port


def _resolved_physical_links(
    records, *, inv_patterns, type_order, port_direct, port_switch,
    splitter_profiles,
):
    """Resolve only two-sided physical links for LLDPQ/AIR topology output."""
    resolved = []
    ztp_bmc_endpoints = set()
    for src_dev, src_port, dst_dev, dst_port in records:
        if _placeholder_device(src_dev) or _placeholder_device(dst_dev):
            continue
        src_os = resolve_port(
            src_dev, src_port, inv_patterns, type_order,
            port_direct, port_switch, splitter_profiles,
        )
        dst_os = resolve_port(
            dst_dev, dst_port, inv_patterns, type_order,
            port_direct, port_switch, splitter_profiles,
        )
        if (_air_is_retained_server(src_dev)
                and "bmc" in str(src_port).strip().casefold()):
            ztp_bmc_endpoints.add((str(src_dev).casefold(), src_os.casefold()))
        if (_air_is_retained_server(dst_dev)
                and "bmc" in str(dst_port).strip().casefold()):
            ztp_bmc_endpoints.add((str(dst_dev).casefold(), dst_os.casefold()))
        resolved.append((src_dev, src_os, dst_dev, dst_os))
    return resolved, ztp_bmc_endpoints


def _complete_splitter_interface_inventory(
    records, splitter_profiles, inv_patterns, type_order, port_direct, port_switch
):
    """Return every hardware lane for each inferred breakout mode.

    P2P may intentionally connect only part of a breakout. The regular LLDPQ
    edge list contains only real links, while AIR JSON must still expose the
    other lanes as unconnected so full production YAML can be applied.
    """
    suffixes = {
        "1to2": [(str(lane),) for lane in range(1, 3)],
        "1to4": [
            (str(group), str(lane))
            for group in range(1, 3) for lane in range(1, 3)
        ],
        "1to8": [
            (str(group), str(lane))
            for group in range(1, 3) for lane in range(1, 5)
        ],
    }
    display_names = {}
    for record in records:
        for device, _port in ((record[0], record[1]), (record[2], record[3])):
            if not _placeholder_device(device):
                display_names.setdefault(str(device).casefold(), str(device))

    inventory = {}
    for (device_key, base), splitter_type in splitter_profiles.items():
        device = display_names.get(device_key, device_key)
        for suffix in suffixes[splitter_type]:
            raw_port = f"{base}/{'/'.join(suffix)}"
            interface = resolve_port(
                device, raw_port, inv_patterns, type_order,
                port_direct, port_switch, splitter_profiles,
            )
            inventory.setdefault(device, set()).add(interface)
    return inventory


def _configured_bond_member_inventory(csv_file):
    """Return every physical switch port referenced by production config.

    In addition to bond members, BGP, peerlink and every repeated VLAN-port
    column can require breakout lanes that have no physical P2P peer.  These
    ports must still exist in AIR before the full production YAML is applied.
    """
    inventory = {}
    if not os.path.isfile(csv_file):
        return inventory
    with open(csv_file, newline="", encoding="utf-8-sig") as stream:
        reader = csv.reader(stream)
        try:
            header = [str(value).strip().casefold() for value in next(reader)]
        except StopIteration:
            return inventory
        try:
            hostname_index = header.index("hostname")
            type_index = header.index("type")
        except ValueError as error:
            raise ValueError(
                f"{csv_file}: missing hostname/type header"
            ) from error
        port_indexes = [
            index for index, name in enumerate(header)
            if name in {"bgp_ports", "bond_ports", "peerlink_ports", "vlan_ports"}
        ]
        for row_number, row in enumerate(reader, 2):
            device = row[hostname_index].strip() if hostname_index < len(row) else ""
            device_type = (
                row[type_index].strip().casefold() if type_index < len(row) else ""
            )
            if not device or device_type == "air":
                continue
            for column_index in port_indexes:
                spec = row[column_index].strip() if column_index < len(row) else ""
                if not spec or spec.upper() == "NA":
                    continue
                for token in re.split(r"[|/]", spec):
                    token = token.strip()
                    if not token:
                        continue
                    # Schema v2 compact local-bond syntax uses one ``bond``
                    # prefix followed by ``b``-separated member numbers, for
                    # example bond49b51b53 -> swp49 + swp51 + swp53.
                    if re.fullmatch(r"bond\d+(?:b\d+)+", token, re.IGNORECASE):
                        for member in re.findall(r"\d+", token):
                            inventory.setdefault(device, set()).add(
                                f"swp{member}"
                            )
                        continue
                    # A local bond may concatenate multiple member numbers in
                    # its name (for example bond50bond52 -> swp50 + swp52).
                    if re.fullmatch(r"(?:bond\d+(?:s\d+)?){2,}", token):
                        for member in re.findall(r"bond(\d+(?:s\d+)?)", token):
                            inventory.setdefault(device, set()).add(
                                f"swp{member}"
                            )
                        continue
                    match = re.fullmatch(
                        r"(?:bond|swp)(\d+)(?:-(\d+))?"
                        r"(?:s(\d+)(?:-(\d+))?)?",
                        token,
                        re.IGNORECASE,
                    )
                    if not match:
                        # Non-physical aggregate aliases do not define switch
                        # hardware ports and are intentionally ignored.
                        if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", token):
                            continue
                        raise ValueError(
                            f"{csv_file}:{row_number}: unsupported port "
                            f"token {token!r}"
                        )
                    port_start, port_end, lane_start, lane_end = match.groups()
                    first_port = int(port_start)
                    last_port = int(port_end or port_start)
                    if last_port < first_port:
                        raise ValueError(
                            f"{csv_file}:{row_number}: reversed bond range {token!r}"
                        )
                    for port in range(first_port, last_port + 1):
                        if lane_start is None:
                            inventory.setdefault(device, set()).add(f"swp{port}")
                            continue
                        first_lane = int(lane_start)
                        last_lane = int(lane_end or lane_start)
                        if last_lane < first_lane:
                            raise ValueError(
                                f"{csv_file}:{row_number}: reversed bond lane "
                                f"range {token!r}"
                            )
                        for lane in range(first_lane, last_lane + 1):
                            inventory.setdefault(device, set()).add(
                                f"swp{port}s{lane}"
                            )
    return inventory


def _merge_port_inventories(*inventories):
    merged = {}
    for inventory in inventories:
        for device, interfaces in inventory.items():
            merged.setdefault(device, set()).update(interfaces)
    return merged


# ── main ──────────────────────────────────────────────────────────────────────

SCRIPT_DIR        = os.path.dirname(os.path.abspath(__file__))

DEFAULT_INV       = os.path.join(SCRIPT_DIR, "01-inventory.log")
DEFAULT_PORT_MAP  = os.path.join(SCRIPT_DIR, "02-port-mapping.log")
DEVICES_CONFIG    = os.path.abspath(
    os.path.join(SCRIPT_DIR, "..", "02-devices_config.csv")
)
LLDPQ_TEMPLATE    = os.path.join(SCRIPT_DIR, "lldpq-template.dot")
AIR_JSON_TEMPLATE = os.path.join(SCRIPT_DIR, "air-template-no-oob.json")
_MINI_AIR_DEVICES_NAME = "04-air-mini-devices.txt"
_AIR_DEFAULT_OS_VERSION = "5.16.4"
_AIR_OS_VERSION_RE = re.compile(
    r"^[0-9][0-9A-Za-z]{0,31}(?:[._+-][0-9A-Za-z]{1,32})*$"
)
_MAX_AIR_POLICY_BYTES = 1024 * 1024
_MAX_AIR_POLICY_REWRITES = 256


def _usage():
    return (
        f"Usage: {sys.argv[0]} [-y | --yes] [--project-dir DIR | --project ABSOLUTE_PROJECT_DIR] "
        "[--deployment-scope all|prod|air | --prod | --air] "
        "[--air-template FILE] "
        "[--os-version VERSION] [--air-link-policy FILE] "
        "[--mini [DEVICES.txt]] [--p2p-legacy-columns | --legacy-columns]"
    )


def _parse_cli_args(args):
    """Parse value options without weakening unknown-option checks."""
    air_template = None  # the selected project's default, unless explicitly overridden
    project = None
    os_version = None
    air_link_policy = None
    mini_devices = None
    deployment_scope = "all"
    seen = set()
    index = 0
    while index < len(args):
        argument = args[index]
        if argument in ("--prod", "--air"):
            option = "--deployment-scope"
            value = argument[2:]
        elif argument == "--mini":
            option = argument
            if index + 1 < len(args) and not args[index + 1].startswith("-"):
                value = args[index + 1]
                index += 1
            else:
                value = _MINI_AIR_DEVICES_NAME
        elif argument in {
            "--air-template", "--os-version", "--air-link-policy",
            "--deployment-scope", "--project", "--project-dir",
        }:
            option = argument
            index += 1
            if index >= len(args) or not args[index]:
                raise ValueError(f"{option} requires a non-empty value")
            value = args[index]
        elif argument.startswith("--project="):
            option = "--project"
            value = argument.split("=", 1)[1]
            if not value:
                raise ValueError("--project requires a non-empty value")
        elif argument.startswith("--project-dir="):
            option = "--project-dir"
            value = argument.split("=", 1)[1]
            if not value:
                raise ValueError("--project-dir requires a non-empty value")
        elif argument.startswith("--air-template="):
            option = "--air-template"
            value = argument.split("=", 1)[1]
            if not value:
                raise ValueError("--air-template requires a non-empty value")
        elif argument.startswith("--os-version="):
            option = "--os-version"
            value = argument.split("=", 1)[1]
            if not value:
                raise ValueError("--os-version requires a non-empty value")
        elif argument.startswith("--air-link-policy="):
            option = "--air-link-policy"
            value = argument.split("=", 1)[1]
            if not value:
                raise ValueError(
                    "--air-link-policy requires a non-empty value"
                )
        elif argument.startswith("--mini="):
            option = "--mini"
            value = argument.split("=", 1)[1]
            if not value:
                raise ValueError("--mini requires a non-empty .txt value")
        elif argument.startswith("--deployment-scope="):
            option = "--deployment-scope"
            value = argument.split("=", 1)[1]
            if not value:
                raise ValueError(
                    "--deployment-scope requires all, prod, or air"
                )
        else:
            raise ValueError(f"unknown argument: {argument}")
        norm_seen = "--project" if option in {"--project", "--project-dir"} else option
        if norm_seen in seen:
            raise ValueError(f"duplicate argument: {option}")
        seen.add(norm_seen)
        if option == "--project":
            if not Path(value).is_absolute():
                raise ValueError("--project requires an absolute project directory")
            project = value
        elif option == "--project-dir":
            project = os.path.abspath(os.path.expanduser(value))
        elif option == "--air-template":
            air_template = value
        elif option == "--os-version":
            os_version = value
        elif option == "--air-link-policy":
            air_link_policy = value
        elif option == "--deployment-scope":
            deployment_scope = value
        else:
            if Path(value).suffix.casefold() != ".txt":
                raise ValueError("--mini device list must use a .txt filename")
            mini_devices = value
        index += 1
    if deployment_scope not in {"all", "prod", "air"}:
        raise ValueError(
            f"unsupported deployment scope: {deployment_scope!r}"
        )
    if mini_devices is not None and deployment_scope != "air":
        raise ValueError("--mini requires --deployment-scope air")
    return (
        air_template, os_version, air_link_policy, mini_devices,
        deployment_scope, project,
    )


def _validate_air_os_version(value):
    """Return a DOT-safe AIR Cumulus version or reject it fail closed."""
    version = str(value or "").strip()
    if len(version) > 96 or not _AIR_OS_VERSION_RE.fullmatch(version):
        raise ValueError(
            f"AIR OS version {version!r} is invalid; expected a version such as 5.18"
        )
    return version


def required_input_paths(*, project_map=None, air_template=None, air_link_policy=None):
    """List CLI prerequisites for its already selected project, or P1's active project.

    This returns names, not authority to convert or publish. The CLI still
    binds the workbook and rechecks its identity and the original rule snapshot.
    """
    if project_map is None:
        from tools.p2p_project_rules import read_project_port_map
        project_map = read_project_port_map(HTTP_ROOT)
    project = project_map.project
    rules = project / "p2p-rules"
    paths = [str(project / "p2p.xlsx"), str(rules / "01-inventory.log"),
             str(rules / "02-port-mapping.log"),
             str(rules / "air-template-no-oob.json") if air_template is None else air_template,
             str(rules / "lldpq-template.dot"), str(project / "02-devices_config.csv")]
    if air_link_policy is not None:
        paths.append(air_link_policy)
    return paths


def _missing_required_files(paths):
    """Return required inputs that are missing or are not regular files."""
    return [path for path in paths if not os.path.isfile(path)]


def _lldpq_header(template_file):
    """Return the /* ... */ comment block from the lldpq template."""
    lines, in_comment = [], False
    try:
        with open(template_file, encoding="utf-8") as f:
            for line in f:
                if line.strip().startswith("/*"):
                    in_comment = True
                if in_comment:
                    lines.append(line)
                    if line.strip().endswith("*/"):
                        break
    except OSError:
        pass
    return "".join(lines)


def _source_workbook_stem(xlsx_path):
    """Return the real workbook stem even when the fixed input is a symlink."""
    real_path = os.path.realpath(xlsx_path)
    return os.path.splitext(os.path.basename(real_path))[0]


def _remove_stale_workbook_outputs(output_file):
    """Remove only the prior primary artifacts for this exact workbook."""
    stale_paths = (output_file, _description_intent_path(output_file),
                   _splitter_profiles_path(output_file))
    for stale_path in stale_paths:
        try:
            os.unlink(stale_path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(
                f"无法移除旧拓扑产物 {stale_path}: {exc}"
            ) from exc


# ── topology sort ─────────────────────────────────────────────────────────────
# Priority order: fw, oobofoob, border, oob-core, oob-spine, oob-leaf,
#                 tan-spine, tan-leaf, (everything else = servers)

def _natural_key(s):
    """Split string into (text, int, text, int, ...) for natural sort order."""
    return [int(c) if c.isdigit() else c.lower() for c in re.split(r'(\d+)', s)]


def _dev_rank(name):
    """Return numeric sort rank for a device name.

    Order: fw → oobofoob-spine → oobofoob-leaf → border →
           oob-core → oob-spine → oob-leaf → tan-spine → tan-leaf → other
    """
    n = name.lower()
    if re.search(r'\bfw\b|^fw|-fw\d', n):             return 0
    if "oobofoob" in n and "spine" in n:               return 1
    if "oobofoob" in n:                                return 2   # oobofoob-leaf
    if "border" in n:                                  return 3
    if "oob" in n and "core" in n:                     return 4
    if "oob" in n and "spine" in n:                    return 5
    if "oob" in n and "leaf" in n:                     return 6
    if "tan" in n and "spine" in n:                    return 7
    if "tan" in n and "leaf" in n:                     return 8
    return 9   # servers / unknown


def _normalize_edge(src, sp, dst, dp):
    """Return edge with higher-priority (lower rank) device first.
    Ties broken by device name alphabetically.
    """
    ra, rb = _dev_rank(src), _dev_rank(dst)
    if ra < rb or (ra == rb and _natural_key(src) <= _natural_key(dst)):
        return src, sp, dst, dp
    return dst, dp, src, sp


def _edge_sort_key(edge):
    """Sort key for a (src, src_port, dst, dst_port) edge tuple.

    Sort by (src_rank, dst_rank) first so edges are grouped by device-type pair,
    then by device names and ports within each group.
    """
    src, sp, dst, dp = _normalize_edge(*edge)
    return (_dev_rank(src), _dev_rank(dst), _natural_key(src), _natural_key(sp), _natural_key(dst), _natural_key(dp))


_SAFE_AIR_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")


def _validate_dot_token(value, *, context):
    """Reject workbook text that can terminate a quoted DOT identifier."""
    text = str(value)
    if not text or any(character in text for character in ('"', "\\", "\r", "\n", "\0")):
        raise ValueError(f"{context} 含不安全 DOT 字符: {text!r}")
    if any(ord(character) < 32 for character in text):
        raise ValueError(f"{context} 含控制字符: {text!r}")
    return text


def _normalized_device_name(name):
    """Return the comparison identity used for P2P device endpoints."""
    return str(name or "").strip().casefold()


def _find_duplicate_or_conflicting_links(
    records, *, allowed_self_link_indices=(),
):
    """Return indices and messages for unsafe P2P link records.

    Besides repeated links and reused ports, a record whose two endpoint
    device names normalize to the same identity is always invalid, even when
    the ports differ.  Self-link diagnostics contain only that record number
    and its two endpoints.
    """
    port_peer = {}   # (normalized device, port) -> (idx, peer device, peer port)
    link_seen = {}   # frozenset endpoint pair -> first idx
    conflict_indices = set()
    messages = []
    allowed_self_link_indices = set(allowed_self_link_indices)

    for idx, (src_dev, src_port, dst_dev, dst_port) in enumerate(records):
        src_name = _normalized_device_name(src_dev)
        dst_name = _normalized_device_name(dst_dev)

        if (not _placeholder_device(src_dev)
                and not _placeholder_device(dst_dev)
                and src_name == dst_name
                and idx not in allowed_self_link_indices):
            messages.append(
                f"  [自连接] 记录 #{idx+1}: "
                f"{str(src_dev).strip()}:{str(src_port).strip()} -- "
                f"{str(dst_dev).strip()}:{str(dst_port).strip()}"
            )
            conflict_indices.add(idx)
            continue

        link_key = frozenset({
            (src_name, src_port),
            (dst_name, dst_port),
        })

        # Case 1: exact duplicate link
        if link_key in link_seen:
            first = link_seen[link_key]
            messages.append(
                f"  [重复链路] {src_dev}:{src_port} -- {dst_dev}:{dst_port}"
                f"  (记录 #{first+1} 与 #{idx+1})"
            )
            conflict_indices.add(first)
            conflict_indices.add(idx)
        else:
            link_seen[link_key] = idx

        # Case 2: same port -> different peer
        for (dev, port), (peer_dev, peer_port) in [
            ((src_dev, src_port), (dst_dev, dst_port)),
            ((dst_dev, dst_port), (src_dev, src_port)),
        ]:
            if _placeholder_device(dev):
                continue
            ep_key = (_normalized_device_name(dev), port)
            if ep_key in port_peer:
                first_idx, first_peer_dev, first_peer_port = port_peer[ep_key]
                if (
                    _normalized_device_name(first_peer_dev), first_peer_port
                ) != (_normalized_device_name(peer_dev), peer_port):
                    messages.append(
                        f"  [端口冲突] {dev}:{port}"
                        f"  记录 #{first_idx+1}: -- "
                        f"{first_peer_dev}:{first_peer_port}"
                        f"  记录 #{idx+1}: -- {peer_dev}:{peer_port}"
                    )
                    conflict_indices.add(first_idx)
                    conflict_indices.add(idx)
            else:
                port_peer[ep_key] = (idx, peer_dev, peer_port)

    return conflict_indices, messages


_DESCRIPTION_INTENT_SCHEMA_VERSION = 1
_DESCRIPTION_INTENT_SUFFIX = "-description-intent.json"


def _description_intent_path(lldpq_file):
    path = Path(lldpq_file)
    suffix = "-lldpq.dot"
    if not path.name.endswith(suffix):
        raise ValueError(f"LLDPQ filename must end with {suffix}: {path}")
    return path.with_name(path.name[:-len(suffix)] + _DESCRIPTION_INTENT_SUFFIX)


def _resolved_intent_endpoint(
    device, port, inv_patterns, type_order, port_direct, port_switch,
    splitter_profiles,
):
    return (
        str(device).strip(),
        resolve_port(
            str(device).strip(), str(port).strip(), inv_patterns, type_order,
            port_direct, port_switch, splitter_profiles,
        ),
    )


def _build_description_intent_document(
    source_rows, *, inv_patterns, type_order, port_direct, port_switch,
    splitter_profiles, lldpq_bytes, source_workbook,
):
    """Build one-sided P2P intent without adding fake physical DOT edges."""
    physical_endpoints = {}
    empty_endpoints = {}
    for source_row in source_rows:
        sheet = source_row["sheet"]
        row_number = source_row["row"]
        fields = source_row["fields"]
        if not isinstance(fields, (list, tuple)) or len(fields) != 4:
            raise ValueError(f"{sheet} row {row_number} must contain four P2P fields")
        source_state = _classify_p2p_endpoint(
            fields[0], fields[1], context=f"{sheet} row {row_number} source",
        )
        destination_state = _classify_p2p_endpoint(
            fields[2], fields[3],
            context=f"{sheet} row {row_number} destination",
        )
        states = (source_state, destination_state)
        if states == ("empty", "empty"):
            continue
        for endpoint_index in (0, 2):
            if states[endpoint_index // 2] != "real":
                continue
            device, port = _resolved_intent_endpoint(
                fields[endpoint_index], fields[endpoint_index + 1],
                inv_patterns, type_order, port_direct, port_switch,
                splitter_profiles,
            )
            key = (device.casefold(), port.casefold())
            location = f"{sheet} row {row_number}"
            if states == ("real", "real"):
                physical_endpoints.setdefault(key, location)
                continue
            if not _is_eth_sw(device, inv_patterns, type_order):
                continue
            if key in empty_endpoints:
                raise ValueError(
                    f"duplicate P2P empty endpoint {device}:{port}: "
                    f"{empty_endpoints[key]['sheet']} row "
                    f"{empty_endpoints[key]['row']} and {location}"
                )
            empty_endpoints[key] = {
                "device": device,
                "port": port,
                "source_port": str(fields[endpoint_index + 1]).strip(),
                "sheet": sheet,
                "row": row_number,
            }

    for key, endpoint in empty_endpoints.items():
        if key not in physical_endpoints:
            continue
        raise ValueError(
            f"{endpoint['device']}:{endpoint['port']} P2P 空对端 "
            f"{endpoint['sheet']} row {endpoint['row']} 与真实对端 "
            f"{physical_endpoints[key]} 冲突"
        )

    return {
        "schema_version": _DESCRIPTION_INTENT_SCHEMA_VERSION,
        "source_workbook": Path(source_workbook).name,
        "lldpq_sha256": hashlib.sha256(lldpq_bytes).hexdigest(),
        "empty_endpoints": sorted(
            empty_endpoints.values(),
            key=lambda item: (
                _natural_key(item["device"]), _natural_key(item["port"]),
                item["sheet"], item["row"],
            ),
        ),
    }


def _write_description_intent(lldpq_file, document, *, bytes_only=False):
    destination = _description_intent_path(lldpq_file)
    payload = (json.dumps(
        document, ensure_ascii=False, sort_keys=True, indent=2,
    ) + "\n").encode("utf-8")
    if bytes_only:
        return payload
    _mini_air_atomic_write(destination, payload)
    return destination


def _splitter_profiles_path(lldpq_file):
    path = os.fspath(lldpq_file)
    if not path.endswith("-lldpq.dot"):
        raise ValueError("splitter profiles require an exact -lldpq.dot output")
    return path[:-len("-lldpq.dot")] + "-splitter-profiles.json"


def _splitter_source_hashes(workbook, inventory, port_mapping, splitter=None):
    items = [
        ("workbook_sha256", workbook),
        ("inventory_sha256", inventory),
        ("port_mapping_sha256", port_mapping),
    ]
    eff_splitter = splitter
    if eff_splitter is None and port_mapping is not None:
        cand = Path(port_mapping).parent / "03-splitter.log"
        if cand.is_file():
            eff_splitter = cand
    if eff_splitter is not None and Path(eff_splitter).is_file():
        items.append(("splitter_sha256", eff_splitter))
    return {
        key: hashlib.sha256(Path(path).read_bytes()).hexdigest()
        for key, path in items
    }


def _write_splitter_profiles(lldpq_file, profiles, workbook, inventory,
                             port_mapping, *, splitter=None, expected_hashes=None, dot_bytes=None):
    """Persist the already inferred authority; never infer mode a second time."""
    hashes = _splitter_source_hashes(workbook, inventory, port_mapping, splitter=splitter)
    if expected_hashes is not None and hashes != expected_hashes:
        raise ValueError("P2P splitter profile inputs changed during generation; rerun P2P")
    sidecar_hashes = {
        k: hashes[k]
        for k in ("workbook_sha256", "inventory_sha256", "port_mapping_sha256")
    }
    entries = []
    for (device, base), profile in sorted(profiles.items()):
        if (not re.fullmatch(r"[0-9]+", base)
                or profile not in {"1to2", "1to4", "1to8"}):
            raise ValueError(f"invalid splitter profile: {device}:{base}={profile}")
        entries.append(dict(device=device, parent="swp" + base, profile=profile))
    document = dict(
        schema_version=1, source_workbook=Path(os.path.realpath(workbook)).name,
        lldpq_sha256=hashlib.sha256(Path(lldpq_file).read_bytes() if dot_bytes is None else dot_bytes).hexdigest(),
        profiles=entries, **sidecar_hashes,
    )
    destination = _splitter_profiles_path(lldpq_file)
    payload = (json.dumps(
        document, ensure_ascii=False, sort_keys=True, indent=2,
    ) + "\n").encode("utf-8")
    if dot_bytes is not None:
        return payload
    _mini_air_atomic_write(destination, payload)
    return destination


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _unknown_policy_keys(value, allowed, *, context):
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise ValueError(
            f"AIR topology policy {context} has unknown key: {unknown[0]}"
        )


def _policy_endpoint(value, *, context):
    if not isinstance(value, dict):
        raise ValueError(f"AIR topology policy {context} must be an object")
    _unknown_policy_keys(value, {"device", "port"}, context=context)
    missing = [key for key in ("device", "port") if key not in value]
    if missing:
        raise ValueError(
            f"AIR topology policy {context} is missing {missing[0]}"
        )
    if not isinstance(value["device"], str) or not isinstance(value["port"], str):
        raise ValueError(
            f"AIR topology policy {context} device and port must be strings"
        )
    device = value["device"].strip()
    port = value["port"].strip()
    if _placeholder_device(device) or not port:
        raise ValueError(
            f"AIR topology policy {context} device and port must be non-empty"
        )
    _validate_dot_token(device, context=f"AIR topology policy {context} device")
    _validate_dot_token(port, context=f"AIR topology policy {context} port")
    return {"device": device, "port": port}


def _policy_edge_signature(edge):
    return frozenset({
        (
            _normalized_device_name(edge[0]),
            str(edge[1]).strip().casefold(),
        ),
        (
            _normalized_device_name(edge[2]),
            str(edge[3]).strip().casefold(),
        ),
    })


def _policy_rule_edge(rule, field):
    endpoints = rule[field]
    return (
        endpoints[0]["device"], endpoints[0]["port"],
        endpoints[1]["device"], endpoints[1]["port"],
    )


def _load_policy_document(path, *, project_root=None):
    """Read one bounded single-link policy without following aliases."""
    policy_path = Path(os.path.abspath(os.fspath(path)))
    if project_root is not None:
        expected = Path(os.path.abspath(os.fspath(project_root))) / (
            "03-air-topology-policy.json"
        )
        if policy_path != expected:
            raise ValueError(
                "AIR project policy must be the exact project "
                f"03-air-topology-policy.json: {policy_path}"
            )
    try:
        before = policy_path.lstat()
    except FileNotFoundError as exc:
        raise ValueError(
            f"AIR topology policy 03-air-topology-policy.json not found: "
            f"{policy_path}"
        ) from exc
    except OSError as exc:
        raise ValueError(f"cannot inspect AIR topology policy: {exc}") from exc
    if stat.S_ISLNK(before.st_mode):
        raise ValueError("AIR topology policy must not be a symlink")
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("AIR topology policy must be a regular file")
    if before.st_nlink != 1:
        raise ValueError("AIR topology policy must be a single-link regular file")
    if before.st_size > _MAX_AIR_POLICY_BYTES:
        raise ValueError("AIR topology policy exceeds the 1 MiB size limit")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(str(policy_path), flags)
    except OSError as exc:
        raise ValueError(f"cannot open AIR topology policy safely: {exc}") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            raise ValueError(
                "AIR topology policy changed or is not a single-link regular file"
            )
        payload = b""
        while len(payload) <= _MAX_AIR_POLICY_BYTES:
            chunk = os.read(
                descriptor,
                min(65536, _MAX_AIR_POLICY_BYTES + 1 - len(payload)),
            )
            if not chunk:
                break
            payload += chunk
        if len(payload) > _MAX_AIR_POLICY_BYTES:
            raise ValueError("AIR topology policy exceeds the 1 MiB size limit")
        after = policy_path.lstat()
        if (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino):
            raise ValueError("AIR topology policy changed while being read")
    except OSError as exc:
        raise ValueError(f"cannot read AIR topology policy safely: {exc}") from exc
    finally:
        os.close(descriptor)
    try:
        return json.loads(
            payload.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid AIR topology policy JSON: {exc}") from exc


def _compile_policy_regex(value, *, context, required_groups=()):
    if not isinstance(value, str) or not value:
        raise ValueError(f"AIR topology policy {context} must be a non-empty string")
    try:
        compiled = re.compile(value, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"AIR topology policy {context} is invalid: {exc}") from exc
    missing = sorted(set(required_groups) - set(compiled.groupindex))
    if missing:
        raise ValueError(
            f"AIR topology policy {context} is missing named group {missing[0]}"
        )
    return compiled


def _validate_mini_sampling(value):
    context = "mini_sampling"
    if not isinstance(value, dict):
        raise ValueError(f"AIR topology policy {context} must be an object")
    _unknown_policy_keys(
        value, {
            "location_prefix_regex", "unknown_role_action", "roles", "anchors",
        },
        context=context,
    )
    for field in ("location_prefix_regex", "unknown_role_action", "roles"):
        if field not in value:
            raise ValueError(f"AIR topology policy {context}.{field} is required")
    _compile_policy_regex(
        value["location_prefix_regex"],
        context=f"{context}.location_prefix_regex", required_groups={"logical"},
    )
    action = value["unknown_role_action"]
    if action not in {"keep", "exclude", "error"}:
        raise ValueError(
            "AIR topology policy mini_sampling.unknown_role_action must be "
            "keep|exclude|error"
        )
    raw_roles = value["roles"]
    if not isinstance(raw_roles, list) or not raw_roles:
        raise ValueError("AIR topology policy mini_sampling.roles must be a non-empty list")
    if len(raw_roles) > 256:
        raise ValueError("AIR topology policy mini_sampling.roles exceeds 256 entries")
    roles = []
    seen_names = set()
    for number, raw_role in enumerate(raw_roles, start=1):
        role_context = f"mini_sampling.roles[{number}]"
        if not isinstance(raw_role, dict):
            raise ValueError(f"AIR topology policy {role_context} must be an object")
        _unknown_policy_keys(
            raw_role, {"name", "hostname_regex", "selection"},
            context=role_context,
        )
        missing = [
            field for field in ("name", "hostname_regex", "selection")
            if field not in raw_role
        ]
        if missing:
            raise ValueError(f"AIR topology policy {role_context}.{missing[0]} is required")
        name = raw_role["name"]
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"AIR topology policy {role_context}.name must be non-empty")
        name = name.strip()
        if name.casefold() in seen_names:
            raise ValueError(f"duplicate AIR topology policy mini role: {name}")
        seen_names.add(name.casefold())
        hostname = _compile_policy_regex(
            raw_role["hostname_regex"], context=f"{role_context}.hostname_regex",
        )
        selection = raw_role["selection"]
        if not isinstance(selection, dict):
            raise ValueError(f"AIR topology policy {role_context}.selection must be an object")
        mode = selection.get("mode")
        allowed_by_mode = {
            "first": {"mode", "count", "group_by"},
            "indices": {"mode", "capture_group", "indices", "group_by"},
            "anchor": {"mode", "peer_hostname_regex", "peer_port_regex"},
            "match_fields": {"mode", "fields", "group_by"},
        }
        if mode not in allowed_by_mode:
            raise ValueError(
                f"AIR topology policy {role_context}.selection.mode is invalid"
            )
        _unknown_policy_keys(
            selection, allowed_by_mode[mode], context=f"{role_context}.selection",
        )
        group_by = selection.get("group_by", [])
        if not isinstance(group_by, list) or any(
            not isinstance(item, str) or item not in hostname.groupindex
            for item in group_by
        ) or len(group_by) != len(set(group_by)):
            raise ValueError(
                f"AIR topology policy {role_context}.selection.group_by must name "
                "unique hostname_regex groups"
            )
        normalized = {"mode": mode, "group_by": list(group_by)}
        if mode == "first":
            count = selection.get("count")
            if not isinstance(count, int) or isinstance(count, bool) or count < 1:
                raise ValueError(f"AIR topology policy {role_context}.selection.count must be positive")
            normalized["count"] = count
        elif mode == "indices":
            capture = selection.get("capture_group")
            indices = selection.get("indices")
            if capture not in hostname.groupindex:
                raise ValueError(f"AIR topology policy {role_context}.selection.capture_group is invalid")
            if not isinstance(indices, list) or not indices or any(
                not isinstance(item, int) or isinstance(item, bool) or item < 0
                for item in indices
            ) or len(indices) != len(set(indices)):
                raise ValueError(f"AIR topology policy {role_context}.selection.indices is invalid")
            normalized.update(capture_group=capture, indices=sorted(indices))
        elif mode == "anchor":
            for field in ("peer_hostname_regex", "peer_port_regex"):
                if field not in selection:
                    raise ValueError(f"AIR topology policy {role_context}.selection.{field} is required")
                _compile_policy_regex(
                    selection[field], context=f"{role_context}.selection.{field}",
                )
                normalized[field] = selection[field]
        else:
            fields = selection.get("fields")
            if not isinstance(fields, dict) or not fields:
                raise ValueError(f"AIR topology policy {role_context}.selection.fields must be an object")
            normalized_fields = {}
            for field, values in fields.items():
                if field not in hostname.groupindex or not isinstance(values, list) or not values:
                    raise ValueError(f"AIR topology policy {role_context}.selection.fields.{field} is invalid")
                if any(not isinstance(item, int) or isinstance(item, bool) for item in values):
                    raise ValueError(f"AIR topology policy {role_context}.selection.fields.{field} is invalid")
                normalized_fields[field] = sorted(set(values))
            normalized["fields"] = normalized_fields
        roles.append({
            "name": name, "hostname_regex": raw_role["hostname_regex"],
            "selection": normalized,
        })
    raw_anchors = value.get("anchors", [])
    if not isinstance(raw_anchors, list):
        raise ValueError("AIR topology policy mini_sampling.anchors must be a list")
    anchors = []
    known_roles = {item["name"] for item in roles}
    seen_anchor_names = set()
    for number, raw_anchor in enumerate(raw_anchors, start=1):
        anchor_context = f"mini_sampling.anchors[{number}]"
        if not isinstance(raw_anchor, dict):
            raise ValueError(f"AIR topology policy {anchor_context} must be an object")
        allowed = {
            "name", "local_roles", "local_hostname_regex",
            "peer_hostname_regex", "peer_port_regex",
        }
        _unknown_policy_keys(raw_anchor, allowed, context=anchor_context)
        missing = [field for field in allowed if field not in raw_anchor]
        if missing:
            raise ValueError(f"AIR topology policy {anchor_context}.{missing[0]} is required")
        name = raw_anchor["name"]
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"AIR topology policy {anchor_context}.name must be non-empty")
        name = name.strip()
        if name.casefold() in seen_anchor_names:
            raise ValueError(f"duplicate AIR topology policy anchor: {name}")
        seen_anchor_names.add(name.casefold())
        local_roles = raw_anchor["local_roles"]
        if not isinstance(local_roles, list) or not local_roles or any(
            not isinstance(role, str) or role not in known_roles
            for role in local_roles
        ):
            invalid = next(
                (str(role) for role in local_roles
                 if not isinstance(role, str) or role not in known_roles),
                "<empty>",
            ) if isinstance(local_roles, list) else str(local_roles)
            raise ValueError(
                f"AIR topology policy {anchor_context}.local_roles contains "
                f"unknown role {invalid}"
            )
        if len(local_roles) != len(set(local_roles)):
            raise ValueError(f"AIR topology policy {anchor_context}.local_roles repeats a role")
        for field in (
            "local_hostname_regex", "peer_hostname_regex", "peer_port_regex",
        ):
            _compile_policy_regex(
                raw_anchor[field], context=f"{anchor_context}.{field}",
            )
        anchors.append({
            "name": name, "local_roles": list(local_roles),
            "local_hostname_regex": raw_anchor["local_hostname_regex"],
            "peer_hostname_regex": raw_anchor["peer_hostname_regex"],
            "peer_port_regex": raw_anchor["peer_port_regex"],
        })
    return {
        "location_prefix_regex": value["location_prefix_regex"],
        "unknown_role_action": action,
        "roles": roles,
        "anchors": anchors,
    }


def load_air_topology_policy(path, *, project_root=None, require_mini_sampling=True):
    """Load a strict project-scoped policy for AIR-only topology changes."""
    document = _load_policy_document(path, project_root=project_root)
    if not isinstance(document, dict):
        raise ValueError("AIR topology policy root must be an object")
    _unknown_policy_keys(
        document, {"node_allowlist", "link_rewrites", "mini_sampling"},
        context="root",
    )

    raw_allowlist = document.get("node_allowlist", {})
    if not isinstance(raw_allowlist, dict):
        raise ValueError("AIR topology policy node_allowlist must be an object")
    node_allowlist = {}
    seen_allowed_nodes = set()
    for inventory_type, raw_names in raw_allowlist.items():
        if not isinstance(inventory_type, str) or not inventory_type.strip():
            raise ValueError(
                "AIR topology policy node_allowlist keys must be non-empty strings"
            )
        inventory_type = inventory_type.strip()
        if not isinstance(raw_names, list):
            raise ValueError(
                f"AIR topology policy node_allowlist.{inventory_type} must be a list"
            )
        names = []
        for index, raw_name in enumerate(raw_names, start=1):
            if not isinstance(raw_name, str) or _placeholder_device(raw_name):
                raise ValueError(
                    f"AIR topology policy node_allowlist.{inventory_type}[{index}] "
                    "must be a non-empty device name"
                )
            name = raw_name.strip()
            _validate_dot_token(
                name,
                context=(
                    f"AIR topology policy node_allowlist.{inventory_type}"
                    f"[{index}]"
                ),
            )
            identity = _normalized_device_name(name)
            if identity in seen_allowed_nodes:
                raise ValueError(
                    f"duplicate AIR topology policy allowlist device: {name}"
                )
            seen_allowed_nodes.add(identity)
            names.append(name)
        node_allowlist[inventory_type] = names

    raw_rewrites = document.get("link_rewrites", [])
    if not isinstance(raw_rewrites, list):
        raise ValueError("AIR topology policy link_rewrites must be a list")
    if len(raw_rewrites) > _MAX_AIR_POLICY_REWRITES:
        raise ValueError(
            "AIR topology policy has too many link_rewrites (maximum 256)"
        )
    link_rewrites = []
    seen_matches = set()
    for rule_number, raw_rule in enumerate(raw_rewrites, start=1):
        context = f"link_rewrites rule #{rule_number}"
        if not isinstance(raw_rule, dict):
            raise ValueError(f"AIR topology policy {context} must be an object")
        _unknown_policy_keys(
            raw_rule, {"scope", "match", "replacement"}, context=context,
        )
        missing = [
            key for key in ("scope", "match", "replacement")
            if key not in raw_rule
        ]
        if missing:
            raise ValueError(
                f"AIR topology policy {context} is missing {missing[0]}"
            )
        if raw_rule["scope"] != "air":
            raise ValueError(
                f"AIR topology policy {context} scope must be 'air'"
            )
        rule = {"scope": "air"}
        for field in ("match", "replacement"):
            raw_endpoints = raw_rule[field]
            if not isinstance(raw_endpoints, list) or len(raw_endpoints) != 2:
                raise ValueError(
                    f"AIR topology policy {context}.{field} must have 2 endpoints"
                )
            rule[field] = [
                _policy_endpoint(
                    endpoint,
                    context=f"{context}.{field}[{endpoint_index}]",
                )
                for endpoint_index, endpoint in enumerate(raw_endpoints, start=1)
            ]
        match_edge = _policy_rule_edge(rule, "match")
        match_signature = _policy_edge_signature(match_edge)
        if len(match_signature) != 2:
            raise ValueError(
                f"AIR topology policy {context}.match repeats one endpoint"
            )
        if match_signature in seen_matches:
            raise ValueError(
                f"duplicate AIR topology policy link match in {context}"
            )
        seen_matches.add(match_signature)

        replacement_edge = _policy_rule_edge(rule, "replacement")
        if (
            _normalized_device_name(replacement_edge[0])
            == _normalized_device_name(replacement_edge[2])
        ):
            raise ValueError(
                f"AIR topology policy {context} replacement is a self-link"
            )
        link_rewrites.append(rule)

    result = {
        "node_allowlist": node_allowlist,
        "link_rewrites": link_rewrites,
    }
    if "mini_sampling" in document:
        result["mini_sampling"] = _validate_mini_sampling(
            document["mini_sampling"]
        )
    elif project_root is not None and require_mini_sampling:
        raise ValueError(
            "AIR topology policy mini_sampling is required for --mini"
        )
    return result


def _air_policy_rewrite_matches(policy, edges):
    matches = []
    used_indices = set()
    edge_signatures = [_policy_edge_signature(edge) for edge in edges]
    for rule_number, rule in enumerate(
        policy.get("link_rewrites", []), start=1,
    ):
        signature = _policy_edge_signature(_policy_rule_edge(rule, "match"))
        indices = [
            index for index, edge_signature in enumerate(edge_signatures)
            if edge_signature == signature
        ]
        if len(indices) != 1:
            raise ValueError(
                f"AIR topology policy link_rewrites rule #{rule_number} "
                f"matched {len(indices)} links; expected exactly 1"
            )
        index = indices[0]
        if index in used_indices:
            raise ValueError(
                f"AIR topology policy link_rewrites rule #{rule_number} "
                "matches an edge already rewritten by another rule"
            )
        used_indices.add(index)
        matches.append((rule, index))
    return matches


def _rewritten_air_edges(edges, matches):
    replacements = {
        index: _policy_rule_edge(rule, "replacement")
        for rule, index in matches
    }
    rewritten = [replacements.get(index, edge) for index, edge in enumerate(edges)]
    conflicts, messages = _find_duplicate_or_conflicting_links(rewritten)
    if conflicts:
        detail = messages[0].strip() if messages else "unknown conflict"
        raise ValueError(
            f"AIR topology policy produces an unsafe link topology: {detail}"
        )
    return rewritten


def _validate_air_topology_policy(policy, edges, inv_patterns, type_order):
    """Bind every explicit policy selector to exactly one current topology."""
    if not policy:
        return set()
    nodes = {}
    for src, _src_port, dst, _dst_port in edges:
        for device in (src, dst):
            nodes.setdefault(_normalized_device_name(device), str(device).strip())

    for inventory_type, names in policy.get("node_allowlist", {}).items():
        if inventory_type not in inv_patterns:
            raise ValueError(
                "AIR topology policy node_allowlist references unknown inventory "
                f"type: {inventory_type}"
            )
        for name in names:
            identity = _normalized_device_name(name)
            if identity not in nodes:
                raise ValueError(
                    "AIR topology policy node_allowlist device matched 0 nodes: "
                    f"{name}"
                )
            actual_type = get_device_type(
                nodes[identity], inv_patterns, type_order,
            )
            if actual_type != inventory_type:
                raise ValueError(
                    f"AIR topology policy allowlist device {name} has inventory "
                    f"type {actual_type}, expected {inventory_type}"
                )

    matches = _air_policy_rewrite_matches(policy, edges)
    for rule_number, (rule, _index) in enumerate(matches, start=1):
        for endpoint in rule["replacement"]:
            if _normalized_device_name(endpoint["device"]) not in nodes:
                raise ValueError(
                    f"AIR topology policy link_rewrites rule #{rule_number} "
                    "replacement device matched 0 nodes: "
                    f"{endpoint['device']}"
                )
    _rewritten_air_edges(edges, matches)
    return {index for _rule, index in matches}


def _apply_air_topology_policy(edges, policy):
    if not policy or not policy.get("link_rewrites"):
        return list(edges)
    return _rewritten_air_edges(
        edges, _air_policy_rewrite_matches(policy, edges),
    )


def _air_policy_allows_node(name, inv_patterns, type_order, policy):
    if not policy:
        return True
    inventory_type = get_device_type(name, inv_patterns, type_order)
    allowlist = policy.get("node_allowlist", {})
    if inventory_type not in allowlist:
        return True
    allowed = {
        _normalized_device_name(device)
        for device in allowlist[inventory_type]
    }
    return _normalized_device_name(name) in allowed


def analyze_p2p_workbook(paths, port_map, workbook_binding, *, legacy_columns=False, expected_inventory=None,
                         update_hints=False, confirm_unknown=None):
    from tools.project_pointer import assert_project_workbook_bound
    xlsx_path, inv_file, port_map_file, _, _, devices_config = paths[:6]
    project_root = port_map.project
    port_direct, port_switch = _parse_port_map_rows(io.StringIO(port_map.data.decode("utf-8")))
    # ── Extract p2p records from xlsx ────────────────────────────────────────
    print(f"Reading: {xlsx_path}")
    splitter_input_hashes = _splitter_source_hashes(
        xlsx_path, inv_file, port_map_file,
    )
    if splitter_input_hashes["port_mapping_sha256"] != port_map.sha256:
        raise ValueError("selected project port map changed before conversion")
    if expected_inventory is not None and splitter_input_hashes["inventory_sha256"] != expected_inventory:
        raise ValueError("inventory differs from the IB conversion in this load")
    project_aliases = None
    if project_root is not None:
        try:
            loaded_aliases = _read_device_aliases(
                Path(project_root) / "04-device-aliases.csv", allow_missing=True
            )
            if loaded_aliases is not None and getattr(loaded_aliases, "state", "missing") != "missing":
                project_aliases = loaded_aliases
        except (OSError, ValueError):
            project_aliases = None
    devices_csv_for_std = (
        Path(devices_config) if (project_aliases is not None and os.path.isfile(devices_config)) else None
    )
    extra_extract_kw = (
        {"devices_csv_path": devices_csv_for_std, "aliases": project_aliases}
        if project_aliases is not None
        else {}
    )
    if legacy_columns:
        source_rows = _extract_xlsx_rows(xlsx_path, legacy_columns=True, **extra_extract_kw)
    else:
        source_rows = _extract_xlsx_rows(xlsx_path, **extra_extract_kw)
    assert_project_workbook_bound(project_root, workbook_binding)
    records = [row["fields"] for row in source_rows]
    print(f"\nTotal: {len(records)} records")

    if not records:
        try:
            scanned_sheets = _scanned_xlsx_sheets(xlsx_path)
        except (OSError, ValueError) as exc:
            raise ValueError(f"无法读取已扫描 sheet 名称: {exc}") from exc
        scanned = ", ".join(scanned_sheets) if scanned_sheets else "<none>"
        raise ValueError("No P2P records extracted; scanned sheets: " + scanned)

    # ── Load resolution data ─────────────────────────────────────────────────
    inv_patterns, type_order = load_inventory(inv_file)
    if project_aliases is not None:
        inv_patterns = _AliasAwareInventoryPatterns(inv_patterns, aliases=project_aliases)
    for source_row in source_rows:
        record = source_row["fields"]
        context = f"{source_row['sheet']} 第 {source_row['row']} 行"
        endpoint_states = (
            _classify_p2p_endpoint(
                record[0], record[1], context=f"{context} source",
            ),
            _classify_p2p_endpoint(
                record[2], record[3], context=f"{context} destination",
            ),
        )
        for endpoint_index, state in zip((0, 2), endpoint_states):
            if state != "real":
                continue
            for label, value in (
                ("device", record[endpoint_index]),
                ("port", record[endpoint_index + 1]),
            ):
                _validate_dot_token(value, context=f"{context} {label}")
            device = record[endpoint_index]
            if (_is_eth_sw(device, inv_patterns, type_order)
                    and not _SAFE_AIR_HOSTNAME_RE.fullmatch(_air_hostname(device))):
                raise ValueError(
                    f"{context} 交换机名无法作为 AIR/ZTP hostname: "
                    f"{device!r}"
                )
    unknown = {device for src, _, dst, _ in records for device in (src, dst)
               if not _placeholder_device(device)
               and get_device_type(device, inv_patterns, type_order) == "unknown"}
    if unknown:
        unchecked = sum(src in unknown or dst in unknown for src, _, dst, _ in records)
        print(f"WARNING: 未归类 {unchecked} 条，未检查")
        digest = record_unknown_inventory(unknown, devices_config, project_root if update_hints else None,
                                          inv_file, splitter_input_hashes["inventory_sha256"],
                                          frozen=expected_inventory is not None)
        expected = dict(splitter_input_hashes, inventory_sha256=digest)
        current_pat, current_ord = load_inventory(inv_file)
        if project_aliases is not None:
            current_pat = _AliasAwareInventoryPatterns(current_pat, aliases=project_aliases)
        current = (current_pat, current_ord)
        if (current != (inv_patterns, type_order)
                or _splitter_source_hashes(xlsx_path, inv_file, port_map_file) != expected):
            raise ValueError("P2P sources or active rules changed during inventory suggestions")
        inv_patterns, type_order = current
        splitter_input_hashes = expected
        if confirm_unknown is not None:
            confirm_unknown()
    explicit_exact, explicit_default = _load_explicit_splitters(
        Path(port_map_file).parent / "03-splitter.log"
    )
    configured_subports = _extract_csv_breakout_subports(devices_config)
    splitter_profiles, splitter_warnings = infer_splitter_profiles(
        records, inv_patterns, type_order, port_direct, port_switch,
        explicit_exact=explicit_exact,
        explicit_default=explicit_default,
        configured_subports=configured_subports,
    )
    print(f"推断出 {len(splitter_profiles)} 组拆分端口配置")
    if splitter_warnings:
        print(
            f"[WARNING] 拆分端口检查发现 {len(splitter_warnings)} 个问题：",
            file=sys.stderr,
        )
        for message in splitter_warnings:
            print(f"  {message}", file=sys.stderr)

    return source_rows, records, inv_patterns, type_order, splitter_profiles, port_direct, port_switch, splitter_input_hashes


def render_lldpq_products(analysis, *, air_topology_policy, stem, dot_template, xlsx_path):
    source_rows, records, inv_patterns, type_order, splitter_profiles, port_direct, port_switch, hashes = analysis
    base = stem
    # AIR policy selectors use resolved OS ports (for example raw ``32`` is
    # matched as ``swp32``) while diagnostics keep the original record index.
    policy_edges = []
    policy_record_indices = []
    for record_index, (src_dev, src_port, dst_dev, dst_port) in enumerate(records):
        if _placeholder_device(src_dev) or _placeholder_device(dst_dev):
            continue
        policy_edges.append((
            src_dev,
            resolve_port(
                src_dev, src_port, inv_patterns, type_order,
                port_direct, port_switch, splitter_profiles,
            ),
            dst_dev,
            resolve_port(
                dst_dev, dst_port, inv_patterns, type_order,
                port_direct, port_switch, splitter_profiles,
            ),
        ))
        policy_record_indices.append(record_index)
    try:
        policy_match_indices = _validate_air_topology_policy(
            air_topology_policy, policy_edges, inv_patterns, type_order,
        )
    except ValueError as exc:
        raise
    allowed_self_link_indices = {
        policy_record_indices[index] for index in policy_match_indices
    }

    # ── Detect duplicate / conflicting port usage ─────────────────────────────
    # Case 0: same normalized device on both endpoints, unless AIR rewrites it
    # Case 1: exact same link appears twice (A:p -- B:q and again A:p -- B:q)
    # Case 2: same port connected to two different peers (A:p -- B:q and A:p -- C:r)
    # Every case fails closed before generation; no record is silently omitted.
    dup_indices, dup_messages = _find_duplicate_or_conflicting_links(
        records, allowed_self_link_indices=allowed_self_link_indices,
    )

    if dup_indices:
        raise ValueError(f"P2P 存在 {len(dup_indices)} 条自连接、重复或端口冲突记录；不会排除后继续生成：\n" + "\n".join(dup_messages))

    # ── Generate dot file ─────────────────────────────────────────────────────
    resolved, ztp_bmc_endpoints = _resolved_physical_links(
        records,
        inv_patterns=inv_patterns,
        type_order=type_order,
        port_direct=port_direct,
        port_switch=port_switch,
        splitter_profiles=splitter_profiles,
    )

    resolved.sort(key=_edge_sort_key)
    lines = [f'"{s}":"{sp}" -- "{d}":"{dp}"'
             for s, sp, d, dp in (_normalize_edge(*e) for e in resolved)]

    network_name = base
    header       = _lldpq_header(dot_template)

    dot_text = ""
    if header:
        dot_text += header + "\n"
    dot_text += f'graph "{network_name}" {{\n\n'
    dot_text += "\n".join(lines)
    dot_text += "\n\n}\n"
    dot_bytes = dot_text.encode("utf-8")
    intent = _build_description_intent_document(source_rows, inv_patterns=inv_patterns, type_order=type_order,
        port_direct=port_direct, port_switch=port_switch, splitter_profiles=splitter_profiles,
        lldpq_bytes=dot_bytes, source_workbook=xlsx_path)
    return dot_bytes, intent, ztp_bmc_endpoints, len(lines)


def project_air_topology_policy(project):
    path = project / "03-air-topology-policy.json"
    if not os.path.lexists(path):
        return None
    old = path.lstat()
    if not stat.S_ISREG(old.st_mode) or old.st_nlink != 1 or not 0 < old.st_size <= 1024*1024:
        raise ValueError("unsafe or empty 03-air-topology-policy.json")
    return path


def publish_lldpq_products(dot, payloads, guard):
    """Publish DOT then intent then splitter; keep each old name until its replacement is ready."""
    from secrets import token_hex
    dot = Path(dot)
    folder = dot.parent
    names = (dot.name, _description_intent_path(dot).name, Path(_splitter_profiles_path(dot)).name)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open(folder, flags)
    parent = os.fstat(directory)
    old, backups, new, installed = {}, {}, {}, []
    keep_on_failure = False
    token = token_hex(12)

    def visible():
        if folder.resolve(strict=True) != folder or not os.path.samestat(parent, folder.lstat()):
            raise ValueError("P2P output directory changed")
    def identity(name):
        try:
            s = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise ValueError("unsafe P2P output: "+name)
        return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)
    def stage(name,which,data):
        temp = "."+name+"."+token+"."+which+".tmp"
        fd = os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
        (new if which=="new" else backups)[name] = temp
        uid,gid,mode = old[name][-3:] if old[name] is not None else (parent.st_uid,parent.st_gid,0o644)
        with os.fdopen(fd,"wb") as out:
            if (os.fstat(out.fileno()).st_uid,os.fstat(out.fileno()).st_gid) != (uid,gid):
                os.fchown(out.fileno(),uid,gid)
            os.fchmod(out.fileno(),mode)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())

    try:
        visible()
        guard()
        old = {name:identity(name) for name in names}
        for name,data in zip(names,payloads):
            if old[name] is not None:
                fd = os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
                with os.fdopen(fd,"rb") as inp:
                    obj = os.fstat(inp.fileno())
                    if (obj.st_dev,obj.st_ino) != old[name][:2] or identity(name) != old[name]:
                        raise ValueError("P2P output changed before backup")
                    stage(name,"keep",inp.read())
                if identity(name) != old[name]:
                    raise ValueError("P2P output changed during backup")
            stage(name,"new",data)
        os.fsync(directory)
        visible()
        guard()
        for name in names:
            if identity(name) != old[name]:
                raise ValueError("P2P output changed before publication")
            os.replace(new[name],name,src_dir_fd=directory,dst_dir_fd=directory)
            del new[name]
            installed.append(name)
        visible()
        guard()
        os.fsync(directory)
    except BaseException as original:
        errors = []
        for name in reversed(installed):
            try:
                if name in backups:
                    os.replace(backups[name],name,src_dir_fd=directory,dst_dir_fd=directory)
                    del backups[name]
                else:
                    os.unlink(name,dir_fd=directory)
            except OSError as exc:
                errors.append(str(exc))
        if errors:
            keep_on_failure = True
            raise ValueError(f"发布失败且复原未完成：{original}; {errors}; 旧件保留 {backups}，请重新 load") from original
        raise
    finally:
        try:
            if not keep_on_failure:
                for temp in (*backups.values(),*new.values()):
                    os.unlink(temp,dir_fd=directory)
                os.fsync(directory)
        finally:
            os.close(directory)


def _confirm_unknown_cli():
    answer = _timed_input("\n是否继续生成？[y/N] ", default="y").strip().lower()
    if answer not in ("y", "yes"):
        print("已中止。")
        sys.exit(1)


def main():
    global _AUTO_YES
    args = sys.argv[1:]
    try:
        from tools import cli_args
        cli_args.reject_retired_flag(args, ("-v", "--verbose"), replacement=None, prog="b-xlsx_to_dot.py")
        cli_args.reject_retired_flag(args, "--type", replacement="--deployment-scope", prog="b-xlsx_to_dot.py")
    except ImportError:
        if "-h" not in args and "--help" not in args:
            for retired in ("-v", "--verbose", "--type"):
                if retired in args or any(a.startswith(f"{retired}=") for a in args):
                    sys.stderr.write(f"b-xlsx_to_dot.py: error: 参数 {retired} 已退役\n")
                    sys.exit(2)
    # Internal optimistic guard used only when LOAD regenerates this producer
    # after the IB producer added its independently discovered comments.
    guards = [a for a in args if a.startswith("--expect-inventory-sha256=")]
    if len(guards) > 1 or (guards and not re.fullmatch(r"--expect-inventory-sha256=[0-9a-f]{64}", guards[0])):
        print("ERROR: invalid --expect-inventory-sha256", file=sys.stderr)
        sys.exit(1)
    expected_inventory = guards[0].partition("=")[2] if guards else None
    args = [a for a in args if a not in guards]
    if "-y" in args or "--yes" in args:
        _AUTO_YES = True
        args = [a for a in args if a not in {"-y", "--yes"}]

    legacy_columns_count = args.count("--legacy-columns") + args.count("--p2p-legacy-columns")
    if legacy_columns_count > 1:
        print("ERROR: duplicate argument: --p2p-legacy-columns / --legacy-columns", file=sys.stderr)
        print(_usage(), file=sys.stderr)
        sys.exit(1)
    legacy_columns = legacy_columns_count == 1
    if legacy_columns:
        args = [a for a in args if a not in {"--legacy-columns", "--p2p-legacy-columns"}]

    if args in (["-h"], ["--help"]) or "-h" in args or "--help" in args:
        if args in (["-h"], ["--help"]):
            print(_usage())
            return

    from tools.p2p_project_rules import ProjectRulesError, read_project_port_map
    from tools.project_pointer import assert_project_workbook_bound, bound_project_workbook

    try:
        (
            air_json_template,
            explicit_os_version,
            air_link_policy_file,
            mini_devices_argument,
            deployment_scope, selected_project,
        ) = _parse_cli_args(args)
        if explicit_os_version is not None:
            explicit_os_version = _validate_air_os_version(explicit_os_version)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print(_usage(), file=sys.stderr)
        sys.exit(1)
    try:
        from tools import exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            sys.argv[1:],
            project_hint=selected_project,
            http_root=HTTP_ROOT,
        )
    except Exception:
        pass
    try:
        port_map = read_project_port_map(HTTP_ROOT, project=selected_project)
        port_direct, port_switch = _parse_port_map_rows(io.StringIO(port_map.data.decode("utf-8")))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    project_root = port_map.project
    default_air_template = air_json_template is None
    if not default_air_template:
        air_json_template = os.path.abspath(os.path.join(SCRIPT_DIR, air_json_template))
    if air_link_policy_file is not None:
        if not os.path.isabs(air_link_policy_file):
            air_link_policy_file = os.path.join(
                SCRIPT_DIR, air_link_policy_file,
            )
        air_link_policy_file = os.path.abspath(air_link_policy_file)
    mini_devices_file = None
    if mini_devices_argument is not None:
        candidate = Path(mini_devices_argument)
        if not candidate.is_absolute():
            candidate = project_root / candidate
        if candidate.parent.resolve() != project_root:
            print(
                "ERROR: --mini device list must be directly inside the selected "
                "project root",
                file=sys.stderr,
            )
            sys.exit(1)
        mini_devices_file = str(candidate)

    try:
        workbook_binding = bound_project_workbook(project_root)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    print("使用固定输入：p2p.xlsx")

    required_inputs = required_input_paths(project_map=port_map, air_template=air_json_template,
                                          air_link_policy=air_link_policy_file)
    xlsx_path, inv_file, port_map_file, air_json_template, dot_template, devices_config = required_inputs[:6]
    missing_inputs = _missing_required_files(required_inputs)
    for item in (inv_file, dot_template, *((air_json_template,) if default_air_template else ())):
        if os.path.islink(item):
            print(f"ERROR: expected ordinary project rule file: {item}", file=sys.stderr)
            sys.exit(1)
    if missing_inputs:
        for path in missing_inputs:
            print(f"ERROR: File not found: {path}", file=sys.stderr)
        print(
            "ERROR: 02-devices_config.csv is required to preserve configured "
            "breakout ports that have no physical P2P peer.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"使用 AIR JSON 模板：{air_json_template}")
    air_topology_policy = None
    if air_link_policy_file is not None:
        try:
            air_topology_policy = load_air_topology_policy(
                air_link_policy_file, project_root=project_root if mini_devices_argument is not None else None,
            )
        except ValueError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            sys.exit(1)
        print(f"使用 AIR 拓扑策略：{air_link_policy_file}")

    try:
        with deployment_lock(HTTP_ROOT):
            if read_project_port_map(HTTP_ROOT, project=selected_project) != port_map:
                raise ProjectRulesError("selected project port map changed before generation")
            try:
                assert_project_workbook_bound(project_root, workbook_binding)
            except (OSError, ValueError) as exc:
                raise ProjectRulesError(str(exc)) from exc
            stop_native_ztp_monitors(HTTP_ROOT)
            out_dir = str(project_root / "99-output-p2p")
            os.makedirs(out_dir, exist_ok=True)
            base        = _source_workbook_stem(xlsx_path)
            output_file = os.path.join(out_dir, base + "-lldpq.dot")

            try:
                # On a LOAD retry the publisher needs the old triplet for its
                # ownership, mode and rollback copy. A new conversion still clears stale output.
                if expected_inventory is None:
                    _remove_stale_workbook_outputs(output_file)
                analysis = analyze_p2p_workbook(required_inputs, port_map, workbook_binding,
                    legacy_columns=legacy_columns, expected_inventory=expected_inventory, update_hints=True,
                    confirm_unknown=_confirm_unknown_cli)
                (_rows, records, inv_patterns, type_order, splitter_profiles, port_direct,
                 port_switch, splitter_input_hashes) = analysis
                dot_bytes, description_intent, ztp_bmc_endpoints, edge_count = render_lldpq_products(
                    analysis, air_topology_policy=air_topology_policy, stem=base, dot_template=dot_template,
                    xlsx_path=xlsx_path)
                # Serialize both CLI documents under its existing lock. The same original
                # functions are used by the page; byte construction never touches old artifacts.
                intent_bytes = _write_description_intent(output_file, description_intent, bytes_only=True)
                split_bytes = _write_splitter_profiles(output_file, splitter_profiles, xlsx_path, inv_file,
                    port_map_file, expected_hashes=splitter_input_hashes, dot_bytes=dot_bytes)
                def guard():
                    assert_project_workbook_bound(project_root, workbook_binding)
                    if _splitter_source_hashes(xlsx_path,inv_file,port_map_file) != splitter_input_hashes:
                        raise ValueError("P2P splitter profile inputs changed during generation; rerun P2P")
                publish_lldpq_products(output_file, (dot_bytes,intent_bytes,split_bytes), guard)
            except (OSError, ValueError) as exc:
                print(f"[ERROR] {exc}", file=sys.stderr)
                sys.exit(1)
            print(f"\nGenerated: {output_file}  ({edge_count} edges)")
            print(f"Description intent: {_description_intent_path(output_file)}  "
                  f"({len(description_intent['empty_endpoints'])} empty endpoints)")

            if deployment_scope == "prod":
                print("Production topology is ready; AIR DOT/JSON generation was skipped.")
                return

            inferred_port_inventory = _complete_splitter_interface_inventory(
                records, splitter_profiles, inv_patterns, type_order,
                port_direct, port_switch,
            )
            configured_port_inventory = _configured_bond_member_inventory(
                devices_config
            )
            required_unconnected_ports = _merge_port_inventories(
                inferred_port_inventory, configured_port_inventory
            )

            # ── Generate AIR dot file ─────────────────────────────────────────────────
            air_file = os.path.join(out_dir, base + "-air.dot")
            # I-031 / R-016 R16-04: one fixed name every reader knows; an older <workbook>-air.json is left
            # alone and no longer read.  The document keeps the workbook's name (O12).
            air_json_file = os.path.join(out_dir, "p2p-air.json")
            if explicit_os_version is not None:
                os_ver = explicit_os_version
                print(f"使用显式 AIR Cumulus OS 版本：{os_ver}")
            else:
                try:
                    os_ver = _timed_input(
                        "\n请输入 Cumulus OS 版本（用于 AIR simulation dot 文件中各节点的 os= 字段，"
                        f"直接回车默认 {_AIR_DEFAULT_OS_VERSION}）：",
                        default="",
                    ).strip()
                except EOFError:
                    os_ver = ""
                try:
                    os_ver = _validate_air_os_version(
                        os_ver or _AIR_DEFAULT_OS_VERSION
                    )
                except ValueError as exc:
                    print(f"[ERROR] {exc}", file=sys.stderr)
                    sys.exit(1)
            generate_air_dot(
                output_file,
                air_file,
                inv_patterns,
                type_order,
                os_version=os_ver,
                template_file=air_json_template,
                ztp_bmc_endpoints=ztp_bmc_endpoints,
                required_unconnected_ports=required_unconnected_ports,
                air_topology_policy=air_topology_policy,
                mini=mini_devices_file is not None,
                mini_devices_file=mini_devices_file,
            )
            if os.path.isfile(air_file) and _AIR_NODE_RE.search(
                Path(air_file).read_text(encoding="utf-8")
            ) is None:
                os.unlink(air_file)
                if os.path.isfile(air_json_file):
                    os.unlink(air_json_file)
                print(f"[SKIP] No AIR nodes found; skipped AIR JSON in: {out_dir}")
                return
            generate_air_json(
                air_file,
                air_json_file,
                air_json_template,
                lldpq_file=output_file,
                air_topology_policy=air_topology_policy,
                document_name=base + "-air",
            )

            print(f"DOT and AIR JSON files are ready in: {out_dir}")
    except (DeploymentLockError, RuntimeContractError, ProjectRulesError) as exc:
        print(f"[ERROR] 部署/Monitor 写前保护失败：{exc}", file=sys.stderr)
        sys.exit(1)


# ── AIR dot generation ────────────────────────────────────────────────────────

_DOT_EDGE_RE = re.compile(r'"([^"]+)":"([^"]+)"\s+--\s+"([^"]+)":"([^"]+)"')
_AIR_NODE_RE = re.compile(r'^\s*"([^"]+)"\s*\[(.*?)\]\s*$', re.MULTILINE)
_AIR_ATTR_RE = re.compile(
    r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"((?:\\.|[^"])*)"|([^\s\]]+))'
)


def _is_eth_sw(name, inv_patterns, type_order):
    """True if device is a network switch.

    An explicit PDU inventory match vetoes name-based switch heuristics.  This
    matters for names such as ``example-oob-corepod-pdu01`` which otherwise look
    like an OOB core.  Other legacy names still fall back to ``_dev_rank`` so
    firewalls continue to be represented in AIR.
    """
    device_type = get_device_type(name, inv_patterns, type_order)
    if device_type == "Eth-SW":
        return True
    if device_type == "PDU":
        return False
    return _dev_rank(name) < 9   # fw / border / spine / leaf / core / oobofoob


# Model lookup: ordered list of (regex_pattern, model_string).
# First match wins.
_AIR_MEMORY_MB = 4096
_AIR_CPUS = 4
_AIR_ZTP_SERVER_CPUS = 8
_AIR_ZTP_SERVER_MEMORY_MB = 8192
_AIR_ZTP_SERVER_STORAGE_GB = 80
_AIR_HOSTNAME_PREFIX = "AIR-"
_AIR_TOR_RE = re.compile(r'(?:^|[-_.])tor(?:[-_.\d]|$)', re.I)
_AIR_MODEL_RULES = [
    (re.compile(r'\bfw\b|^fw|-fw\d',               re.I), "SN2201"),
    (_AIR_TOR_RE,                                         "SN2201"),
    (re.compile(r'tan.*spine',                      re.I), "SN5610"),
    (re.compile(r'tan.*leaf',                       re.I), "SN5610"),
    (re.compile(r'border',                           re.I), "SN4700"),
    (re.compile(r'oob.*core',                       re.I), "SN5610"),
    (re.compile(r'oob.*spine',                      re.I), "SN4700"),
    (re.compile(r'oob.*leaf',                       re.I), "SN2201"),
    (re.compile(r'oobofoob.*spine',                 re.I), "SN4700"),
    (re.compile(r'oobofoob',                        re.I), "SN2201"),
]
_AIR_MODEL_DEFAULT = "SN5610"


def _air_resources(model):
    """Return the fixed AIR size contract for a generated platform model."""
    if str(model).strip().casefold() == "sn2201":
        return _AIR_MEMORY_MB, 2
    return _AIR_MEMORY_MB, _AIR_CPUS


def _air_hostname(name):
    """Add the AIR namespace prefix once to a generated AIR node name."""
    value = str(name)
    return value if value.casefold().startswith(
        _AIR_HOSTNAME_PREFIX.casefold()
    ) else _AIR_HOSTNAME_PREFIX + value


def _air_model(name):
    for pattern, model in _AIR_MODEL_RULES:
        if pattern.search(name):
            return model
    return _AIR_MODEL_DEFAULT


def _air_management_port(interface):
    """Return True for management-only endpoint names used in P2P data."""
    value = str(interface).strip().casefold()
    return value == "eth0" or value.startswith("mgmt") or value.startswith("bmc")


def _air_is_ztp_server(name):
    """Recognise the real ZTP server supplied by the P2P topology."""
    return "ztp-server" in str(name).casefold()


def _air_is_retained_server(name):
    """Retain the three owner-designated server identities in AIR."""
    lowered = str(name).casefold()
    return any(fragment in lowered for fragment in ("ztp-server", "bcm", "ufm"))


def _air_drop_server_port(name, interface):
    """Apply management-link filtering, preserving retained-server links."""
    value = str(interface).strip().casefold()
    if _air_is_retained_server(name):
        return "bmc" in value
    return _air_management_port(interface)


_MINI_AIR_DEVICE_TOKEN_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._()\-]{0,252}$"
)


def _mini_air_logical_name(name, mini_sampling=None):
    """Apply only the project-declared location normalization, when supplied."""
    value = str(name).strip()
    if value.casefold().startswith(_AIR_HOSTNAME_PREFIX.casefold()):
        value = value[len(_AIR_HOSTNAME_PREFIX):]
    if mini_sampling is None:
        return value
    prefix = re.compile(
        mini_sampling["location_prefix_regex"], re.IGNORECASE,
    ).fullmatch(value)
    if prefix is not None:
        return prefix.group("logical")
    return value


def _mini_air_role_match(name, mini_sampling):
    logical = _mini_air_logical_name(name, mini_sampling)
    matches = []
    for rule in mini_sampling["roles"]:
        matched = re.compile(
            rule["hostname_regex"], re.IGNORECASE,
        ).fullmatch(logical)
        if matched is not None:
            matches.append((rule, matched))
    if len(matches) > 1:
        raise ValueError(
            f"{name}: ambiguous role matches in mini_sampling.roles"
        )
    return matches[0] if matches else (None, None)


def _mini_air_policy_nodes(policy):
    """Return every node explicitly named by the AIR-only policy."""
    names = set()
    if not policy:
        return names
    for allowed in policy.get("node_allowlist", {}).values():
        names.update(_normalized_device_name(name) for name in allowed)
    for rule in policy.get("link_rewrites", []):
        for field in ("match", "replacement"):
            names.update(
                _normalized_device_name(endpoint["device"])
                for endpoint in rule[field]
            )
    return names


def _select_mini_air_nodes(
    devices,
    edges,
    inv_patterns,
    type_order,
    *,
    air_topology_policy=None,
    ztp_bmc_endpoints=None,
    explicit_devices=(),
):
    """Select mini nodes only from the strict project sampling authority."""
    mini_sampling = (
        air_topology_policy.get("mini_sampling")
        if isinstance(air_topology_policy, dict) else None
    )
    if not isinstance(mini_sampling, dict):
        raise ValueError(
            "03-air-topology-policy.json is missing mini_sampling"
        )
    ordered_devices = sorted(
        set(str(device) for device in devices),
        key=lambda name: (
            _natural_key(_mini_air_logical_name(name, mini_sampling)),
            _natural_key(name),
        ),
    )
    by_identity = {
        _normalized_device_name(device): device for device in ordered_devices
    }
    selected = {
        by_identity[identity]
        for identity in _mini_air_policy_nodes(air_topology_policy)
        if identity in by_identity
    }
    reason_by_device = {}
    classified = []
    for device in ordered_devices:
        rule, matched = _mini_air_role_match(device, mini_sampling)
        if rule is None:
            action = mini_sampling["unknown_role_action"]
            if action == "keep":
                selected.add(device)
                reason_by_device[device] = (
                    "unknown role kept by "
                    "mini_sampling.unknown_role_action=keep"
                )
                continue
            if action == "exclude":
                reason = (
                    f"{device}: role=unknown excluded by "
                    "mini_sampling.unknown_role_action=exclude"
                )
                print(reason)
                reason_by_device[device] = reason
                continue
            raise ValueError(
                f"{device}: role=unknown; add a rule at mini_sampling.roles"
            )
        classified.append((device, rule, matched))

    for rule in mini_sampling["roles"]:
        members = [
            (device, matched) for device, found, matched in classified
            if found is rule
        ]
        selection = rule["selection"]
        mode = selection["mode"]
        if mode == "anchor":
            peer_name = re.compile(selection["peer_hostname_regex"], re.IGNORECASE)
            peer_port = re.compile(selection["peer_port_regex"], re.IGNORECASE)
            member_names = {
                _normalized_device_name(device): device for device, _match in members
            }
            for src, sp, dst, dp in edges:
                for local, peer, remote_port in ((src, dst, dp), (dst, src, sp)):
                    member = member_names.get(_normalized_device_name(local))
                    if member is not None and peer_name.fullmatch(
                        _mini_air_logical_name(peer, mini_sampling)
                    ) and peer_port.fullmatch(str(remote_port).strip()):
                        selected.add(member)
                        reason_by_device[member] = (
                            f"role={rule['name']} selected by policy anchor"
                        )
            continue
        grouped = {}
        for device, matched in members:
            key = tuple(matched.group(field) for field in selection.get("group_by", []))
            grouped.setdefault(key, []).append((device, matched))
        for group_members in grouped.values():
            chosen = []
            if mode == "first":
                chosen = group_members[:selection["count"]]
            elif mode == "indices":
                wanted = set(selection["indices"])
                chosen = [
                    item for item in group_members
                    if int(item[1].group(selection["capture_group"])) in wanted
                ]
            elif mode == "match_fields":
                chosen = [
                    item for item in group_members
                    if all(
                        int(item[1].group(field)) in set(values)
                        for field, values in selection["fields"].items()
                    )
                ]
            for device, _matched in chosen:
                selected.add(device)
                reason_by_device[device] = (
                    f"role={rule['name']} selected by policy {mode}"
                )

    classified_by_identity = {
        _normalized_device_name(device): (device, rule)
        for device, rule, _matched in classified
    }
    for anchor in mini_sampling.get("anchors", []):
        local_roles = set(anchor["local_roles"])
        local_name = re.compile(anchor["local_hostname_regex"], re.IGNORECASE)
        peer_name = re.compile(anchor["peer_hostname_regex"], re.IGNORECASE)
        peer_port = re.compile(anchor["peer_port_regex"], re.IGNORECASE)
        for src, sp, dst, dp in edges:
            for local, peer, remote_port in ((src, dst, dp), (dst, src, sp)):
                classified_local = classified_by_identity.get(
                    _normalized_device_name(local)
                )
                if classified_local is None:
                    continue
                device, rule = classified_local
                if (
                    rule["name"] in local_roles
                    and local_name.fullmatch(
                        _mini_air_logical_name(device, mini_sampling)
                    )
                    and peer_name.fullmatch(
                        _mini_air_logical_name(peer, mini_sampling)
                    )
                    and peer_port.fullmatch(str(remote_port).strip())
                ):
                    selected.add(device)
                    reason_by_device[device] = (
                        f"role={rule['name']} selected by policy "
                        f"anchor={anchor['name']}"
                    )

    for requested in explicit_devices:
        identity = _normalized_device_name(requested)
        if identity not in by_identity:
            raise ValueError(f"unknown explicit mini AIR device: {requested}")
        device = by_identity[identity]
        selected.add(device)
        reason_by_device[device] = "explicit 04-air-mini-devices.txt selection"

    omitted = {}
    roles_by_device = {}
    for device, rule, _matched in classified:
        roles_by_device[device] = rule["name"]
        if device not in selected:
            omitted[rule["name"]] = omitted.get(rule["name"], 0) + 1
    reasons = []
    for device in ordered_devices:
        role = roles_by_device.get(device, "unknown")
        chosen = device in selected
        reason = reason_by_device.get(device)
        if reason is None:
            reason = (
                f"role={role} selected by AIR topology policy"
                if chosen else f"role={role} omitted by AIR topology policy"
            )
        reasons.append({
            "hostname": device, "role": role,
            "selected": chosen, "reason": reason,
        })
    reasons.sort(key=lambda item: (item["hostname"], item["reason"]))
    return selected, omitted, reasons


def _mini_air_display_name(name, mini_sampling=None):
    if _air_is_ztp_server(name):
        return "ztp-server"
    return _mini_air_logical_name(name, mini_sampling)


def _mini_air_read_customer_entries(path):
    """Read either a flat customer list or the canonical two-section file."""
    source = Path(path)
    if not os.path.lexists(str(source)):
        return [], None
    try:
        metadata = source.lstat()
    except OSError as exc:
        raise ValueError(f"cannot inspect mini AIR device file {source}: {exc}") from exc
    if stat.S_ISLNK(metadata.st_mode):
        return None, metadata
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError(
            f"mini AIR device file must be a single-link regular file: {source}"
        )
    try:
        text = source.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read mini AIR device file {source}: {exc}") from exc
    section = None
    saw_section = False
    seen_sections = set()
    customer = []
    for line_number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        if value.startswith("[") and value.endswith("]"):
            section = value.casefold()
            if section not in {"[minimum-required]", "[customer-provided]"}:
                raise ValueError(
                    f"unknown mini AIR section at line {line_number}: {value}"
                )
            if section in seen_sections:
                raise ValueError(f"duplicate mini AIR section: {value}")
            seen_sections.add(section)
            saw_section = True
            continue
        if not _MINI_AIR_DEVICE_TOKEN_RE.fullmatch(value):
            raise ValueError(
                f"invalid mini AIR hostname at line {line_number}: {value!r}"
            )
        if not saw_section or section == "[customer-provided]":
            customer.append(value)
    if saw_section and "[customer-provided]" not in seen_sections:
        raise ValueError("mini AIR device file is missing [customer-provided]")
    return customer, metadata


def _mini_air_atomic_write(path, data):
    destination = Path(path)
    if os.path.lexists(str(destination)):
        metadata = destination.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ValueError(
                f"mini AIR canonical file must be a single-link regular file: "
                f"{destination}"
            )
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent),
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(str(temporary), 0o644)
        os.replace(str(temporary), str(destination))
        directory_descriptor = os.open(str(destination.parent), os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        if os.path.lexists(str(temporary)):
            temporary.unlink()


def _mini_air_replace_source_with_link(source, canonical, source_metadata):
    source = Path(source)
    canonical = Path(canonical)
    if source == canonical:
        return
    current = source.lstat()
    stable_fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_nlink")
    if any(getattr(current, field) != getattr(source_metadata, field)
           for field in stable_fields):
        raise ValueError(f"mini AIR source changed while importing: {source}")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{source.name}.", suffix=".link", dir=str(source.parent),
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    temporary.unlink()
    try:
        os.symlink(canonical.name, str(temporary))
        os.replace(str(temporary), str(source))
    finally:
        if os.path.lexists(str(temporary)):
            temporary.unlink()


def _resolve_mini_air_device_selection(
    source_file,
    canonical_file,
    required,
    eligible,
    *,
    ztp_server_names=(),
    retained_server_names=(),
    mini_sampling=None,
):
    """Write the canonical two-section contract and return its selected nodes."""
    source = Path(source_file)
    canonical = Path(canonical_file)
    project = canonical.parent.resolve()
    if source.parent.resolve() != project or source.suffix.casefold() != ".txt":
        raise ValueError("--mini device list must be a project-root .txt file")
    if canonical.name != _MINI_AIR_DEVICES_NAME:
        raise ValueError(f"mini AIR canonical file must be {_MINI_AIR_DEVICES_NAME}")
    ztp_server_names = tuple(ztp_server_names)
    retained_server_names = tuple(retained_server_names)

    customer, source_metadata = _mini_air_read_customer_entries(source)
    if customer is None:
        if source == canonical:
            raise ValueError(
                "mini AIR canonical file must be a single-link regular file: "
                f"{canonical}"
            )
        target = os.readlink(str(source))
        if Path(target).is_absolute() or target != canonical.name:
            raise ValueError(
                f"mini AIR source symlink must target {canonical.name}: {source}"
            )
        customer, _canonical_metadata = _mini_air_read_customer_entries(canonical)

    eligible = set(str(name) for name in eligible)
    required = set(str(name) for name in required)
    if not required <= eligible:
        raise ValueError("minimum mini AIR set contains an ineligible network node")

    alias_map = {}

    def add_alias(alias, kind, value):
        key = str(alias).strip().casefold()
        if not key:
            return
        alias_map.setdefault(key, set()).add((kind, value))

    for device in eligible:
        add_alias(device, "network", device)
        add_alias(_mini_air_logical_name(device, mini_sampling), "network", device)
        add_alias(_air_hostname(device), "network", device)
    for device in ztp_server_names:
        add_alias(device, "ztp", str(device))
        add_alias(_mini_air_logical_name(device, mini_sampling), "ztp", str(device))
        add_alias("ztp-server", "ztp", str(device))
    for device in retained_server_names:
        add_alias(device, "retained", str(device))
        add_alias(_mini_air_logical_name(device, mini_sampling),
                  "retained", str(device))

    customer_network = set()
    customer_resolved = set()
    for entry in customer:
        matches = alias_map.get(entry.casefold(), set())
        if not matches:
            raise ValueError(f"unknown mini AIR device: {entry}")
        if len(matches) != 1:
            raise ValueError(f"ambiguous mini AIR device: {entry}")
        kind, value = next(iter(matches))
        customer_resolved.add(_mini_air_display_name(value, mini_sampling))
        if kind == "network":
            customer_network.add(value)

    minimum_names = sorted(
        {_mini_air_display_name(name, mini_sampling) for name in required}
        | ({"ztp-server"} if ztp_server_names else set())
        | {_mini_air_display_name(name, mini_sampling)
           for name in retained_server_names},
        key=_natural_key,
    )
    selected_network = required | customer_network
    selected_names = sorted(
        {_mini_air_display_name(name, mini_sampling) for name in selected_network}
        | ({"ztp-server"} if ztp_server_names else set())
        | {_mini_air_display_name(name, mini_sampling)
           for name in retained_server_names},
        key=_natural_key,
    )
    customer_additions = sorted(
        customer_resolved - set(minimum_names), key=_natural_key,
    )
    report = {
        "minimum_required": minimum_names,
        "customer_provided": list(customer),
        "customer_additions": customer_additions,
        "customer_missing_minimum": sorted(
            set(minimum_names) - customer_resolved, key=_natural_key,
        ),
        "duplicate_customer_entries": len(customer) - len(set(customer)),
        "selected": selected_names,
    }
    canonical_text = (
        "# Generated by b-xlsx_to_dot.py --mini; duplicates are allowed.\n"
        "[minimum-required]\n"
        + "\n".join(minimum_names)
        + "\n\n[customer-provided]\n"
        + "\n".join(customer)
        + "\n"
    )
    _mini_air_atomic_write(canonical, canonical_text.encode("utf-8"))
    if source_metadata is not None and not stat.S_ISLNK(source_metadata.st_mode):
        _mini_air_replace_source_with_link(source, canonical, source_metadata)
    return selected_network, report


def _air_ztp_server_interfaces(ztp_links):
    """Preserve real ethN server ports and map only non-AIR labels.

    The oob-mgmt-server image reserves eth0 for management.  Physical P2P
    labels such as BF-P1/BF-P2 are not Linux NIC names, so they receive the
    lowest unused ethN value after all explicit eth1+ interfaces are reserved.
    """
    explicit = set()
    for _dev, _sw_port, _server, server_port in ztp_links:
        match = re.fullmatch(r"eth([1-9]\d*)", str(server_port).strip(), re.IGNORECASE)
        if match:
            explicit.add(int(match.group(1)))

    used = set(explicit)
    next_index = 1
    result = []
    for link in ztp_links:
        server_port = str(link[3]).strip()
        match = re.fullmatch(r"eth([1-9]\d*)", server_port, re.IGNORECASE)
        if match:
            interface = f"eth{int(match.group(1))}"
        else:
            while next_index in used:
                next_index += 1
            interface = f"eth{next_index}"
            used.add(next_index)
            next_index += 1
        result.append((link, interface))
    return result


def _air_retained_server_interfaces(retained_links):
    """Map each BCM/UFM server's retained links independently to eth0..N.

    BCM and UFM are ordinary Ubuntu VMs in AIR, so physical endpoint labels
    such as P1, mgmt0, or enp9s0 are topology-source metadata rather than AIR
    interface names.  The caller supplies links in a stable sort order; each
    server receives its own zero-based interface sequence.
    """
    next_index = {}
    result = []
    for link in retained_links:
        server = str(link[2]).casefold()
        index = next_index.get(server, 0)
        result.append((link, f"eth{index}"))
        next_index[server] = index + 1
    return result


_AIR_MGMT_SUBNET_BASE = 0xC0A8C800  # /22 base starting at .200.0
_AIR_MGMT_MAX_NODES = 1010


def _allocate_air_mgmt_ips(count: int) -> list[str]:
    """Allocate deterministic AIR OOB management IPv4 addresses.

    For count <= 244, preserves the original /24 sequence (offsets 11..254).
    For 245 <= count <= 1010, expands into the aligned /22 subnet while
    skipping network (.0) and broadcast (.255) octets and gateway (.1).
    """
    if count < 0:
        raise ValueError("AIR management node count cannot be negative")
    if count > _AIR_MGMT_MAX_NODES:
        raise ValueError(
            "AIR management node count exceeds /22 OOB subnet capacity (max 1010)"
        )
    if count <= 244:
        return [
            str(ipaddress.IPv4Address(_AIR_MGMT_SUBNET_BASE + 11 + idx))
            for idx in range(count)
        ]
    ips: list[str] = []
    for offset in range(11, 1023):
        if (offset & 0xFF) in (0, 255):
            continue
        ips.append(str(ipaddress.IPv4Address(_AIR_MGMT_SUBNET_BASE + offset)))
        if len(ips) == count:
            return ips
    for offset in range(2, 11):
        ips.append(str(ipaddress.IPv4Address(_AIR_MGMT_SUBNET_BASE + offset)))
        if len(ips) == count:
            return ips
    return ips


def _air_template_role(name):
    """Map a generated node name to a reference node in the AIR template."""
    lowered = str(name).casefold()
    if lowered.startswith(_AIR_HOSTNAME_PREFIX.casefold()):
        lowered = lowered[len(_AIR_HOSTNAME_PREFIX):]
    if lowered in {"host", "ztp-server"}:
        return "ztp-server"
    if "oobofoob" in lowered:
        # OOBofOOB switches use the same AIR VM shape, Cumulus image,
        # hardware label and interface inventory as regular OOB leaves.
        return "OOB-Leaf"
    if re.search(r'\bfw\b|^fw|-fw\d', lowered):
        return "FW"
    if "border" in lowered:
        return "Border01"
    if "tan" in lowered and "spine" in lowered:
        return "TAN-Spine"
    if "tan" in lowered and "leaf" in lowered:
        return "TAN-Leaf"
    if "oob" in lowered and "core" in lowered:
        return "OOB-Core"
    if "oob" in lowered and "spine" in lowered:
        return "OOB-Spine"
    if "oob" in lowered and ("leaf" in lowered or _AIR_TOR_RE.search(lowered)):
        return "OOB-Leaf"
    return "TAN-Leaf"


def _air_template_node(template_nodes, node_name, explicit_name=None):
    """Select the closest node prototype while supporting both AIR templates."""
    if not isinstance(template_nodes, dict) or not template_nodes:
        raise ValueError("AIR JSON template content.nodes must be a non-empty object")

    casefold_names = {str(key).casefold(): key for key in template_nodes}
    # OOBofOOB always follows OOB-Leaf. This intentionally overrides an old
    # DOT's explicit ``template_node=OOBofOOB-Leaf`` so existing topology
    # artifacts also adopt the current generation rule.
    requested = (
        "OOB-Leaf"
        if "oobofoob" in str(node_name).casefold()
        else explicit_name or _air_template_role(node_name)
    )
    key = casefold_names.get(str(requested).casefold())
    if key is not None:
        return key, deepcopy(template_nodes[key])

    # The legacy OOB template uses generic border/leaf/spine/server names.
    fallback_fragments = {
        "ztp-server": ("server",),
        "oobofoob-leaf": ("leaf",),
        "fw": ("fw",),
        "border01": ("border",),
        "tan-spine": ("spine",),
        "tan-leaf": ("leaf",),
        "oob-spine": ("spine",),
        "oob-leaf": ("leaf",),
    }
    for fragment in fallback_fragments.get(str(requested).casefold(), ()):
        for candidate, node in template_nodes.items():
            if fragment in str(candidate).casefold():
                return candidate, deepcopy(node)

    for candidate, node in template_nodes.items():
        if str(node.get("os", "")).startswith("cumulus-vx-"):
            return candidate, deepcopy(node)
    candidate = next(iter(template_nodes))
    return candidate, deepcopy(template_nodes[candidate])


def _air_retained_server_prototype(template_nodes, name):
    """Use an explicit server prototype, falling back to the ZTP image."""
    lowered = str(name).casefold()
    kinds = [kind for kind in ("bcm", "ufm") if kind in lowered]
    if len(kinds) != 1:
        raise ValueError(f"ambiguous AIR retained server class: {name}")
    available = {str(key).casefold() for key in template_nodes}
    requested = kinds[0] if kinds[0] in available else "ztp-server"
    return _air_template_node(
        template_nodes, name, explicit_name=requested,
    )


def generate_air_dot(
    lldpq_file,
    air_file,
    inv_patterns,
    type_order,
    os_version=_AIR_DEFAULT_OS_VERSION,
    template_file=AIR_JSON_TEMPLATE,
    ztp_bmc_endpoints=None,
    required_unconnected_ports=None,
    air_topology_policy=None,
    mini=False,
    mini_devices_file=None,
):
    """Create an AIR-format dot file from a lldpq dot file.

    Rules:
    - Keep all links where BOTH endpoints are Eth-SW (border/spine/leaf/core/fw),
      including eth0/mgmt/bmc links.
    - Remove regular non-network devices from AIR, but preserve the exact
      switch-side interface from each removed link as an unconnected port.
      This is required for breakout names such as swp11s0; replacing them with
      a model-level parent such as swp11 changes the VX interface inventory.
    - For the real ZTP server, drop only BMC and keep every other link.  The
      switch side of a dropped BMC link is likewise preserved as unconnected.
    - Build ``ztp-server`` only from a real P2P device whose name contains
      ``ztp-server``; retain all of its non-management links.
    - Prefix every AIR node hostname and every link endpoint with ``AIR-``;
      the source lldpq dot file keeps its original hostnames.
    - Output the full graphviz graph format with node declarations.
    """
    with open(template_file, encoding="utf-8") as stream:
        air_template = json.load(stream)
    template_content = air_template.get("content", {})
    template_nodes = template_content.get("nodes", {})
    assign_management_ips = isinstance(template_content.get("oob"), dict)
    ztp_bmc_endpoints = {
        (str(node).casefold(), str(port).casefold())
        for node, port in (ztp_bmc_endpoints or set())
    }

    edges = []
    with open(lldpq_file, encoding="utf-8") as f:
        for line in f:
            m = _DOT_EDGE_RE.match(line.strip())
            if m:
                edges.append((m.group(1), m.group(2), m.group(3), m.group(4)))
    _validate_air_topology_policy(
        air_topology_policy, edges, inv_patterns, type_order,
    )
    edges = _apply_air_topology_policy(edges, air_topology_policy)

    def is_eligible_net(name):
        return (
            _is_eth_sw(name, inv_patterns, type_order)
            and _air_policy_allows_node(
                name, inv_patterns, type_order, air_topology_policy,
            )
        )

    # Collect policy-eligible Eth-SW devices before the optional mini sample.
    net_devs_seen = set()
    for src, _sp, dst, _dp in edges:
        for dev in (src, dst):
            if is_eligible_net(dev):
                net_devs_seen.add(dev)

    selected_net_devs = set(net_devs_seen)
    if mini:
        mini_sampling = (
            air_topology_policy.get("mini_sampling")
            if isinstance(air_topology_policy, dict) else None
        )
        required_net_devs, omitted_by_role, selection_reasons = (
            _select_mini_air_nodes(
            net_devs_seen,
            edges,
            inv_patterns,
            type_order,
            air_topology_policy=air_topology_policy,
            ztp_bmc_endpoints=ztp_bmc_endpoints,
            )
        )
        # Servers are not inputs to network-role sampling.  Their adjacent
        # switches are nevertheless required for the retained links to exist.
        retained_neighbours = set()
        for src, sp, dst, dp in edges:
            for switch, switch_port, server, server_port in (
                (src, sp, dst, dp), (dst, dp, src, sp),
            ):
                if (is_eligible_net(switch)
                        and _air_is_retained_server(server)
                        and (server.casefold(), server_port.casefold())
                        not in ztp_bmc_endpoints
                        and not _air_drop_server_port(server, server_port)):
                    retained_neighbours.add(switch)
        required_net_devs.update(retained_neighbours)
        if mini_devices_file is None:
            # R-016 §5.1: the default list is the active project's.
            project_root = active_project_dir(HTTP_ROOT)
            if project_root is None:
                raise ValueError("mini AIR needs an active project (DAY0-Prepare/activate-project)")
            mini_devices_file = project_root / _MINI_AIR_DEVICES_NAME
        source = Path(mini_devices_file)
        canonical = source.parent / _MINI_AIR_DEVICES_NAME
        ztp_server_names = {
            name for edge in edges for name in (edge[0], edge[2])
            if _air_is_ztp_server(name)
        }
        retained_server_names = {
            server for src, sp, dst, dp in edges
            for switch, switch_port, server, server_port in (
                (src, sp, dst, dp), (dst, dp, src, sp),
            )
            if (is_eligible_net(switch)
                and _air_is_retained_server(server)
                and not _air_is_ztp_server(server)
                and (server.casefold(), server_port.casefold())
                not in ztp_bmc_endpoints
                and not _air_drop_server_port(server, server_port))
        }
        selected_net_devs, mini_report = _resolve_mini_air_device_selection(
            source,
            canonical,
            required_net_devs,
            net_devs_seen,
            ztp_server_names=ztp_server_names,
            retained_server_names=retained_server_names,
            mini_sampling=mini_sampling,
        )
        # The customer 04 list is an explicit, higher-priority selection
        # authority.  Reconcile the policy audit rows after that union so the
        # report describes the effective selection rather than the preliminary
        # policy sample.
        for item in selection_reasons:
            if item["hostname"] in selected_net_devs and not item["selected"]:
                item["selected"] = True
                item["reason"] = (
                    "minimum retained-server adjacency"
                    if item["hostname"] in retained_neighbours
                    else "explicit 04-air-mini-devices.txt selection"
                )
        omitted_by_role = {}
        for device in net_devs_seen:
            if device in selected_net_devs:
                continue
            rule, _matched = _mini_air_role_match(device, mini_sampling)
            role = rule["name"] if rule is not None else "unknown"
            omitted_by_role[role] = omitted_by_role.get(role, 0) + 1
        omitted_total = len(net_devs_seen) - len(selected_net_devs)
        detail = ", ".join(
            f"{role}={count}" for role, count in omitted_by_role.items()
        )
        print(
            f"[MINI] AIR network nodes: {len(selected_net_devs)}/"
            f"{len(net_devs_seen)} retained; {omitted_total} omitted"
            + (f" ({detail})" if detail else "")
        )
        if mini_report["customer_missing_minimum"]:
            print(
                "[MINI] 客户清单少于最低必需集合；已自动补齐："
                + ", ".join(mini_report["customer_missing_minimum"])
            )
        print("[MINI] 最终保留设备：")
        for hostname in mini_report["selected"]:
            print(f"  {hostname}")
        mini_report.update({
            "schema_version": 1,
            "eligible_network_nodes": len(net_devs_seen),
            "selected_network_nodes": len(selected_net_devs),
            "omitted_network_nodes": omitted_total,
            "omitted_by_role": omitted_by_role,
            "selection_reasons": selection_reasons,
            "canonical_file": canonical.name,
        })
        report_path = Path(air_file).with_name(
            Path(air_file).stem + "-mini-selection.json"
        )
        _mini_air_atomic_write(
            report_path,
            (json.dumps(
                mini_report, ensure_ascii=False, indent=2, sort_keys=True,
            ) + "\n").encode("utf-8"),
        )
        print(f"[MINI] 审计清单：{report_path}")
    selected_identities = {
        _normalized_device_name(device) for device in selected_net_devs
    }

    def is_net(name):
        return (
            is_eligible_net(name)
            and _normalized_device_name(name) in selected_identities
        )

    net_devs_ordered = sorted(net_devs_seen,
                              key=lambda d: (_dev_rank(d), d.lower()))
    net_devs_ordered = [device for device in net_devs_ordered if is_net(device)]

    # ZTP keeps its singleton interface rewrite; other retained servers keep
    # their own node identities and original physical endpoint names.
    sw_sw_links = []
    ztp_links = []
    retained_links = []
    ztp_source_names = set()
    retained_source_names = {}
    preserved_switch_ports = {
        str(device).casefold(): set(interfaces)
        for device, interfaces in (required_unconnected_ports or {}).items()
    }

    def preserve_switch_port(device, interface):
        preserved_switch_ports.setdefault(str(device).casefold(), set()).add(interface)

    def consume_switch_port(device, interface):
        preserved_switch_ports.setdefault(str(device).casefold(), set()).discard(
            interface
        )

    for src, sp, dst, dp in edges:
        src_net = is_net(src)
        dst_net = is_net(dst)
        if src_net and dst_net:
            sw_sw_links.append((src, sp, dst, dp))
            consume_switch_port(src, sp)
            consume_switch_port(dst, dp)
            continue
        if src_net == dst_net:
            continue

        if src_net:
            net_device, net_port = src, sp
            peer_device, peer_port = dst, dp
        else:
            net_device, net_port = dst, dp
            peer_device, peer_port = src, sp

        peer_endpoint = (peer_device.casefold(), peer_port.casefold())
        if _air_is_ztp_server(peer_device):
            if (peer_endpoint in ztp_bmc_endpoints or
                    _air_drop_server_port(peer_device, peer_port)):
                preserve_switch_port(net_device, net_port)
                continue
            ztp_source_names.add(peer_device)
            ztp_links.append(
                (net_device, net_port, peer_device, peer_port)
            )
            consume_switch_port(net_device, net_port)
            continue

        if _air_is_retained_server(peer_device):
            if (peer_endpoint in ztp_bmc_endpoints or
                    _air_drop_server_port(peer_device, peer_port)):
                preserve_switch_port(net_device, net_port)
                continue
            identity = peer_device.casefold()
            previous = retained_source_names.setdefault(identity, peer_device)
            if previous != peer_device:
                raise ValueError(
                    f"AIR retained server identity is ambiguous: "
                    f"{previous}, {peer_device}"
                )
            retained_links.append(
                (net_device, net_port, peer_device, peer_port)
            )
            consume_switch_port(net_device, net_port)
            continue

        # Ordinary servers are deliberately absent from AIR, but their switch
        # ports still define the simulated switch's exact interface inventory.
        preserve_switch_port(net_device, net_port)

    sw_sw_links.sort(key=_edge_sort_key)
    ztp_links.sort(key=lambda edge: (
        _dev_rank(edge[0]), _natural_key(edge[0]), _natural_key(edge[1]),
        _natural_key(edge[3]),
    ))
    retained_links.sort(key=lambda edge: (
        _natural_key(edge[2]), _natural_key(edge[3]),
        _natural_key(edge[0]), _natural_key(edge[1]),
    ))
    if len({name.casefold() for name in ztp_source_names}) > 1:
        raise ValueError(
            "AIR topology contains more than one ZTP server: "
            + ", ".join(sorted(ztp_source_names, key=_natural_key))
        )

    # Build output lines
    out = ["graph network {", ""]

    total_mgmt_nodes = (
        len(net_devs_ordered)
        + (1 if ztp_links else 0)
        + len(retained_source_names)
    )
    mgmt_ip_iter = (
        iter(_allocate_air_mgmt_ips(total_mgmt_nodes))
        if assign_management_ips else iter(())
    )

    # Node declarations — Eth-SW devices
    for dev in net_devs_ordered:
        template_name, prototype = _air_template_node(template_nodes, dev)
        labels = prototype.get("labels") or {}
        model = labels.get("model") or _air_model(dev)
        node_os = str(prototype.get("os", f"cumulus-vx-{os_version}"))
        if node_os.startswith("cumulus-vx-"):
            node_os = f"cumulus-vx-{os_version}"
        # Template prototypes describe platform shape, but sizing follows the
        # generated model contract: every node gets at least 4096 MB while
        # SN2201 retains its compact two-CPU shape.
        memory, cpus = _air_resources(model)
        oob = str(bool(prototype.get("oob", False))).lower()
        air_dev = _air_hostname(dev)
        mgmt_attr = ""
        if assign_management_ips:
            mgmt_attr = f' mgmt_ip="{next(mgmt_ip_iter)}"'
        preserved_attr = ""
        preserved = sorted(
            preserved_switch_ports.get(dev.casefold(), set()), key=_natural_key
        )
        if preserved:
            preserved_attr = (
                ' preserved_unconnected_ports="' + ','.join(preserved) + '"'
            )
        out.append(
            f'"{air_dev}" [ memory="{memory}" model="{model}" '
            f'os="{node_os}" cpus="{cpus}" oob="{oob}" '
            f'template_node="{template_name}"{mgmt_attr}{preserved_attr} ]'
        )

    if ztp_links:
        out.append("")
        ztp_template_name, ztp_prototype = _air_template_node(
            template_nodes, "ztp-server", explicit_name="ztp-server"
        )
        ztp_labels = ztp_prototype.get("labels") or {}
        ztp_model = ztp_labels.get("model") or "SN2201"
        ztp_os = str(ztp_prototype.get("os", f"cumulus-vx-{os_version}"))
        if ztp_os.startswith("cumulus-vx-"):
            ztp_os = f"cumulus-vx-{os_version}"
        ztp_oob = str(bool(ztp_prototype.get("oob", False))).lower()
        ztp_mgmt_attr = ""
        if assign_management_ips:
            ztp_mgmt_attr = f' mgmt_ip="{next(mgmt_ip_iter)}"'
        out.append(
            f'"ztp-server" [ memory="{_AIR_ZTP_SERVER_MEMORY_MB}" '
            f'model="{ztp_model}" os="{ztp_os}" '
            f'cpus="{_AIR_ZTP_SERVER_CPUS}" '
            f'storage="{_AIR_ZTP_SERVER_STORAGE_GB}" oob="{ztp_oob}" '
            f'template_node="{ztp_template_name}"{ztp_mgmt_attr} ]'
        )
    for server in sorted(retained_source_names.values(), key=_natural_key):
        template_name, _prototype = _air_retained_server_prototype(
            template_nodes, server,
        )
        mgmt_attr = ""
        if assign_management_ips:
            mgmt_attr = f' mgmt_ip="{next(mgmt_ip_iter)}"'
        out.append(
            f'"{_air_hostname(server)}" [ '
            f'memory="{_AIR_ZTP_SERVER_MEMORY_MB}" '
            f'os="generic/ubuntu2404" '
            f'cpus="{_AIR_ZTP_SERVER_CPUS}" '
            f'storage="{_AIR_ZTP_SERVER_STORAGE_GB}" oob="false" '
            f'template_node="{template_name}"{mgmt_attr} ]'
        )
    out.append("")

    # Switch-switch links
    for edge in sw_sw_links:
        src, sp, dst, dp = _normalize_edge(*edge)
        out.append(
            f'"{_air_hostname(src)}":"{sp}" -- '
            f'"{_air_hostname(dst)}":"{dp}"'
        )

    out.append("")

    # Preserve explicit eth1+ interfaces from the source P2P. Labels such as
    # BF-P1/BF-P2 are not AIR/Linux NIC names and use free ethN interfaces.
    for (dev, sw_port, _server, _server_port), server_interface in \
            _air_ztp_server_interfaces(ztp_links):
        out.append(
            f'"{_air_hostname(dev)}":"{sw_port}" -- '
            f'"ztp-server":"{server_interface}"'
        )

    for (dev, sw_port, server, _server_port), server_interface in \
            _air_retained_server_interfaces(retained_links):
        out.append(
            f'"{_air_hostname(dev)}":"{sw_port}" -- '
            f'"{_air_hostname(server)}":"{server_interface}"'
        )

    out.append("")
    out.append("}")

    with open(air_file, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")

    print(f"Generated: {air_file}  "
          f"({len(sw_sw_links)} sw-sw links, {len(ztp_links)} ztp-server links)")


def _parse_air_dot(air_file):
    """Return ordered AIR DOT nodes and links."""
    with open(air_file, encoding="utf-8") as stream:
        source = stream.read()

    nodes = []
    seen_nodes = set()
    for match in _AIR_NODE_RE.finditer(source):
        name, raw_attrs = match.groups()
        if name in seen_nodes:
            raise ValueError(f"duplicate AIR node in {air_file}: {name}")
        attrs = {}
        for attr_match in _AIR_ATTR_RE.finditer(raw_attrs):
            key, quoted, unquoted = attr_match.groups()
            value = quoted if quoted is not None else unquoted
            attrs[key] = value.replace(r'\"', '"').replace(r'\\', '\\')
        nodes.append((name, attrs))
        seen_nodes.add(name)

    links = [match.groups() for match in _DOT_EDGE_RE.finditer(source)]
    if not nodes:
        raise ValueError(f"no AIR nodes found in {air_file}")
    for left_node, _left_port, right_node, _right_port in links:
        for node in (left_node, right_node):
            if node not in seen_nodes:
                raise ValueError(f"AIR link references undefined node {node!r}")
    return nodes, links


def _air_json_links_from_lldpq(
    lldpq_file, nodes, air_links, *, air_topology_policy=None,
):
    """Build JSON links from the full LLDPQ graph and an AIR node allowlist.

    AIR DOT owns node selection and simulation attributes.  LLDPQ DOT owns the
    physical links and exact port names.  A link whose peer was removed from
    AIR becomes an unconnected endpoint on the retained node.

    The ZTP server is the sole special case: generate_air_dot() maps its source
    P1/P2-style names to AIR eth1..ethN.  Reuse that mapping, and treat a ZTP
    link deliberately omitted from AIR DOT (notably BMC) as an unconnected
    switch endpoint instead of reintroducing the filtered server port.
    """
    selected = {}
    ztp_node = None
    for name, _attrs in nodes:
        if _air_is_ztp_server(name):
            ztp_node = name
            continue
        source_name = str(name)
        if source_name.casefold().startswith(_AIR_HOSTNAME_PREFIX.casefold()):
            source_name = source_name[len(_AIR_HOSTNAME_PREFIX):]
        key = source_name.casefold()
        if key in selected:
            raise ValueError(f"AIR node allowlist is ambiguous: {source_name}")
        selected[key] = name

    # Keyed by the non-ZTP endpoint, because the LLDPQ-side ZTP interface name
    # is intentionally replaced while producing AIR DOT.
    ztp_interfaces = {}
    if ztp_node is not None:
        for left_node, left_port, right_node, right_port in air_links:
            if left_node == ztp_node and right_node != ztp_node:
                ztp_interfaces[(right_node.casefold(), right_port.casefold())] = left_port
            elif right_node == ztp_node and left_node != ztp_node:
                ztp_interfaces[(left_node.casefold(), left_port.casefold())] = right_port

    retained_interfaces = {}
    for left_node, left_port, right_node, right_port in air_links:
        left_retained = (
            _air_is_retained_server(left_node)
            and not _air_is_ztp_server(left_node)
        )
        right_retained = (
            _air_is_retained_server(right_node)
            and not _air_is_ztp_server(right_node)
        )
        if left_retained and not right_retained:
            retained_interfaces[
                (left_node.casefold(), right_node.casefold(), right_port.casefold())
            ] = left_port
        elif right_retained and not left_retained:
            retained_interfaces[
                (right_node.casefold(), left_node.casefold(), left_port.casefold())
            ] = right_port

    with open(lldpq_file, encoding="utf-8") as stream:
        source_links = [
            match.groups() for match in _DOT_EDGE_RE.finditer(stream.read())
        ]
    source_links = _apply_air_topology_policy(
        source_links, air_topology_policy,
    )

    def selected_name(source_name):
        if _air_is_ztp_server(source_name):
            return ztp_node
        value = str(source_name)
        if value.casefold().startswith(_AIR_HOSTNAME_PREFIX.casefold()):
            value = value[len(_AIR_HOSTNAME_PREFIX):]
        return selected.get(value.casefold())

    connected = []
    unconnected = []
    seen_source_endpoints = set()
    for left_source, left_port, right_source, right_port in source_links:
        for source_name, interface in (
            (left_source, left_port), (right_source, right_port)
        ):
            endpoint = (source_name.casefold(), interface.casefold())
            if endpoint in seen_source_endpoints:
                raise ValueError(
                    "LLDPQ interface is connected more than once: "
                    f"{source_name}:{interface}"
                )
            seen_source_endpoints.add(endpoint)

        left_node = selected_name(left_source)
        right_node = selected_name(right_source)
        left_dropped_srv = (
            _air_is_retained_server(left_source)
            and _air_drop_server_port(left_source, left_port)
        )
        right_dropped_srv = (
            _air_is_retained_server(right_source)
            and _air_drop_server_port(right_source, right_port)
        )
        if left_dropped_srv or right_dropped_srv:
            if (
                left_dropped_srv
                and not right_dropped_srv
                and right_node
                and not _air_is_retained_server(right_node)
            ):
                unconnected.append((right_node, right_port))
            elif (
                right_dropped_srv
                and not left_dropped_srv
                and left_node
                and not _air_is_retained_server(left_node)
            ):
                unconnected.append((left_node, left_port))
            continue

        if left_node and right_node:
            if left_node == ztp_node or right_node == ztp_node:
                if left_node == ztp_node:
                    switch_node, switch_port = right_node, right_port
                    ztp_on_left = True
                else:
                    switch_node, switch_port = left_node, left_port
                    ztp_on_left = False
                ztp_port = ztp_interfaces.get(
                    (switch_node.casefold(), switch_port.casefold())
                )
                if ztp_port is None:
                    unconnected.append((switch_node, switch_port))
                    continue
                if ztp_on_left:
                    connected.append((ztp_node, ztp_port, switch_node, switch_port))
                else:
                    connected.append((switch_node, switch_port, ztp_node, ztp_port))
            else:
                mapped_left = left_port
                mapped_right = right_port
                left_retained = (
                    _air_is_retained_server(left_node)
                    and not _air_is_ztp_server(left_node)
                )
                right_retained = (
                    _air_is_retained_server(right_node)
                    and not _air_is_ztp_server(right_node)
                )
                if left_retained:
                    mapped_left = retained_interfaces.get(
                        (left_node.casefold(), right_node.casefold(), right_port.casefold())
                    )
                if right_retained:
                    mapped_right = retained_interfaces.get(
                        (right_node.casefold(), left_node.casefold(), left_port.casefold())
                    )
                if mapped_left is None or mapped_right is None:
                    switch_node, switch_port = (
                        (right_node, right_port) if left_retained
                        else (left_node, left_port)
                    )
                    if not _air_is_retained_server(switch_node):
                        unconnected.append((switch_node, switch_port))
                    continue
                connected.append((left_node, mapped_left, right_node, mapped_right))
        elif left_node and not _air_is_retained_server(left_node):
            unconnected.append((left_node, left_port))
        elif right_node and not _air_is_retained_server(right_node):
            unconnected.append((right_node, right_port))

    connected.sort(key=_edge_sort_key)
    unconnected.sort(key=lambda item: (_natural_key(item[0]), _natural_key(item[1])))
    return connected, unconnected


def _stable_air_mac(namespace, node, interface):
    """Build a deterministic, locally administered unicast MAC address."""
    canonical_node = str(node)
    if canonical_node.casefold().startswith(_AIR_HOSTNAME_PREFIX.casefold()):
        canonical_node = canonical_node[len(_AIR_HOSTNAME_PREFIX):]
    digest = hashlib.sha256(
        f"{namespace}\0{canonical_node}\0{interface}".encode("utf-8")
    ).digest()
    octets = [0x02, digest[0], digest[1], digest[2], digest[3], digest[4]]
    return ":".join(f"{value:02X}" for value in octets)


_AIR_POSITION_STEP = 275
_AIR_POSITION_START_X = 825
_AIR_POSITION_MAX_COLUMNS = 7
_AIR_POSITION_ZONE_GAP_COLUMNS = 2
_AIR_LAYOUT_ROLES = ("firewall", "border", "spine", "leaf", "server")
_AIR_LAYOUT_TOP_ROLES = frozenset(("firewall", "border"))
_AIR_LAYOUT_FIREWALL_RE = re.compile(r"(^|[-_])fw(?:\d+)?($|[-_])", re.I)


def _air_layout_natural_key(value):
    """Return a fully comparable natural-order key for layout inputs."""
    return tuple(
        (0, int(part)) if part.isdigit() else (1, part.casefold())
        for part in re.split(r"(\d+)", str(value))
    )


def _air_layout_role(name):
    """Classify a node using the Ethernet Diagram's visual role order."""
    lowered = str(name).casefold()
    if "firewall" in lowered or _AIR_LAYOUT_FIREWALL_RE.search(lowered):
        return "firewall"
    if "border" in lowered:
        return "border"
    if "spine" in lowered or "core" in lowered:
        return "spine"
    if "leaf" in lowered or _AIR_TOR_RE.search(lowered):
        return "leaf"
    return "server"


def _air_layout_explicit_zone(name):
    """Return TAN=0, OOB=1, or OOBofOOB=2 using Ethernet Diagram rules."""
    value = str(name)
    compact = re.sub(r"[-_ ]", "", value.casefold())
    if (
        "oobofoob" in compact
        or "ooboob" in compact
        or "oobstagingleaf03" in compact
        or "netriscontroller" in compact
    ):
        return 2
    if "tan" in compact:
        return 0
    if "oob" in compact:
        return 1
    if (
        "border" in compact
        or "firewall" in compact
        or _AIR_LAYOUT_FIREWALL_RE.search(value.casefold())
    ):
        return 0
    return None


def _air_layout_zones(node_names, roles, neighbours):
    """Infer network zones with the same precedence as Ethernet Diagram."""
    zones = {}
    for name in node_names:
        explicit = _air_layout_explicit_zone(name)
        zones[name] = (
            () if roles[name] in _AIR_LAYOUT_TOP_ROLES or explicit is None
            else (explicit,)
        )

    # A server shared by TAN and OOB occupies the shared band. OOBofOOB is a
    # transit network for an otherwise unclassified server, matching the
    # Ethernet Diagram rule which keeps ztp-server in its TAN/OOB zone.
    for name in node_names:
        if roles[name] != "server":
            continue
        if 2 in zones[name]:
            continue
        connected = {
            zone
            for other, _parent_port in neighbours[name]
            if roles[other] not in _AIR_LAYOUT_TOP_ROLES
            for zone in (_air_layout_explicit_zone(other),)
            if zone is not None
        }
        connected.discard(2)
        if 0 in connected and 1 in connected:
            zones[name] = (0, 1)
        elif not zones[name] and connected:
            zones[name] = tuple(sorted(connected))

    # Propagate inferred zones through unnamed intermediate nodes. Six passes
    # are the bounded convergence rule used by the Ethernet Diagram.
    for _pass in range(6):
        changed = False
        for name in node_names:
            if roles[name] in _AIR_LAYOUT_TOP_ROLES or zones[name]:
                continue
            connected = sorted({
                zone
                for other, _parent_port in neighbours[name]
                for zone in zones[other]
            })
            if connected:
                zones[name] = tuple(connected)
                changed = True
        if not changed:
            break

    for name in node_names:
        if roles[name] not in _AIR_LAYOUT_TOP_ROLES and not zones[name]:
            zones[name] = (1,)
    return zones


def _air_positions(node_names, links):
    """Lay out AIR nodes using Ethernet Diagram role/zone/upstream rules.

    Coordinates remain on AIR's 275-pixel grid. Firewall and border bands are
    global, OOBofOOB is a separate upper section, and TAN/OOB are placed left
    to right. Each role/zone wraps after seven nodes instead of creating one
    unbounded row. Within a band, the nearest already-positioned upstream
    device and its natural port order take precedence over hostname.
    """
    ordered_names = sorted(set(node_names), key=_air_layout_natural_key)
    if len(ordered_names) != len(node_names):
        raise ValueError("AIR positioning requires unique node names")
    known = set(ordered_names)
    neighbours = {name: [] for name in ordered_names}
    for left, left_port, right, right_port in links:
        if left not in known or right not in known:
            raise ValueError("AIR positioning link references an unknown node")
        neighbours[left].append((right, right_port))
        neighbours[right].append((left, left_port))

    roles = {name: _air_layout_role(name) for name in ordered_names}
    role_rank = {role: index for index, role in enumerate(_AIR_LAYOUT_ROLES)}
    zones = _air_layout_zones(ordered_names, roles, neighbours)
    groups = {
        (zone, role): []
        for zone in (0, 1, 2, "shared", "top")
        for role in _AIR_LAYOUT_ROLES
    }
    for name in ordered_names:
        role = roles[name]
        if role in _AIR_LAYOUT_TOP_ROLES:
            key = ("top", role)
        elif role == "server" and 0 in zones[name] and 1 in zones[name]:
            key = ("shared", role)
        else:
            key = (zones[name][0], role)
        groups[key].append(name)

    def width_for(zone):
        largest = max(
            (len(groups[(zone, role)]) for role in _AIR_LAYOUT_ROLES),
            default=0,
        )
        return min(_AIR_POSITION_MAX_COLUMNS, largest) if largest else 0

    main_zones = [zone for zone in (0, 1) if width_for(zone)]
    main_zone_columns = max(
        (width_for(zone) for zone in main_zones), default=0,
    )
    main_columns = (
        main_zone_columns * len(main_zones)
        + _AIR_POSITION_ZONE_GAP_COLUMNS * max(0, len(main_zones) - 1)
    )
    zone2_columns = width_for(2)
    top_columns = max(
        (min(_AIR_POSITION_MAX_COLUMNS, len(groups[("top", role)]))
         for role in _AIR_LAYOUT_TOP_ROLES),
        default=0,
    )
    overall_columns = max(1, main_columns, zone2_columns, top_columns)
    main_start = (overall_columns - main_columns) // 2
    zone_starts = {
        zone: main_start + index * (
            main_zone_columns + _AIR_POSITION_ZONE_GAP_COLUMNS
        )
        for index, zone in enumerate(main_zones)
    }

    positions = {}

    def upstream_key(name):
        own_rank = role_rank[roles[name]]
        candidates = []
        for parent, parent_port in neighbours[name]:
            parent_rank = role_rank[roles[parent]]
            if parent_rank >= own_rank or parent not in positions:
                continue
            candidates.append((
                parent_rank,
                positions[parent]["x"],
                _air_layout_natural_key(parent_port),
                _air_layout_natural_key(parent),
            ))
        if not candidates:
            return None
        nearest = max(candidate[0] for candidate in candidates)
        return min(
            candidate[1:] for candidate in candidates
            if candidate[0] == nearest
        )

    def order_by_upstream(names):
        def key(name):
            upstream = upstream_key(name)
            if upstream is None:
                return (1, 0, (), (), _air_layout_natural_key(name))
            parent_x, parent_port, parent_name = upstream
            return (
                0, parent_x, parent_port, parent_name,
                _air_layout_natural_key(name),
            )
        return sorted(names, key=key)

    def place(names, start_column, width_columns, y_row):
        names = order_by_upstream(names)
        if not names:
            return 0
        columns = max(1, min(_AIR_POSITION_MAX_COLUMNS, width_columns))
        rows = (len(names) + columns - 1) // columns
        for row in range(rows):
            members = names[row * columns:(row + 1) * columns]
            offset = (columns - len(members)) // 2
            for column, name in enumerate(members):
                positions[name] = {
                    "x": _AIR_POSITION_START_X + (
                        start_column + offset + column
                    ) * _AIR_POSITION_STEP,
                    "y": (y_row + row) * _AIR_POSITION_STEP,
                }
        return rows

    y_row = 0
    top_present = False
    for role in ("firewall", "border"):
        names = groups[("top", role)]
        if not names:
            continue
        columns = min(_AIR_POSITION_MAX_COLUMNS, overall_columns)
        start = (overall_columns - columns) // 2
        y_row += place(names, start, columns, y_row)
        top_present = True

    zone2_present = bool(zone2_columns)
    if top_present and (zone2_present or main_zones):
        y_row += 1
    if zone2_present:
        start = (overall_columns - zone2_columns) // 2
        for role in ("spine", "leaf", "server"):
            y_row += place(groups[(2, role)], start, zone2_columns, y_row)
        if main_zones:
            y_row += 1

    for role in ("spine", "leaf", "server"):
        role_rows = 0
        for zone in main_zones:
            role_rows = max(
                role_rows,
                place(
                    groups[(zone, role)], zone_starts[zone],
                    main_zone_columns, y_row,
                ),
            )
        shared_rows = 0
        if role == "server" and groups[("shared", role)]:
            columns = min(_AIR_POSITION_MAX_COLUMNS, overall_columns)
            start = (overall_columns - columns) // 2
            shared_rows = place(
                groups[("shared", role)], start, columns, y_row + role_rows,
            )
        y_row += role_rows + shared_rows

    if len(positions) != len(ordered_names):
        missing = sorted(known - set(positions), key=_air_layout_natural_key)
        raise ValueError("AIR positioning omitted nodes: " + ", ".join(missing))
    if len({(item["x"], item["y"]) for item in positions.values()}) != len(
        positions
    ):
        raise ValueError("AIR positioning generated overlapping nodes")
    return positions


def _air_oob_config(template_oob, management_ips):
    """Copy OOB defaults and align its /24 subnet with generated management IPs."""
    oob = deepcopy(template_oob)
    if oob is False or oob is None:
        return oob
    if not isinstance(oob, dict):
        raise ValueError(
            "AIR JSON template content.oob must be an object, false, or null"
        )
    oob_nodes = oob.get("nodes")
    if oob_nodes is not None:
        if not isinstance(oob_nodes, dict):
            raise ValueError("AIR JSON template content.oob.nodes must be an object")
        for name, node in oob_nodes.items():
            if not isinstance(node, dict):
                raise ValueError(
                    f"AIR JSON template OOB node {name} must be an object"
                )
            raw_memory = node.get("memory", _AIR_MEMORY_MB)
            if isinstance(raw_memory, bool) or not isinstance(raw_memory, int):
                raise ValueError(
                    f"AIR JSON template OOB node {name} has invalid memory"
                )
            node["memory"] = max(raw_memory, _AIR_MEMORY_MB)
    addresses = [ipaddress.ip_address(value) for value in management_ips]
    if not addresses:
        return oob
    if not all(isinstance(value, ipaddress.IPv4Address) for value in addresses):
        raise ValueError("AIR JSON currently supports IPv4 management addresses only")
    network = ipaddress.ip_network(f"{addresses[0]}/24", strict=False)
    if any(value not in network for value in addresses):
        network = ipaddress.ip_network(f"{addresses[0]}/22", strict=False)
        if any(
            value not in network
            or value in (network.network_address, network.broadcast_address)
            for value in addresses
        ):
            raise ValueError(
                "AIR management IP addresses must be in one /24 or /22 subnet"
            )
    gateway = network.network_address + 1
    oob["subnets"] = {str(network): {"gateway_ip": str(gateway)}}
    return oob


def _expand_air_port_specs(model, specs):
    """Expand explicit model port specs such as ``swp1-52``."""
    if not isinstance(specs, list):
        raise ValueError(f"AIR template model_port_profiles.{model} must be a list")
    ports = set()
    for raw_spec in specs:
        spec = str(raw_spec).strip()
        if not spec:
            raise ValueError(
                f"AIR template model_port_profiles.{model} contains an empty port"
            )
        match = re.fullmatch(r"([A-Za-z_-]+)(\d+)-(\d+)", spec)
        if match:
            prefix, start_text, end_text = match.groups()
            start, end = int(start_text), int(end_text)
            if start > end or end - start > 4096:
                raise ValueError(
                    f"AIR template model_port_profiles.{model} has invalid range {spec}"
                )
            expanded = {f"{prefix}{number}" for number in range(start, end + 1)}
        else:
            expanded = {spec}
        overlap = ports & expanded
        if overlap:
            raise ValueError(
                f"AIR template model_port_profiles.{model} repeats ports: "
                + ", ".join(sorted(overlap, key=_natural_key))
            )
        ports.update(expanded)
    return ports


def _air_model_port_profiles(template_content):
    """Return complete interface inventories keyed by labels.model.

    AIR export templates encode a model's interface inventory through link
    endpoints, including ``unconnected`` entries. Multiple prototype roles may
    share one model; their non-empty inventories must agree. A newly added role
    (for example OOB-Core) can therefore inherit ports solely through model.
    """
    template_nodes = template_content.get("nodes", {})
    template_links = template_content.get("links", [])
    if not isinstance(template_nodes, dict) or not isinstance(template_links, list):
        return {}

    node_models = {}
    node_ports = {str(name): set() for name in template_nodes}
    for name, node in template_nodes.items():
        labels = node.get("labels") if isinstance(node, dict) else None
        model = labels.get("model") if isinstance(labels, dict) else None
        if str(model or "").strip():
            node_models[str(name)] = str(model).strip()

    for link in template_links:
        if not isinstance(link, list):
            continue
        for endpoint in link:
            if not isinstance(endpoint, dict):
                continue
            node = str(endpoint.get("node") or "")
            interface = str(endpoint.get("interface") or "").strip()
            if node in node_ports and interface:
                node_ports[node].add(interface)

    profiles = {}
    sources = {}
    explicit_profiles = template_content.get("model_port_profiles", {})
    if explicit_profiles is None:
        explicit_profiles = {}
    if not isinstance(explicit_profiles, dict):
        raise ValueError("AIR template content.model_port_profiles must be an object")
    explicit_profile_keys = {
        str(model).strip().casefold() for model in explicit_profiles
        if str(model).strip()
    }
    for model, specs in explicit_profiles.items():
        model_name = str(model).strip()
        if not model_name:
            raise ValueError("AIR template model_port_profiles contains an empty model")
        ports = _expand_air_port_specs(model_name, specs)
        if not ports:
            raise ValueError(
                f"AIR template model_port_profiles.{model_name} has no ports"
            )
        key = model_name.casefold()
        if key in profiles:
            raise ValueError(f"duplicate AIR model port profile: {model_name}")
        profiles[key] = ports
        sources[key] = "content.model_port_profiles"

    for node, model in node_models.items():
        ports = node_ports[node]
        if not ports:
            continue
        key = model.casefold()
        # Explicit model profiles are authoritative; legacy role link entries
        # remain in the export template only as backward-compatible examples.
        if key in explicit_profile_keys:
            continue
        if key in profiles and profiles[key] != ports:
            raise ValueError(
                f"AIR template model {model} has inconsistent port inventories: "
                f"{sources[key]} and {node}"
            )
        profiles[key] = set(ports)
        sources[key] = node
    return profiles


def _air_profile_port_is_used(profile_port, connected_ports):
    """True if a connected interface consumes this model-level base port."""
    profile_key = str(profile_port).casefold()
    connected = {str(port).casefold() for port in connected_ports}
    if profile_key in connected:
        return True
    # A breakout lane such as swp1s0 consumes the model's parent swp1; do not
    # emit a simultaneous ``swp1 unconnected`` entry.
    if re.fullmatch(r"swp\d+", profile_key):
        return any(re.fullmatch(re.escape(profile_key) + r"s\d+", port)
                   for port in connected)
    return False


def generate_air_json(
    air_file,
    json_file,
    template_file=AIR_JSON_TEMPLATE,
    *,
    lldpq_file=None,
    air_topology_policy=None,
    document_name=None,
):
    """Build AIR JSON from AIR nodes and, when supplied, full LLDPQ links.

    ``document_name`` is the name the AIR platform shows; it defaults to the file's stem.
    """
    nodes, air_links = _parse_air_dot(air_file)
    if lldpq_file is None:
        links = air_links
        lldpq_unconnected = []
    else:
        links, lldpq_unconnected = _air_json_links_from_lldpq(
            lldpq_file, nodes, air_links,
            air_topology_policy=air_topology_policy,
        )
    with open(template_file, encoding="utf-8") as stream:
        template = json.load(stream)

    template_content = template.get("content", {})
    template_nodes = template_content.get("nodes", {})
    if not isinstance(template_nodes, dict) or not template_nodes:
        raise ValueError(f"AIR JSON template has no node defaults: {template_file}")
    template_oob = template_content.get("oob", {})
    model_port_profiles = _air_model_port_profiles(template_content)
    explicit_model_profile_keys = {
        str(model).strip().casefold()
        for model in (template_content.get("model_port_profiles") or {})
        if str(model).strip()
    }
    positions = _air_positions([name for name, _attrs in nodes], links)

    json_nodes = {}
    management_ips = []
    used_management_ips = set()
    used_macs = set()
    for name, attrs in nodes:
        try:
            cpu = int(attrs.get("cpus", "1"))
            memory = int(attrs.get("memory", "1024"))
        except ValueError as error:
            raise ValueError(f"invalid cpu or memory for AIR node {name}") from error
        management_ip = attrs.get("mgmt_ip", "").strip()
        if management_ip:
            ipaddress.ip_address(management_ip)
            if management_ip in used_management_ips:
                raise ValueError(f"duplicate AIR management IP: {management_ip}")
            used_management_ips.add(management_ip)
            management_ips.append(management_ip)

        _template_name, node = _air_template_node(
            template_nodes,
            name,
            explicit_name=attrs.get("template_node"),
        )
        inherit_oob_leaf = "oobofoob" in name.casefold()
        retained_non_ztp = (
            _air_is_retained_server(name) and not _air_is_ztp_server(name)
        )
        if _air_is_retained_server(name):
            node["cpu"] = _AIR_ZTP_SERVER_CPUS
            node["memory"] = _AIR_ZTP_SERVER_MEMORY_MB
            node["storage"] = _AIR_ZTP_SERVER_STORAGE_GB
        else:
            if not inherit_oob_leaf:
                node["cpu"] = cpu
            node["memory"] = max(memory, _AIR_MEMORY_MB)
        node["positioning"] = positions[name]
        # OOBofOOB inherits the OOB leaf's VM shape and model inventory, not
        # its template image version.  The DOT value carries the explicit
        # project --os-version selected by load and must win for every
        # generated Cumulus node.
        node["os"] = attrs.get("os", node.get("os", "")).strip()
        if retained_non_ztp:
            node["os"] = "generic/ubuntu2404"
            node["oob"] = False
            node.pop("labels", None)
        # The ZTP server template deliberately carries a fixed eth0 MAC so
        # AIR can expose its outbound management connection predictably.
        # Other nodes keep their deterministic per-host management MAC.
        template_management_interfaces = deepcopy(
            node.get("management_interfaces") or {}
        )
        template_eth0 = template_management_interfaces.get("eth0") or {}
        template_eth0_mac = str(
            template_eth0.get("mac_address") or ""
        ).strip()
        if _air_is_ztp_server(name) and template_eth0_mac:
            management_mac = template_eth0_mac
        else:
            management_mac = _stable_air_mac("management", name, "eth0")
        if management_mac in used_macs:
            raise ValueError(f"duplicate generated AIR MAC: {management_mac}")
        used_macs.add(management_mac)
        management_interfaces = template_management_interfaces
        management_interfaces["eth0"] = {
            "ip": management_ip or None,
            "mac_address": management_mac,
        }
        node["management_interfaces"] = management_interfaces
        json_nodes[name] = node

    def link_mac(node_name, interface):
        """Return an endpoint MAC and whether it is shared with management."""
        if interface.casefold() == "eth0":
            return (
                json_nodes[node_name]["management_interfaces"]["eth0"][
                    "mac_address"
                ],
                True,
            )
        return _stable_air_mac("link", node_name, interface), False

    json_links = []
    used_endpoints = set()
    connected_by_node = {name.casefold(): set() for name in json_nodes}
    for left_node, left_port, right_node, right_port in links:
        link = []
        for node, interface in (
            (left_node, left_port), (right_node, right_port)
        ):
            endpoint = (node.casefold(), interface.casefold())
            if endpoint in used_endpoints:
                raise ValueError(
                    f"AIR interface is connected more than once: {node}:{interface}"
                )
            used_endpoints.add(endpoint)
            connected_by_node.setdefault(node.casefold(), set()).add(interface)
            mac, reuses_management_mac = link_mac(node, interface)
            if not reuses_management_mac and mac in used_macs:
                raise ValueError(f"duplicate generated AIR MAC: {mac}")
            if not reuses_management_mac:
                used_macs.add(mac)
            link.append({"interface": interface, "node": node, "mac": mac})
        json_links.append(link)

    # Every retained LLDPQ endpoint whose peer node is outside the AIR node
    # allowlist remains visible as an exact unconnected interface.
    unconnected_count = 0
    for name, interface in lldpq_unconnected:
        endpoint = (name.casefold(), interface.casefold())
        if endpoint in used_endpoints:
            continue
        used_endpoints.add(endpoint)
        connected_by_node.setdefault(name.casefold(), set()).add(interface)
        mac, reuses_management_mac = link_mac(name, interface)
        if not reuses_management_mac and mac in used_macs:
            raise ValueError(f"duplicate generated AIR MAC: {mac}")
        if not reuses_management_mac:
            used_macs.add(mac)
        json_links.append([
            {"interface": interface, "node": name, "mac": mac},
            AIR_UNCONNECTED_ENDPOINT,
        ])
        unconnected_count += 1

    # Server nodes are intentionally removed from AIR, but generate_air_dot()
    # records their exact switch-side ports on the node.  Materialize those
    # endpoints as unconnected before completing the remaining model profile;
    # adding them to connected_by_node also prevents a breakout parent (swp11)
    # from being emitted alongside its preserved lanes (swp11s0..swp11s3).
    for name, attrs in nodes:
        raw_ports = attrs.get("preserved_unconnected_ports", "").strip()
        if not raw_ports:
            continue
        ports = [port.strip() for port in raw_ports.split(",") if port.strip()]
        if len({port.casefold() for port in ports}) != len(ports):
            raise ValueError(
                f"AIR node {name} repeats preserved unconnected ports"
            )
        for interface in ports:
            endpoint = (name.casefold(), interface.casefold())
            if endpoint in used_endpoints:
                # LLDPQ-derived endpoints supersede the compatibility
                # preserved_unconnected_ports attribute in AIR DOT.
                if lldpq_file is not None:
                    continue
                raise ValueError(
                    f"AIR preserved interface is already connected: "
                    f"{name}:{interface}"
                )
            used_endpoints.add(endpoint)
            connected_by_node.setdefault(name.casefold(), set()).add(interface)
            mac, reuses_management_mac = link_mac(name, interface)
            if not reuses_management_mac and mac in used_macs:
                raise ValueError(f"duplicate generated AIR MAC: {mac}")
            if not reuses_management_mac:
                used_macs.add(mac)
            json_links.append([
                {"interface": interface, "node": name, "mac": mac},
                AIR_UNCONNECTED_ENDPOINT,
            ])
            unconnected_count += 1

    # Preserve explicit outbound interfaces from the AIR template. They are
    # not physical P2P links and therefore cannot be reconstructed from DOT.
    # Only endpoints whose node is present in the generated topology apply.
    template_links = template_content.get("links", [])
    if not isinstance(template_links, list):
        raise ValueError("AIR template content.links must be a list")
    for template_link in template_links:
        if not (
            isinstance(template_link, list)
            and len(template_link) == 2
            and template_link[1] == AIR_OUTBOUND_ENDPOINT
            and isinstance(template_link[0], dict)
        ):
            continue
        source = template_link[0]
        node_name = str(source.get("node") or "").strip()
        interface = str(source.get("interface") or "").strip()
        mac = str(source.get("mac") or "").strip()
        if not node_name or not interface or not mac:
            raise ValueError(
                "AIR template outbound endpoint requires node/interface/mac"
            )
        if node_name not in json_nodes:
            continue
        endpoint = (node_name.casefold(), interface.casefold())
        if endpoint in used_endpoints:
            raise ValueError(
                f"AIR template outbound interface is already connected: "
                f"{node_name}:{interface}"
            )
        if interface.casefold() == "eth0":
            mac, reuses_management_mac = link_mac(node_name, interface)
        else:
            reuses_management_mac = False
        if not reuses_management_mac and mac in used_macs:
            raise ValueError(f"duplicate AIR outbound MAC: {mac}")
        used_endpoints.add(endpoint)
        if not reuses_management_mac:
            used_macs.add(mac)
        connected_by_node.setdefault(node_name.casefold(), set()).add(interface)
        json_links.append([
            {"interface": interface, "node": node_name, "mac": mac},
            AIR_OUTBOUND_ENDPOINT,
        ])

    # Complete each generated node from its hardware model inventory. Template
    # role names never appear here: OOB-Core and TAN-Spine both obtain SN5610's
    # port list through labels.model. Templates without model inventories retain
    # the legacy actual-links-only behavior.
    for name, node in json_nodes.items():
        labels = node.get("labels") if isinstance(node, dict) else None
        model = labels.get("model") if isinstance(labels, dict) else None
        profile = model_port_profiles.get(str(model or "").casefold())
        if not profile:
            continue
        connected_ports = connected_by_node.get(name.casefold(), set())
        # Only explicitly declared inventories are strict contracts. Inferred
        # legacy profiles may contain AIR aliases (for example 1/2/mgmt on an
        # FW) which cannot safely be normalized without model-specific rules.
        if str(model or "").casefold() in explicit_model_profile_keys:
            invalid_connected = [
                interface for interface in connected_ports
                if not any(_air_profile_port_is_used(port, {interface})
                           for port in profile)
            ]
            if invalid_connected:
                raise ValueError(
                    f"AIR node {name} uses ports outside model {model} profile: "
                    + ", ".join(sorted(invalid_connected, key=_natural_key))
                )
        for interface in sorted(profile, key=_natural_key):
            if _air_profile_port_is_used(interface, connected_ports):
                continue
            endpoint = (name.casefold(), interface.casefold())
            if endpoint in used_endpoints:
                continue
            used_endpoints.add(endpoint)
            mac, reuses_management_mac = link_mac(name, interface)
            if not reuses_management_mac and mac in used_macs:
                raise ValueError(f"duplicate generated AIR MAC: {mac}")
            if not reuses_management_mac:
                used_macs.add(mac)
            json_links.append([
                {"interface": interface, "node": name, "mac": mac},
                AIR_UNCONNECTED_ENDPOINT,
            ])
            unconnected_count += 1

    document = {
        "format": template.get("format", "JSON"),
        "ztp": template.get("ztp"),
        "content": {
            "nodes": json_nodes,
            "links": json_links,
            "oob": _air_oob_config(template_oob, management_ips),
        },
        "name": document_name if document_name is not None else os.path.basename(json_file)[:-5],
    }

    os.makedirs(os.path.dirname(os.path.abspath(json_file)), exist_ok=True)
    temporary = f"{json_file}.tmp.{os.getpid()}"
    try:
        with open(temporary, "w", encoding="utf-8") as stream:
            json.dump(document, stream, ensure_ascii=False, indent=4)
            stream.write("\n")
        os.chmod(temporary, 0o644)
        os.replace(temporary, json_file)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

    print(
        f"Generated: {json_file}  ({len(json_nodes)} nodes, "
        f"{len(links)} connected links, {unconnected_count} unconnected ports)"
    )
    return json_file


if __name__ == "__main__":
    main()
