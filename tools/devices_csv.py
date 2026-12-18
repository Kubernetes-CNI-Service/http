#!/usr/bin/env python3
"""Unified extensible `02-devices_config.csv` reader & CLI (`v3.1.22` `REQ25` + `REQ24`).

Pure Python standard library only.  Owns the single declarative registry
`REGISTERED_EXTENSION_COLUMNS` (initially `config_method` and `sn`), enforces
source-metadata 3-column delimiter-shift safety, pads short rows missing
trailing empty commas (such as 7-column `server_ufm` rows), disambiguates
repeated `netmask` / `vlan_*` / `evpn_*` columns, and exposes structured rows
plus `python3 -m tools.devices_csv`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import csv
import io
import json
import os
from pathlib import Path
import sys
from types import MappingProxyType
from typing import Callable, Optional

if __package__:
    from . import cli_args as _cli_args
    from . import device_identity as _identity
else:
    import cli_args as _cli_args
    import device_identity as _identity


CSV_NA_WORDS: frozenset[str] = frozenset({"", "na", "n/a", "-"})

DEVICE_BASE_COLUMNS: tuple[str, ...] = (
    "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
    "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
)
DEVICE_FIXED_COLUMNS: tuple[str, ...] = (
    "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac",
    "peerlink_ports", "vrl",
)
DEVICE_V1_VLAN_COLUMNS: tuple[str, ...] = (
    "vrf_default", "vlan_id", "svi_ip", "netmask", "vrr_ip", "vrr_mac",
    "vlan_ports",
)
DEVICE_V1_EVPN_COLUMNS: tuple[str, ...] = (
    "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
    "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vrr_ip",
    "vrr_mac", "vlan_ports",
)
DEVICE_V2_VLAN_COLUMNS: tuple[str, ...] = ("vlan_id", "svi_ip", "netmask", "vlan_ports")
DEVICE_V2_EVPN_COLUMNS: tuple[str, ...] = (
    "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
    "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports",
)
DEVICE_SOURCE_METADATA_COLUMNS: tuple[str, ...] = (
    "source_yaml_b64", "source_yaml_sha256", "source_fields_sha256",
)

DEVICE_CONFIG_METHOD_TYPES: dict[str, frozenset[str]] = {
    "ztp": frozenset({"eth", "eth_spx", "spx", "ib", "nvl", "air"}),
    "initial-setup": frozenset({"ib"}),
    "deploy_infra": frozenset({"server", "server_mgmt"}),
}
DEVICE_DEFAULT_CONFIG_METHODS: dict[str, str] = {
    "eth": "ztp",
    "eth_spx": "ztp",
    "spx": "ztp",
    "air": "ztp",
    "ib": "ztp",
    "nvl": "ztp",
    "server": "deploy_infra",
    "server_mgmt": "deploy_infra",
}
CONFIGURABLE_DEVICE_TYPES: frozenset[str] = frozenset(DEVICE_DEFAULT_CONFIG_METHODS)
NO_EXECUTOR_DEVICE_TYPES: frozenset[str] = frozenset({"server_ufm", "eth_jump"})


def validate_device_config_method(kind: str, method: str) -> str:
    """Reject a declared method without an audited device-family executor."""
    normalized = str(method or "").strip().casefold()
    device_kind = str(kind or "").strip().casefold()
    if device_kind not in DEVICE_CONFIG_METHOD_TYPES.get(normalized, ()):
        raise ValueError(
            f"type={device_kind} config_method={normalized!r} 无已绑定兼容执行者"
        )
    return normalized


def resolve_device_config_method(kind: str, declared: str | None = None) -> str:
    """Materialize a legacy family default, then check its executor binding."""
    device_kind = str(kind or "").strip().casefold()
    method = DEVICE_DEFAULT_CONFIG_METHODS.get(device_kind) if declared is None else declared
    return validate_device_config_method(device_kind, method)


def _normalize_config_method_cell(
    raw_value: str,
    device_type: str,
    *,
    declared_in_header: bool,
    strict_declared: bool = False,
) -> str:
    cleaned = str(raw_value or "").strip()
    is_blank_or_na = cleaned.casefold() in CSV_NA_WORDS
    if device_type in NO_EXECUTOR_DEVICE_TYPES:
        if is_blank_or_na:
            return ""
        return validate_device_config_method(device_type, cleaned)
    if not declared_in_header:
        return resolve_device_config_method(device_type, None)
    if is_blank_or_na and not strict_declared:
        return resolve_device_config_method(device_type, None)
    return validate_device_config_method(device_type, "" if is_blank_or_na else cleaned)


def _normalize_sn_cell(raw_value: str, _device_type: str) -> str:
    return _identity.normalize_sn(str(raw_value or ""), allow_empty=True)


@dataclass(frozen=True)
class ExtensionColumnSpec:
    """Declarative specification for one named trailing extension column in `02-devices_config.csv`."""

    name: str
    default: str = ""
    globally_unique: bool = False
    applicable_types: Optional[frozenset[str]] = None
    normalizer: Callable[[str, str], str] = lambda raw, _dtype: str(raw or "").strip()
    description: str = ""


REGISTERED_EXTENSION_COLUMNS: Mapping[str, ExtensionColumnSpec] = MappingProxyType({
    "config_method": ExtensionColumnSpec(
        name="config_method",
        default="",
        globally_unique=False,
        applicable_types=CONFIGURABLE_DEVICE_TYPES,
        normalizer=lambda raw, dtype: _normalize_config_method_cell(
            raw, dtype, declared_in_header=True, strict_declared=False,
        ),
        description="设备初始化/配置执行方式（ztp | initial-setup | deploy_infra）",
    ),
    "sn": ExtensionColumnSpec(
        name="sn",
        default="",
        globally_unique=True,
        applicable_types=None,
        normalizer=_normalize_sn_cell,
        description="交换机/设备硬件序列号（大写 [A-Z0-9_-]{4,32}，跨全表全局唯一）",
    ),
})


def strip_registered_extension_columns(
    columns: tuple[str, ...],
    metadata_start: int,
    *,
    registry: Mapping[str, ExtensionColumnSpec] = REGISTERED_EXTENSION_COLUMNS,
) -> tuple[tuple[str, ...], int, dict[str, int]]:
    """Validate and strip registered extension columns immediately preceding `metadata_start`.

    Rejects blank column names, duplicate extension headers, or registered
    extension names misplaced inside positional base/VLAN/fixed/EVPN sections
    or after `source_metadata`.
    """
    for idx, col in enumerate(columns):
        if not col:
            raise ValueError(f"devices_config.csv 第 {idx + 1} 列表头名称不能为空")

    for idx in range(metadata_start, len(columns)):
        if columns[idx] in registry:
            raise ValueError(
                f"devices_config.csv 扩展列 {columns[idx]!r} 必须位于 source metadata 之前"
            )

    body_end = metadata_start
    ext_indices: dict[str, int] = {}
    while body_end > len(DEVICE_BASE_COLUMNS) and columns[body_end - 1] in registry:
        ext_name = columns[body_end - 1]
        if ext_name in ext_indices:
            raise ValueError(f"devices_config.csv 扩展列 {ext_name!r} 重复")
        ext_indices[ext_name] = body_end - 1
        body_end -= 1

    body = columns[:body_end]
    for ext_name in registry:
        if ext_name in body:
            raise ValueError(
                f"devices_config.csv {ext_name} 必须唯一且位于尾部扩展列区（source metadata 之前）"
            )

    ordered_indices = {name: ext_indices[name] for name in reversed(list(ext_indices))}
    return body, body_end, ordered_indices


def normalize_csv_cell(value: object) -> str:
    """Trim whitespace and normalize CSV NA tokens (`NA`, `N/A`, `-`) to `""`."""
    text = str(value or "").strip()
    return "" if text.casefold() in CSV_NA_WORDS else text


def pad_or_validate_csv_row(
    raw_row: Sequence[str],
    *,
    header_width: int,
    has_source_metadata: bool,
    lineno: int,
) -> list[str]:
    """Pad omitted trailing empty commas on normal rows; strictly reject width drift with `source_metadata`."""
    actual = len(raw_row)
    if actual > header_width:
        raise ValueError(
            f"devices_config.csv 第 {lineno} 行列数超出表头（{actual} > {header_width}）"
        )
    if has_source_metadata and actual != header_width:
        raise ValueError(
            f"devices_config.csv 第 {lineno} 行含 source metadata 表头时禁止省略中间或尾部逗号"
            f"（列数 {actual} != {header_width}，防止 source_yaml_* 元数据错位滑入扩展列）"
        )
    row = [str(cell or "").strip() for cell in raw_row]
    if len(row) < header_width:
        row.extend([""] * (header_width - len(row)))
    return row


DEFAULT_CLI_COLUMNS: tuple[str, ...] = (
    "hostname",
    "type",
    "eth0_ip",
    "eth0_netmask",
    "eth0_gw",
    "eth0_mac",
    "sn",
    "config_method",
    "has_ztp_identity",
    "identity_mode",
)

CANONICAL_BASE_READ_FIELDS: tuple[str, ...] = (
    "lineno",
    "hostname",
    "type",
    "network",
    "template",
    "eth0_ip",
    "eth0_netmask",
    "eth0_gw",
    "eth0_mac",
    "eth1_ip",
    "eth1_netmask",
    "eth1_gw",
    "eth1_mac",
    "lo_ip",
    "bgp_asn",
    "bgp_ports",
    "bond_ports",
    "bond_type",
    "bond_mac",
    "peerlink_ports",
    "vrl",
    "vlan_groups",
    "evpn_groups",
    "config_method",
    "sn",
    "has_ztp_identity",
    "identity_mode",
    "source_yaml_b64",
    "source_yaml_sha256",
    "source_fields_sha256",
)


@dataclass(frozen=True)
class DeviceCsvRow(Mapping):
    """Immutable structured device row supporting both attribute (`row.sn`) and dict (`row['sn']`) access."""

    lineno: int
    hostname: str
    type: str
    network: str
    template: str
    eth0_ip: str
    eth0_netmask: str
    eth0_gw: str
    eth0_mac: str
    eth1_ip: str
    eth1_netmask: str
    eth1_gw: str
    eth1_mac: str
    lo_ip: str
    bgp_asn: str = ""
    bgp_ports: str = ""
    bond_ports: str = ""
    bond_type: str = ""
    bond_mac: str = ""
    peerlink_ports: str = ""
    vrl: str = ""
    vlan_groups: tuple[Mapping[str, str], ...] = ()
    evpn_groups: tuple[Mapping[str, str], ...] = ()
    config_method: str = ""
    sn: str = ""
    has_ztp_identity: bool = False
    identity_mode: str = "pending"
    source_yaml_b64: str = ""
    source_yaml_sha256: str = ""
    source_fields_sha256: str = ""
    extensions: Mapping[str, object] = field(default_factory=lambda: MappingProxyType({}), repr=False)
    _selected_keys: tuple[str, ...] = field(default=(), repr=False, compare=False)

    def _resolve_field(self, key: str) -> object:
        if key in self.extensions and not hasattr(type(self), key):
            return self.extensions[key]
        if key in CANONICAL_BASE_READ_FIELDS:
            return getattr(self, key)
        if key in self.extensions:
            return self.extensions[key]
        raise KeyError(key)

    def _active_keys(self) -> tuple[str, ...]:
        if self._selected_keys:
            return self._selected_keys
        extra = tuple(k for k in self.extensions if k not in CANONICAL_BASE_READ_FIELDS)
        return CANONICAL_BASE_READ_FIELDS + extra

    def __getitem__(self, key: str) -> object:
        if self._selected_keys and key not in self._selected_keys:
            raise KeyError(key)
        return self._resolve_field(key)

    def __iter__(self):
        return iter(self._active_keys())

    def __len__(self) -> int:
        return len(self._active_keys())

    def __getattr__(self, name: str) -> object:
        ext = object.__getattribute__(self, "extensions")
        if name in ext:
            return ext[name]
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {}
        for k in self._active_keys():
            val = self._resolve_field(k)
            if k in {"vlan_groups", "evpn_groups"}:
                out[k] = [dict(g) for g in val]  # type: ignore[union-attr]
            else:
                out[k] = val
        return out


def _iter_physical_csv_records(text: str) -> Iterable[tuple[int, list[str]]]:
    lines = text.splitlines(keepends=True)
    total = len(lines)
    idx = 0
    while idx < total:
        consumed = 0

        def _gen():
            nonlocal consumed
            for pos in range(idx, total):
                consumed += 1
                yield lines[pos]

        start_lineno = idx + 1
        try:
            record = next(csv.reader(_gen()))
        except StopIteration:
            break
        except csv.Error as exc:
            raise ValueError(f"devices_config.csv 第 {start_lineno} 行 CSV 语法错误：{exc}") from exc
        idx += max(consumed, 1)
        yield start_lineno, record


def _load_csv_text(csv_path_or_text: Path | str | bytes | io.TextIOBase) -> str:
    if isinstance(csv_path_or_text, Path):
        return csv_path_or_text.read_text(encoding="utf-8-sig")
    if isinstance(csv_path_or_text, (bytes, bytearray)):
        return bytes(csv_path_or_text).decode("utf-8-sig")
    if hasattr(csv_path_or_text, "read"):
        raw = csv_path_or_text.read()
        return raw.decode("utf-8-sig") if isinstance(raw, (bytes, bytearray)) else str(raw).lstrip("\ufeff")
    if isinstance(csv_path_or_text, str):
        if "\n" in csv_path_or_text or "\r" in csv_path_or_text:
            return csv_path_or_text.lstrip("\ufeff")
        candidate = Path(csv_path_or_text)
        if candidate.exists() or ("," not in csv_path_or_text):
            return candidate.read_text(encoding="utf-8-sig")
        return csv_path_or_text.lstrip("\ufeff")
    raise TypeError(f"unsupported csv_path_or_text type: {type(csv_path_or_text).__name__}")


def _parse_Minimal_or_full_header(
    raw_header: list[str],
    *,
    schema_version: Optional[int],
    registry: Mapping[str, ExtensionColumnSpec],
) -> dict[str, object]:
    columns = tuple(str(c or "").strip().casefold() for c in raw_header)
    if not columns:
        raise ValueError("devices_config.csv 表头为空")
    for idx, col in enumerate(columns):
        if not col:
            raise ValueError(f"devices_config.csv 第 {idx + 1} 列表头名称不能为空")

    metadata_start = len(columns)
    for idx, name in enumerate(columns):
        if name in DEVICE_SOURCE_METADATA_COLUMNS:
            metadata_start = idx
            break
    metadata = columns[metadata_start:]
    if metadata and metadata != DEVICE_SOURCE_METADATA_COLUMNS:
        raise ValueError(
            "devices_config.csv source metadata 必须完整且位于末尾："
            + ",".join(DEVICE_SOURCE_METADATA_COLUMNS)
        )

    is_full_schema = (
        schema_version is not None
        or "bgp_asn" in columns
        or "vrf_default" in columns
        or "vlan_id" in columns
        or "evpn_vrf" in columns
    )
    if is_full_schema:
        eff_schema = (
            schema_version
            if schema_version is not None
            else (1 if ("vrf_default" in columns or "vrr_ip" in columns) else 2)
        )
        if eff_schema not in {1, 2}:
            raise ValueError(f"不支持的 devices_config schema {eff_schema}")
        if columns[: len(DEVICE_BASE_COLUMNS)] != DEVICE_BASE_COLUMNS:
            raise ValueError(
                "devices_config.csv 前 12 列顺序必须为：" + ",".join(DEVICE_BASE_COLUMNS)
            )
        body, ext_start, ext_indices = strip_registered_extension_columns(
            columns, metadata_start, registry=registry,
        )
        if eff_schema == 1:
            legacy_fixed = DEVICE_FIXED_COLUMNS[:-1]
            prefix = DEVICE_BASE_COLUMNS + DEVICE_V1_VLAN_COLUMNS + legacy_fixed
            if body[: len(prefix)] != prefix:
                raise ValueError("schema 1 devices_config.csv 固定列顺序无效")
            fixed_start = len(DEVICE_BASE_COLUMNS) + len(DEVICE_V1_VLAN_COLUMNS)
            evpn_start = len(prefix)
            fixed_cols = legacy_fixed
            if body[evpn_start : evpn_start + 1] == ("vrl",):
                fixed_cols = DEVICE_FIXED_COLUMNS
                evpn_start += 1
            rem = body[evpn_start:]
            if not rem or len(rem) % len(DEVICE_V1_EVPN_COLUMNS) != 0:
                raise ValueError("devices_config.csv 的 EVPN v1 列数无效")
            evpn_starts = tuple(range(evpn_start, len(body), len(DEVICE_V1_EVPN_COLUMNS)))
            for off in evpn_starts:
                if body[off : off + len(DEVICE_V1_EVPN_COLUMNS)] != DEVICE_V1_EVPN_COLUMNS:
                    raise ValueError("devices_config.csv 的 EVPN v1 字段组顺序无效")
            return {
                "mode": "full",
                "schema_version": 1,
                "columns": columns,
                "metadata_start": metadata_start,
                "extension_start": ext_start,
                "extension_indices": ext_indices,
                "vlan_starts": (len(DEVICE_BASE_COLUMNS),),
                "vlan_cols": DEVICE_V1_VLAN_COLUMNS,
                "fixed_indices": {n: fixed_start + i for i, n in enumerate(fixed_cols)},
                "evpn_starts": evpn_starts,
                "evpn_cols": DEVICE_V1_EVPN_COLUMNS,
            }

        try:
            fixed_start = body.index(DEVICE_FIXED_COLUMNS[0], len(DEVICE_BASE_COLUMNS))
        except ValueError as exc:
            raise ValueError("schema 2 devices_config.csv 缺少 bgp_asn 固定列") from exc
        fixed_end = fixed_start + len(DEVICE_FIXED_COLUMNS)
        if body[fixed_start:fixed_end] != DEVICE_FIXED_COLUMNS:
            raise ValueError(
                "schema 2 devices_config.csv 固定列必须为：" + ",".join(DEVICE_FIXED_COLUMNS)
            )
        if "terminal_l2_ports" in body:
            raise ValueError("schema 2 devices_config.csv 不再支持 terminal_l2_ports")
        vlan_slice = body[len(DEVICE_BASE_COLUMNS) : fixed_start]
        if len(vlan_slice) % len(DEVICE_V2_VLAN_COLUMNS) != 0:
            raise ValueError("devices_config.csv 的 普通 VLAN v2 列数不是 4 的整数倍")
        vlan_starts = tuple(range(len(DEVICE_BASE_COLUMNS), fixed_start, len(DEVICE_V2_VLAN_COLUMNS)))
        for off in vlan_starts:
            if body[off : off + len(DEVICE_V2_VLAN_COLUMNS)] != DEVICE_V2_VLAN_COLUMNS:
                raise ValueError("devices_config.csv 的 普通 VLAN v2 必须重复字段组")
        evpn_slice = body[fixed_end:]
        if len(evpn_slice) % len(DEVICE_V2_EVPN_COLUMNS) != 0:
            raise ValueError("devices_config.csv 的 EVPN v2 列数不是 9 的整数倍")
        evpn_starts = tuple(range(fixed_end, len(body), len(DEVICE_V2_EVPN_COLUMNS)))
        for off in evpn_starts:
            if body[off : off + len(DEVICE_V2_EVPN_COLUMNS)] != DEVICE_V2_EVPN_COLUMNS:
                raise ValueError("devices_config.csv 的 EVPN v2 必须重复字段组")
        return {
            "mode": "full",
            "schema_version": 2,
            "columns": columns,
            "metadata_start": metadata_start,
            "extension_start": ext_start,
            "extension_indices": ext_indices,
            "vlan_starts": vlan_starts,
            "vlan_cols": DEVICE_V2_VLAN_COLUMNS,
            "fixed_indices": {n: fixed_start + i for i, n in enumerate(DEVICE_FIXED_COLUMNS)},
            "evpn_starts": evpn_starts,
            "evpn_cols": DEVICE_V2_EVPN_COLUMNS,
        }

    # Abbreviated/subset CSV header (e.g. 12-col base + extensions, or 7-col IB subset):
    body_cols = columns[:metadata_start]
    ext_indices_min: dict[str, int] = {}
    body_end = metadata_start
    while body_end > 0 and columns[body_end - 1] in registry:
        ext_name = columns[body_end - 1]
        if ext_name in ext_indices_min:
            raise ValueError(f"devices_config.csv 扩展列 {ext_name!r} 重复")
        ext_indices_min[ext_name] = body_end - 1
        body_end -= 1
    core = body_cols[:body_end]
    for ext_name in registry:
        if ext_name in core:
            raise ValueError(f"devices_config.csv 扩展列 {ext_name!r} 必须位于尾部扩展区")
    allowed_core = set(DEVICE_BASE_COLUMNS)
    unknown = [c for c in core if c not in allowed_core]
    if unknown:
        raise ValueError(f"devices_config.csv 包含未注册未知列：{unknown[0]!r}")
    if "hostname" not in core:
        raise ValueError("devices_config.csv 缺少 hostname 列")
    return {
        "mode": "minimal",
        "schema_version": 2,
        "columns": columns,
        "core": core,
        "metadata_start": metadata_start,
        "extension_start": body_end,
        "extension_indices": {k: ext_indices_min[k] for k in reversed(list(ext_indices_min))},
    }


def _normalize_requested_columns(
    columns: Optional[str | Iterable[str]],
    registry: Mapping[str, ExtensionColumnSpec],
) -> tuple[str, ...]:
    if columns is None:
        return ()
    raw_items = columns.split(",") if isinstance(columns, str) else list(columns)
    selected: list[str] = []
    valid_names = set(CANONICAL_BASE_READ_FIELDS) | set(registry)
    for item in raw_items:
        name = str(item or "").strip()
        if not name:
            raise ValueError("columns 包含空列名")
        if name == "netmask":
            raise ValueError(
                "列名 'netmask' 存在重复歧义；请显式指定 'eth0_netmask'、'eth1_netmask'、"
                "'vlan_groups' 或 'evpn_groups'"
            )
        if name not in valid_names:
            raise ValueError(f"未知的请求列名：{name!r}")
        if name not in selected:
            selected.append(name)
    if not selected:
        raise ValueError("columns 不能为空列表")
    return tuple(selected)


def _normalize_requested_types(types: Optional[str | Iterable[str]]) -> Optional[frozenset[str]]:
    if types is None:
        return None
    raw_items = types.split(",") if isinstance(types, str) else list(types)
    out: set[str] = set()
    for item in raw_items:
        cleaned = str(item or "").strip().casefold()
        if not cleaned:
            continue
        _identity.device_network_from_type(cleaned)
        out.add(cleaned)
    return frozenset(out)


def read_columns(
    csv_path_or_text: Path | str | bytes | io.TextIOBase,
    columns: Optional[str | Iterable[str]] = None,
    *,
    types: Optional[str | Iterable[str]] = None,
    schema_version: Optional[int] = None,
    strict_config_method: bool = False,
    registry: Mapping[str, ExtensionColumnSpec] = REGISTERED_EXTENSION_COLUMNS,
) -> list[DeviceCsvRow]:
    """Read and validate `02-devices_config.csv` into disambiguated `DeviceCsvRow` records."""
    selected_cols = _normalize_requested_columns(columns, registry)
    type_filter = _normalize_requested_types(types)
    text = _load_csv_text(csv_path_or_text)
    records_iter = iter(_iter_physical_csv_records(text))

    header_rec = next(records_iter, None)
    if header_rec is None:
        raise ValueError("devices_config.csv 为空（缺少表头）")
    _, raw_header = header_rec
    ctx = _parse_Minimal_or_full_header(raw_header, schema_version=schema_version, registry=registry)
    all_cols: tuple[str, ...] = ctx["columns"]  # type: ignore[assignment]
    header_width = len(all_cols)
    metadata_start: int = ctx["metadata_start"]  # type: ignore[assignment]
    has_source_metadata = metadata_start < header_width
    ext_indices: dict[str, int] = ctx["extension_indices"]  # type: ignore[assignment]

    unique_trackers: dict[str, dict[str, tuple[int, str]]] = {
        ext_name: {}
        for ext_name, spec in registry.items()
        if spec.globally_unique
    }

    parsed_rows: list[DeviceCsvRow] = []
    for lineno, raw_row in records_iter:
        if not raw_row or all(str(c or "").strip().casefold() in CSV_NA_WORDS for c in raw_row):
            continue
        row = pad_or_validate_csv_row(
            raw_row,
            header_width=header_width,
            has_source_metadata=has_source_metadata,
            lineno=lineno,
        )

        if ctx["mode"] == "full":
            hostname = row[0].strip()
            raw_type = row[1].strip().casefold() or "eth"
            template = normalize_csv_cell(row[2])
            eth0_ip = normalize_csv_cell(row[3])
            eth0_netmask = normalize_csv_cell(row[4])
            eth0_gw = normalize_csv_cell(row[5])
            raw_eth0_mac = row[6]
            eth1_ip = normalize_csv_cell(row[7])
            eth1_netmask = normalize_csv_cell(row[8])
            eth1_gw = normalize_csv_cell(row[9])
            raw_eth1_mac = row[10]
            lo_ip = normalize_csv_cell(row[11])
            fixed_idx: dict[str, int] = ctx["fixed_indices"]  # type: ignore[assignment]
            fixed_vals = {
                k: normalize_csv_cell(row[fixed_idx[k]]) if k in fixed_idx else ""
                for k in DEVICE_FIXED_COLUMNS
            }
            vlan_cols: tuple[str, ...] = ctx["vlan_cols"]  # type: ignore[assignment]
            vlan_groups_list: list[Mapping[str, str]] = []
            for start in ctx["vlan_starts"]:  # type: ignore[union-attr]
                grp = {col: normalize_csv_cell(row[start + off]) for off, col in enumerate(vlan_cols)}
                if any(grp.values()):
                    vlan_groups_list.append(MappingProxyType(grp))
            evpn_cols: tuple[str, ...] = ctx["evpn_cols"]  # type: ignore[assignment]
            evpn_groups_list: list[Mapping[str, str]] = []
            for start in ctx["evpn_starts"]:  # type: ignore[union-attr]
                grp = {col: normalize_csv_cell(row[start + off]) for off, col in enumerate(evpn_cols)}
                if any(grp.values()):
                    evpn_groups_list.append(MappingProxyType(grp))
        else:
            core: tuple[str, ...] = ctx["core"]  # type: ignore[assignment]
            netmask_positions = [i for i, c in enumerate(core) if c == "netmask"]
            eth1_pos = core.index("eth1_ip") if "eth1_ip" in core else None
            eth0_nm_idx = next((p for p in netmask_positions if eth1_pos is None or p < eth1_pos), None)
            eth1_nm_idx = next((p for p in netmask_positions if eth1_pos is not None and p > eth1_pos), None)

            def _cell_of(col_name: str) -> str:
                return row[core.index(col_name)] if col_name in core else ""

            hostname = _cell_of("hostname").strip()
            raw_type = _cell_of("type").strip().casefold() or "eth"
            template = normalize_csv_cell(_cell_of("template"))
            eth0_ip = normalize_csv_cell(_cell_of("eth0_ip"))
            eth0_netmask = normalize_csv_cell(row[eth0_nm_idx]) if eth0_nm_idx is not None else ""
            eth0_gw = normalize_csv_cell(_cell_of("eth0_gw"))
            raw_eth0_mac = _cell_of("eth0_mac")
            eth1_ip = normalize_csv_cell(_cell_of("eth1_ip"))
            eth1_netmask = normalize_csv_cell(row[eth1_nm_idx]) if eth1_nm_idx is not None else ""
            eth1_gw = normalize_csv_cell(_cell_of("eth1_gw"))
            raw_eth1_mac = _cell_of("eth1_mac")
            lo_ip = normalize_csv_cell(_cell_of("lo_ip"))
            fixed_vals = {k: "" for k in DEVICE_FIXED_COLUMNS}
            vlan_groups_list = []
            evpn_groups_list = []

        if not hostname:
            raise ValueError(f"devices_config.csv 第 {lineno} 行 hostname 不能为空")
        try:
            network = _identity.device_network_from_type(raw_type)
        except ValueError as exc:
            raise ValueError(f"devices_config.csv 第 {lineno} 行 [{hostname}] {exc}") from exc

        try:
            eth0_mac = _identity.normalize_mac(raw_eth0_mac)
            eth1_mac = _identity.normalize_mac(raw_eth1_mac)
        except ValueError as exc:
            raise ValueError(f"devices_config.csv 第 {lineno} 行 [{hostname}] {exc}") from exc

        ext_values: dict[str, object] = {}
        for ext_name, spec in registry.items():
            declared = ext_name in ext_indices
            raw_ext = row[ext_indices[ext_name]] if declared else spec.default
            try:
                if ext_name == "config_method":
                    norm_val = _normalize_config_method_cell(
                        raw_ext,
                        raw_type,
                        declared_in_header=declared,
                        strict_declared=strict_config_method,
                    )
                elif declared:
                    norm_val = spec.normalizer(raw_ext, raw_type)
                else:
                    norm_val = spec.default
            except ValueError as exc:
                raise ValueError(
                    f"devices_config.csv 第 {lineno} 行 [{hostname}] {ext_name} 无效：{exc}"
                ) from exc

            if spec.globally_unique and norm_val:
                str_val = str(norm_val)
                prev = unique_trackers[ext_name].get(str_val)
                if prev is not None:
                    prev_line, prev_host = prev
                    raise ValueError(
                        f"devices_config.csv 第 {lineno} 行 [{hostname}] {ext_name}={str_val!r} "
                        f"全局唯一性冲突（首次出现在第 {prev_line} 行 [{prev_host}]）"
                    )
                unique_trackers[ext_name][str_val] = (lineno, hostname)
            ext_values[ext_name] = norm_val

        sn_val = str(ext_values.get("sn", "") or "")
        cfg_method_val = str(ext_values.get("config_method", "") or "")
        has_identity = bool(eth0_mac or sn_val)
        if eth0_mac and sn_val:
            id_mode = "mac+sn"
        elif eth0_mac:
            id_mode = "mac"
        elif sn_val:
            id_mode = "sn"
        else:
            id_mode = "pending"

        src_b64 = row[metadata_start] if has_source_metadata else ""
        src_sha = row[metadata_start + 1] if has_source_metadata else ""
        src_fsha = row[metadata_start + 2] if has_source_metadata else ""

        if type_filter is not None and raw_type not in type_filter:
            continue

        parsed_rows.append(
            DeviceCsvRow(
                lineno=lineno,
                hostname=hostname,
                type=raw_type,
                network=network,
                template=template,
                eth0_ip=eth0_ip,
                eth0_netmask=eth0_netmask,
                eth0_gw=eth0_gw,
                eth0_mac=eth0_mac,
                eth1_ip=eth1_ip,
                eth1_netmask=eth1_netmask,
                eth1_gw=eth1_gw,
                eth1_mac=eth1_mac,
                lo_ip=lo_ip,
                bgp_asn=fixed_vals["bgp_asn"],
                bgp_ports=fixed_vals["bgp_ports"],
                bond_ports=fixed_vals["bond_ports"],
                bond_type=fixed_vals["bond_type"],
                bond_mac=fixed_vals["bond_mac"],
                peerlink_ports=fixed_vals["peerlink_ports"],
                vrl=fixed_vals["vrl"],
                vlan_groups=tuple(vlan_groups_list),
                evpn_groups=tuple(evpn_groups_list),
                config_method=cfg_method_val,
                sn=sn_val,
                has_ztp_identity=has_identity,
                identity_mode=id_mode,
                source_yaml_b64=src_b64,
                source_yaml_sha256=src_sha,
                source_fields_sha256=src_fsha,
                extensions=MappingProxyType(ext_values),
                _selected_keys=selected_cols,
            )
        )

    return parsed_rows


def _format_tsv_cell(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple, Mapping)):
        rendered = json.dumps(
            [dict(x) if isinstance(x, Mapping) else x for x in value]
            if isinstance(value, (list, tuple))
            else dict(value),
            ensure_ascii=False,
            separators=(",", ":"),
        )
    else:
        rendered = str(value if value is not None else "")
    return rendered.replace("\t", " ").replace("\r", " ").replace("\n", " ")


def _build_cli_parser():
    parser = _cli_args.create_parser(
        prog="python3 -m tools.devices_csv",
        description="Read disambiguated columns from 02-devices_config.csv (REQ25 + REQ24).",
    )
    parser.add_argument(
        "--file",
        "--devices-file",
        dest="devices_file",
        required=True,
        metavar="CSV",
        help="指定要读取的 02-devices_config.csv 文件路径。取值格式：可读 CSV 路径。必填参数。约束：按 UTF-8-SIG 解析。",
    )
    parser.add_argument(
        "--columns",
        default=",".join(DEFAULT_CLI_COLUMNS),
        metavar="COLS",
        help=(
            "以逗号分隔指定要输出的消歧列名列表。"
            "取值格式：hostname,type,eth0_ip,eth0_netmask,eth0_mac,sn,identity_mode 等。"
            f"默认值：{','.join(DEFAULT_CLI_COLUMNS)}。"
            "约束：严禁使用有歧义的裸列名 netmask（须写 eth0_netmask 或 eth1_netmask）。"
        ),
    )
    parser.add_argument(
        "--types",
        "--device-type",
        dest="types",
        default=None,
        metavar="TYPES",
        help="按逗号分隔的设备 type 过滤输出行（如 eth,eth_spx 或 ib,server_ufm）。未传时输出全部设备行。约束：SN 唯一性仍跨全表核验。",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("tsv", "json"),
        default="tsv",
        help="输出格式。可选值：tsv（制表符分隔行，供 Shell 安全读取）；json（结构化 JSON 数组）。默认值：tsv。约束：无副作用只读输出。",
    )
    parser.add_argument(
        "--header",
        action="store_true",
        help="在 TSV 输出首行打印表头列名。取值格式：布尔开关。默认不输出表头行。约束：仅对 --format tsv 生效。",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    path = Path(args.devices_file)
    if not path.is_file():
        print(f"ERROR: CSV file not found: {path}", file=sys.stderr)
        return 1
    try:
        cols = _normalize_requested_columns(args.columns, REGISTERED_EXTENSION_COLUMNS)
        rows = read_columns(path, columns=cols, types=args.types)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.output_format == "json":
        sys.stdout.write(
            json.dumps([r.to_dict() for r in rows], ensure_ascii=False, indent=2) + "\n"
        )
    else:
        if args.header:
            sys.stdout.write("\t".join(cols) + "\n")
        for r in rows:
            sys.stdout.write("\t".join(_format_tsv_cell(r[c]) for c in cols) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
