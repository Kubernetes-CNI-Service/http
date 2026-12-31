"""Standard 20-char Sealed Generation Identity Publisher (`v3.1.25` `R25-29`).

Provides:
1. `diff_devices_csv_identity_only(baseline_bytes, candidate_bytes, target_hosts)`:
   73+ column positional full-table CSV diff (preserving repeated column names
   such as `netmask`, `vlan_id`, `svi_ip`, `vlan_ports`, `evpn_vrf`), rejecting
   any header/row-count/row-order change, any non-target row change, or any
   non-identity column change outside `(sn, eth0_mac, eth1_mac)` while enforcing
   table-wide non-empty MAC/SN uniqueness.
2. `apply_cli_identity_overrides_to_csv_bytes(...)`:
   In-memory partial identity override preserving omitted fields (`None`) and
   refusing to wipe all non-empty identities of a target switch.
3. `canonicalize_auxiliary_table_bytes(...)`:
   Rule-entry canonicalizer for `04-device-aliases.csv` and auxiliary rule
   tables (ignoring blank lines and `#` comments).
4. `stage_and_publish_identity_release(...)` & `resume_incomplete_cutover(...)`:
   Standard 20-char canonical `release_id` publisher that:
   - Reuses 100% of sealed `<hostname>.yaml` files without YAML re-rendering
     or modifying immutable prior generations;
   - Stages `generations/<20-hex-id>/` with STRICTLY ONLY `current-release.json`,
     `inputs/*`, and (only when `dhcp_status == "enabled"`) `dhcp/*` — never
     placing `generation-report.json` inside `generations/<20-hex-id>/`;
   - Pre-validates real downstream readers (`open_release_inventory`,
     `open_selected_dhcp_release`, `12-ztp-monitor.load_release_identity`,
     `manual-ztp.validate_parent_release_binding`, and
     `generation_report.inspect_generation_report`) on a same-disk private
     isolated candidate project view before any live pointer flip;
   - Records `0600` `99-output-ztp/.replace-journal.json` inside lock and cuts
     over `02-devices_config.csv` -> child `latest` -> `current` ->
     `current-release.json` -> outer `generation-report.json` (never touching
     `load-records/current_success.json`), plus DHCP syntax precheck, atomic
     install, and `isc-dhcp-server` reload when DHCP is enabled and fixed
     bindings changed.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
import csv
from dataclasses import dataclass
import hashlib
import importlib
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
HTTP_ROOT = SCRIPT_DIR.parent
for _p in (str(HTTP_ROOT), str(SCRIPT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools import hostname_ranges

if __package__:
    from . import device_identity
    from . import devices_csv
    from . import generation_report
    from . import project_contract
else:
    import device_identity  # type: ignore[no-redef]
    import devices_csv  # type: ignore[no-redef]
    import generation_report  # type: ignore[no-redef]
    import project_contract  # type: ignore[no-redef]


RELEASE_ID_20_RE = re.compile(r"^[0-9a-f]{20}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_IDENTITY_COLUMNS = frozenset({"sn", "eth0_mac", "eth1_mac"})
CSV_NA_TOKENS = frozenset({"", "na", "n/a", "-"})
DHCP_OUTPUT_NAMES = (
    "dhcpd.conf",
    "dhcpd_eth.hosts",
    "dhcpd_ib.hosts",
    "dhcpd_nvl.hosts",
)
DHCP_ALL_NAMES = ("dhcp-release-manifest.json", *DHCP_OUTPUT_NAMES)
ETC_DHCP_ROOT_ENV = "HTTP_ZTP_ETC_DHCP_ROOT"
DEFAULT_SYSTEM_ETC_DHCP_ROOT = Path("/etc/dhcp")
_CONTAINER_MARKERS = ("/.dockerenv", "/run/.containerenv", "/run/systemd/container")
REPLACE_TXN_JOURNAL_NAME = ".replace-journal.json"
TERMINAL_TXN_STATUSES = frozenset({
    "completed",
    "superseded_by_new_target",
    "superseded",
    "aborted",
    "cancelled",
})

AUXILIARY_CSV_RULE_TABLES = frozenset({
    "04-device-aliases.csv",
    "04-host-interfaces.csv",
})
AUXILIARY_LINE_RULE_TABLES = frozenset({
    "04-air-mini-devices.txt",
    "p2p-rules/01-inventory.log",
    "p2p-rules/02-port-mapping.log",
    "p2p-rules/03-splitter.log",
})
AUXILIARY_RULE_TABLES = AUXILIARY_CSV_RULE_TABLES | AUXILIARY_LINE_RULE_TABLES

_ZTP_MONITOR_MOD_CACHE: Any = None
_MANUAL_ZTP_MOD_CACHE: Any = None
_DHCP_HOST_OPEN_RE = re.compile(r"^\s*host\s+([A-Za-z0-9._-]+)\s*\{\s*$")
_SIDECAR_STEM_RE = re.compile(r"^(?:([0-9A-Fa-f]{12})|(sn-[A-Za-z0-9_-]+))\.(yaml|mode|spx|id)$")


class ReleasePublishError(RuntimeError):
    """Raised when identity diff validation, downstream precheck, or release cutover fails."""


class IdentityCsvDiffError(ReleasePublishError, ValueError):
    """Raised when `02-devices_config.csv` violates strict identity-only diff invariants."""


def _reject_json_nan(constant: str) -> None:
    raise ValueError(f"JSON constant {constant!r} is not permitted")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(directory), flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write_bytes(
    target: Path,
    data: bytes,
    *,
    mode: int = 0o644,
    preserve_owner_of: Path | None = None,
) -> Path:
    if os.path.lexists(target) and target.is_symlink():
        raise ReleasePublishError(f"拒绝覆盖软链接目标：{target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    ref_stat = None
    if preserve_owner_of is not None and os.path.lexists(preserve_owner_of):
        try:
            ref_stat = preserve_owner_of.lstat()
        except OSError:
            ref_stat = None
    elif os.path.lexists(target):
        try:
            ref_stat = target.lstat()
        except OSError:
            ref_stat = None

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=os.fspath(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        eff_mode = stat.S_IMODE(ref_stat.st_mode) if (ref_stat is not None and stat.S_ISREG(ref_stat.st_mode)) else mode
        os.fchmod(fd, eff_mode or mode)
        if ref_stat is not None and os.geteuid() == 0:
            try:
                os.fchown(fd, ref_stat.st_uid, ref_stat.st_gid)
            except OSError:
                pass
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, target)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.lexists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise
    _fsync_dir(target.parent)
    return target


def _atomic_write_json(
    target: Path,
    payload: object,
    *,
    mode: int = 0o644,
    compact_ascii: bool = False,
) -> Path:
    if compact_ascii:
        raw = (json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
    else:
        raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    return _atomic_write_bytes(target, raw, mode=mode)


def _atomic_symlink(link_path: Path, target_rel: str, *, owner_ref: Path | None = None) -> None:
    if os.path.lexists(link_path) and not link_path.is_symlink():
        raise ReleasePublishError(f"拒绝将非软链接路径替换为软链接：{link_path}")
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.parent / f".{link_path.name}.{secrets.token_hex(8)}.tmp"
    try:
        os.symlink(target_rel, tmp_link)
        if owner_ref is not None and os.geteuid() == 0 and os.path.lexists(owner_ref):
            try:
                st = owner_ref.lstat()
                os.lchown(tmp_link, st.st_uid, st.st_gid)
            except OSError:
                pass
        os.replace(tmp_link, link_path)
    except BaseException:
        try:
            if os.path.lexists(tmp_link):
                os.unlink(tmp_link)
        except OSError:
            pass
        raise
    _fsync_dir(link_path.parent)


def _coerce_csv_bytes(source: bytes | bytearray | memoryview | str | Path, *, label: str) -> bytes:
    if isinstance(source, Path):
        if not source.is_file():
            raise IdentityCsvDiffError(f"{label} 文件不存在：{source}")
        return source.read_bytes()
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source)
    if isinstance(source, str):
        # Accept raw CSV text (contains newline or comma) or filesystem path string
        if "\n" not in source and "," not in source and Path(source).is_file():
            return Path(source).read_bytes()
        return source.encode("utf-8")
    raise IdentityCsvDiffError(f"{label} 类型无效：{type(source).__name__}")


def _normalize_mac_strict(raw: str, *, hostname: str, col_name: str, row_num: int) -> str:
    cleaned = str(raw or "").strip()
    if cleaned.casefold() in CSV_NA_TOKENS:
        return ""
    try:
        norm = device_identity.normalize_mac(cleaned)
    except ValueError as exc:
        raise IdentityCsvDiffError(
            f"第 {row_num} 行 ({hostname}) 列 {col_name} MAC 格式无效：{raw!r} ({exc})"
        ) from exc
    if not norm:
        raise IdentityCsvDiffError(
            f"第 {row_num} 行 ({hostname}) 列 {col_name} MAC 格式无效：{raw!r}"
        )
    return norm


def _normalize_sn_strict(raw: str, *, hostname: str, row_num: int) -> str:
    cleaned = str(raw or "").strip()
    if cleaned.casefold() in CSV_NA_TOKENS:
        return ""
    try:
        return device_identity.normalize_sn(cleaned, allow_empty=False)
    except ValueError as exc:
        raise IdentityCsvDiffError(
            f"第 {row_num} 行 ({hostname}) 列 sn 序列号格式无效：{raw!r} ({exc})"
        ) from exc


def _parse_positional_csv(raw_bytes: bytes, *, label: str) -> tuple[list[str], list[tuple[int, list[str]]]]:
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IdentityCsvDiffError(f"{label} 不是有效的 UTF-8 编码：{exc}") from exc

    try:
        reader = csv.reader(io.StringIO(text))
        all_rows = list(enumerate(reader, start=1))
    except csv.Error as exc:
        raise IdentityCsvDiffError(f"{label} CSV 语法错误：{exc}") from exc

    header_row: list[str] | None = None
    data_rows: list[tuple[int, list[str]]] = []
    for lineno, row in all_rows:
        if not row or not any(c.strip() for c in row):
            continue
        first_trimmed = row[0].lstrip()
        if first_trimmed.startswith("#"):
            continue
        if header_row is None:
            header_row = [c.strip() for c in row]
            continue
        data_rows.append((lineno, list(row)))

    if not header_row:
        raise IdentityCsvDiffError(f"{label} 缺少 CSV 表头")
    return header_row, data_rows


def _expand_target_hostnames(
    target_hosts: Iterable[str] | str,
    available_hosts: Sequence[str],
) -> list[str]:
    if isinstance(target_hosts, str):
        expr = target_hosts.strip()
        if not expr:
            raise IdentityCsvDiffError("目标设备列表不能为空")
        try:
            sel = hostname_ranges.parse_selector(expr, option="--devices", allow_all=False)
            matched = hostname_ranges.select(sel, list(available_hosts))
        except Exception as exc:
            raise IdentityCsvDiffError(f"目标设备选择器无效 {expr!r}: {exc}") from exc
        if not matched:
            raise IdentityCsvDiffError(f"目标设备 {expr!r} 未在 02-devices_config.csv 中找到")
        return matched

    raw_items = [str(h or "").strip() for h in target_hosts if str(h or "").strip()]
    if not raw_items:
        raise IdentityCsvDiffError("目标设备列表不能为空")

    by_folded = {h.casefold(): h for h in available_hosts}
    resolved: list[str] = []
    for item in raw_items:
        if "[" in item or "," in item:
            sel = hostname_ranges.parse_selector(item, option="--devices", allow_all=False)
            sub = hostname_ranges.select(sel, list(available_hosts))
            if not sub:
                raise IdentityCsvDiffError(f"目标设备 {item!r} 未在 02-devices_config.csv 中找到")
            for h in sub:
                if h not in resolved:
                    resolved.append(h)
        else:
            canon = by_folded.get(item.casefold())
            if canon is None:
                # Allow unique shortname match if unambiguous
                skey = device_identity.short_key(item)
                s_hits = [h for h in available_hosts if device_identity.short_key(h) == skey]
                if len(s_hits) == 1:
                    canon = s_hits[0]
                else:
                    raise IdentityCsvDiffError(f"目标设备 {item!r} 未在 02-devices_config.csv 中找到")
            if canon not in resolved:
                resolved.append(canon)
    return resolved


def diff_devices_csv_identity_only(
    baseline_bytes: bytes | bytearray | memoryview | str | Path,
    candidate_bytes: bytes | bytearray | memoryview | str | Path,
    target_hosts: Iterable[str] | str,
) -> dict[str, dict[str, Any]]:
    """Perform 73+ column positional cell-by-cell identity-only CSV validation (`R25-29`).

    Enforces:
    - Exact header column count, order, and normalized column names (supports
      repeated column names like `netmask`, `vlan_id`, `svi_ip`, `evpn_vrf`);
    - Exact row count and row order (`hostname` per row);
    - Zero cell changes on non-target rows;
    - On target rows, ONLY positional columns named `sn`, `eth0_mac`, or `eth1_mac`
      may change (any change to `bgp_asn`, `eth0_ip`, `template`, `vlan_id`,
      `evpn_vrf`, etc. immediately raises `IdentityCsvDiffError` naming the column);
    - Refuses wiping all previously non-empty hardware identities on a target row;
    - Global table-wide uniqueness across all non-empty MACs (`eth0_mac`, `eth1_mac`)
      and all non-empty SNs (`sn`).
    """
    base_raw = _coerce_csv_bytes(baseline_bytes, label="基准 02-devices_config.csv")
    cand_raw = _coerce_csv_bytes(candidate_bytes, label="候选 02-devices_config.csv")

    base_header_raw, base_rows = _parse_positional_csv(base_raw, label="基准 02-devices_config.csv")
    cand_header_raw, cand_rows = _parse_positional_csv(cand_raw, label="候选 02-devices_config.csv")

    base_header = [c.strip().lower() for c in base_header_raw]
    cand_header = [c.strip().lower() for c in cand_header_raw]

    if base_header != cand_header:
        raise IdentityCsvDiffError(
            "02-devices_config.csv 表头列结构发生变化（--replace-device 严禁增删或重排列）："
            f"baseline_cols={len(base_header)}, candidate_cols={len(cand_header)}, "
            f"baseline={base_header_raw!r}, candidate={cand_header_raw!r}"
        )

    ncols = len(base_header)
    if "hostname" not in base_header:
        raise IdentityCsvDiffError("02-devices_config.csv 表头缺少必需列 hostname")
    hn_idx = base_header.index("hostname")
    type_idx = base_header.index("type") if "type" in base_header else -1

    for id_col in ("eth0_mac", "eth1_mac", "sn"):
        if base_header.count(id_col) > 1:
            raise IdentityCsvDiffError(f"02-devices_config.csv 表头包含重复身份列：{id_col}")

    m0_idx = base_header.index("eth0_mac") if "eth0_mac" in base_header else -1
    m1_idx = base_header.index("eth1_mac") if "eth1_mac" in base_header else -1
    sn_idx = base_header.index("sn") if "sn" in base_header else -1

    if len(base_rows) != len(cand_rows):
        base_hns = [r[hn_idx].strip() for _, r in base_rows if hn_idx < len(r)]
        cand_hns = [r[hn_idx].strip() for _, r in cand_rows if hn_idx < len(r)]
        added = [h for h in cand_hns if h not in set(base_hns)]
        removed = [h for h in base_hns if h not in set(cand_hns)]
        raise IdentityCsvDiffError(
            "02-devices_config.csv 设备行数发生变化（严禁在换机流程中新增或删减设备行）："
            f"baseline={len(base_rows)}, candidate={len(cand_rows)}, "
            f"added={added or 'none'}, removed={removed or 'none'}；请执行完整 DAY0-Prepare/11-load.py"
        )

    def _pad_row(cells: list[str], *, lineno: int, side: str) -> list[str]:
        if len(cells) > ncols:
            extra_nonempty = [c for c in cells[ncols:] if c.strip()]
            if extra_nonempty:
                raise IdentityCsvDiffError(
                    f"{side} 02-devices_config.csv 第 {lineno} 行列数 ({len(cells)}) 超出表头列数 ({ncols})"
                )
            return [c.strip() for c in cells[:ncols]]
        return [c.strip() for c in cells] + [""] * (ncols - len(cells))

    padded_base: list[tuple[int, list[str]]] = []
    padded_cand: list[tuple[int, list[str]]] = []
    base_hostnames: list[str] = []

    for (b_line, b_cells), (c_line, c_cells) in zip(base_rows, cand_rows):
        b_pad = _pad_row(b_cells, lineno=b_line, side="基准")
        c_pad = _pad_row(c_cells, lineno=c_line, side="候选")
        b_hn = b_pad[hn_idx]
        c_hn = c_pad[hn_idx]
        if not b_hn or not c_hn:
            raise IdentityCsvDiffError(f"02-devices_config.csv 第 {c_line} 行 hostname 不能为空")
        if b_hn != c_hn:
            raise IdentityCsvDiffError(
                f"02-devices_config.csv 第 {c_line} 行设备顺序或主机名发生变化："
                f"baseline={b_hn!r} -> candidate={c_hn!r}；严禁重排行序或改名"
            )
        padded_base.append((b_line, b_pad))
        padded_cand.append((c_line, c_pad))
        base_hostnames.append(b_hn)

    selected_hosts = _expand_target_hostnames(target_hosts, base_hostnames)
    selected_folded = {h.casefold() for h in selected_hosts}

    seen_hosts_folded: dict[str, int] = {}
    seen_mac_owners: dict[str, tuple[str, str]] = {}
    seen_sn_owners: dict[str, str] = {}
    results: dict[str, dict[str, Any]] = {}

    for row_pos, ((b_line, b_pad), (c_line, c_pad)) in enumerate(zip(padded_base, padded_cand)):
        host = c_pad[hn_idx]
        h_fold = host.casefold()
        if h_fold in seen_hosts_folded:
            raise IdentityCsvDiffError(
                f"候选 02-devices_config.csv 第 {c_line} 行 hostname 重复：{host!r}"
            )
        seen_hosts_folded[h_fold] = c_line

        is_target = h_fold in selected_folded

        old_m0 = _normalize_mac_strict(b_pad[m0_idx], hostname=host, col_name="eth0_mac", row_num=b_line) if m0_idx >= 0 else ""
        new_m0 = _normalize_mac_strict(c_pad[m0_idx], hostname=host, col_name="eth0_mac", row_num=c_line) if m0_idx >= 0 else ""
        old_m1 = _normalize_mac_strict(b_pad[m1_idx], hostname=host, col_name="eth1_mac", row_num=b_line) if m1_idx >= 0 else ""
        new_m1 = _normalize_mac_strict(c_pad[m1_idx], hostname=host, col_name="eth1_mac", row_num=c_line) if m1_idx >= 0 else ""
        old_sn = _normalize_sn_strict(b_pad[sn_idx], hostname=host, row_num=b_line) if sn_idx >= 0 else ""
        new_sn = _normalize_sn_strict(c_pad[sn_idx], hostname=host, row_num=c_line) if sn_idx >= 0 else ""

        # Enforce global MAC & SN uniqueness across ALL rows in candidate CSV
        if new_m0 and new_m1 and new_m0 == new_m1:
            raise IdentityCsvDiffError(
                f"{host}: 第 {c_line} 行同机 eth0_mac 与 eth1_mac 不能使用相同 MAC：{new_m0}"
            )
        for col_lbl, m_val in (("eth0_mac", new_m0), ("eth1_mac", new_m1)):
            if not m_val:
                continue
            prev_m = seen_mac_owners.get(m_val)
            if prev_m is not None:
                raise IdentityCsvDiffError(
                    f"全局 MAC 唯一性校验失败：{m_val} 同时出现在 {prev_m[0]!r} ({prev_m[1]}) 与 {host!r} ({col_lbl})"
                )
            seen_mac_owners[m_val] = (host, col_lbl)

        if new_sn:
            prev_s = seen_sn_owners.get(new_sn)
            if prev_s is not None:
                raise IdentityCsvDiffError(
                    f"全局 SN 唯一性校验失败：{new_sn} 同时出现在 {prev_s!r} 与 {host!r}"
                )
            seen_sn_owners[new_sn] = host

        if not is_target:
            drifted_cols: list[str] = []
            for col_idx in range(ncols):
                col_name = base_header[col_idx]
                b_val = b_pad[col_idx]
                c_val = c_pad[col_idx]
                if col_name in {"eth0_mac", "eth1_mac"}:
                    bn = old_m0 if col_name == "eth0_mac" else old_m1
                    cn = new_m0 if col_name == "eth0_mac" else new_m1
                    if bn != cn:
                        drifted_cols.append(f"{col_name}[col#{col_idx + 1}]({b_val!r}->{c_val!r})")
                elif col_name == "sn":
                    if old_sn != new_sn:
                        drifted_cols.append(f"sn[col#{col_idx + 1}]({b_val!r}->{c_val!r})")
                elif b_val != c_val:
                    if not (b_val.casefold() in CSV_NA_TOKENS and c_val.casefold() in CSV_NA_TOKENS):
                        drifted_cols.append(f"{col_name}[col#{col_idx + 1}]({b_val!r}->{c_val!r})")
                    elif b_val != c_val:
                        drifted_cols.append(f"{col_name}[col#{col_idx + 1}]({b_val!r}->{c_val!r})")
            if drifted_cols:
                raise IdentityCsvDiffError(
                    f"非目标设备 {host!r} (第 {c_line} 行) 存在未授权列修改：{', '.join(drifted_cols)}；"
                    "局部 --replace-device 严禁修改未选中行，请执行完整 DAY0-Prepare/11-load.py"
                )
            continue

        # Target row: reject ANY change outside `(sn, eth0_mac, eth1_mac)`
        forbidden_changes: list[str] = []
        for col_idx in range(ncols):
            col_name = base_header[col_idx]
            if col_name in ALLOWED_IDENTITY_COLUMNS:
                continue
            b_val = b_pad[col_idx]
            c_val = c_pad[col_idx]
            if b_val != c_val:
                forbidden_changes.append(
                    f"{col_name} (col#{col_idx + 1}: {b_val!r} -> {c_val!r})"
                )
        if forbidden_changes:
            raise IdentityCsvDiffError(
                f"{host}: 第 {c_line} 行存在除 (sn, eth0_mac, eth1_mac) 外的非身份列变更："
                f"{', '.join(forbidden_changes)}；"
                "--replace-device 仅更新硬件身份而不重渲染配置，请执行完整 DAY0-Prepare/11-load.py"
            )

        had_any_identity = bool(old_m0 or old_m1 or old_sn)
        has_any_identity_now = bool(new_m0 or new_m1 or new_sn)
        if had_any_identity and not has_any_identity_now:
            raise IdentityCsvDiffError(
                f"{host}: 严禁将原有非空硬件身份 ({old_m0 or '-'}, {old_sn or '-'}, {old_m1 or '-'}) 全部清空"
            )
        if not has_any_identity_now:
            raise IdentityCsvDiffError(
                f"{host}: 目标设备新身份无效（eth0_mac、eth1_mac 与 sn 不能同时为空）"
            )

        row_type = c_pad[type_idx].strip().casefold() if 0 <= type_idx < len(c_pad) else "eth"
        changed = (old_m0 != new_m0) or (old_m1 != new_m1) or (old_sn != new_sn)
        results[host] = {
            "hostname": host,
            "type": row_type,
            "row_index": row_pos,
            "lineno": c_line,
            "old_eth0_mac": old_m0,
            "new_eth0_mac": new_m0,
            "old_eth1_mac": old_m1,
            "new_eth1_mac": new_m1,
            "old_sn": old_sn,
            "new_sn": new_sn,
            "changed": changed,
        }

    return results


def apply_cli_identity_overrides_to_csv_bytes(
    source_csv_bytes: bytes,
    *,
    target_host: str,
    new_mac: str | None = None,
    new_sn: str | None = None,
    new_eth1_mac: str | None = None,
) -> bytes:
    """Apply partial CLI overrides (`--new-mac`, `--new-sn`, `--new-eth1-mac`) in memory.

    Omitted parameters (`None`) strictly preserve the original cell value in
    `source_csv_bytes`. Explicitly clearing all non-empty identities raises
    `IdentityCsvDiffError`.
    """
    try:
        has_bom = source_csv_bytes.startswith(b"\xef\xbb\xbf")
        raw_text = source_csv_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IdentityCsvDiffError(f"02-devices_config.csv 不是有效 UTF-8：{exc}") from exc

    line_sep = "\r\n" if "\r\n" in raw_text else "\n"
    trailing_nl = raw_text.endswith(("\n", "\r"))
    raw_lines = raw_text.splitlines()
    if not raw_lines:
        raise IdentityCsvDiffError("02-devices_config.csv 为空")

    header_line_idx: int | None = None
    header_cells: list[str] = []
    for idx, ln in enumerate(raw_lines):
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        header_line_idx = idx
        header_cells = [c.strip().lower() for c in next(csv.reader([ln]))]
        break

    if header_line_idx is None or "hostname" not in header_cells:
        raise IdentityCsvDiffError("02-devices_config.csv 缺少有效表头或 hostname 列")

    ncols = len(header_cells)
    hn_idx = header_cells.index("hostname")
    m0_idx = header_cells.index("eth0_mac") if "eth0_mac" in header_cells else -1
    m1_idx = header_cells.index("eth1_mac") if "eth1_mac" in header_cells else -1
    sn_idx = header_cells.index("sn") if "sn" in header_cells else -1

    if new_mac is not None and m0_idx < 0:
        raise IdentityCsvDiffError("02-devices_config.csv 缺少 eth0_mac 列，无法应用 --new-mac")
    if new_eth1_mac is not None and m1_idx < 0:
        raise IdentityCsvDiffError("02-devices_config.csv 缺少 eth1_mac 列，无法应用 --new-eth1-mac")
    if new_sn is not None and sn_idx < 0:
        raise IdentityCsvDiffError("02-devices_config.csv 缺少 sn 列，无法应用 --new-sn")

    # Resolve target hostname across data lines
    data_host_lines: list[tuple[int, str, list[str]]] = []
    for idx in range(header_line_idx + 1, len(raw_lines)):
        ln = raw_lines[idx]
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        cells = next(csv.reader([ln]))
        if hn_idx < len(cells) and cells[hn_idx].strip():
            data_host_lines.append((idx, cells[hn_idx].strip(), cells))

    matched_hosts = _expand_target_hostnames([target_host], [h for _, h, _ in data_host_lines])
    if len(matched_hosts) != 1:
        raise IdentityCsvDiffError(
            f"--new-mac/--new-sn/--new-eth1-mac 仅支持单台目标设备，实际匹配：{matched_hosts!r}"
        )
    canon_target = matched_hosts[0]

    out_lines = list(raw_lines)
    updated_once = False
    for line_idx, host_val, orig_cells in data_host_lines:
        if host_val != canon_target:
            continue
        cells = list(orig_cells)
        if len(cells) < ncols:
            cells.extend([""] * (ncols - len(cells)))

        uses_na_token = any(c.strip().upper() == "NA" for c in cells)
        empty_placeholder = "NA" if uses_na_token else ""

        old_m0 = _normalize_mac_strict(cells[m0_idx], hostname=host_val, col_name="eth0_mac", row_num=line_idx + 1) if m0_idx >= 0 else ""
        old_m1 = _normalize_mac_strict(cells[m1_idx], hostname=host_val, col_name="eth1_mac", row_num=line_idx + 1) if m1_idx >= 0 else ""
        old_sn = _normalize_sn_strict(cells[sn_idx], hostname=host_val, row_num=line_idx + 1) if sn_idx >= 0 else ""

        eff_m0 = old_m0
        eff_m1 = old_m1
        eff_sn = old_sn

        if new_mac is not None:
            eff_m0 = _normalize_mac_strict(new_mac, hostname=host_val, col_name="eth0_mac", row_num=line_idx + 1)
            cells[m0_idx] = eff_m0 if eff_m0 else empty_placeholder

        if new_eth1_mac is not None:
            eff_m1 = _normalize_mac_strict(new_eth1_mac, hostname=host_val, col_name="eth1_mac", row_num=line_idx + 1)
            cells[m1_idx] = eff_m1 if eff_m1 else empty_placeholder

        if new_sn is not None:
            eff_sn = _normalize_sn_strict(new_sn, hostname=host_val, row_num=line_idx + 1)
            cells[sn_idx] = eff_sn if eff_sn else empty_placeholder

        if (old_m0 or old_m1 or old_sn) and not (eff_m0 or eff_m1 or eff_sn):
            raise IdentityCsvDiffError(
                f"{host_val}: 禁止将设备原有非空硬件身份 ({old_m0 or '-'}, {old_sn or '-'}, {old_m1 or '-'}) 全部清空"
            )
        if not (eff_m0 or eff_m1 or eff_sn):
            raise IdentityCsvDiffError(
                f"{host_val}: 新硬件身份无效（eth0_mac、eth1_mac 与 sn 不能同时为空）"
            )

        buf = io.StringIO()
        csv.writer(buf, lineterminator="").writerow(cells)
        out_lines[line_idx] = buf.getvalue()
        updated_once = True
        break

    if not updated_once:
        raise IdentityCsvDiffError(f"未在 02-devices_config.csv 中找到目标主机 {target_host!r}")

    rebuilt = line_sep.join(out_lines) + (line_sep if trailing_nl else "")
    prefix = b"\xef\xbb\xbf" if has_bom else b""
    return prefix + rebuilt.encode("utf-8")


def canonicalize_auxiliary_table_bytes(rel_path: str, raw_bytes: bytes) -> str | None:
    """Return SHA-256 over effective rule entries of auxiliary CSV/rule files (`R25-30` Fix 4).

    Blank lines and `#` comment lines are ignored. Header-only or comment-only
    auxiliary files return `None` so pre-setup absent files and post-setup
    empty/template-seeded files produce identical project input digests.
    """
    norm_rel = str(rel_path or "").strip().replace("\\", "/")
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _sha256_bytes(raw_bytes)

    non_comment_lines = [
        ln for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    if not non_comment_lines:
        return None

    if norm_rel in AUXILIARY_CSV_RULE_TABLES:
        try:
            parsed = [
                [c.strip() for c in row]
                for row in csv.reader(non_comment_lines)
                if row and any(c.strip() for c in row)
            ]
        except csv.Error:
            return _sha256_bytes("\n".join(ln.strip() for ln in non_comment_lines).encode("utf-8"))
        if not parsed:
            return None
        first_lower = [c.casefold().replace(" ", "_") for c in parsed[0]]
        known_headers = {
            "canonical_name", "canonical", "canonical_hostname", "hostname",
            "host", "alias", "aliases", "short_alias", "generator_name",
            "fabricstudio_name", "interface", "port", "mac", "ip", "node",
            "server", "device", "switch", "switch_port",
        }
        if first_lower and first_lower[0] in known_headers and any(
            tok in known_headers for tok in first_lower[1:] or [first_lower[0]]
        ):
            parsed = parsed[1:]
        effective_rows: list[list[str]] = []
        for r in parsed:
            trimmed = list(r)
            while trimmed and trimmed[-1] == "":
                trimmed.pop()
            if trimmed and any(trimmed):
                effective_rows.append(trimmed)
        if not effective_rows:
            return None
        canon_json = json.dumps(effective_rows, ensure_ascii=False, separators=(",", ":"))
        return _sha256_bytes(canon_json.encode("utf-8"))

    if norm_rel in AUXILIARY_LINE_RULE_TABLES:
        effective_lines = [ln.strip() for ln in non_comment_lines if ln.strip()]
        if not effective_lines:
            return None
        canon_json = json.dumps(effective_lines, ensure_ascii=False, separators=(",", ":"))
        return _sha256_bytes(canon_json.encode("utf-8"))

    return _sha256_bytes(raw_bytes)


def compute_canonical_release_id(parent_doc: Mapping[str, Any]) -> str:
    """Compute the canonical 20-hex-char `release_id` matching `11-load.py` and all ZTP readers."""
    schema = parent_doc.get("schema_version", 2)
    basis_keys: tuple[str, ...] = (
        "project",
        "deployment_scope",
        "switch_scope",
        "inputs",
        "input_sources",
        "components",
        "inventory",
    )
    if schema == 2:
        basis_keys += ("dhcp_status",)
    if "generated_inputs" in parent_doc:
        basis_keys += ("generated_inputs",)
    if "imported_configs" in parent_doc:
        basis_keys += ("imported_configs",)
    missing = [k for k in basis_keys if k not in parent_doc]
    if missing:
        fallback = {k: v for k, v in parent_doc.items() if k not in {"release_id", "generated_at"}}
        raw_fb = json.dumps(fallback, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw_fb).hexdigest()[:20]
    basis = {k: parent_doc[k] for k in basis_keys}
    raw = json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:20]


def has_sealed_generation_layout(project_dir: Path, parent_doc: Mapping[str, Any]) -> bool:
    """Return True when `project_dir` has a sealed `generations/<20-char-id>` snapshot."""
    ztp_out = project_dir / "99-output-ztp"
    cur_link = ztp_out / "current"
    if os.path.lexists(cur_link):
        return True
    rel_id = str(parent_doc.get("release_id") or "").strip()
    if RELEASE_ID_20_RE.fullmatch(rel_id) and (ztp_out / "generations" / rel_id).is_dir():
        return True
    return False


def load_baseline_csv_bytes(project_dir: Path, parent_doc: Mapping[str, Any]) -> bytes | None:
    """Return exact frozen baseline `02-devices_config.csv` bytes when sealed or unchanged on disk."""
    ztp_out = project_dir / "99-output-ztp"
    rel_id = str(parent_doc.get("release_id") or "").strip()
    expected_sha = str(((parent_doc.get("inputs") or {}) if isinstance(parent_doc.get("inputs"), Mapping) else {}).get("devices") or "").strip()

    candidates: list[Path] = []
    if os.path.lexists(ztp_out / "current"):
        candidates.append(ztp_out / "current/inputs/devices")
    if rel_id:
        candidates.append(ztp_out / "generations" / rel_id / "inputs/devices")

    for cand in candidates:
        if cand.is_file():
            data = cand.read_bytes()
            if not expected_sha or _sha256_bytes(data) == expected_sha:
                return data

    active_csv = project_dir / "02-devices_config.csv"
    if active_csv.is_file() and expected_sha:
        active_bytes = active_csv.read_bytes()
        if _sha256_bytes(active_bytes) == expected_sha:
            return active_bytes
    return None


def read_incomplete_replace_journal(project_dir: Path) -> tuple[Path, dict[str, Any]] | None:
    """Return `(journal_path, doc)` if an incomplete `99-output-ztp/.replace-journal.json` exists."""
    jpath = project_dir / "99-output-ztp" / REPLACE_TXN_JOURNAL_NAME
    if not os.path.lexists(jpath) or jpath.is_symlink() or not jpath.is_file():
        return None
    try:
        doc = json.loads(jpath.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None
    if str(doc.get("status") or "") in TERMINAL_TXN_STATUSES:
        return None
    return jpath, doc


def write_replace_transaction_journal(project_dir: Path, payload: Mapping[str, Any]) -> Path:
    jpath = project_dir / "99-output-ztp" / REPLACE_TXN_JOURNAL_NAME
    return _atomic_write_json(jpath, dict(payload), mode=0o600)


def _load_ztp_monitor_module() -> Any:
    global _ZTP_MONITOR_MOD_CACHE
    if _ZTP_MONITOR_MOD_CACHE is not None:
        return _ZTP_MONITOR_MOD_CACHE
    script_path = HTTP_ROOT / "DAY0-Prepare/12-ztp-monitor.py"
    loader = importlib.machinery.SourceFileLoader("_release_pub_ztp_monitor", os.fspath(script_path))
    spec = importlib.util.spec_from_loader("_release_pub_ztp_monitor", loader)
    if spec is None or spec.loader is None:
        raise ReleasePublishError(f"无法加载 12-ztp-monitor.py：{script_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _ZTP_MONITOR_MOD_CACHE = mod
    return mod


def _load_manual_ztp_module() -> Any:
    global _MANUAL_ZTP_MOD_CACHE
    if _MANUAL_ZTP_MOD_CACHE is not None:
        return _MANUAL_ZTP_MOD_CACHE
    script_path = HTTP_ROOT / "ztp/manual-ztp.py"
    loader = importlib.machinery.SourceFileLoader("_release_pub_manual_ztp", os.fspath(script_path))
    spec = importlib.util.spec_from_loader("_release_pub_manual_ztp", loader)
    if spec is None or spec.loader is None:
        raise ReleasePublishError(f"无法加载 manual-ztp.py：{script_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _MANUAL_ZTP_MOD_CACHE = mod
    return mod


def _scoped_device_key(device_type: str, hostname: str) -> tuple[str, str, str]:
    dtype = str(device_type or "eth").strip().casefold()
    env_tag = "air" if dtype == "air" else "prod"
    return (env_tag, device_identity.device_network_from_type(dtype), device_identity.short_key(hostname))


def _stems_for_identity(eth0_mac: str, eth1_mac: str, sn: str) -> list[str]:
    stems: list[str] = []
    if eth0_mac:
        stems.append(eth0_mac.replace(":", "").lower())
    if eth1_mac and eth1_mac != eth0_mac:
        stems.append(eth1_mac.replace(":", "").lower())
    if sn:
        stems.append(f"sn-{sn.upper()}")
    return stems


def _copy_single_link_regular(src: Path, dst: Path, *, mode: int = 0o644, owner_ref: Path | None = None) -> None:
    data = src.read_bytes()
    _atomic_write_bytes(dst, data, mode=mode, preserve_owner_of=owner_ref)


def _update_published_complete_text(
    old_text: str,
    *,
    new_child_gen: str,
    family: str,
    manifest_doc: Mapping[str, Any],
    rel_dir: Path,
) -> str:
    lines = old_text.splitlines()
    devs = manifest_doc.get("devices") if isinstance(manifest_doc.get("devices"), list) else []
    pending_cnt = sum(
        1 for d in devs if isinstance(d, Mapping) and d.get("identity_state") == "identity_pending"
    )
    mode_cnt = sum(
        1 for e in rel_dir.iterdir()
        if e.is_file() and not e.is_symlink() and e.name.endswith(".mode")
    )
    prod_mac_cnt = 0
    air_mac_cnt = 0
    for d in devs:
        if not isinstance(d, Mapping):
            continue
        m_list = d.get("macs") if isinstance(d.get("macs"), list) else []
        is_air = str(d.get("environment") or "").casefold() == "air" or str(d.get("type") or "").casefold() == "air"
        if is_air:
            air_mac_cnt += len(m_list)
        else:
            prod_mac_cnt += len(m_list)

    if not lines or len(lines) == 1 and "=" not in lines[0]:
        return f"{new_child_gen}\n"

    out_lines: list[str] = [f"{new_child_gen}"]
    for ln in lines[1:]:
        if "=" not in ln:
            out_lines.append(ln)
            continue
        k, _sep, _v = ln.partition("=")
        k_clean = k.strip()
        if k_clean in {"identity_pending", "pending_count"}:
            out_lines.append(f"{k_clean}={pending_cnt}")
        elif k_clean == "mode_sidecars" and family == "cumulus":
            out_lines.append(f"mode_sidecars={mode_cnt}")
        elif k_clean == "production_mac_links" and family == "cumulus":
            out_lines.append(f"production_mac_links={prod_mac_cnt}")
        elif k_clean == "air_mac_links" and family == "cumulus":
            out_lines.append(f"air_mac_links={air_mac_cnt}")
        else:
            out_lines.append(ln)
    return "\n".join(out_lines) + "\n"


def _apply_plans_to_child_dir(
    target_dir: Path,
    *,
    family: str,
    fam_plans: Sequence[Any],
    new_child_gen: str,
    effective_devices_sha256: str,
    effective_devices_rel_path: str | None = None,
    owner_ref: Path | None = None,
) -> dict[str, Any]:
    """Update identity symlinks, `.id`/`.mode`/`.spx` sidecars, `release.id`, `release-manifest.json`, and `.published-complete` inside `target_dir`."""
    retired_stems_to_delete: list[str] = []
    new_stems_written: set[str] = set()

    for p in fam_plans:
        host_yaml = target_dir / f"{p.hostname}.yaml"
        if not host_yaml.is_file() or host_yaml.is_symlink():
            raise ReleasePublishError(f"{p.hostname}: 候选子发布目录缺少普通文件 {host_yaml}")
        ysha = _sha256_file(host_yaml)
        old_stems = _stems_for_identity(p.old_mac, p.old_eth1_mac, p.old_sn)
        new_stems = _stems_for_identity(p.new_mac, p.new_eth1_mac, p.new_sn)
        new_stems_set = set(new_stems)

        spx_payload: bytes | None = None
        if family == "cumulus" and str(p.dev_row.type).casefold() in {"eth_spx", "spx", "spx_leaf", "spx_spine"}:
            spx_payload = f"{p.dev_row.type}\n".encode("ascii")
            for ost in old_stems:
                old_spx = target_dir / f"{ost}.spx"
                if old_spx.is_file() and not old_spx.is_symlink():
                    spx_payload = old_spx.read_bytes()
                    break

        eth1_stem = p.new_eth1_mac.replace(":", "").lower() if p.new_eth1_mac else ""
        for nst in new_stems:
            _atomic_symlink(target_dir / f"{nst}.yaml", f"{p.hostname}.yaml", owner_ref=owner_ref)
            if family == "cumulus":
                _atomic_write_bytes(
                    target_dir / f"{nst}.mode",
                    f"{p.apply_mode}\n".encode("ascii"),
                    mode=0o644,
                    preserve_owner_of=owner_ref,
                )
                spx_path = target_dir / f"{nst}.spx"
                if spx_payload is not None:
                    _atomic_write_bytes(spx_path, spx_payload, mode=0o644, preserve_owner_of=owner_ref)
                elif os.path.lexists(spx_path):
                    os.unlink(spx_path)
            stem_exp_mac = p.new_eth1_mac if (eth1_stem and nst == eth1_stem) else p.new_mac
            id_doc = {
                "apply_mode": p.apply_mode,
                "expected_mac": stem_exp_mac,
                "expected_sn": p.new_sn,
                "generation": new_child_gen,
                "hostname": p.hostname,
                "schema_version": 1,
                "yaml_sha256": ysha,
            }
            _atomic_write_json(target_dir / f"{nst}.id", id_doc, mode=0o644, compact_ascii=True)
            new_stems_written.add(nst)

        for ost in old_stems:
            if ost not in new_stems_set:
                retired_stems_to_delete.append(ost)

    # Remove retired stems first so sidecar counts reflect clean state
    retired_set = set(retired_stems_to_delete)
    for ost in retired_set:
        for ext in (".yaml", ".id", ".mode", ".spx"):
            cand = target_dir / f"{ost}{ext}"
            if os.path.lexists(cand):
                os.unlink(cand)

    # Bump `generation` across all neighbor `<stem>.id` files in `target_dir`
    for entry in sorted(target_dir.iterdir(), key=lambda x: x.name):
        if entry.name in {"release.id", "fabricstudio_web.id"} or not entry.name.endswith(".id"):
            continue
        stem_name = entry.name[: -len(".id")]
        if stem_name in new_stems_written or stem_name in retired_set:
            continue
        if entry.is_symlink() or not entry.is_file():
            continue
        nb_doc = json.loads(entry.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        if isinstance(nb_doc, dict) and nb_doc.get("schema_version") == 1 and "generation" in nb_doc:
            nb_doc["generation"] = new_child_gen
            _atomic_write_json(entry, nb_doc, mode=0o644, compact_ascii=True)

    _atomic_write_json(
        target_dir / "release.id",
        {"generation": new_child_gen, "schema_version": 1},
        mode=0o644,
        compact_ascii=True,
    )

    mf_path = target_dir / "release-manifest.json"
    mf_doc: dict[str, Any] = {}
    if mf_path.is_file() and not mf_path.is_symlink():
        loaded = json.loads(mf_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        if isinstance(loaded, dict):
            mf_doc = loaded

    if mf_doc:
        mf_doc["release_id"] = new_child_gen
        fam_by_exact = {p.hostname.casefold(): p for p in fam_plans}
        fam_by_scoped = {_scoped_device_key(p.dev_row.type, p.hostname): p for p in fam_plans}
        devs = mf_doc.get("devices")
        if isinstance(devs, list):
            for ditem in devs:
                if not isinstance(ditem, dict):
                    continue
                dh = str(ditem.get("hostname") or "").strip()
                if not dh:
                    continue
                mp = fam_by_exact.get(dh.casefold())
                if mp is None and ditem.get("type"):
                    mp = fam_by_scoped.get(_scoped_device_key(str(ditem["type"]), dh))
                if mp is None:
                    continue
                mac_list = [m for m in (mp.new_mac, mp.new_eth1_mac) if m]
                ditem["macs"] = mac_list
                ditem["config_sha256"] = _sha256_file(target_dir / f"{mp.hostname}.yaml")
                ditem["identity_state"] = "managed" if (mac_list or mp.new_sn) else "identity_pending"
                if mp.new_sn:
                    ditem["sn"] = mp.new_sn
                else:
                    ditem.pop("sn", None)
                if "identity_files" in ditem:
                    d_stems = _stems_for_identity(mp.new_mac, mp.new_eth1_mac, mp.new_sn)
                    ditem["identity_files"] = [f"{st}.yaml" for st in d_stems]

            pending_count = sum(
                1 for d in devs if isinstance(d, Mapping) and d.get("identity_state") == "identity_pending"
            )
            if "identity_pending" in mf_doc:
                mf_doc["identity_pending"] = pending_count
            if "pending_count" in mf_doc:
                mf_doc["pending_count"] = pending_count

        id_sidecar_count = sum(
            1
            for e in target_dir.iterdir()
            if e.is_file()
            and not e.is_symlink()
            and e.name.endswith(".id")
            and e.name not in {"release.id", "fabricstudio_web.id"}
        )
        mode_sidecar_count = sum(
            1 for e in target_dir.iterdir() if e.is_file() and not e.is_symlink() and e.name.endswith(".mode")
        )
        if "id_sidecars" in mf_doc:
            mf_doc["id_sidecars"] = id_sidecar_count
        if "mode_sidecars" in mf_doc and family == "cumulus":
            mf_doc["mode_sidecars"] = mode_sidecar_count
        if "identity_files" in mf_doc:
            all_id_links = sorted(
                e.name
                for e in target_dir.iterdir()
                if e.is_symlink() and _SIDECAR_STEM_RE.fullmatch(e.name)
            )
            mf_doc["identity_files"] = all_id_links
        if isinstance(mf_doc.get("splitter_provenance"), dict):
            sp_doc = dict(mf_doc["splitter_provenance"])
            sp_doc["devices_sha256"] = effective_devices_sha256
            if effective_devices_rel_path:
                sp_doc["devices_path"] = effective_devices_rel_path
            mf_doc["splitter_provenance"] = sp_doc

        _atomic_write_json(mf_path, mf_doc, mode=0o644)

    pub_marker = target_dir / ".published-complete"
    if os.path.lexists(pub_marker) or mf_path.is_file():
        old_marker_txt = pub_marker.read_text(encoding="utf-8") if pub_marker.is_file() else ""
        new_marker_txt = _update_published_complete_text(
            old_marker_txt,
            new_child_gen=new_child_gen,
            family=family,
            manifest_doc=mf_doc,
            rel_dir=target_dir,
        )
        _atomic_write_bytes(pub_marker, new_marker_txt.encode("utf-8"), mode=0o644, preserve_owner_of=owner_ref)

    return mf_doc


def _stage_new_child_release_dir(
    project_dir: Path,
    *,
    source_dir: Path,
    family: str,
    fam_plans: Sequence[Any],
    compact_ts: str,
    effective_devices_sha256: str,
    effective_devices_rel_path: str | None = None,
) -> tuple[Path, str]:
    """Clone `source_dir` into a brand-new sibling release directory without modifying `source_dir`."""
    output_root = project_dir / ("99-output-eth" if family == "cumulus" else "99-output-ib_nvl")
    output_root.mkdir(parents=True, mode=0o755, exist_ok=True)

    suffix_tag = "_combine" if source_dir.name.endswith("_combine") else ""
    new_dir_name = f"{compact_ts}_{secrets.token_hex(3)}{suffix_tag}"
    while os.path.lexists(output_root / new_dir_name):
        new_dir_name = f"{compact_ts}_{secrets.token_hex(4)}{suffix_tag}"

    new_child_gen = f"{compact_ts}-{family}-{secrets.token_hex(3)}"
    stage_dir = Path(tempfile.mkdtemp(prefix=f".stage-{family}-", dir=os.fspath(output_root)))
    try:
        os.chmod(stage_dir, 0o755)
        if os.geteuid() == 0:
            try:
                pst = project_dir.lstat()
                os.chown(stage_dir, pst.st_uid, pst.st_gid)
            except OSError:
                pass

        # Copy all existing regular files & symlinks into stage_dir (single-link regular copies, NEVER os.link!)
        for item in sorted(source_dir.iterdir(), key=lambda p: p.name):
            st = item.lstat()
            dst = stage_dir / item.name
            if stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(item), dst)
            elif stat.S_ISREG(st.st_mode):
                _copy_single_link_regular(item, dst, mode=stat.S_IMODE(st.st_mode) or 0o644, owner_ref=project_dir)
            elif stat.S_ISDIR(st.st_mode):
                shutil.copytree(item, dst, symlinks=True)

        _apply_plans_to_child_dir(
            stage_dir,
            family=family,
            fam_plans=fam_plans,
            new_child_gen=new_child_gen,
            effective_devices_sha256=effective_devices_sha256,
            effective_devices_rel_path=effective_devices_rel_path,
            owner_ref=project_dir,
        )

        final_dir = output_root / new_dir_name
        os.rename(stage_dir, final_dir)
        _fsync_dir(output_root)
        return final_dir, new_child_gen
    except BaseException:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def _invoke_hook_result_ok(result: object, *, label: str) -> None:
    if result is None or result is True:
        return
    if result is False:
        raise ReleasePublishError(f"{label} 失败")
    if isinstance(result, int) and not isinstance(result, bool):
        if result != 0:
            raise ReleasePublishError(f"{label} 失败：exit {result}")
        return
    if isinstance(result, tuple) and len(result) >= 1 and isinstance(result[0], bool):
        if not result[0]:
            detail = str(result[1]) if len(result) > 1 else label
            raise ReleasePublishError(f"{label} 失败：{detail}")
        return
    if isinstance(result, tuple) and len(result) >= 1 and isinstance(result[0], int) and not isinstance(result[0], bool):
        if result[0] != 0:
            detail = str(result[1]) if len(result) > 1 else f"exit {result[0]}"
            raise ReleasePublishError(f"{label} 失败：{detail}")
        return
    if isinstance(result, subprocess.CompletedProcess):
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or f"exit {result.returncode}").strip()
            raise ReleasePublishError(f"{label} 失败：{detail}")
        return


def _running_outside_container() -> bool:
    for marker in _CONTAINER_MARKERS:
        try:
            os.lstat(marker)
        except FileNotFoundError:
            continue
        except OSError:
            return False
        return False
    return True


def _resolve_authoritative_etc_dhcp_root(etc_dhcp_root: str | Path | None = None) -> Path:
    if etc_dhcp_root is not None:
        return Path(etc_dhcp_root)
    env_val = os.environ.get(ETC_DHCP_ROOT_ENV, "").strip()
    if env_val:
        return Path(env_val)
    return DEFAULT_SYSTEM_ETC_DHCP_ROOT


def _resolve_dhcpd_binary() -> str | None:
    found = shutil.which("dhcpd")
    if found:
        return found
    if not os.environ.get(ETC_DHCP_ROOT_ENV, "").strip():
        path_entries = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
        if not path_entries or "/usr/bin" in path_entries or "/bin" in path_entries:
            fallback = Path("/usr/sbin/dhcpd")
            if fallback.is_file() and os.access(fallback, os.X_OK):
                return os.fspath(fallback)
    return None


def _verify_authoritative_etc_dhcp_conf_exists(target_etc: Path | None) -> None:
    if target_etc is None:
        raise ReleasePublishError("系统 DHCP 目录未解析（标准路径 /etc/dhcp/dhcpd.conf）")
    if os.path.lexists(target_etc) and target_etc.is_symlink():
        raise ReleasePublishError(f"系统 DHCP 目录不得为软链接：{target_etc}（标准路径 /etc/dhcp/dhcpd.conf）")
    conf_path = target_etc / "dhcpd.conf"
    if conf_path.is_symlink() or not conf_path.is_file():
        raise ReleasePublishError(
            f"系统 DHCP 配置文件缺失或不是普通文件：{conf_path}（标准路径 /etc/dhcp/dhcpd.conf）；"
            "请先完成系统 DHCP 部署或恢复配置文件后再执行 --replace-device"
        )
    try:
        with conf_path.open("rb") as fh:
            fh.read(1)
    except OSError as exc:
        raise ReleasePublishError(
            f"系统 DHCP 配置文件不可读：{conf_path}（标准路径 /etc/dhcp/dhcpd.conf）：{exc}"
        ) from exc


def _run_dhcp_syntax_precheck(
    staged_dhcp_dir: Path,
    *,
    dhcp_syntax_checker: Callable[[Path], Any] | None = None,
    authoritative_system_dhcp: bool = False,
) -> None:
    """Validate candidate `dhcpd.conf` + `dhcpd_*.hosts` via `dhcpd -t -cf` before cutover."""
    conf_path = staged_dhcp_dir / "dhcpd.conf"
    if not conf_path.is_file():
        raise ReleasePublishError(f"DHCP 候选目录缺少 dhcpd.conf：{staged_dhcp_dir}")

    # Build temporary syntax-check conf with `/etc/dhcp/dhcpd_*.hosts` rewritten to `staged_dhcp_dir`
    raw_conf = conf_path.read_text(encoding="utf-8")
    rewritten = raw_conf
    for hname in ("dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
        staged_h = (staged_dhcp_dir / hname).as_posix()
        rewritten = re.sub(
            r'include\s+"[^"]*/' + re.escape(hname) + r'"\s*;',
            f'include "{staged_h}";',
            rewritten,
        )

    fd, tmp_conf_str = tempfile.mkstemp(prefix=".dhcpd-syntax-check-", suffix=".conf", dir=os.fspath(staged_dhcp_dir.parent))
    tmp_conf = Path(tmp_conf_str)
    try:
        os.write(fd, rewritten.encode("utf-8"))
        os.fsync(fd)
        os.close(fd)
        fd = -1

        if dhcp_syntax_checker is not None:
            res = dhcp_syntax_checker(tmp_conf)
            _invoke_hook_result_ok(res, label="DHCP 语法预检 (dhcpd -t -cf)")
            return

        if authoritative_system_dhcp:
            dhcpd_bin = _resolve_dhcpd_binary()
            if not dhcpd_bin or not Path(dhcpd_bin).is_file() or not os.access(dhcpd_bin, os.X_OK):
                raise ReleasePublishError("管理服务器未找到可执行的 dhcpd 二进制文件，无法执行 dhcpd -t -cf 预检")
            systemctl_bin = shutil.which("systemctl")
            if not systemctl_bin or not Path(systemctl_bin).is_file() or not os.access(systemctl_bin, os.X_OK):
                raise ReleasePublishError(
                    "管理服务器未找到可执行的 systemctl，无法重载并确认 isc-dhcp-server 运行状态；"
                    "请先检查/启动系统 DHCP 服务再重跑相同换机命令"
                )
            try:
                proc = subprocess.run(
                    [dhcpd_bin, "-t", "-cf", os.fspath(tmp_conf)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                raise ReleasePublishError(f"DHCP 语法预检 (dhcpd -t -cf) 执行异常：{exc}") from exc
            _invoke_hook_result_ok(proc, label="DHCP 语法预检 (dhcpd -t -cf)")
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.lexists(tmp_conf):
                os.unlink(tmp_conf)
        except OSError:
            pass


def _resolve_authoritative_system_dhcp(
    project_dir: Path,
    *,
    dhcp_enabled: bool,
    etc_dhcp_dir: Path | None,
    dhcp_syntax_checker: Callable[[Path], Any] | None,
    dhcp_service_reloader: Callable[..., Any] | None,
    etc_dhcp_root: str | Path | None = None,
) -> bool:
    _ = etc_dhcp_root
    return bool(
        dhcp_enabled
        and etc_dhcp_dir is None
        and dhcp_syntax_checker is None
        and dhcp_service_reloader is None
        and sys.platform.startswith("linux")
        and os.geteuid() == 0
        and _running_outside_container()
        and project_dir.resolve().is_relative_to(HTTP_ROOT.resolve())
    )


@dataclass(frozen=True)
class DhcpCutoverOutcome:
    system_action_required: bool
    dhcp_files_installed: bool
    dhcp_reload_executed: bool
    dhcp_active_confirmed: bool

    @property
    def dhcp_reloaded(self) -> bool:
        return bool(self.dhcp_reload_executed and self.dhcp_active_confirmed)

    @property
    def dhcp_installed_and_reloaded(self) -> bool:
        if not self.system_action_required:
            return True
        return bool(self.dhcp_files_installed and self.dhcp_reload_executed and self.dhcp_active_confirmed)


class DhcpCutoverError(ReleasePublishError):
    """Raised when system DHCP install, service reload, or active state confirmation fails."""

    def __init__(
        self,
        message: str,
        *,
        dhcp_files_installed: bool,
        dhcp_reload_executed: bool,
        dhcp_active_confirmed: bool = False,
    ) -> None:
        self.dhcp_files_installed = bool(dhcp_files_installed)
        self.dhcp_reload_executed = bool(dhcp_reload_executed)
        self.dhcp_active_confirmed = bool(dhcp_active_confirmed)
        super().__init__(message)


def _resolve_target_etc_dhcp_dir(
    *,
    etc_dhcp_dir: Path | None,
    authoritative_system_dhcp: bool,
    etc_dhcp_root: str | Path | None = None,
) -> Path | None:
    if etc_dhcp_dir is not None:
        return etc_dhcp_dir
    if authoritative_system_dhcp:
        return _resolve_authoritative_etc_dhcp_root(etc_dhcp_root)
    return None


def _system_dhcp_matches_candidate(
    candidate_dhcp_dir: Path,
    target_etc: Path | None,
    *,
    require_target: bool = False,
) -> bool:
    """Verify every `DHCP_OUTPUT_NAMES` file in `target_etc` exists as a regular file matching `candidate_dhcp_dir`."""
    if target_etc is None:
        return not require_target
    if not target_etc.is_dir() or target_etc.is_symlink():
        return False
    for name in DHCP_OUTPUT_NAMES:
        src = candidate_dhcp_dir / name
        dst = target_etc / name
        if not src.is_file() or not dst.is_file() or dst.is_symlink():
            return False
        try:
            if dst.read_bytes() != src.read_bytes():
                return False
        except OSError:
            return False
    return True


def _rollback_dhcp_backups(backups: Mapping[Path, bytes | None]) -> None:
    for dst, prev_bytes in backups.items():
        try:
            if prev_bytes is None:
                if os.path.lexists(dst):
                    os.unlink(dst)
            else:
                _atomic_write_bytes(dst, prev_bytes, mode=0o644)
        except OSError:
            pass


def _install_and_reload_system_dhcp(
    staged_dhcp_dir: Path,
    *,
    etc_dhcp_dir: Path | None,
    dhcp_service_reloader: Callable[..., Any] | None,
    authoritative_system_dhcp: bool,
    etc_dhcp_root: str | Path | None = None,
) -> DhcpCutoverOutcome:
    """Atomically install DHCP outputs into `etc_dhcp_dir` (if active), reload `isc-dhcp-server`, and confirm active state."""
    target_etc = _resolve_target_etc_dhcp_dir(
        etc_dhcp_dir=etc_dhcp_dir,
        authoritative_system_dhcp=authoritative_system_dhcp,
        etc_dhcp_root=etc_dhcp_root,
    )
    sys_mode = bool(authoritative_system_dhcp or etc_dhcp_dir is not None or dhcp_service_reloader is not None)
    if not sys_mode:
        return DhcpCutoverOutcome(
            system_action_required=False,
            dhcp_files_installed=False,
            dhcp_reload_executed=False,
            dhcp_active_confirmed=False,
        )

    if authoritative_system_dhcp:
        _verify_authoritative_etc_dhcp_conf_exists(target_etc)

    backups: dict[Path, bytes | None] = {}
    files_installed = False
    if target_etc is not None:
        try:
            target_etc.mkdir(parents=True, exist_ok=True)
            for name in DHCP_OUTPUT_NAMES:
                src = staged_dhcp_dir / name
                dst = target_etc / name
                backups[dst] = dst.read_bytes() if dst.is_file() and not dst.is_symlink() else None
                _atomic_write_bytes(dst, src.read_bytes(), mode=0o644)
        except BaseException as exc:
            _rollback_dhcp_backups(backups)
            if isinstance(exc, DhcpCutoverError):
                raise
            raise DhcpCutoverError(
                f"写入系统 DHCP 目录 {target_etc} 失败：{exc}",
                dhcp_files_installed=False,
                dhcp_reload_executed=False,
                dhcp_active_confirmed=False,
            ) from exc
        if not _system_dhcp_matches_candidate(staged_dhcp_dir, target_etc, require_target=True):
            _rollback_dhcp_backups(backups)
            raise DhcpCutoverError(
                f"系统 DHCP 写后校验失败：{target_etc} 文件内容与候选版本不一致",
                dhcp_files_installed=False,
                dhcp_reload_executed=False,
                dhcp_active_confirmed=False,
            )
        files_installed = True
    else:
        files_installed = True

    if dhcp_service_reloader is not None:
        try:
            sig = inspect.signature(dhcp_service_reloader)
            pos_params = [
                p for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
            if pos_params or has_varargs:
                res = dhcp_service_reloader("isc-dhcp-server")
            else:
                res = dhcp_service_reloader()
            _invoke_hook_result_ok(res, label="isc-dhcp-server 服务重载")
        except BaseException as exc:
            _rollback_dhcp_backups(backups)
            raise DhcpCutoverError(
                str(exc),
                dhcp_files_installed=False,
                dhcp_reload_executed=True,
                dhcp_active_confirmed=False,
            ) from exc
        if target_etc is not None and not _system_dhcp_matches_candidate(staged_dhcp_dir, target_etc, require_target=True):
            _rollback_dhcp_backups(backups)
            raise DhcpCutoverError(
                f"系统 DHCP 写后校验失败：{target_etc} 文件内容与候选版本不一致",
                dhcp_files_installed=False,
                dhcp_reload_executed=True,
                dhcp_active_confirmed=False,
            )
        return DhcpCutoverOutcome(
            system_action_required=True,
            dhcp_files_installed=files_installed,
            dhcp_reload_executed=True,
            dhcp_active_confirmed=True,
        )

    if authoritative_system_dhcp:
        systemctl_bin = shutil.which("systemctl")
        if not systemctl_bin:
            raise DhcpCutoverError(
                "管理服务器未找到 systemctl，无法重载并确认 isc-dhcp-server 运行状态；"
                "请先检查/启动系统 DHCP 服务再重跑相同换机命令",
                dhcp_files_installed=files_installed,
                dhcp_reload_executed=False,
                dhcp_active_confirmed=False,
            )
        try:
            active_proc = subprocess.run(
                [systemctl_bin, "is-active", "--quiet", "isc-dhcp-server"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            failed_proc = (
                subprocess.CompletedProcess(["systemctl", "is-failed"], 1, "", "")
                if active_proc.returncode == 0
                else subprocess.run(
                    [systemctl_bin, "is-failed", "--quiet", "isc-dhcp-server"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise DhcpCutoverError(
                f"查询 isc-dhcp-server 服务状态异常或超时 ({exc})，拒绝误报已生效；"
                "请先检查/启动系统 DHCP 服务再重跑相同换机命令",
                dhcp_files_installed=files_installed,
                dhcp_reload_executed=False,
                dhcp_active_confirmed=False,
            ) from exc

        if active_proc.returncode != 0:
            if failed_proc.returncode == 0:
                reason_msg = (
                    "isc-dhcp-server 当前处于 failed（故障停运）状态，"
                    "禁止静默误报已生效；请先检查/启动系统 DHCP 服务再重跑相同换机命令"
                )
            elif active_proc.returncode == 3:
                reason_msg = (
                    "isc-dhcp-server 当前处于 inactive（停服/未启动）状态，"
                    "禁止擅自拉起人工停服的服务或误报已生效；"
                    "请先检查/启动系统 DHCP 服务再重跑相同换机命令"
                )
            elif active_proc.returncode == 4:
                reason_msg = (
                    "系统未安装或未找到 isc-dhcp-server 服务单元 (rc=4)，DHCP 新绑定尚未生效；"
                    "请先检查/启动系统 DHCP 服务再重跑相同换机命令"
                )
            else:
                reason_msg = (
                    f"无法确认 isc-dhcp-server 服务状态 "
                    f"(is-active rc={active_proc.returncode}, is-failed rc={failed_proc.returncode})，"
                    "拒绝误报已生效；请先检查/启动系统 DHCP 服务再重跑相同换机命令"
                )
            raise DhcpCutoverError(
                reason_msg,
                dhcp_files_installed=files_installed,
                dhcp_reload_executed=False,
                dhcp_active_confirmed=False,
            )

        try:
            reload_proc = subprocess.run(
                [systemctl_bin, "reload-or-restart", "isc-dhcp-server"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            _invoke_hook_result_ok(reload_proc, label="systemctl reload-or-restart isc-dhcp-server")
        except BaseException as exc:
            _rollback_dhcp_backups(backups)
            raise DhcpCutoverError(
                f"{exc}；请先检查/启动系统 DHCP 服务再重跑相同换机命令",
                dhcp_files_installed=False,
                dhcp_reload_executed=True,
                dhcp_active_confirmed=False,
            ) from exc

        try:
            post_active_proc = subprocess.run(
                [systemctl_bin, "is-active", "--quiet", "isc-dhcp-server"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise DhcpCutoverError(
                f"systemctl reload-or-restart isc-dhcp-server 后复核运行状态超时或异常 ({exc})；"
                "请先检查/启动系统 DHCP 服务再重跑相同换机命令",
                dhcp_files_installed=files_installed,
                dhcp_reload_executed=True,
                dhcp_active_confirmed=False,
            ) from exc

        if post_active_proc.returncode != 0:
            raise DhcpCutoverError(
                f"systemctl reload-or-restart isc-dhcp-server 已执行，但复核未处于 active 状态 "
                f"(is-active rc={post_active_proc.returncode})；"
                "请先检查/启动系统 DHCP 服务再重跑相同换机命令",
                dhcp_files_installed=files_installed,
                dhcp_reload_executed=True,
                dhcp_active_confirmed=False,
            )

        if target_etc is not None and not _system_dhcp_matches_candidate(staged_dhcp_dir, target_etc, require_target=True):
            _rollback_dhcp_backups(backups)
            raise DhcpCutoverError(
                f"系统 DHCP 写后校验失败：{target_etc} 文件内容与候选版本不一致",
                dhcp_files_installed=False,
                dhcp_reload_executed=True,
                dhcp_active_confirmed=False,
            )

        return DhcpCutoverOutcome(
            system_action_required=True,
            dhcp_files_installed=files_installed,
            dhcp_reload_executed=True,
            dhcp_active_confirmed=True,
        )

    raise DhcpCutoverError(
        "未配置 DHCP 服务重载器且未进入系统 systemctl 分支，无法确认 isc-dhcp-server 已生效；"
        "请先检查/启动系统 DHCP 服务再重跑相同换机命令",
        dhcp_files_installed=files_installed,
        dhcp_reload_executed=False,
        dhcp_active_confirmed=False,
    )


def _execute_dhcp_cutover_step(
    project_dir: Path,
    candidate_dhcp_dir: Path,
    *,
    need_system_install_reload: bool,
    run_syntax_precheck: bool,
    etc_dhcp_dir: Path | None,
    dhcp_syntax_checker: Callable[[Path], Any] | None,
    dhcp_service_reloader: Callable[..., Any] | None,
    authoritative_system_dhcp: bool,
    etc_dhcp_root: str | Path | None = None,
) -> DhcpCutoverOutcome:
    """Shared DHCP cutover step for both initial commit and interrupted retry recovery."""
    target_etc = _resolve_target_etc_dhcp_dir(
        etc_dhcp_dir=etc_dhcp_dir,
        authoritative_system_dhcp=authoritative_system_dhcp,
        etc_dhcp_root=etc_dhcp_root,
    )
    outcome = DhcpCutoverOutcome(
        system_action_required=False,
        dhcp_files_installed=False,
        dhcp_reload_executed=False,
        dhcp_active_confirmed=False,
    )
    if need_system_install_reload:
        if authoritative_system_dhcp:
            _verify_authoritative_etc_dhcp_conf_exists(target_etc)
        if run_syntax_precheck:
            _run_dhcp_syntax_precheck(
                candidate_dhcp_dir,
                dhcp_syntax_checker=dhcp_syntax_checker,
                authoritative_system_dhcp=authoritative_system_dhcp,
            )
        outcome = _install_and_reload_system_dhcp(
            candidate_dhcp_dir,
            etc_dhcp_dir=etc_dhcp_dir,
            dhcp_service_reloader=dhcp_service_reloader,
            authoritative_system_dhcp=authoritative_system_dhcp,
            etc_dhcp_root=etc_dhcp_root,
        )
        require_target = bool(authoritative_system_dhcp or etc_dhcp_dir is not None)
        if not _system_dhcp_matches_candidate(candidate_dhcp_dir, target_etc, require_target=require_target):
            raise DhcpCutoverError(
                f"系统 DHCP 写后校验失败：{target_etc} 未更新为候选新绑定",
                dhcp_files_installed=False,
                dhcp_reload_executed=outcome.dhcp_reload_executed,
                dhcp_active_confirmed=False,
            )
        if outcome.system_action_required and not outcome.dhcp_installed_and_reloaded:
            raise DhcpCutoverError(
                "isc-dhcp-server 服务重载与运行态未确认成功；请先检查/启动系统 DHCP 服务再重跑相同换机命令",
                dhcp_files_installed=outcome.dhcp_files_installed,
                dhcp_reload_executed=outcome.dhcp_reload_executed,
                dhcp_active_confirmed=outcome.dhcp_active_confirmed,
            )

    flat_dhcp = project_dir / "99-output-dhcp"
    if flat_dhcp.is_dir() and not flat_dhcp.is_symlink():
        for dname in DHCP_ALL_NAMES:
            src_d = candidate_dhcp_dir / dname
            if src_d.is_file():
                _copy_single_link_regular(src_d, flat_dhcp / dname, mode=0o644, owner_ref=project_dir)
    return outcome


def _switch_child_latest_links(
    project_dir: Path,
    child_dirs_by_family: Mapping[str, Path],
) -> None:
    for fam, new_cdir in sorted(child_dirs_by_family.items()):
        if not new_cdir.is_dir():
            continue
        sub_name = "99-output-eth" if fam == "cumulus" else "99-output-ib_nvl"
        latest_link = project_dir / sub_name / "latest"
        _atomic_symlink(latest_link, new_cdir.name, owner_ref=project_dir)

        svc_sub = "ztp/config/cumulus/latest_yaml" if fam == "cumulus" else "ztp/config/nvos/latest_yaml"
        for cand_root in (
            [project_dir.parent.parent] if project_dir.parent.name == "DAY0-Prepare" else []
        ) + [HTTP_ROOT]:
            svc_link = cand_root / svc_sub
            if os.path.lexists(svc_link) and svc_link.is_symlink():
                raw_target = os.readlink(svc_link)
                if Path(raw_target).name != "latest":
                    try:
                        if svc_link.resolve(strict=False).parent == new_cdir.parent:
                            _atomic_symlink(svc_link, os.fspath(new_cdir))
                    except OSError:
                        pass


def _stage_sealed_generation_dir(
    project_dir: Path,
    *,
    new_release_id: str,
    parent_bytes: bytes,
    pinned_inputs: Mapping[str, bytes],
    staged_dhcp_dir: Path | None,
    dhcp_enabled: bool,
) -> Path:
    """Create `99-output-ztp/generations/<20-char-id>/` containing STRICTLY ONLY `current-release.json`, `inputs/*`, and (when `dhcp_enabled`) `dhcp/*`."""
    if not RELEASE_ID_20_RE.fullmatch(new_release_id):
        raise ReleasePublishError(f"新封存代次 release_id 必须是 20 位十六进制：{new_release_id!r}")

    ztp_out = project_dir / "99-output-ztp"
    generations_dir = ztp_out / "generations"
    generations_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
    if stat.S_IMODE(generations_dir.lstat().st_mode) & 0o022:
        os.chmod(generations_dir, 0o755)

    dest_dir = generations_dir / new_release_id
    if dest_dir.exists():
        expected_top = {"current-release.json", "inputs"} | ({"dhcp"} if dhcp_enabled else set())
        if {e.name for e in dest_dir.iterdir()} != expected_top:
            raise ReleasePublishError(f"已存在的封存代次包含非法制品：{dest_dir}")
        if (dest_dir / "current-release.json").read_bytes() == parent_bytes:
            return dest_dir
        raise ReleasePublishError(f"封存代次 {new_release_id} 已存在但内容不一致")

    stage_dir = Path(tempfile.mkdtemp(prefix=".replace-gen-", dir=os.fspath(generations_dir)))
    try:
        os.chmod(stage_dir, 0o755)
        inputs_dir = stage_dir / "inputs"
        inputs_dir.mkdir(mode=0o755)
        if os.geteuid() == 0:
            try:
                pst = project_dir.lstat()
                os.chown(stage_dir, pst.st_uid, pst.st_gid)
                os.chown(inputs_dir, pst.st_uid, pst.st_gid)
            except OSError:
                pass

        _atomic_write_bytes(stage_dir / "current-release.json", parent_bytes, mode=0o644, preserve_owner_of=project_dir)
        for in_key, in_bytes in sorted(pinned_inputs.items()):
            _atomic_write_bytes(inputs_dir / in_key, in_bytes, mode=0o644, preserve_owner_of=project_dir)

        if dhcp_enabled:
            if staged_dhcp_dir is None:
                raise ReleasePublishError("dhcp_status=enabled 封存代次缺少候选 DHCP 目录")
            dhcp_sub = stage_dir / "dhcp"
            dhcp_sub.mkdir(mode=0o755)
            if os.geteuid() == 0:
                try:
                    pst = project_dir.lstat()
                    os.chown(dhcp_sub, pst.st_uid, pst.st_gid)
                except OSError:
                    pass
            for dname in DHCP_ALL_NAMES:
                src_d = staged_dhcp_dir / dname
                if not src_d.is_file():
                    raise ReleasePublishError(f"候选 DHCP 缺少文件：{src_d}")
                _copy_single_link_regular(src_d, dhcp_sub / dname, mode=0o644, owner_ref=project_dir)

        # Hard invariant check: NEVER allow `generation-report.json` or anything unexpected inside `generations/<id>/`!
        expected_entries = {"current-release.json", "inputs"} | ({"dhcp"} if dhcp_enabled else set())
        actual_entries = {e.name for e in stage_dir.iterdir()}
        if actual_entries != expected_entries:
            raise ReleasePublishError(
                f"generations/{new_release_id} 目录内容违反封存规范：expected={sorted(expected_entries)}, actual={sorted(actual_entries)}"
            )

        _fsync_dir(inputs_dir)
        if dhcp_enabled:
            _fsync_dir(stage_dir / "dhcp")
        _fsync_dir(stage_dir)
        os.rename(stage_dir, dest_dir)
        _fsync_dir(generations_dir)
        return dest_dir
    except BaseException:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def _prepare_outer_generation_report_bytes(
    project_dir: Path,
    *,
    parent_doc: dict[str, Any],
) -> tuple[bytes | None, bool]:
    """Build updated outer `generation-report.json` bytes (`release_id` + `generated_at`) when applicable."""
    existing_report_path = project_dir / "99-output-ztp/generation-report.json"
    published_pubkeys_dir = HTTP_ROOT / "ztp/config/publickey"
    if project_dir.resolve().parent.name == "DAY0-Prepare":
        cand_pub_dir = project_dir.resolve().parent.parent / "ztp/config/publickey"
        if cand_pub_dir.is_dir():
            published_pubkeys_dir = cand_pub_dir

    laptop_optional = False
    if existing_report_path.is_file() and not existing_report_path.is_symlink():
        try:
            old_rep = json.loads(existing_report_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(old_rep, dict) and old_rep.get("schema_version") == 3:
                pkeys = old_rep.get("public_keys")
                if isinstance(pkeys, list) and len(pkeys) == 1:
                    laptop_optional = True
                # Try `generation_report.build_report` first if published_dir is active for this project
                if published_pubkeys_dir.is_dir():
                    try:
                        fresh_rep = generation_report.build_report(
                            project_dir,
                            parent_doc,
                            published_dir=published_pubkeys_dir,
                            laptop_key_optional=laptop_optional,
                        )
                        raw_fresh = (
                            json.dumps(fresh_rep, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
                        ).encode("utf-8")
                        return raw_fresh, laptop_optional
                    except Exception:
                        pass
                updated_rep = dict(old_rep)
                updated_rep["project"] = project_dir.name
                updated_rep["release_id"] = parent_doc["release_id"]
                updated_rep["generated_at"] = parent_doc["generated_at"]
                raw_upd = (
                    json.dumps(updated_rep, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
                ).encode("utf-8")
                return raw_upd, laptop_optional
        except Exception:
            pass
    return None, laptop_optional


def _preverify_isolated_candidate_project_view(
    project_dir: Path,
    *,
    new_release_id: str,
    parent_doc: dict[str, Any],
    parent_bytes: bytes,
    candidate_csv_bytes: bytes,
    pinned_inputs: Mapping[str, bytes],
    staged_dhcp_dir: Path | None,
    dhcp_enabled: bool,
    new_child_dirs: Mapping[str, Path],
    plans: Sequence[Any],
    outer_report_bytes: bytes | None,
    laptop_key_optional: bool,
    new_effective_devices_bytes: bytes | None = None,
) -> None:
    """Build a same-disk private isolated candidate project view and run all 5 real downstream readers."""
    ztp_out = project_dir / "99-output-ztp"
    ztp_out.mkdir(parents=True, mode=0o755, exist_ok=True)
    stage_http_root = Path(tempfile.mkdtemp(prefix=".cand-http-", dir=os.fspath(ztp_out)))
    try:
        os.chmod(stage_http_root, 0o700)
        cand_day0 = stage_http_root / "DAY0-Prepare"
        cand_proj = cand_day0 / project_dir.name
        cand_ztp = cand_proj / "99-output-ztp"
        cand_gens = cand_ztp / "generations"
        cand_pub_dir = stage_http_root / "ztp/config/publickey"

        for d in (cand_day0, cand_proj, cand_ztp, cand_gens, stage_http_root / "ztp", stage_http_root / "ztp/config", cand_pub_dir):
            d.mkdir(parents=True, mode=0o755, exist_ok=True)
            os.chmod(d, 0o755)

        if os.geteuid() == 0:
            try:
                pst = project_dir.lstat()
                os.chown(stage_http_root, pst.st_uid, pst.st_gid)
                os.chown(cand_day0, pst.st_uid, pst.st_gid)
                os.chown(cand_proj, pst.st_uid, pst.st_gid)
            except OSError:
                pass

        (cand_day0 / "activate-project").symlink_to(project_dir.name)

        # 1) Populate project root inputs
        _copy_single_link_regular(project_dir / "01-global.yaml", cand_proj / "01-global.yaml", mode=0o644)
        _atomic_write_bytes(cand_proj / "02-devices_config.csv", candidate_csv_bytes, mode=0o644)
        if (project_dir / "02-dhcp-subnet_config.csv").is_file():
            _copy_single_link_regular(
                project_dir / "02-dhcp-subnet_config.csv",
                cand_proj / "02-dhcp-subnet_config.csv",
                mode=0o644,
            )
        for opt_rel, opt_key in (
            ("03-air-topology-policy.json", "air_topology_policy"),
            ("04-air-mini-devices.txt", "mini_air_devices"),
        ):
            if opt_key in pinned_inputs:
                _atomic_write_bytes(cand_proj / opt_rel, pinned_inputs[opt_key], mode=0o644)

        p2p_src_rec = ((parent_doc.get("input_sources") or {}) if isinstance(parent_doc.get("input_sources"), Mapping) else {}).get("p2p")
        has_real_p2p_link_layout = False
        if isinstance(p2p_src_rec, Mapping) and isinstance(p2p_src_rec.get("path"), str) and "p2p" in pinned_inputs:
            p2p_rel = Path(p2p_src_rec["path"])
            if not p2p_rel.is_absolute() and ".." not in p2p_rel.parts:
                (cand_proj / p2p_rel).parent.mkdir(parents=True, mode=0o755, exist_ok=True)
                _atomic_write_bytes(cand_proj / p2p_rel, pinned_inputs["p2p"], mode=0o644)
                if p2p_rel.as_posix().casefold() != "p2p.xlsx":
                    if os.path.lexists(cand_proj / "p2p.xlsx"):
                        (cand_proj / "p2p.xlsx").unlink()
                    os.symlink(p2p_rel.as_posix(), cand_proj / "p2p.xlsx")
                    has_real_p2p_link_layout = True

        for aux_dir_name in ("p2p-rules", "99-output-p2p"):
            src_aux = project_dir / aux_dir_name
            if src_aux.is_dir() and not src_aux.is_symlink():
                dst_aux = cand_proj / aux_dir_name
                dst_aux.mkdir(parents=True, mode=0o755, exist_ok=True)
                for entry in src_aux.iterdir():
                    if entry.is_file() and not entry.is_symlink():
                        _copy_single_link_regular(entry, dst_aux / entry.name, mode=0o644)

        if "generated_inputs" in parent_doc and new_effective_devices_bytes is not None:
            eff_rec = parent_doc["generated_inputs"]["effective_devices"]
            eff_rel = Path(str(eff_rec["path"]))
            eff_parent = cand_proj / eff_rel.parent
            eff_parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(eff_parent, 0o700)
            _atomic_write_bytes(cand_proj / eff_rel, new_effective_devices_bytes, mode=0o600)

        # Copy `.pub` keys & link in `cand_pub_dir` when `outer_report_bytes` is present
        for pub_f in sorted(project_dir.glob("*.pub")):
            if pub_f.is_file() and not pub_f.is_symlink() and pub_f.stat().st_size > 0:
                _copy_single_link_regular(pub_f, cand_proj / pub_f.name, mode=0o644)
                if pub_f.name in {"laptop.pub", "mgmt-server.pub"}:
                    if not ( pub_f.name == "laptop.pub" and laptop_key_optional and outer_report_bytes is not None and b'"laptop"' not in outer_report_bytes ):
                        (cand_pub_dir / pub_f.name).symlink_to(f"../../../DAY0-Prepare/activate-project/{pub_f.name}")

        # 2) Populate child release directories inside `cand_proj`
        components = parent_doc.get("components") if isinstance(parent_doc.get("components"), Mapping) else {}
        for fam, out_sub in (("cumulus", "99-output-eth"), ("nvos", "99-output-ib_nvl")):
            comp_entry = components.get(fam) if isinstance(components, Mapping) else None
            if not isinstance(comp_entry, Mapping):
                continue
            src_child = new_child_dirs.get(fam)
            if src_child is None and comp_entry.get("release_dir"):
                src_child = (project_dir / str(comp_entry["release_dir"])).resolve()
            if src_child is None or not src_child.is_dir():
                continue
            cand_out_sub = cand_proj / out_sub
            cand_out_sub.mkdir(parents=True, mode=0o755, exist_ok=True)
            cand_child = cand_out_sub / src_child.name
            cand_child.mkdir(parents=True, mode=0o755, exist_ok=True)
            for item in sorted(src_child.iterdir(), key=lambda p: p.name):
                ist = item.lstat()
                if stat.S_ISLNK(ist.st_mode):
                    os.symlink(os.readlink(item), cand_child / item.name)
                elif stat.S_ISREG(ist.st_mode):
                    _copy_single_link_regular(item, cand_child / item.name, mode=0o644)
            _atomic_symlink(cand_out_sub / "latest", src_child.name)

        # 3) Populate sealed `generations/<new_release_id>/`, `current` symlink, `current-release.json`, and outer `generation-report.json`
        _stage_sealed_generation_dir(
            cand_proj,
            new_release_id=new_release_id,
            parent_bytes=parent_bytes,
            pinned_inputs=pinned_inputs,
            staged_dhcp_dir=staged_dhcp_dir,
            dhcp_enabled=dhcp_enabled,
        )
        if dhcp_enabled and staged_dhcp_dir is not None:
            cand_dhcp_flat = cand_proj / "99-output-dhcp"
            cand_dhcp_flat.mkdir(parents=True, mode=0o755, exist_ok=True)
            for dname in DHCP_ALL_NAMES:
                _copy_single_link_regular(staged_dhcp_dir / dname, cand_dhcp_flat / dname, mode=0o644)

        _atomic_symlink(cand_ztp / "current", f"generations/{new_release_id}")
        _atomic_write_bytes(cand_ztp / "current-release.json", parent_bytes, mode=0o644)
        if outer_report_bytes is not None:
            _atomic_write_bytes(cand_ztp / "generation-report.json", outer_report_bytes, mode=0o644)

        # 4) Run real downstream readers against `cand_proj`!
        inv_sel = project_contract.open_release_inventory(cand_proj)
        if inv_sel.release_id != new_release_id:
            raise ReleasePublishError(
                f"下游预检失败：open_release_inventory 读到 release_id={inv_sel.release_id!r} != {new_release_id!r}"
            )

        dhcp_sel = project_contract.open_selected_dhcp_release(cand_proj, expected_parent=parent_doc)
        dhcp_sel_rid = str((dhcp_sel.parent or {}).get("release_id") or (dhcp_sel.binding or {}).get("release_id") or "")
        if dhcp_enabled:
            if dhcp_sel.mode != "pinned" or dhcp_sel_rid != new_release_id:
                raise ReleasePublishError(
                    f"下游预检失败：open_selected_dhcp_release mode={dhcp_sel.mode!r}, release_id={dhcp_sel_rid!r}"
                )
        else:
            if dhcp_sel.mode != "disabled" or dhcp_sel_rid != new_release_id:
                raise ReleasePublishError(
                    f"下游预检失败：DHCP 禁用项目 open_selected_dhcp_release 返回 mode={dhcp_sel.mode!r}, release_id={dhcp_sel_rid!r}"
                )

        # Full schema-2 downstream checks:
        global_txt = (cand_proj / "01-global.yaml").read_text(encoding="utf-8")
        has_explicit_dhcp_srv = "dhcp-server" in global_txt
        if parent_doc.get("schema_version") == 2 and has_explicit_dhcp_srv:
            mon_mod = _load_ztp_monitor_module()
            mon_ident = mon_mod.load_release_identity(cand_proj)
            if mon_ident.get("release_id") != new_release_id:
                raise ReleasePublishError(
                    f"下游预检失败：12-ztp-monitor.load_release_identity 读到 {mon_ident.get('release_id')!r} != {new_release_id!r}"
                )

        if (
            parent_doc.get("schema_version") == 2
            and has_explicit_dhcp_srv
            and has_real_p2p_link_layout
            and any(k in components for k in ("cumulus", "nvos"))
        ):
            man_mod = _load_manual_ztp_module()
            for p in plans:
                comp_k = "nvos" if str(p.dev_row.type).casefold() in {"ib", "nvl"} else "cumulus"
                if comp_k not in components:
                    continue
                dev_probe = {
                    "hostname": p.hostname,
                    "type": str(p.dev_row.type).casefold(),
                    "mac_plain": p.new_mac.replace(":", "").lower() if p.new_mac else "",
                    "sn": p.new_sn,
                    "identity_macs": {
                        "eth0": p.new_mac.replace(":", "").lower() if p.new_mac else "",
                        "eth1": p.new_eth1_mac.replace(":", "").lower() if p.new_eth1_mac else "",
                    },
                    "csv_identity_macs": {
                        "eth0": p.new_mac,
                        "eth1": p.new_eth1_mac,
                    },
                }
                man_bind = man_mod.validate_parent_release_binding(cand_proj, dev_probe)
                if man_bind.get("parent_release_id") != new_release_id:
                    raise ReleasePublishError(
                        f"下游预检失败：manual-ztp.validate_parent_release_binding 读到 {man_bind.get('parent_release_id')!r} != {new_release_id!r}"
                    )

        if outer_report_bytes is not None and (cand_pub_dir / "mgmt-server.pub").is_symlink():
            gen_rep = generation_report.inspect_generation_report(
                cand_proj,
                published_dir=cand_pub_dir,
                laptop_key_optional=laptop_key_optional,
            )
            if gen_rep.get("release_id") != new_release_id:
                raise ReleasePublishError(
                    f"下游预检失败：generation_report.inspect_generation_report 读到 {gen_rep.get('release_id')!r} != {new_release_id!r}"
                )
    finally:
        shutil.rmtree(stage_http_root, ignore_errors=True)


@dataclass
class PublishedIdentityResult:
    release_id: str
    sealed_generation: bool
    dhcp_enabled: bool
    dhcp_bindings_changed: bool
    dhcp_reloaded: bool
    new_child_dirs: dict[str, Path]
    journal_path: Path
    dhcp_files_installed: bool = False
    dhcp_reload_executed: bool = False
    dhcp_active_confirmed: bool = False


def stage_and_publish_identity_release(
    project_dir: Path,
    *,
    plans: Sequence[Any],
    parent_doc: dict[str, Any],
    global_doc: Mapping[str, Any],
    candidate_csv_bytes: bytes,
    compact_ts: str,
    eff_iso: str,
    update_dhcp_hosts_fn: Callable[..., None],
    refresh_dhcp_manifest_fn: Callable[..., Path | None],
    nvos_bootfile_url: str,
    etc_dhcp_dir: Path | None = None,
    etc_dhcp_root: str | Path | None = None,
    dhcp_syntax_checker: Callable[[Path], Any] | None = None,
    dhcp_service_reloader: Callable[..., Any] | None = None,
    pre_cutover_hook: Callable[[dict[str, Any]], None] | None = None,
) -> PublishedIdentityResult:
    """Stage new sealed 20-char generation (or unsealed fixture update), precheck readers, write `.replace-journal.json`, and cut over atomically."""
    project_dir = project_dir.resolve()
    target_csv_sha256 = _sha256_bytes(candidate_csv_bytes)
    sealed_mode = has_sealed_generation_layout(project_dir, parent_doc)
    dhcp_enabled = str(parent_doc.get("dhcp_status") or "enabled").strip().casefold() != "disabled"

    authoritative_system_dhcp = _resolve_authoritative_system_dhcp(
        project_dir,
        dhcp_enabled=dhcp_enabled,
        etc_dhcp_dir=etc_dhcp_dir,
        dhcp_syntax_checker=dhcp_syntax_checker,
        dhcp_service_reloader=dhcp_service_reloader,
        etc_dhcp_root=etc_dhcp_root,
    )
    if dhcp_enabled and authoritative_system_dhcp:
        _verify_authoritative_etc_dhcp_conf_exists(
            _resolve_target_etc_dhcp_dir(
                etc_dhcp_dir=etc_dhcp_dir,
                authoritative_system_dhcp=authoritative_system_dhcp,
                etc_dhcp_root=etc_dhcp_root,
            )
        )

    old_rel_id = str(parent_doc.get("release_id") or "").strip()
    old_gen_dir = project_dir / "99-output-ztp/generations" / old_rel_id if old_rel_id else None

    # 1) Prepare updated `generated_inputs.effective_devices` if present
    new_eff_rel_path: str | None = None
    new_eff_sha256: str = target_csv_sha256
    new_eff_bytes: bytes | None = None
    staged_eff_dir: Path | None = None

    if isinstance(parent_doc.get("generated_inputs"), Mapping) and "effective_devices" in parent_doc["generated_inputs"]:
        old_eff_info = parent_doc["generated_inputs"]["effective_devices"]
        old_eff_rel = str(old_eff_info.get("path") or "")
        old_eff_src: Path | None = None
        if old_gen_dir is not None and (old_gen_dir / "inputs/effective_devices").is_file():
            old_eff_src = old_gen_dir / "inputs/effective_devices"
        elif old_eff_rel and (project_dir / old_eff_rel).is_file():
            old_eff_src = project_dir / old_eff_rel
        if old_eff_src is None:
            raise ReleasePublishError("缺少封存的 generated_inputs.effective_devices 基准文件")
        eff_work_bytes = old_eff_src.read_bytes()
        for p in plans:
            eff_work_bytes = apply_cli_identity_overrides_to_csv_bytes(
                eff_work_bytes,
                target_host=p.hostname,
                new_mac=p.new_mac,
                new_sn=p.new_sn,
                new_eth1_mac=p.new_eth1_mac,
            )
        new_eff_bytes = eff_work_bytes
        new_eff_sha256 = _sha256_bytes(new_eff_bytes)
        eff_dir_name = f".load-inventory-{secrets.token_hex(8)}"
        staged_eff_dir = project_dir / eff_dir_name
        staged_eff_dir.mkdir(mode=0o700)
        os.chmod(staged_eff_dir, 0o700)
        _atomic_write_bytes(staged_eff_dir / "02-devices_config.csv", new_eff_bytes, mode=0o600, preserve_owner_of=project_dir)
        new_eff_rel_path = f"{eff_dir_name}/02-devices_config.csv"

    # 2) Stage DHCP candidate (ONLY when `dhcp_status == "enabled"`)
    staged_dhcp_tmp: tempfile.TemporaryDirectory[str] | None = None
    staged_dhcp_dir: Path | None = None
    dhcp_bindings_changed = False
    new_dhcp_rel_id = ""

    if dhcp_enabled:
        ztp_out = project_dir / "99-output-ztp"
        ztp_out.mkdir(parents=True, mode=0o755, exist_ok=True)
        staged_dhcp_tmp = tempfile.TemporaryDirectory(prefix=".replace-dhcp-", dir=os.fspath(ztp_out))
        staged_dhcp_dir = Path(staged_dhcp_tmp.name)
        os.chmod(staged_dhcp_dir, 0o755)

        src_dhcp_dir: Path | None = None
        if old_gen_dir is not None and (old_gen_dir / "dhcp").is_dir():
            src_dhcp_dir = old_gen_dir / "dhcp"
        elif (project_dir / "99-output-dhcp").is_dir():
            src_dhcp_dir = project_dir / "99-output-dhcp"

        baseline_dhcp_bytes: dict[str, bytes] = {}
        if src_dhcp_dir is not None:
            for dname in DHCP_ALL_NAMES:
                sp = src_dhcp_dir / dname
                if sp.is_file():
                    raw_d = sp.read_bytes()
                    if dname in DHCP_OUTPUT_NAMES:
                        baseline_dhcp_bytes[dname] = raw_d
                    _atomic_write_bytes(staged_dhcp_dir / dname, raw_d, mode=0o644)

        if plans and (staged_dhcp_dir / "dhcpd.conf").is_file():
            for p in plans:
                update_dhcp_hosts_fn(staged_dhcp_dir, p, nvos_bootfile_url=nvos_bootfile_url)
            new_dhcp_rel_id = f"{compact_ts}-dhcp-{secrets.token_hex(3)}"
            refresh_dhcp_manifest_fn(staged_dhcp_dir, new_dhcp_rel_id=new_dhcp_rel_id, plans=plans)

            for dname in DHCP_OUTPUT_NAMES:
                sp = staged_dhcp_dir / dname
                if sp.is_file() and baseline_dhcp_bytes.get(dname) != sp.read_bytes():
                    dhcp_bindings_changed = True
                    break

            if dhcp_bindings_changed:
                _run_dhcp_syntax_precheck(
                    staged_dhcp_dir,
                    dhcp_syntax_checker=dhcp_syntax_checker,
                    authoritative_system_dhcp=authoritative_system_dhcp,
                )

    new_child_dirs: dict[str, Path] = {}
    created_gen_dir: Path | None = None
    cutover_started = False

    try:
        components = {
            k: (dict(v) if isinstance(v, Mapping) else v)
            for k, v in (parent_doc.get("components") or {}).items()
        }
        if not dhcp_enabled:
            components.pop("dhcp", None)

        plans_by_family: dict[str, list[Any]] = {}
        for p in plans:
            if getattr(p, "release_dir", None) is not None:
                plans_by_family.setdefault(p.family, []).append(p)

        # 3) Stage child release directories (sealed mode creates NEW sibling dir; unsealed synthetic fixture updates in place)
        if sealed_mode:
            for family in ("cumulus", "nvos"):
                if family not in components or not isinstance(components[family], Mapping):
                    continue
                fam_plans = plans_by_family.get(family, [])
                comp_entry = dict(components[family])
                has_sp_prov = isinstance(comp_entry.get("splitter_provenance"), Mapping)
                if not fam_plans and not has_sp_prov:
                    continue

                if fam_plans:
                    src_rel_dir = fam_plans[0].release_dir
                else:
                    src_rel_dir = (project_dir / str(comp_entry["release_dir"])).resolve(strict=True)

                new_cdir, new_cgen = _stage_new_child_release_dir(
                    project_dir,
                    source_dir=src_rel_dir,
                    family=family,
                    fam_plans=fam_plans,
                    compact_ts=compact_ts,
                    effective_devices_sha256=new_eff_sha256,
                    effective_devices_rel_path=new_eff_rel_path,
                )
                new_child_dirs[family] = new_cdir
                comp_entry["release_id"] = new_cgen
                comp_entry["release_dir"] = new_cdir.relative_to(project_dir).as_posix()
                if (new_cdir / "release-manifest.json").is_file():
                    comp_entry["manifest_sha256"] = _sha256_file(new_cdir / "release-manifest.json")
                if (new_cdir / ".published-complete").is_file():
                    comp_entry["published_marker_sha256"] = _sha256_file(new_cdir / ".published-complete")
                if has_sp_prov:
                    sp_upd = dict(comp_entry["splitter_provenance"])  # type: ignore[arg-type]
                    sp_upd["devices_sha256"] = new_eff_sha256
                    if new_eff_rel_path:
                        sp_upd["devices_path"] = new_eff_rel_path
                    comp_entry["splitter_provenance"] = sp_upd
                components[family] = comp_entry
                for fp in fam_plans:
                    fp.release_dir = new_cdir
        else:
            for family, fam_plans in sorted(plans_by_family.items()):
                rel_dir = fam_plans[0].release_dir
                new_cgen = f"{compact_ts}-{family}-{secrets.token_hex(3)}"
                _apply_plans_to_child_dir(
                    rel_dir,
                    family=family,
                    fam_plans=fam_plans,
                    new_child_gen=new_cgen,
                    effective_devices_sha256=new_eff_sha256,
                    effective_devices_rel_path=new_eff_rel_path,
                    owner_ref=project_dir,
                )
                if family in components and isinstance(components[family], Mapping):
                    comp_entry = dict(components[family])
                    comp_entry["release_id"] = new_cgen
                    if (rel_dir / "release-manifest.json").is_file():
                        comp_entry["manifest_sha256"] = _sha256_file(rel_dir / "release-manifest.json")
                    if (rel_dir / ".published-complete").is_file():
                        comp_entry["published_marker_sha256"] = _sha256_file(rel_dir / ".published-complete")
                    if isinstance(comp_entry.get("splitter_provenance"), Mapping):
                        sp_upd = dict(comp_entry["splitter_provenance"])
                        sp_upd["devices_sha256"] = new_eff_sha256
                        comp_entry["splitter_provenance"] = sp_upd
                    components[family] = comp_entry
            if "cumulus" in components and "cumulus" not in plans_by_family and isinstance(components["cumulus"], Mapping):
                if isinstance(components["cumulus"].get("splitter_provenance"), Mapping):
                    c_upd = dict(components["cumulus"])
                    sp_u = dict(c_upd["splitter_provenance"])
                    sp_u["devices_sha256"] = new_eff_sha256
                    c_upd["splitter_provenance"] = sp_u
                    components["cumulus"] = c_upd

        if dhcp_enabled and staged_dhcp_dir is not None and (staged_dhcp_dir / "dhcp-release-manifest.json").is_file():
            dhcp_mf_path = staged_dhcp_dir / "dhcp-release-manifest.json"
            dmf_obj = json.loads(dhcp_mf_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            eff_dhcp_rid = str(dmf_obj.get("release_id") or new_dhcp_rel_id)
            dhcp_comp = dict(components.get("dhcp") or {}) if isinstance(components.get("dhcp"), Mapping) else {}
            dhcp_comp["release_id"] = eff_dhcp_rid
            dhcp_comp["manifest_sha256"] = _sha256_file(dhcp_mf_path)
            components["dhcp"] = dhcp_comp

        # 4) Build updated `parent_doc` & compute standard 20-char `release_id`
        py39_compat_iso = (eff_iso[:-1] + "+00:00") if eff_iso.endswith(("Z", "z")) else eff_iso
        parent_updated = dict(parent_doc)
        parent_updated["generated_at"] = py39_compat_iso
        parent_updated["components"] = components

        inputs_map = dict(parent_updated.get("inputs") or {})
        inputs_map["devices"] = target_csv_sha256
        parent_updated["inputs"] = inputs_map

        if new_eff_rel_path is not None:
            parent_updated["generated_inputs"] = {
                "effective_devices": {
                    "path": new_eff_rel_path,
                    "sha256": new_eff_sha256,
                }
            }

        inv_list = list(parent_updated.get("inventory") or [])
        plans_by_scoped = {_scoped_device_key(p.dev_row.type, p.hostname): p for p in plans}
        matched_counts: dict[tuple[str, str, str], int] = {k: 0 for k in plans_by_scoped}
        for idx, inv_item in enumerate(inv_list):
            if not isinstance(inv_item, Mapping):
                continue
            ih = str(inv_item.get("hostname") or "").strip()
            itype = str(inv_item.get("type") or "eth").strip().casefold()
            isk = _scoped_device_key(itype, ih) if ih else None
            mp = plans_by_scoped.get(isk) if isk is not None else None
            if mp is None:
                continue
            matched_counts[isk] = matched_counts.get(isk, 0) + 1
            prev_state = str(inv_item.get("identity_state") or "managed")
            non_pending_label = prev_state if prev_state not in {"", "identity_pending"} else "managed"
            updated_inv = dict(inv_item)
            updated_inv["eth0_mac"] = mp.new_mac or None
            updated_inv["eth1_mac"] = mp.new_eth1_mac or None
            if mp.new_sn:
                updated_inv["sn"] = mp.new_sn
            else:
                updated_inv.pop("sn", None)
            updated_inv["identity_state"] = (
                non_pending_label if (mp.new_mac or mp.new_eth1_mac or mp.new_sn) else "identity_pending"
            )
            inv_list[idx] = updated_inv

        for sk_key, cnt in matched_counts.items():
            if cnt != 1:
                raise ReleasePublishError(
                    f"{plans_by_scoped[sk_key].hostname}: current-release.json inventory 匹配数量异常 (expected=1, actual={cnt})"
                )
        parent_updated["inventory"] = inv_list

        # Update `published_devices_snapshot` on unsealed synthetic fixtures (not in basis_keys)
        if not sealed_mode or "published_devices_snapshot" in parent_updated:
            try:
                tmp_rows = devices_csv.parse_columns_bytes(candidate_csv_bytes) if hasattr(devices_csv, "parse_columns_bytes") else None
                if tmp_rows is None:
                    with tempfile.NamedTemporaryFile(mode="wb", suffix=".csv", delete=True) as tf:
                        tf.write(candidate_csv_bytes)
                        tf.flush()
                        tmp_rows = devices_csv.read_columns(Path(tf.name))
                parent_updated["published_devices_snapshot"] = [
                    {
                        "hostname": r.hostname,
                        "type": r.type,
                        "template": r.template,
                        "eth0_ip": r.eth0_ip,
                        "eth0_netmask": r.eth0_netmask,
                        "eth0_gw": r.eth0_gw,
                        "eth0_mac": r.eth0_mac,
                        "eth1_ip": r.eth1_ip,
                        "eth1_netmask": r.eth1_netmask,
                        "eth1_gw": r.eth1_gw,
                        "eth1_mac": r.eth1_mac,
                        "lo_ip": r.lo_ip,
                        "config_method": r.config_method,
                        "sn": r.sn,
                    }
                    for r in tmp_rows
                ]
            except Exception:
                pass

        new_release_id = compute_canonical_release_id(parent_updated)
        parent_updated["release_id"] = new_release_id
        parent_bytes = (
            json.dumps(parent_updated, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode("utf-8")

        outer_report_bytes, laptop_optional = _prepare_outer_generation_report_bytes(
            project_dir,
            parent_doc=parent_updated,
        )

        # 5) For sealed generations: stage `generations/<new_release_id>/` and run 5 real downstream readers on isolated view!
        if sealed_mode:
            pinned_inputs: dict[str, bytes] = {}
            fixed_input_paths = {
                "global": Path("01-global.yaml"),
                "devices": Path("02-devices_config.csv"),
                "subnet": Path("02-dhcp-subnet_config.csv"),
                "air_topology_policy": Path("03-air-topology-policy.json"),
                "mini_air_devices": Path("04-air-mini-devices.txt"),
            }
            p2p_rec = ((parent_updated.get("input_sources") or {}) if isinstance(parent_updated.get("input_sources"), Mapping) else {}).get("p2p")
            if isinstance(p2p_rec, Mapping) and isinstance(p2p_rec.get("path"), str):
                fixed_input_paths["p2p"] = Path(p2p_rec["path"])

            for in_key, exp_sha in inputs_map.items():
                if in_key == "devices":
                    pinned_inputs["devices"] = candidate_csv_bytes
                    continue
                if old_gen_dir is not None and (old_gen_dir / "inputs" / in_key).is_file():
                    frozen_b = (old_gen_dir / "inputs" / in_key).read_bytes()
                    if _sha256_bytes(frozen_b) == exp_sha:
                        pinned_inputs[in_key] = frozen_b
                        continue
                rel_p = fixed_input_paths.get(in_key)
                if rel_p is None or not (project_dir / rel_p).is_file():
                    raise ReleasePublishError(f"封存输入 {in_key} 缺失：{rel_p}")
                disk_b = (project_dir / rel_p).resolve(strict=True).read_bytes()
                if _sha256_bytes(disk_b) != exp_sha:
                    raise ReleasePublishError(
                        f"项目输入 {in_key} ({rel_p}) 存在未发布变更，禁止通过局部 --replace-device 生效；请执行完整 DAY0-Prepare/11-load.py"
                    )
                pinned_inputs[in_key] = disk_b

            if new_eff_bytes is not None:
                pinned_inputs["effective_devices"] = new_eff_bytes

            _preverify_isolated_candidate_project_view(
                project_dir,
                new_release_id=new_release_id,
                parent_doc=parent_updated,
                parent_bytes=parent_bytes,
                candidate_csv_bytes=candidate_csv_bytes,
                pinned_inputs=pinned_inputs,
                staged_dhcp_dir=staged_dhcp_dir,
                dhcp_enabled=dhcp_enabled,
                new_child_dirs=new_child_dirs,
                plans=plans,
                outer_report_bytes=outer_report_bytes,
                laptop_key_optional=laptop_optional,
                new_effective_devices_bytes=new_eff_bytes,
            )

            created_gen_dir = _stage_sealed_generation_dir(
                project_dir,
                new_release_id=new_release_id,
                parent_bytes=parent_bytes,
                pinned_inputs=pinned_inputs,
                staged_dhcp_dir=staged_dhcp_dir,
                dhcp_enabled=dhcp_enabled,
            )

        # 6) Write `0600` `99-output-ztp/.replace-journal.json` BEFORE mutating any live pointer!
        active_csv_path = project_dir / "02-devices_config.csv"
        original_csv_sha256 = (
            _sha256_file(active_csv_path)
            if active_csv_path.is_file() and not active_csv_path.is_symlink()
            else str(((parent_doc.get("inputs") or {}).get("devices")) or "")
        )
        txn_doc: dict[str, Any] = {
            "schema_version": 1,
            "project": project_dir.name,
            "old_release_id": old_rel_id,
            "target_release_id": new_release_id,
            "sealed_generation": sealed_mode,
            "dhcp_enabled": dhcp_enabled,
            "dhcp_bindings_changed": dhcp_bindings_changed,
            "authoritative_system_dhcp": bool(authoritative_system_dhcp),
            "original_csv_sha256": original_csv_sha256,
            "candidate_csv_sha256": target_csv_sha256,
            "target_csv_sha256": target_csv_sha256,
            "effective_at": eff_iso,
            "devices": [
                {
                    "hostname": p.hostname,
                    "type": str(p.dev_row.type),
                    "mode": p.mode,
                    "intent": getattr(p, "effective_intent", "rma" if p.needs_5step else "enroll"),
                    "verification_state": (
                        "identity_published_pending_verify" if p.needs_5step else "identity_enrolled"
                    ),
                    "old_mac": p.old_mac,
                    "old_eth1_mac": p.old_eth1_mac,
                    "old_sn": p.old_sn,
                    "new_mac": p.new_mac,
                    "new_eth1_mac": p.new_eth1_mac,
                    "new_sn": p.new_sn,
                }
                for p in plans
            ],
            "new_child_dirs": {k: v.relative_to(project_dir).as_posix() for k, v in new_child_dirs.items()},
            "steps": {
                "devices_csv_replaced": False,
                "dhcp_files_installed": False,
                "dhcp_reload_executed": False,
                "dhcp_active_confirmed": False,
                "dhcp_installed_and_reloaded": not dhcp_enabled,
                "child_latest_switched": False,
                "current_selector_switched": not sealed_mode,
                "current_release_replaced": False,
                "generation_report_replaced": outer_report_bytes is None,
                "post_cutover_cleanup_completed": not any(p.needs_5step for p in plans),
            },
            "status": "in_progress",
            "created_at": eff_iso,
            "updated_at": eff_iso,
        }
        txn_journal_path = write_replace_transaction_journal(project_dir, txn_doc)
        if pre_cutover_hook is not None:
            pre_cutover_hook(txn_doc)

        cutover_started = True

        # Step A: Atomically replace active `02-devices_config.csv`
        if not active_csv_path.is_file() or active_csv_path.read_bytes() != candidate_csv_bytes:
            _atomic_write_bytes(active_csv_path, candidate_csv_bytes, mode=0o644, preserve_owner_of=active_csv_path)
        from tools.inventory_subset import refresh_classifications
        refresh_classifications(active_csv_path, identity_only=True)
        txn_doc["steps"]["devices_csv_replaced"] = True
        txn_doc["updated_at"] = eff_iso
        write_replace_transaction_journal(project_dir, txn_doc)

        # Step B: `/etc/dhcp` atomic install + `isc-dhcp-server` reload + post-write verify + DHCP flat output update
        dhcp_outcome = DhcpCutoverOutcome(
            system_action_required=False,
            dhcp_files_installed=False,
            dhcp_reload_executed=False,
            dhcp_active_confirmed=False,
        )
        if dhcp_enabled and staged_dhcp_dir is not None and (staged_dhcp_dir / "dhcp-release-manifest.json").is_file():
            dhcp_outcome = _execute_dhcp_cutover_step(
                project_dir,
                staged_dhcp_dir,
                need_system_install_reload=dhcp_bindings_changed,
                run_syntax_precheck=False,
                etc_dhcp_dir=etc_dhcp_dir,
                dhcp_syntax_checker=dhcp_syntax_checker,
                dhcp_service_reloader=dhcp_service_reloader,
                authoritative_system_dhcp=authoritative_system_dhcp,
                etc_dhcp_root=etc_dhcp_root,
            )
            txn_doc["steps"]["dhcp_files_installed"] = dhcp_outcome.dhcp_files_installed
            txn_doc["steps"]["dhcp_reload_executed"] = dhcp_outcome.dhcp_reload_executed
            txn_doc["steps"]["dhcp_active_confirmed"] = dhcp_outcome.dhcp_active_confirmed
            txn_doc["steps"]["dhcp_installed_and_reloaded"] = dhcp_outcome.dhcp_installed_and_reloaded
            txn_doc["updated_at"] = eff_iso
            write_replace_transaction_journal(project_dir, txn_doc)

        # Step C: Atomically switch child `latest` symlinks (and direct `ztp/config/*/latest_yaml` if applicable)
        if sealed_mode:
            _switch_child_latest_links(project_dir, new_child_dirs)
        txn_doc["steps"]["child_latest_switched"] = True
        txn_doc["updated_at"] = eff_iso
        write_replace_transaction_journal(project_dir, txn_doc)

        # Step D: Atomically switch `99-output-ztp/current` symlink -> `generations/<new_release_id>`
        if sealed_mode:
            _atomic_symlink(
                project_dir / "99-output-ztp/current",
                f"generations/{new_release_id}",
                owner_ref=project_dir,
            )
            txn_doc["steps"]["current_selector_switched"] = True
            txn_doc["updated_at"] = eff_iso
            write_replace_transaction_journal(project_dir, txn_doc)

        # Step E: Atomically replace outer `99-output-ztp/current-release.json`
        _atomic_write_bytes(
            project_dir / "99-output-ztp/current-release.json",
            parent_bytes,
            mode=0o644,
            preserve_owner_of=project_dir,
        )
        txn_doc["steps"]["current_release_replaced"] = True
        txn_doc["updated_at"] = eff_iso
        write_replace_transaction_journal(project_dir, txn_doc)

        # Step F: Atomically replace outer `99-output-ztp/generation-report.json` (NEVER `load-records/current_success.json`!)
        if outer_report_bytes is not None:
            _atomic_write_bytes(
                project_dir / "99-output-ztp/generation-report.json",
                outer_report_bytes,
                mode=0o644,
                preserve_owner_of=project_dir,
            )
            txn_doc["steps"]["generation_report_replaced"] = True
            txn_doc["updated_at"] = eff_iso
            write_replace_transaction_journal(project_dir, txn_doc)

        if not any(p.needs_5step for p in plans):
            txn_doc["status"] = "completed"
            txn_doc["completed_at"] = eff_iso
            txn_doc["updated_at"] = eff_iso
            write_replace_transaction_journal(project_dir, txn_doc)

        return PublishedIdentityResult(
            release_id=new_release_id,
            sealed_generation=sealed_mode,
            dhcp_enabled=dhcp_enabled,
            dhcp_bindings_changed=dhcp_bindings_changed,
            dhcp_reloaded=dhcp_outcome.dhcp_reloaded,
            new_child_dirs=new_child_dirs,
            journal_path=txn_journal_path,
            dhcp_files_installed=dhcp_outcome.dhcp_files_installed,
            dhcp_reload_executed=dhcp_outcome.dhcp_reload_executed,
            dhcp_active_confirmed=dhcp_outcome.dhcp_active_confirmed,
        )
    except BaseException as exc:
        if not cutover_started:
            for cdir in new_child_dirs.values():
                shutil.rmtree(cdir, ignore_errors=True)
            if created_gen_dir is not None:
                shutil.rmtree(created_gen_dir, ignore_errors=True)
            if staged_eff_dir is not None:
                shutil.rmtree(staged_eff_dir, ignore_errors=True)
        else:
            if isinstance(exc, DhcpCutoverError):
                txn_doc["steps"]["dhcp_files_installed"] = exc.dhcp_files_installed
                txn_doc["steps"]["dhcp_reload_executed"] = exc.dhcp_reload_executed
                txn_doc["steps"]["dhcp_active_confirmed"] = exc.dhcp_active_confirmed
                txn_doc["steps"]["dhcp_installed_and_reloaded"] = False
            txn_doc["status"] = "failed_retryable"
            txn_doc["last_error"] = str(exc)
            txn_doc["updated_at"] = eff_iso
            try:
                write_replace_transaction_journal(project_dir, txn_doc)
            except OSError:
                pass
        raise
    finally:
        if staged_dhcp_tmp is not None:
            staged_dhcp_tmp.cleanup()


_CUTOVER_STEP_KEYS: tuple[str, ...] = (
    "devices_csv_replaced",
    "dhcp_installed_and_reloaded",
    "child_latest_switched",
    "current_selector_switched",
    "current_release_replaced",
    "generation_report_replaced",
)


def is_cutover_complete(
    project_dir: Path,
    txn_doc: Mapping[str, Any],
    *,
    etc_dhcp_dir: Path | None = None,
    etc_dhcp_root: str | Path | None = None,
    dhcp_syntax_checker: Callable[[Path], Any] | None = None,
    dhcp_service_reloader: Callable[..., Any] | None = None,
) -> bool:
    """Return True iff every Step 1 cutover step (incl. system DHCP bytes & `current` selector) is already committed."""
    target_rel_id = str(txn_doc.get("target_release_id") or "").strip()
    if not RELEASE_ID_20_RE.fullmatch(target_rel_id):
        return True
    steps = txn_doc.get("steps")
    if not isinstance(steps, Mapping) or not all(bool(steps.get(k)) for k in _CUTOVER_STEP_KEYS):
        return False

    ztp_out = project_dir / "99-output-ztp"
    cur_rel_path = ztp_out / "current-release.json"
    if not cur_rel_path.is_file() or cur_rel_path.is_symlink():
        return False
    try:
        cur_rel_obj = json.loads(cur_rel_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    except (OSError, UnicodeDecodeError, ValueError):
        return False
    if not isinstance(cur_rel_obj, Mapping) or str(cur_rel_obj.get("release_id") or "") != target_rel_id:
        return False

    if txn_doc.get("sealed_generation"):
        cur_link = ztp_out / "current"
        if not cur_link.is_symlink() or os.readlink(cur_link) != f"generations/{target_rel_id}":
            return False

    dhcp_enabled = bool(txn_doc.get("dhcp_enabled"))
    gen_dhcp_dir = ztp_out / "generations" / target_rel_id / "dhcp"
    if dhcp_enabled and bool(txn_doc.get("dhcp_bindings_changed", True)) and gen_dhcp_dir.is_dir():
        auth_dhcp = bool(txn_doc.get("authoritative_system_dhcp")) or _resolve_authoritative_system_dhcp(
            project_dir,
            dhcp_enabled=dhcp_enabled,
            etc_dhcp_dir=etc_dhcp_dir,
            dhcp_syntax_checker=dhcp_syntax_checker,
            dhcp_service_reloader=dhcp_service_reloader,
            etc_dhcp_root=etc_dhcp_root,
        )
        sys_dhcp_mode = bool(auth_dhcp or etc_dhcp_dir is not None or dhcp_service_reloader is not None)
        if sys_dhcp_mode and "dhcp_active_confirmed" in steps and not bool(steps.get("dhcp_active_confirmed")):
            return False
        target_etc = _resolve_target_etc_dhcp_dir(
            etc_dhcp_dir=etc_dhcp_dir,
            authoritative_system_dhcp=auth_dhcp,
            etc_dhcp_root=etc_dhcp_root,
        )
        require_target = bool(auth_dhcp or etc_dhcp_dir is not None)
        if not _system_dhcp_matches_candidate(gen_dhcp_dir, target_etc, require_target=require_target):
            return False

    return True


def verify_incomplete_cutover_csv_guard(
    project_dir: Path,
    txn_doc: Mapping[str, Any],
    *,
    etc_dhcp_dir: Path | None = None,
    etc_dhcp_root: str | Path | None = None,
    dhcp_syntax_checker: Callable[[Path], Any] | None = None,
    dhcp_service_reloader: Callable[..., Any] | None = None,
) -> None:
    """Block retry if an interrupted cutover's active `02-devices_config.csv` was externally modified to a 3rd version."""
    target_rel_id = str(txn_doc.get("target_release_id") or "").strip()
    if not RELEASE_ID_20_RE.fullmatch(target_rel_id):
        return
    if is_cutover_complete(
        project_dir,
        txn_doc,
        etc_dhcp_dir=etc_dhcp_dir,
        etc_dhcp_root=etc_dhcp_root,
        dhcp_syntax_checker=dhcp_syntax_checker,
        dhcp_service_reloader=dhcp_service_reloader,
    ):
        return

    ztp_out = project_dir / "99-output-ztp"
    gen_dir = ztp_out / "generations" / target_rel_id
    frozen_csv = gen_dir / "inputs/devices"

    orig_sha = str(txn_doc.get("original_csv_sha256") or "").strip().lower()
    cand_sha = str(txn_doc.get("candidate_csv_sha256") or txn_doc.get("target_csv_sha256") or "").strip().lower()
    if not cand_sha and frozen_csv.is_file():
        cand_sha = _sha256_file(frozen_csv)
    if not orig_sha:
        old_rel_id = str(txn_doc.get("old_release_id") or "").strip()
        old_frozen_csv = ztp_out / "generations" / old_rel_id / "inputs/devices" if old_rel_id else None
        if old_frozen_csv is not None and old_frozen_csv.is_file():
            orig_sha = _sha256_file(old_frozen_csv)

    allowed_shas = {s for s in (orig_sha, cand_sha) if HEX64_RE.fullmatch(s)}
    if not allowed_shas:
        return

    active_csv = project_dir / "02-devices_config.csv"
    if not active_csv.is_file() or active_csv.is_symlink():
        raise ReleasePublishError(f"续跑恢复冲突阻断：活动设备清单缺失或不是普通文件：{active_csv}")

    live_sha = _sha256_bytes(active_csv.read_bytes())
    if live_sha not in allowed_shas:
        raise ReleasePublishError(
            "续跑恢复冲突阻断：中断期间活动 02-devices_config.csv 已被外部修改为第三版内容 "
            f"(live_sha256={live_sha[:16]}..., original_csv_sha256={orig_sha[:16] or '-'}..., "
            f"candidate_csv_sha256={cand_sha[:16] or '-'}...)，禁止静默覆盖；请先恢复 02-devices_config.csv 后重试"
        )


def resume_incomplete_cutover_if_needed(
    project_dir: Path,
    txn_doc: dict[str, Any],
    *,
    eff_iso: str,
    etc_dhcp_dir: Path | None = None,
    etc_dhcp_root: str | Path | None = None,
    dhcp_syntax_checker: Callable[[Path], Any] | None = None,
    dhcp_service_reloader: Callable[..., Any] | None = None,
) -> str | None:
    """Finish any partially-committed cutover pointers from an interrupted `.replace-journal.json`."""
    project_dir = project_dir.resolve()
    target_rel_id = str(txn_doc.get("target_release_id") or "").strip()
    if not RELEASE_ID_20_RE.fullmatch(target_rel_id):
        return None
    if is_cutover_complete(
        project_dir,
        txn_doc,
        etc_dhcp_dir=etc_dhcp_dir,
        etc_dhcp_root=etc_dhcp_root,
        dhcp_syntax_checker=dhcp_syntax_checker,
        dhcp_service_reloader=dhcp_service_reloader,
    ):
        return None

    verify_incomplete_cutover_csv_guard(
        project_dir,
        txn_doc,
        etc_dhcp_dir=etc_dhcp_dir,
        etc_dhcp_root=etc_dhcp_root,
        dhcp_syntax_checker=dhcp_syntax_checker,
        dhcp_service_reloader=dhcp_service_reloader,
    )

    ztp_out = project_dir / "99-output-ztp"
    gen_dir = ztp_out / "generations" / target_rel_id
    steps = txn_doc.setdefault("steps", {})
    if not (txn_doc.get("sealed_generation") and gen_dir.is_dir()):
        return None

    dhcp_enabled = bool(txn_doc.get("dhcp_enabled"))
    authoritative_system_dhcp = bool(txn_doc.get("authoritative_system_dhcp")) or _resolve_authoritative_system_dhcp(
        project_dir,
        dhcp_enabled=dhcp_enabled,
        etc_dhcp_dir=etc_dhcp_dir,
        dhcp_syntax_checker=dhcp_syntax_checker,
        dhcp_service_reloader=dhcp_service_reloader,
        etc_dhcp_root=etc_dhcp_root,
    )
    target_etc = _resolve_target_etc_dhcp_dir(
        etc_dhcp_dir=etc_dhcp_dir,
        authoritative_system_dhcp=authoritative_system_dhcp,
        etc_dhcp_root=etc_dhcp_root,
    )

    try:
        frozen_csv = gen_dir / "inputs/devices"
        active_csv = project_dir / "02-devices_config.csv"
        if frozen_csv.is_file() and (not active_csv.is_file() or active_csv.read_bytes() != frozen_csv.read_bytes()):
            _copy_single_link_regular(frozen_csv, active_csv, mode=0o644, owner_ref=active_csv)
        from tools.inventory_subset import refresh_classifications
        refresh_classifications(active_csv, identity_only=True)
        steps["devices_csv_replaced"] = True
        txn_doc["updated_at"] = eff_iso
        write_replace_transaction_journal(project_dir, txn_doc)

        gen_dhcp_dir = gen_dir / "dhcp"
        if dhcp_enabled and gen_dhcp_dir.is_dir():
            dhcp_bindings_changed = bool(txn_doc.get("dhcp_bindings_changed", True))
            sys_dhcp_mode = bool(
                authoritative_system_dhcp or etc_dhcp_dir is not None or dhcp_service_reloader is not None
            )
            require_target = bool(authoritative_system_dhcp or etc_dhcp_dir is not None)
            need_sys_dhcp = dhcp_bindings_changed and (
                not bool(steps.get("dhcp_installed_and_reloaded"))
                or (sys_dhcp_mode and not bool(steps.get("dhcp_active_confirmed")))
                or not _system_dhcp_matches_candidate(gen_dhcp_dir, target_etc, require_target=require_target)
            )
            dhcp_outcome = _execute_dhcp_cutover_step(
                project_dir,
                gen_dhcp_dir,
                need_system_install_reload=need_sys_dhcp,
                run_syntax_precheck=need_sys_dhcp,
                etc_dhcp_dir=etc_dhcp_dir,
                dhcp_syntax_checker=dhcp_syntax_checker,
                dhcp_service_reloader=dhcp_service_reloader,
                authoritative_system_dhcp=authoritative_system_dhcp,
                etc_dhcp_root=etc_dhcp_root,
            )
            if need_sys_dhcp:
                steps["dhcp_files_installed"] = dhcp_outcome.dhcp_files_installed
                steps["dhcp_reload_executed"] = dhcp_outcome.dhcp_reload_executed
                steps["dhcp_active_confirmed"] = dhcp_outcome.dhcp_active_confirmed
                steps["dhcp_installed_and_reloaded"] = dhcp_outcome.dhcp_installed_and_reloaded
            else:
                steps.setdefault("dhcp_files_installed", False)
                steps.setdefault("dhcp_reload_executed", False)
                steps.setdefault("dhcp_active_confirmed", False)
                steps["dhcp_installed_and_reloaded"] = True
            txn_doc["updated_at"] = eff_iso
            write_replace_transaction_journal(project_dir, txn_doc)

        child_map = {
            fam: project_dir / str(rel_cdir)
            for fam, rel_cdir in (txn_doc.get("new_child_dirs") or {}).items()
        }
        _switch_child_latest_links(project_dir, child_map)
        steps["child_latest_switched"] = True
        txn_doc["updated_at"] = eff_iso
        write_replace_transaction_journal(project_dir, txn_doc)

        _atomic_symlink(ztp_out / "current", f"generations/{target_rel_id}", owner_ref=project_dir)
        steps["current_selector_switched"] = True
        txn_doc["updated_at"] = eff_iso
        write_replace_transaction_journal(project_dir, txn_doc)

        frozen_parent = (gen_dir / "current-release.json").read_bytes()
        _atomic_write_bytes(ztp_out / "current-release.json", frozen_parent, mode=0o644, preserve_owner_of=project_dir)
        steps["current_release_replaced"] = True
        txn_doc["updated_at"] = eff_iso
        write_replace_transaction_journal(project_dir, txn_doc)

        parent_obj = json.loads(frozen_parent.decode("utf-8"), parse_constant=_reject_json_nan)
        outer_rep_b, _ = _prepare_outer_generation_report_bytes(project_dir, parent_doc=parent_obj)
        if outer_rep_b is not None:
            _atomic_write_bytes(ztp_out / "generation-report.json", outer_rep_b, mode=0o644, preserve_owner_of=project_dir)
            steps["generation_report_replaced"] = True

        txn_doc.pop("last_error", None)
        if bool(steps.get("post_cutover_cleanup_completed")):
            txn_doc["status"] = "completed"
            txn_doc["completed_at"] = eff_iso
        txn_doc["updated_at"] = eff_iso
        write_replace_transaction_journal(project_dir, txn_doc)
        return target_rel_id
    except BaseException as exc:
        if isinstance(exc, DhcpCutoverError):
            steps["dhcp_files_installed"] = exc.dhcp_files_installed
            steps["dhcp_reload_executed"] = exc.dhcp_reload_executed
            steps["dhcp_active_confirmed"] = exc.dhcp_active_confirmed
            steps["dhcp_installed_and_reloaded"] = False
        txn_doc["status"] = "failed_retryable"
        txn_doc["last_error"] = str(exc)
        txn_doc["updated_at"] = eff_iso
        try:
            write_replace_transaction_journal(project_dir, txn_doc)
        except OSError:
            pass
        raise
