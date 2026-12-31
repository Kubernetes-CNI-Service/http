#!/usr/bin/env python3
"""2s Sudo-Free Topology & Host Validation Baseline Hot Refresh (`v3.1.23 DYN-1`).

Implements:
1. Unified CLI via `tools/cli_args.py` (`allow_abbrev=False`, zero `-v/--verbose`, `--help` zero side effects)
   supporting `[-p/--project PROJECT] [--scope auto|all|prod|air] [--json]`.
2. Frozen cross-lane API for `DAY0-Prepare/11-load.py --refresh-topology` (`WT-23-1B`):
   `run_topology_refresh(*, project=None, scope="auto", as_json=False, argv=None) -> int` and `main(argv=None) -> int`.
3. Lazy fail-open `exec_trace.install_entrypoint_trace(__file__, argv)` integration (`ET-2`).
4. Normal operator execution (zero `sudo` required): acquires `.topology-refresh.lock` + `.report-writer.lock`,
   re-runs P2P standardization & conversions (`99-output-p2p/` `*-cvt.xlsx`, `*-lldpq.dot` / `*-air.dot`,
   `*-location.json`), re-signs `ib_topology_provenance.py` sidecar, and updates `active-topology-snapshot.json`
   for live `switch-collection-worker.py` reload without touching `/etc/dhcp`, Apache, `latest_yaml/`, or
   `current-release.json`.
5. Locates newest qualified ETH / IB / NVL collection archives on disk and runs local analyzers +
   `generate-monitor-html.py` to refresh `.xlsx`/`.json` validation reports and `monitor.html` in ~1-2s,
   while NEVER invoking `issue-tracker-sync.py` online ticket sync.
6. Validation vs Configuration Drift Boundary: detects drift in `04-device-aliases.csv` Col 3 (`Generator Name`)
   or config-affecting `p2p.xlsx` switch link/port/breakout inputs relative to `current-release.json` and emits
   explicit `[CONFIG-DRIFT-NOTICE]` in terminal output + `"config_drift_notice": true` in `--json` output.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import csv
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
import zipfile

SCRIPT_DIR = Path(__file__).resolve().parent
HTTP_ROOT = SCRIPT_DIR.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from tools import (  # noqa: E402
    cli_args,
    device_identity,
    p2p_project_rules,
    project_contract,
    project_loader,
    project_pointer,
)

ACTIVE_TOPOLOGY_SNAPSHOT_NAME = "active-topology-snapshot.json"
ACTIVE_TOPOLOGY_SNAPSHOT_SCHEMA = "http-active-topology-snapshot-v1"
TOPOLOGY_REFRESH_SCHEMA = "http-topology-refresh-v1"
CONFIG_DRIFT_MARKER = "[CONFIG-DRIFT-NOTICE]"

IB_ARCHIVE_NAME_RE = re.compile(
    r"^(?P<stem>(?P<run_id>\d{8}-\d{4}-(?P<env>prod|air)-[0-9a-f]{16})_(?P<node>[A-Za-z0-9][A-Za-z0-9_-]*))"
    r"_(?P<file>ibdiagnet2\.tgz|iblinkinfo\.log)$"
)
CL_CS_SHEET_RE = re.compile(r"CL|CS", re.IGNORECASE)
SIM_HOST_SOURCES = frozenset({"oem_lom_sim"})
_SIM_HOST_SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*_sim$")
_EMPTY_GUID_WORDS = frozenset({"", "na", "n/a", "none", "null", "-"})
_GUID_HEX16_RE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]{16})$")
_GUID_COLON4_RE = re.compile(r"^[0-9a-fA-F]{4}(?::[0-9a-fA-F]{4}){3}$")
_GUID_COLON8_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){7}$")

HELP_EPILOG = """
示例：
  # 免 sudo 热刷新当前激活项目的拓扑转换产物、验证报告与 monitor.html
  python3 tools/topology_refresh.py

  # 指定项目与运行域并以结构化 JSON 输出刷新摘要（含配置漂移检测）
  python3 tools/topology_refresh.py -p <project> --scope prod --json
"""


class TopologyRefreshError(RuntimeError):
    """Raised when topology or validation baseline refresh fails validation or I/O checks."""


class PartialRefreshError(TopologyRefreshError):
    """Raised when one of the parallel network refreshes fails or frozen inputs drift mid-refresh."""

    def __init__(
        self,
        message: str,
        *,
        failed_domains: Sequence[str] = (),
        succeeded_domains: Sequence[str] = (),
        reason: str = "partial_refresh_failed",
        risk_flag: str | None = None,
        html_published_before_abort: bool = False,
        active_topology_snapshot_preserved: bool = True,
    ) -> None:
        self.status = "partial_refresh_failed"
        self.failed_domains = list(failed_domains)
        self.succeeded_domains = list(succeeded_domains)
        self.reason = reason
        self.risk_flag = risk_flag
        self.html_published_before_abort = bool(html_published_before_abort)
        self.active_topology_snapshot_preserved = bool(active_topology_snapshot_preserved)
        super().__init__(message)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write_json(target: Path, payload: object, *, mode: int = 0o640) -> None:
    if os.path.lexists(target) and target.is_symlink():
        raise TopologyRefreshError(f"拒绝写入软链接目标：{target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    encoded = (
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(10)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(tmp, flags, 0o600)
    replaced = False
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(tmp, target)
        replaced = True
    finally:
        if not replaced:
            tmp.unlink(missing_ok=True)


def _install_entrypoint_trace(
    argv: Sequence[str] | None = None,
    *,
    project_dir: Path | None = None,
    http_root: Path | None = None,
) -> None:
    try:
        import exec_trace
        eff_argv = list(sys.argv if argv is None else argv)
        exec_trace.install_entrypoint_trace(
            __file__,
            eff_argv,
            project_dir=project_dir,
            periodic=False,
            http_root=http_root or HTTP_ROOT,
        )
    except Exception:
        pass


@contextmanager
def _trace_stage(name: str, **meta: object):
    try:
        import exec_trace
    except Exception:
        yield
        return
    with exec_trace.stage(name, **meta):
        yield


def _record_trace_subprocess(
    cmd: Sequence[str],
    *,
    returncode: int | None,
    elapsed_ms: int,
    timed_out: bool = False,
    error: BaseException | str | None = None,
    name: str | None = None,
) -> None:
    try:
        import exec_trace
        exec_trace.record_subprocess(
            cmd,
            returncode=returncode,
            elapsed_ms=elapsed_ms,
            timed_out=timed_out,
            error=error,
            name=name,
        )
    except Exception:
        pass


def _load_script_module(cache_prefix: str, script_path: Path):
    resolved = script_path.resolve(strict=True)
    st = resolved.stat()
    file_sig = (st.st_mtime_ns, st.st_size)
    mod_name = f"{cache_prefix}_{abs(hash(os.fspath(resolved)))}"
    existing = sys.modules.get(mod_name)
    if (
        existing is not None
        and Path(getattr(existing, "__file__", "")).resolve(strict=False) == resolved
        and getattr(existing, "_topo_refresh_file_sig", None) == file_sig
    ):
        return existing
    spec = spec_from_file_location(mod_name, resolved)
    if spec is None or spec.loader is None:
        raise TopologyRefreshError(f"无法加载转换/分析模块：{resolved}")
    module = module_from_spec(spec)
    setattr(module, "_topo_refresh_file_sig", file_sig)
    prev_sys_path = list(sys.path)
    sys.modules[mod_name] = module
    try:
        if str(resolved.parent) not in sys.path:
            sys.path.insert(0, str(resolved.parent))
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    finally:
        sys.path[:] = prev_sys_path
    return module


@contextmanager
def _acquire_refresh_locks(out_p2p_dir: Path):
    """Hold `.topology-refresh.lock` (`LOCK_EX`) + `.report-writer.lock` (`LOCK_EX` -> `LOCK_SH`)."""
    st = out_p2p_dir.lstat() if os.path.lexists(out_p2p_dir) else None
    if st is not None and (stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode)):
        raise TopologyRefreshError(f"项目 99-output-p2p 必须是真实目录：{out_p2p_dir}")
    out_p2p_dir.mkdir(parents=True, exist_ok=True)

    open_flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    topo_lock = out_p2p_dir / ".topology-refresh.lock"
    report_lock = out_p2p_dir / ".report-writer.lock"

    topo_fd = os.open(topo_lock, open_flags, 0o600)
    report_fd = -1
    try:
        if not stat.S_ISREG(os.fstat(topo_fd).st_mode):
            raise TopologyRefreshError(f"拓扑刷新锁不是普通文件：{topo_lock}")
        fcntl.flock(topo_fd, fcntl.LOCK_EX)
        report_fd = os.open(report_lock, open_flags, 0o600)
        if not stat.S_ISREG(os.fstat(report_fd).st_mode):
            raise TopologyRefreshError(f"报告写锁不是普通文件：{report_lock}")
        fcntl.flock(report_fd, fcntl.LOCK_EX)

        def _downgrade_report_lock_to_shared() -> None:
            # Allow local child `post-collect.py` (`LOCK_SH`) to run without self-deadlock while
            # keeping `.topology-refresh.lock` (`LOCK_EX`) held across the entire refresh!
            fcntl.flock(report_fd, fcntl.LOCK_SH)

        yield _downgrade_report_lock_to_shared
    finally:
        if report_fd >= 0:
            try:
                fcntl.flock(report_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(report_fd)
        try:
            fcntl.flock(topo_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(topo_fd)


def _validate_host_interfaces_precheck(
    host_csv: Path,
    *,
    aliases: device_identity.DeviceAliasSnapshot | None = None,
    allow_sim_sources: bool | None = None,
) -> dict[str, object]:
    eff_sim = (
        bool(allow_sim_sources)
        if allow_sim_sources is not None
        else (os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1")
    )
    host_info: dict[str, object] = {
        "path": None,
        "state": "missing",
        "sha256": None,
        "row_count": 0,
        "has_guid_column": False,
        "column_count": 0,
        "allow_sim_sources": eff_sim,
    }
    if not os.path.lexists(host_csv):
        return host_info

    hst = host_csv.lstat()
    if stat.S_ISLNK(hst.st_mode) or not stat.S_ISREG(hst.st_mode):
        raise TopologyRefreshError(f"{project_contract.HOST_INTERFACES_FILENAME} 必须是普通文件：{host_csv}")
    raw_text = host_csv.read_text(encoding="utf-8-sig")
    row_cnt = 0
    has_guid_col = False
    col_cnt = 0
    active_lines = [
        (lineno, line)
        for lineno, line in enumerate(raw_text.splitlines(), start=1)
        if line.strip() and not line.lstrip().startswith("#")
    ]

    def _resolve_host_dev_key(raw_host: str) -> str:
        h_cf = raw_host.strip().rstrip(".").casefold()
        if aliases is not None and getattr(aliases, "alias_to_canonical", None):
            mapped = aliases.alias_to_canonical.get(h_cf)
            if mapped:
                return mapped.strip().rstrip(".").casefold()
            if "." in h_cf:
                mapped_short = aliases.alias_to_canonical.get(h_cf.split(".", 1)[0])
                if mapped_short:
                    return mapped_short.strip().rstrip(".").casefold()
        return h_cf

    mac_rows: list[tuple[str, str, str, str, int]] = []
    if active_lines:
        hdr_lineno, hdr_line = active_lines[0]
        hdr_cells = [str(f or "").strip().casefold() for f in next(csv.reader([hdr_line]), [])]
        col_cnt = len(hdr_cells)
        fields = set(hdr_cells)
        if len(fields) != col_cnt:
            raise TopologyRefreshError(f"{host_csv.name} 第 {hdr_lineno} 行存在重复表头列：{hdr_cells!r}")
        has_guid_col = "guid" in fields
        if (
            "source" not in fields
            or not ({"hostname", "interface", "mac"}.issubset(fields) or {"hostname", "interface", "guid"}.issubset(fields))
        ):
            raise TopologyRefreshError(
                f"{host_csv.name} 第 {hdr_lineno} 行缺少必需表头列（需含 source, hostname, interface 及 mac 或 guid）"
            )
        src_idx = hdr_cells.index("source")
        host_idx = hdr_cells.index("hostname")
        iface_idx = hdr_cells.index("interface")
        mac_idx = hdr_cells.index("mac") if "mac" in fields else -1
        guid_idx = hdr_cells.index("guid") if has_guid_col else -1

        guid_owner: dict[str, tuple[str, str, int]] = {}

        for lineno, data_line in active_lines[1:]:
            cells = next(csv.reader([data_line]), [])
            if not any(str(c).strip() for c in cells):
                continue
            if len(cells) > col_cnt:
                raise TopologyRefreshError(
                    f"{host_csv.name} 第 {lineno} 行列数超出表头（期望至多 {col_cnt} 列，实得 {len(cells)} 列）"
                )
            padded = [str(c).strip() for c in cells] + [""] * (col_cnt - len(cells))
            src_raw = padded[src_idx]
            src_cf = src_raw.casefold()
            host_raw = padded[host_idx]
            iface_raw = padded[iface_idx]
            mac_raw = padded[mac_idx] if mac_idx >= 0 else ""
            guid_raw = padded[guid_idx] if guid_idx >= 0 else ""

            if not host_raw or not iface_raw:
                raise TopologyRefreshError(
                    f"{host_csv.name} 第 {lineno} 行缺少必需字段 hostname 或 interface"
                )

            if src_cf in SIM_HOST_SOURCES or src_cf.endswith("_sim"):
                if not eff_sim:
                    raise TopologyRefreshError(
                        f"{host_csv.name} 第 {lineno} 行未授权仿真来源 source={src_raw!r}"
                        f"（生产默认禁止 oem_lom_sim / *_sim，需显式传入 --allow-sim-sources）"
                    )
                if not (src_cf in SIM_HOST_SOURCES or _SIM_HOST_SOURCE_RE.fullmatch(src_cf)):
                    raise TopologyRefreshError(
                        f"{host_csv.name} 第 {lineno} 行非法仿真来源 source={src_raw!r}"
                    )
            elif not src_cf:
                raise TopologyRefreshError(
                    f"{host_csv.name} 第 {lineno} 行source 不能为空"
                )

            dev_key = _resolve_host_dev_key(host_raw)

            if mac_raw and mac_raw.casefold() not in device_identity.MAC_NA_WORDS:
                try:
                    norm_mac = device_identity.normalize_mac(mac_raw)
                except ValueError as exc:
                    raise TopologyRefreshError(
                        f"{host_csv.name} 第 {lineno} 行非法 MAC 地址 {mac_raw!r}"
                    ) from exc
                if (
                    not norm_mac
                    or norm_mac in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
                    or (int(norm_mac[:2], 16) & 1) != 0
                ):
                    raise TopologyRefreshError(
                        f"{host_csv.name} 第 {lineno} 行非法全零/广播/组播 MAC 地址 {mac_raw!r}"
                    )
                mac_rows.append((src_cf, norm_mac, host_raw, iface_raw, lineno))

            if guid_raw and guid_raw.casefold() not in _EMPTY_GUID_WORDS:
                if _GUID_COLON4_RE.fullmatch(guid_raw) or _GUID_COLON8_RE.fullmatch(guid_raw):
                    hex_body = guid_raw.replace(":", "")
                elif (gm := _GUID_HEX16_RE.fullmatch(guid_raw)) is not None:
                    hex_body = gm.group(1)
                else:
                    raise TopologyRefreshError(
                        f"{host_csv.name} 第 {lineno} 行非法 PortGUID 格式 {guid_raw!r}（期望 0x + 16 位十六进制）"
                    )
                if int(hex_body, 16) == 0:
                    raise TopologyRefreshError(
                        f"{host_csv.name} 第 {lineno} 行严禁全零 PortGUID {guid_raw!r}"
                    )
                norm_guid = f"0x{hex_body.lower()}"
                if norm_guid in guid_owner and guid_owner[norm_guid][0] != dev_key:
                    _, prev_host, prev_line = guid_owner[norm_guid]
                    raise TopologyRefreshError(
                        f"{host_csv.name} 第 {lineno} 行跨设备重复 PortGUID {norm_guid}"
                        f"（设备 {host_raw} 与第 {prev_line} 行设备 {prev_host} 冲突）"
                    )
                guid_owner.setdefault(norm_guid, (dev_key, host_raw, lineno))

            row_cnt += 1

    # Apply the same filter as ETH validation before checking remaining owners.
    # A MAC exclusion never hides an invalid source, malformed row or GUID conflict.
    excluded = device_identity.duplicate_host_mac_warnings(mac_rows)
    mac_owner: dict[str, tuple[str, str, int]] = {}
    for src, mac, host, _, line in mac_rows:
        if (src, mac) in excluded:
            continue
        dev_key = _resolve_host_dev_key(host)
        owner, prev_host, prev_line = mac_owner.setdefault(mac, (dev_key, host, line))
        if owner != dev_key:
            raise TopologyRefreshError(
                f"{host_csv.name} 第 {line} 行跨设备重复 MAC {mac}"
                f"（设备 {host} 与第 {prev_line} 行设备 {prev_host} 冲突）"
            )

    host_info = {
        "path": str(host_csv.resolve()),
        "state": "present",
        "sha256": _sha256_file(host_csv),
        "row_count": row_cnt,
        "has_guid_column": has_guid_col,
        "column_count": col_cnt,
        "duplicate_mac_warnings": list(excluded.values()),
        "allow_sim_sources": eff_sim,
    }
    return host_info


def _validate_aliases_and_host_interfaces(
    ctx: project_loader.ProjectContext,
    *,
    allow_sim_sources: bool | None = None,
) -> dict[str, object]:
    fatal_reasons = {
        "invalid_header",
        "wrong_column_count",
        "empty_field",
        "invalid_source",
        "duplicate_source_device",
        "alias_claimed_by_multiple_devices",
        "alias_collides_canonical",
        "alias_conflicts_owner",
        "generator_conflicts_owner",
        *getattr(device_identity, "FATAL_ALIAS_DIAGNOSTIC_CODES", ()),
    }
    bad_diags = [d for d in ctx.aliases.diagnostics if d.reason in fatal_reasons]
    if bad_diags:
        first = bad_diags[0]
        raise TopologyRefreshError(
            f"04-device-aliases.csv 校验未通过（第 {first.lineno} 行 [{first.reason}]：{first.message}）"
        )

    host_csv = ctx.project_dir / project_contract.HOST_INTERFACES_FILENAME
    return _validate_host_interfaces_precheck(
        host_csv,
        aliases=ctx.aliases,
        allow_sim_sources=allow_sim_sources,
    )


def _resolve_effective_scope(
    requested_scope: str,
    ctx: project_loader.ProjectContext,
    current_release_doc: Mapping[str, object] | None,
) -> tuple[str, tuple[str, ...]]:
    norm = str(requested_scope or "auto").strip().casefold()
    if norm not in {"auto", "all", "prod", "air"}:
        raise ValueError(f"无效的 --scope 值：{requested_scope!r}（允许 auto|all|prod|air）")

    if norm in {"prod", "air"}:
        return norm, (norm,)
    if norm == "all":
        return "all", ("prod", "air")

    # Auto-detect from project inventory and existing release/topology state
    has_prod = any(
        d.type in device_identity.SPX_TYPES or d.type in {
            "eth", "eth_spx", "ib", "server_ufm", "nvl", "server_bcm", "server_minerva"
        } for d in ctx.devices
    )
    has_air = any(d.type == "air" for d in ctx.devices) or (
        (ctx.project_dir / "99-output-p2p/p2p-air.json").is_file()
        or (ctx.project_dir / "03-air-topology-policy.json").is_file()
    )
    if isinstance(current_release_doc, Mapping):
        rel_scope = str(current_release_doc.get("deployment_scope") or "").strip().casefold()
        if rel_scope == "air" and not has_prod:
            return "air", ("air",)
        if rel_scope == "all" and has_air:
            return "all", ("prod", "air")
    if has_prod and has_air:
        return "all", ("prod", "air")
    if has_air and not has_prod:
        return "air", ("air",)
    return "prod", ("prod",)


def _inspect_workbook_sheet_kinds(workbook_path: Path) -> tuple[bool, bool, list[str]]:
    """Return `(has_eth_candidate_sheets, has_ib_cl_cs_sheets, sheet_names)` via pure stdlib ZIP/XML."""
    from xml.etree import ElementTree as ET

    try:
        with zipfile.ZipFile(workbook_path, "r") as zf:
            wb_xml = zf.read("xl/workbook.xml")
        root_el = ET.fromstring(wb_xml)
        ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
        names = [
            str(el.attrib.get("name") or "")
            for el in root_el.findall(f"{ns}sheets/{ns}sheet")
            if el.attrib.get("name")
        ]
    except Exception as exc:
        raise TopologyRefreshError(f"无法读取 P2P 工作簿 {workbook_path}: {exc}") from exc

    metadata_names = {
        "basicdata", "intra-rack", "wildcard_rack_template",
        "wildcard_rack_instances", "oem_rules", "rack_templates",
        "rack_instances", "summary_and_anomalies",
        "dc floor layout", "nodes", "server profile",
        "summary", "readme", "cover",
    }
    candidates = [n for n in names if n.strip().casefold() not in metadata_names]
    ib_names = [n for n in candidates
                if not n.strip().upper().startswith("SPX") and CL_CS_SHEET_RE.search(n)]
    return len(ib_names) < len(candidates), bool(ib_names), names


def _operator_safe_publication_owner(target: Path, parent: Path) -> tuple[int, int, int]:
    parent_st = parent.lstat()
    euid = os.geteuid()
    egid = os.getegid()
    try:
        old = target.lstat()
        mode = stat.S_IMODE(old.st_mode)
        uid, gid = (old.st_uid, old.st_gid) if euid in (0, old.st_uid) else (euid, egid)
    except FileNotFoundError:
        mode = 0o640
        uid, gid = (parent_st.st_uid, parent_st.st_gid) if euid in (0, parent_st.st_uid) else (euid, egid)
    return uid, gid, mode


def _read_previous_snapshot(out_p2p: Path) -> dict[str, object] | None:
    snap_path = out_p2p / ACTIVE_TOPOLOGY_SNAPSHOT_NAME
    if not snap_path.is_file() or snap_path.is_symlink():
        return None
    try:
        loaded = json.loads(snap_path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else None
    except Exception:
        return None


def _read_current_release_readonly(project_dir: Path) -> tuple[dict[str, object] | None, os.stat_result | None]:
    rel_path = project_dir / "99-output-ztp/current-release.json"
    if not os.path.lexists(rel_path):
        return None, None
    try:
        st = rel_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None, None
        doc = json.loads(rel_path.read_text(encoding="utf-8"))
        if isinstance(doc, dict):
            return doc, st
    except Exception:
        return None, None
    return None, None


def _snapshot_eth_config_artifacts(out_p2p: Path) -> dict[str, str]:
    """Capture SHA-256 digests of ETH config-affecting P2P outputs in `99-output-p2p`."""
    digests: dict[str, str] = {}
    for suffix in ("-lldpq.dot", "-splitter-profiles.json", "-description-intent.json"):
        for candidate in sorted(out_p2p.glob(f"*{suffix}")):
            if candidate.is_file() and not candidate.is_symlink():
                digests[candidate.name] = _sha256_file(candidate)
    return digests


def _discover_newer_unbound_p2p_workbooks(project_dir: Path, selected_p2p: Path) -> list[str]:
    """Find unbound P2P workbooks under `<project>/p2p/` or `<project>/` newer than `selected_p2p` without relinking."""
    candidates: list[Path] = []
    try:
        import _package_common as pkg_common
        candidates = list(pkg_common.project_p2p_candidates(project_dir))
    except Exception:
        candidates = []
    for search_dir in (project_dir / "p2p", project_dir):
        if not search_dir.is_dir():
            continue
        for p in sorted(search_dir.glob("*.xlsx")):
            low = p.name.casefold()
            if (
                p.name.startswith(("~$", "."))
                or p.name == "p2p.xlsx"
                or "intra-rack" in low
                or low.endswith(("-cvt.xlsx", "-topology-validation.xlsx"))
                or not p.is_file()
            ):
                continue
            if all(p.resolve() != c.resolve() for c in candidates):
                candidates.append(p)

    try:
        sel_resolved = selected_p2p.resolve(strict=True)
        sel_ver = _extract_hot_p2p_version(sel_resolved.stem)
        sel_mtime = sel_resolved.stat().st_mtime_ns
    except OSError:
        return []

    newer_rel: list[str] = []
    for cand in candidates:
        try:
            cand_res = cand.resolve(strict=True)
            if cand_res == sel_resolved:
                continue
            cand_ver = _extract_hot_p2p_version(cand_res.stem)
            cand_mtime = cand_res.stat().st_mtime_ns
            is_newer = False
            if cand_ver and sel_ver:
                is_newer = (cand_ver > sel_ver) or (cand_ver == sel_ver and cand_mtime > sel_mtime)
            elif cand_ver and not sel_ver:
                is_newer = True
            else:
                is_newer = cand_mtime > sel_mtime
            if is_newer:
                rel = cand.relative_to(project_dir).as_posix() if cand.is_relative_to(project_dir) else cand.name
                if rel not in newer_rel:
                    newer_rel.append(rel)
        except OSError:
            continue
    return sorted(newer_rel)


def _compute_p2p_conversion_input_signature(
    *,
    ctx: project_loader.ProjectContext,
    selected_p2p: Path,
    p2p_sha: str,
    effective_scope: str,
) -> dict[str, object]:
    project_dir = ctx.project_dir
    rules_dir = project_dir / "p2p-rules"

    def _opt_sha(p: Path) -> str | None:
        return _sha256_file(p) if p.is_file() and not p.is_symlink() else None

    gen_map = {
        str(k): str(v)
        for k, v in sorted(ctx.aliases.display_generators.items())
    }
    return {
        "p2p_resolved": str(selected_p2p),
        "p2p_sha256": p2p_sha,
        "scope": effective_scope,
        "devices_sha256": _opt_sha(project_dir / "02-devices_config.csv"),
        "inventory_sha256": _opt_sha(rules_dir / "01-inventory.log"),
        "port_mapping_sha256": _opt_sha(rules_dir / "02-port-mapping.log"),
        "splitter_sha256": _opt_sha(rules_dir / "03-splitter.log"),
        "cvt_template_sha256": _opt_sha(rules_dir / "cvt-template.xlsx"),
        "lldpq_template_sha256": _opt_sha(rules_dir / "lldpq-template.dot"),
        "air_template_sha256": _opt_sha(rules_dir / "air-template-no-oob.json"),
        "air_policy_sha256": _opt_sha(project_dir / "03-air-topology-policy.json"),
        "generator_map": gen_map,
    }


def _try_reuse_cached_p2p_conversion(
    *,
    ctx: project_loader.ProjectContext,
    http_root: Path,
    effective_scope: str,
    selected_p2p: Path,
    p2p_sha: str,
    has_eth_sheets: bool,
    has_ib_sheets: bool,
    prev_snapshot: Mapping[str, object] | None,
    conv_sig: Mapping[str, object],
) -> dict[str, object] | None:
    if not isinstance(prev_snapshot, Mapping):
        return None
    if prev_snapshot.get("p2p_conversion_signature") != conv_sig:
        return None

    project_dir = ctx.project_dir
    out_p2p = project_dir / "99-output-p2p"
    stem = selected_p2p.stem
    reused: dict[str, object] = {
        "lldpq_dot": None,
        "air_dot": None,
        "splitter_profiles": None,
        "description_intent": None,
        "ib_cvt": None,
        "ib_cvt_provenance": None,
        "location_json": None,
    }

    ib_conv_path = http_root / "ztp/config/nvos/template/P2P/p2p-to-validation.py"
    if has_ib_sheets and ib_conv_path.is_file():
        from ztp.tools import ib_topology_provenance
        cvt_target = out_p2p / f"{stem}-cvt.xlsx"
        cvt_sidecar = ib_topology_provenance.sidecar_path(cvt_target)
        if not cvt_target.is_file() or cvt_target.is_symlink() or not cvt_sidecar.is_file():
            return None
        try:
            cvt_prov_doc = ib_topology_provenance.read_cvt_provenance(cvt_target)
            src_p2p = (cvt_prov_doc.get("sources") or {}).get("p2p") or {}
            if src_p2p.get("sha256") != p2p_sha:
                return None
        except Exception:
            return None
        reused["ib_cvt"] = {
            "path": str(cvt_target),
            "sha256": str(cvt_prov_doc["cvt_sha256"]),
            "provenance_path": str(cvt_sidecar),
            "provenance_sha256": _sha256_file(cvt_sidecar),
        }
        reused["ib_cvt_provenance"] = str(cvt_sidecar)

    eth_conv_path = http_root / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py"
    if has_eth_sheets and eth_conv_path.is_file():
        dot_target = out_p2p / f"{stem}-lldpq.dot"
        intent_path = out_p2p / f"{stem}-description-intent.json"
        split_path = out_p2p / f"{stem}-splitter-profiles.json"
        for req_f in (dot_target, intent_path, split_path):
            if not req_f.is_file() or req_f.is_symlink():
                return None
        try:
            dot_sha = _sha256_file(dot_target)
            split_doc = json.loads(split_path.read_text(encoding="utf-8"))
            if (
                not isinstance(split_doc, dict)
                or split_doc.get("workbook_sha256") != p2p_sha
                or split_doc.get("lldpq_sha256") != dot_sha
            ):
                return None
            json.loads(intent_path.read_text(encoding="utf-8"))
        except Exception:
            return None
        reused["lldpq_dot"] = {"path": str(dot_target), "sha256": dot_sha}
        reused["description_intent"] = {"path": str(intent_path), "sha256": _sha256_file(intent_path)}
        reused["splitter_profiles"] = {"path": str(split_path), "sha256": _sha256_file(split_path)}

        prev_arts = prev_snapshot.get("artifacts") if isinstance(prev_snapshot.get("artifacts"), Mapping) else {}
        prev_air = prev_arts.get("air_dot") if isinstance(prev_arts, Mapping) else None
        air_dot_target = out_p2p / f"{stem}-air.dot"
        if isinstance(prev_air, Mapping):
            if not air_dot_target.is_file() or not (out_p2p / "p2p-air.json").is_file():
                return None
            reused["air_dot"] = {"path": str(air_dot_target), "sha256": _sha256_file(air_dot_target)}
        elif effective_scope in {"all", "air"} and air_dot_target.is_file():
            reused["air_dot"] = {"path": str(air_dot_target), "sha256": _sha256_file(air_dot_target)}

    from ztp.tools import p2p_standardize
    loc_target = out_p2p / f"{stem}-location.json"
    prev_da = prev_snapshot.get("device_aliases") if isinstance(prev_snapshot.get("device_aliases"), Mapping) else {}
    if (
        isinstance(prev_da, Mapping)
        and prev_da.get("sha256") == ctx.aliases.sha256
        and loc_target.is_file()
        and not loc_target.is_symlink()
    ):
        try:
            p2p_standardize.read_location_json(loc_target, expected_p2p_sha256=p2p_sha, allow_missing=False)
            reused["location_json"] = {"path": str(loc_target), "sha256": _sha256_file(loc_target)}
            return reused
        except Exception:
            pass

    # P2P + rules + Generator Name unchanged, only non-Generator aliases or missing location.json:
    # refresh lightweight `<stem>-location.json` while reusing heavy CVT + DOT conversions!
    try:
        loc_payload = p2p_standardize.extract_basicdata_locations(
            selected_p2p,
            expected_sha256=p2p_sha,
            devices_csv_path=project_dir / "02-devices_config.csv",
            aliases=ctx.aliases,
        )
        p2p_standardize.write_location_json(loc_target, loc_payload)
        reused["location_json"] = {"path": str(loc_target), "sha256": _sha256_file(loc_target)}
    except Exception:
        return None
    return reused


def _refresh_project_topology_artifacts(
    *,
    ctx: project_loader.ProjectContext,
    http_root: Path,
    effective_scope: str,
    log_sink: io.StringIO,
    prev_snapshot: Mapping[str, object] | None = None,
) -> dict[str, object]:
    project_dir = ctx.project_dir
    out_p2p = project_dir / "99-output-p2p"
    p2p_entry = project_dir / "p2p.xlsx"

    result: dict[str, object] = {
        "p2p": None,
        "p2p_conversion_reused": False,
        "p2p_conversion_signature": None,
        "lldpq_dot": None,
        "air_dot": None,
        "splitter_profiles": None,
        "description_intent": None,
        "ib_cvt": None,
        "ib_cvt_provenance": None,
        "location_json": None,
    }
    if not os.path.lexists(p2p_entry):
        return result

    workbook_binding = None
    if p2p_entry.is_symlink():
        try:
            workbook_binding = project_pointer.bound_project_workbook(project_dir)
            selected_p2p = p2p_entry.resolve(strict=True)
        except Exception as exc:
            raise TopologyRefreshError(f"项目 p2p.xlsx 绑定无效：{exc}") from exc
    else:
        st_p2p = p2p_entry.lstat()
        if not stat.S_ISREG(st_p2p.st_mode):
            raise TopologyRefreshError(f"项目 p2p.xlsx 不是有效工作簿：{p2p_entry}")
        selected_p2p = p2p_entry.resolve(strict=True)

    p2p_sha = _sha256_file(selected_p2p)
    stem = selected_p2p.stem
    newer_unbound = _discover_newer_unbound_p2p_workbooks(project_dir, selected_p2p)
    unbound_notice = (
        f"[P2P-UNBOUND-NOTICE] 检测到未绑定的较新工作簿 ({', '.join(newer_unbound)})；"
        f"当前显式钉选仍为 {selected_p2p.name} (sha256={p2p_sha[:12]}...)，未自动篡改 p2p.xlsx 软链。"
        if newer_unbound
        else None
    )
    p2p_meta: dict[str, object] = {
        "name": selected_p2p.name,
        "resolved_path": str(selected_p2p),
        "sha256": p2p_sha,
        "newer_unbound_workbooks": newer_unbound,
    }
    if unbound_notice:
        p2p_meta["unbound_newer_notice"] = unbound_notice
    result["p2p"] = p2p_meta

    has_eth_sheets, has_ib_sheets, _sheets = _inspect_workbook_sheet_kinds(selected_p2p)
    conv_sig = _compute_p2p_conversion_input_signature(
        ctx=ctx,
        selected_p2p=selected_p2p,
        p2p_sha=p2p_sha,
        effective_scope=effective_scope,
    )
    result["p2p_conversion_signature"] = conv_sig

    cached = _try_reuse_cached_p2p_conversion(
        ctx=ctx,
        http_root=http_root,
        effective_scope=effective_scope,
        selected_p2p=selected_p2p,
        p2p_sha=p2p_sha,
        has_eth_sheets=has_eth_sheets,
        has_ib_sheets=has_ib_sheets,
        prev_snapshot=prev_snapshot,
        conv_sig=conv_sig,
    )
    if cached is not None:
        result.update(cached)
        result["p2p_conversion_reused"] = True
        p2p_meta["conversion_reused"] = True
        return result
    p2p_meta["conversion_reused"] = False

    # 1) IB/NVL CVT conversion + `ib_topology_provenance.py` re-signing (sudo-free, zero ZTP touch)
    ib_conv_path = http_root / "ztp/config/nvos/template/P2P/p2p-to-validation.py"
    if has_ib_sheets and ib_conv_path.is_file():
        ib_mod = _load_script_module("_http_dyn1_ib_converter", ib_conv_path)
        cvt_target = out_p2p / f"{stem}-cvt.xlsx"
        ns = argparse.Namespace(
            project=str(project_dir) if workbook_binding is not None else None,
            output=None if workbook_binding is not None else str(cvt_target),
            fabric_id="",
            expect_p2p_sha256=p2p_sha,
            report_only_inventory_hints=True,
            devices_file=None,
            devices=None,
            inventory_rules=None,
            inventory=None,
            port_map=None,
            splitter=None,
            expect_inventory_sha256=None,
        )
        prev_base_env = os.environ.get("XLSX_TO_CSV_BASE_DIR")
        os.environ["XLSX_TO_CSV_BASE_DIR"] = str(project_dir)
        try:
            with redirect_stdout(log_sink), redirect_stderr(log_sink):
                build = ib_mod.build_cvt(ns)
                ib_mod.publish_cvt_build(build, publication_owner=_operator_safe_publication_owner)
        except Exception as exc:
            raise TopologyRefreshError(f"IB CVT 转换失败：{exc}") from exc
        finally:
            if prev_base_env is None:
                os.environ.pop("XLSX_TO_CSV_BASE_DIR", None)
            else:
                os.environ["XLSX_TO_CSV_BASE_DIR"] = prev_base_env

        from ztp.tools import ib_topology_provenance
        cvt_prov_doc = ib_topology_provenance.read_cvt_provenance(cvt_target)
        cvt_sidecar = ib_topology_provenance.sidecar_path(cvt_target)
        result["ib_cvt"] = {
            "path": str(cvt_target),
            "sha256": str(cvt_prov_doc["cvt_sha256"]),
            "provenance_path": str(cvt_sidecar),
            "provenance_sha256": _sha256_file(cvt_sidecar),
        }
        result["ib_cvt_provenance"] = str(cvt_sidecar)

    # 2) Ethernet DOT + description-intent + splitter-profiles (+ optional AIR DOT in 99-output-p2p)
    eth_conv_path = http_root / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py"
    if has_eth_sheets and eth_conv_path.is_file():
        eth_mod = _load_script_module("_http_dyn1_eth_converter", eth_conv_path)
        port_map = p2p_project_rules.read_project_port_map(http_root, project=project_dir)
        air_policy = eth_mod.project_air_topology_policy(project_dir)
        rules_dir = project_dir / "p2p-rules"
        air_tpl_override = None
        if not (rules_dir / "air-template-no-oob.json").is_file():
            seed_air = http_root / "DAY0-Prepare/template/p2p-rules/air-template-no-oob.json"
            if seed_air.is_file():
                air_tpl_override = str(seed_air)
        paths = eth_mod.required_input_paths(
            project_map=port_map,
            air_template=air_tpl_override,
            air_link_policy=air_policy,
        )
        if not Path(paths[4]).is_file():
            seed_dot = http_root / "DAY0-Prepare/template/p2p-rules/lldpq-template.dot"
            if seed_dot.is_file():
                paths[4] = str(seed_dot)

        if workbook_binding is None:
            raise TopologyRefreshError("ETH P2P 转换要求项目 p2p.xlsx 软链接指向工作簿文件")

        dot_target = out_p2p / f"{stem}-lldpq.dot"
        try:
            with redirect_stdout(log_sink), redirect_stderr(log_sink):
                parsed_policy = (
                    eth_mod.load_air_topology_policy(
                        air_policy, project_root=project_dir, require_mini_sampling=False
                    )
                    if air_policy
                    else None
                )
                analysis = eth_mod.analyze_p2p_workbook(
                    paths, port_map, workbook_binding, update_hints=False
                )
                xlsx_p, inv_p, map_p, air_tpl_p, dot_tpl_p, dev_csv_p = paths[:6]
                dot_bytes, desc_intent, ztp_bmc_eps, _edge_cnt = eth_mod.render_lldpq_products(
                    analysis,
                    air_topology_policy=parsed_policy,
                    stem=stem,
                    dot_template=dot_tpl_p,
                    xlsx_path=xlsx_p,
                )
                intent_bytes = eth_mod._write_description_intent(dot_target, desc_intent, bytes_only=True)
                split_bytes = eth_mod._write_splitter_profiles(
                    dot_target,
                    analysis[4],
                    xlsx_p,
                    inv_p,
                    map_p,
                    expected_hashes=analysis[-1],
                    dot_bytes=dot_bytes,
                )

                def _guard() -> None:
                    project_pointer.assert_project_workbook_bound(project_dir, workbook_binding)
                    if eth_mod._splitter_source_hashes(xlsx_p, inv_p, map_p) != analysis[-1]:
                        raise ValueError("P2P splitter inputs changed during topology_refresh")

                eth_mod.publish_lldpq_products(dot_target, (dot_bytes, intent_bytes, split_bytes), _guard)

                if effective_scope in {"all", "air"} and Path(air_tpl_p).is_file():
                    air_dot_target = out_p2p / f"{stem}-air.dot"
                    air_json_target = out_p2p / "p2p-air.json"
                    (_srows, recs, inv_pats, t_order, sp_profs, p_dir, p_sw, _shashes) = analysis
                    inf_inv = eth_mod._complete_splitter_interface_inventory(
                        recs, sp_profs, inv_pats, t_order, p_dir, p_sw
                    )
                    cfg_inv = eth_mod._configured_bond_member_inventory(dev_csv_p)
                    req_unconn = eth_mod._merge_port_inventories(inf_inv, cfg_inv)
                    eth_mod.generate_air_dot(
                        str(dot_target),
                        str(air_dot_target),
                        inv_pats,
                        t_order,
                        os_version=getattr(eth_mod, "_AIR_DEFAULT_OS_VERSION", "5.18.0"),
                        template_file=air_tpl_p,
                        ztp_bmc_endpoints=ztp_bmc_eps,
                        required_unconnected_ports=req_unconn,
                        air_topology_policy=parsed_policy,
                    )
                    if air_dot_target.is_file() and eth_mod._AIR_NODE_RE.search(
                        air_dot_target.read_text(encoding="utf-8")
                    ) is not None:
                        eth_mod.generate_air_json(
                            str(air_dot_target),
                            str(air_json_target),
                            air_tpl_p,
                            lldpq_file=str(dot_target),
                            air_topology_policy=parsed_policy,
                            document_name=f"{stem}-air",
                        )
                        result["air_dot"] = {
                            "path": str(air_dot_target),
                            "sha256": _sha256_file(air_dot_target),
                        }
                    elif air_dot_target.is_file():
                        air_dot_target.unlink(missing_ok=True)
        except Exception as exc:
            raise TopologyRefreshError(f"Ethernet DOT 拓扑转换失败：{exc}") from exc

        intent_path = Path(eth_mod._description_intent_path(dot_target))
        split_path = Path(eth_mod._splitter_profiles_path(dot_target))
        result["lldpq_dot"] = {"path": str(dot_target), "sha256": _sha256_file(dot_target)}
        result["description_intent"] = {"path": str(intent_path), "sha256": _sha256_file(intent_path)}
        result["splitter_profiles"] = {"path": str(split_path), "sha256": _sha256_file(split_path)}

    # 3) BasicData `<stem>-location.json` standardization
    from ztp.tools import p2p_standardize
    try:
        loc_payload = p2p_standardize.extract_basicdata_locations(
            selected_p2p,
            expected_sha256=p2p_sha,
            devices_csv_path=project_dir / "02-devices_config.csv",
            aliases=ctx.aliases,
        )
        loc_target = out_p2p / f"{stem}-location.json"
        p2p_standardize.write_location_json(loc_target, loc_payload)
        result["location_json"] = {"path": str(loc_target), "sha256": _sha256_file(loc_target)}
    except Exception as exc:
        raise TopologyRefreshError(f"BasicData 位置 JSON 生成失败：{exc}") from exc

    return result


_HOT_P2P_VER_RE = re.compile(
    r"(?<![A-Za-z0-9])v(\d+(?:\.\d+)*)|(?<![A-Za-z0-9.])(\d+(?:\.\d+)+)",
    re.IGNORECASE,
)


def _extract_hot_p2p_version(stem: str) -> tuple[int, ...]:
    matches = list(_HOT_P2P_VER_RE.finditer(stem))
    if not matches:
        return ()
    v_exp = [m.group(1) for m in matches if m.group(1)]
    raw_v = v_exp[-1] if v_exp else (matches[-1].group(2) or "")
    return tuple(int(p) for p in raw_v.split(".")) if raw_v else ()


def ensure_project_p2p_converted(
    project_dir: Path,
    output_dir: Path,
    *,
    http_root: Path | None = None,
    network: str = "all",
    environment: str = "prod",
    log_fn=None,
) -> bool:
    """Load-free automatic hot P2P conversion for ETH & IB `post-collect.py` (`#54` `t1072u`).

    - Checks `<project>/` and `<project>/p2p/` for main P2P candidates (excluding `*intra-rack*.xlsx`)
      and advances `<project>/p2p.xlsx` symlink when a higher-version workbook is present.
    - Checks whether `99-output-p2p/<stem>-lldpq.dot` (for ETH) or `<stem>-cvt.xlsx` + `<stem>-location.json`
      (for IB/ETH) is missing or has stale `p2p_sha256` provenance, and regenerates in place under
      `.topology-refresh.lock` without touching `.report-writer.lock` or `current-release.json`.
    """
    eff_root = Path(http_root).resolve() if http_root is not None else HTTP_ROOT.resolve()
    proj = Path(project_dir).resolve()
    out_p2p = Path(output_dir).resolve()
    if (
        not proj.is_dir()
        or not out_p2p.is_dir()
        or out_p2p != (proj / "99-output-p2p").resolve()
        or not (proj / "p2p-rules/01-inventory.log").is_file()
    ):
        return False

    net_cf = str(network or "all").strip().casefold()
    want_eth = net_cf in {"eth", "ethernet", "spx", "all"}
    want_ib = net_cf in {"ib", "infiniband", "all"}
    eth_conv_path = eff_root / "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py"
    ib_conv_path = eff_root / "ztp/config/nvos/template/P2P/p2p-to-validation.py"
    if want_eth and not want_ib and not eth_conv_path.is_file():
        return False
    if want_ib and not want_eth and not ib_conv_path.is_file():
        return False
    if not eth_conv_path.is_file() and not ib_conv_path.is_file():
        return False

    open_flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    topo_lock = out_p2p / ".topology-refresh.lock"
    topo_fd = os.open(topo_lock, open_flags, 0o600)
    try:
        fcntl.flock(topo_fd, fcntl.LOCK_EX)

        # 1) Check main P2P candidates and advance `<project>/p2p.xlsx` symlink if newer version exists
        p2p_entry = proj / "p2p.xlsx"
        try:
            import _package_common as pkg_common
            candidates = pkg_common.project_p2p_candidates(proj)
        except Exception:
            candidates = ()

        if candidates:
            try:
                latest_cand = pkg_common.newest_project_p2p(proj)  # type: ignore[possibly-unbound]
            except Exception:
                latest_cand = sorted(
                    candidates,
                    key=lambda c: (_extract_hot_p2p_version(c.stem), c.stat().st_mtime_ns, c.name.casefold()),
                )[-1]
            latest_rel = latest_cand.relative_to(proj).as_posix()
            should_relink = False
            if not os.path.lexists(p2p_entry):
                should_relink = True
            elif p2p_entry.is_symlink():
                if not p2p_entry.is_file():
                    should_relink = True
                else:
                    cur_real = p2p_entry.resolve()
                    if cur_real != latest_cand.resolve() and (
                        _extract_hot_p2p_version(latest_cand.stem) > _extract_hot_p2p_version(cur_real.stem)
                    ):
                        should_relink = True
            if should_relink:
                tmp_link = proj / f".p2p.xlsx.{secrets.token_hex(6)}.tmp"
                os.symlink(latest_rel, tmp_link)
                os.replace(tmp_link, p2p_entry)
                if callable(log_fn):
                    log_fn(f"[P2P-HOT] Updated p2p.xlsx -> {latest_rel}")

        if not p2p_entry.is_file():
            return False
        selected_p2p = p2p_entry.resolve(strict=True)
        try:
            with selected_p2p.open("rb") as fh:
                if fh.read(4) != b"PK\x03\x04":
                    return False
        except OSError:
            return False

        p2p_sha = _sha256_file(selected_p2p)
        stem = selected_p2p.stem
        try:
            has_eth_sheets, has_ib_sheets, _ = _inspect_workbook_sheet_kinds(selected_p2p)
        except Exception:
            return False

        loc_target = out_p2p / f"{stem}-location.json"
        loc_sha_matches = False
        if loc_target.is_file() and not loc_target.is_symlink():
            try:
                loc_doc = json.loads(loc_target.read_text(encoding="utf-8"))
                loc_sha_matches = (
                    isinstance(loc_doc, dict)
                    and isinstance(loc_doc.get("source_p2p"), dict)
                    and loc_doc["source_p2p"].get("sha256") == p2p_sha
                )
            except Exception:
                loc_sha_matches = False

        eth_needs_convert = False
        if want_eth and has_eth_sheets and eth_conv_path.is_file() and p2p_entry.is_symlink():
            dot_target = out_p2p / f"{stem}-lldpq.dot"
            split_target = out_p2p / f"{stem}-splitter-profiles.json"
            if not dot_target.is_file():
                eth_needs_convert = True
            elif environment == "air" and (proj / "p2p-rules/air-template-no-oob.json").is_file() and not (out_p2p / f"{stem}-air.dot").is_file():
                eth_needs_convert = True
            elif split_target.is_file():
                try:
                    sdoc = json.loads(split_target.read_text(encoding="utf-8"))
                    if sdoc.get("workbook_sha256") != p2p_sha or sdoc.get("lldpq_sha256") != _sha256_file(dot_target):
                        eth_needs_convert = True
                except Exception:
                    eth_needs_convert = True
            elif loc_target.is_file() and not loc_sha_matches:
                eth_needs_convert = True

        ib_needs_convert = False
        if want_ib and has_ib_sheets and ib_conv_path.is_file():
            cvt_target = out_p2p / f"{stem}-cvt.xlsx"
            cvt_sidecar = Path(f"{cvt_target}.provenance.json")
            if not cvt_target.is_file() or not cvt_sidecar.is_file():
                ib_needs_convert = True
            else:
                try:
                    pdoc = json.loads(cvt_sidecar.read_text(encoding="utf-8"))
                    src_p2p = (pdoc.get("sources") or {}).get("p2p") or {}
                    if pdoc.get("cvt_sha256") != _sha256_file(cvt_target) or src_p2p.get("sha256") != p2p_sha:
                        ib_needs_convert = True
                except Exception:
                    ib_needs_convert = True

        loc_needs_write = (
            (eth_needs_convert or ib_needs_convert)
            or (loc_target.is_file() and not loc_sha_matches)
            or (not loc_target.is_file() and (eth_needs_convert or ib_needs_convert or (out_p2p / f"{stem}-splitter-profiles.json").is_file() or (out_p2p / f"{stem}-cvt.xlsx").is_file()))
        )
        if not (eth_needs_convert or ib_needs_convert or loc_needs_write):
            return False

        sink = io.StringIO()
        aliases_snap = device_identity.read_device_aliases(
            proj / device_identity.DEVICE_ALIASES_FILENAME, allow_missing=True
        )
        workbook_binding = project_pointer.bound_project_workbook(proj) if p2p_entry.is_symlink() else None

        if ib_needs_convert:
            ib_mod = _load_script_module("_http_dyn1_ib_converter", ib_conv_path)
            cvt_target = out_p2p / f"{stem}-cvt.xlsx"
            in_repo_day0 = proj.parent == (eff_root / "DAY0-Prepare").resolve()
            use_ib_proj = workbook_binding is not None and in_repo_day0
            tpl_cand = proj / "p2p-rules/cvt-template.xlsx"
            if not tpl_cand.is_file():
                tpl_cand = eff_root / "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx"
            ns = argparse.Namespace(
                project=str(proj) if use_ib_proj else None,
                output=None if use_ib_proj else str(cvt_target),
                fabric_id="",
                expect_p2p_sha256=p2p_sha,
                report_only_inventory_hints=True,
                devices_file=None if use_ib_proj else str(proj / "02-devices_config.csv"),
                devices=None,
                inventory_rules=None if use_ib_proj else str(proj / "p2p-rules/01-inventory.log"),
                inventory=None,
                port_map=None if use_ib_proj else str(proj / "p2p-rules/02-port-mapping.log"),
                splitter=None if use_ib_proj else str(proj / "p2p-rules/03-splitter.log"),
                cvt_template=None if use_ib_proj else str(tpl_cand),
                expect_inventory_sha256=None,
            )
            prev_base_env = os.environ.get("XLSX_TO_CSV_BASE_DIR")
            os.environ["XLSX_TO_CSV_BASE_DIR"] = str(proj)
            try:
                with redirect_stdout(sink), redirect_stderr(sink):
                    build = ib_mod.build_cvt(ns)
                    ib_mod.publish_cvt_build(build, publication_owner=_operator_safe_publication_owner)
                if callable(log_fn):
                    log_fn(f"[P2P-HOT] Regenerated IB CVT: {cvt_target.name}")
            finally:
                if prev_base_env is None:
                    os.environ.pop("XLSX_TO_CSV_BASE_DIR", None)
                else:
                    os.environ["XLSX_TO_CSV_BASE_DIR"] = prev_base_env

        if eth_needs_convert and workbook_binding is not None:
            eth_mod = _load_script_module("_http_dyn1_eth_converter", eth_conv_path)
            pm_root = proj.parent.parent.resolve() if proj.parent.name == "DAY0-Prepare" else eff_root
            port_map = p2p_project_rules.read_project_port_map(pm_root, project=proj)
            air_policy = eth_mod.project_air_topology_policy(proj)
            rules_dir = proj / "p2p-rules"
            air_tpl_override = None
            if not (rules_dir / "air-template-no-oob.json").is_file():
                seed_air = eff_root / "DAY0-Prepare/template/p2p-rules/air-template-no-oob.json"
                if seed_air.is_file():
                    air_tpl_override = str(seed_air)
            paths = eth_mod.required_input_paths(
                project_map=port_map,
                air_template=air_tpl_override,
                air_link_policy=air_policy,
            )
            if not Path(paths[4]).is_file():
                seed_dot = eff_root / "DAY0-Prepare/template/p2p-rules/lldpq-template.dot"
                if seed_dot.is_file():
                    paths[4] = str(seed_dot)
            dot_target = out_p2p / f"{stem}-lldpq.dot"
            with redirect_stdout(sink), redirect_stderr(sink):
                parsed_policy = (
                    eth_mod.load_air_topology_policy(
                        air_policy, project_root=proj, require_mini_sampling=False
                    )
                    if air_policy
                    else None
                )
                analysis = eth_mod.analyze_p2p_workbook(
                    paths, port_map, workbook_binding, update_hints=False
                )
                xlsx_p, inv_p, map_p, air_tpl_p, dot_tpl_p, dev_csv_p = paths[:6]
                dot_bytes, desc_intent, ztp_bmc_eps, _edge_cnt = eth_mod.render_lldpq_products(
                    analysis,
                    air_topology_policy=parsed_policy,
                    stem=stem,
                    dot_template=dot_tpl_p,
                    xlsx_path=xlsx_p,
                )
                intent_bytes = eth_mod._write_description_intent(dot_target, desc_intent, bytes_only=True)
                split_bytes = eth_mod._write_splitter_profiles(
                    dot_target,
                    analysis[4],
                    xlsx_p,
                    inv_p,
                    map_p,
                    expected_hashes=analysis[-1],
                    dot_bytes=dot_bytes,
                )

                def _guard() -> None:
                    project_pointer.assert_project_workbook_bound(proj, workbook_binding)
                    if eth_mod._splitter_source_hashes(xlsx_p, inv_p, map_p) != analysis[-1]:
                        raise ValueError("P2P splitter inputs changed during hot conversion")

                eth_mod.publish_lldpq_products(dot_target, (dot_bytes, intent_bytes, split_bytes), _guard)
                if environment == "air" and Path(air_tpl_p).is_file():
                    air_dot_target = out_p2p / f"{stem}-air.dot"
                    air_json_target = out_p2p / "p2p-air.json"
                    (_srows, recs, inv_pats, t_order, sp_profs, p_dir, p_sw, _shashes) = analysis
                    inf_inv = eth_mod._complete_splitter_interface_inventory(
                        recs, sp_profs, inv_pats, t_order, p_dir, p_sw
                    )
                    cfg_inv = eth_mod._configured_bond_member_inventory(dev_csv_p)
                    req_unconn = eth_mod._merge_port_inventories(inf_inv, cfg_inv)
                    eth_mod.generate_air_dot(
                        str(dot_target),
                        str(air_dot_target),
                        inv_pats,
                        t_order,
                        os_version=getattr(eth_mod, "_AIR_DEFAULT_OS_VERSION", "5.18.0"),
                        template_file=air_tpl_p,
                        ztp_bmc_endpoints=ztp_bmc_eps,
                        required_unconnected_ports=req_unconn,
                        air_topology_policy=parsed_policy,
                    )
                    if air_dot_target.is_file() and eth_mod._AIR_NODE_RE.search(
                        air_dot_target.read_text(encoding="utf-8")
                    ) is not None:
                        eth_mod.generate_air_json(
                            str(air_dot_target),
                            str(air_json_target),
                            air_tpl_p,
                            lldpq_file=str(dot_target),
                            air_topology_policy=parsed_policy,
                            document_name=f"{stem}-air",
                        )
            if callable(log_fn):
                log_fn(f"[P2P-HOT] Regenerated ETH DOT: {dot_target.name}")

        if loc_needs_write:
            from ztp.tools import p2p_standardize
            loc_payload = p2p_standardize.extract_basicdata_locations(
                selected_p2p,
                expected_sha256=p2p_sha,
                devices_csv_path=proj / "02-devices_config.csv",
                aliases=aliases_snap,
            )
            p2p_standardize.write_location_json(loc_target, loc_payload)
            if callable(log_fn):
                log_fn(f"[P2P-HOT] Regenerated Location JSON: {loc_target.name}")
        return True
    finally:
        try:
            fcntl.flock(topo_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(topo_fd)


def _evaluate_config_drift(
    *,
    ctx: project_loader.ProjectContext,
    current_release_doc: Mapping[str, object] | None,
    current_release_stat: os.stat_result | None,
    prev_snapshot: Mapping[str, object] | None,
    pre_eth_artifacts: Mapping[str, str],
    post_eth_artifacts: Mapping[str, str],
    p2p_info: Mapping[str, object] | None,
) -> tuple[bool, dict[str, object], dict[str, object]]:
    """Evaluate config-affecting drift vs `current-release.json` without modifying `current-release.json`.

    Returns `(drift_detected, drift_details, updated_release_baselines)`.
    """
    prev_baselines: dict[str, object] = {}
    if isinstance(prev_snapshot, Mapping) and isinstance(prev_snapshot.get("release_baselines"), dict):
        prev_baselines = dict(prev_snapshot["release_baselines"])

    if current_release_doc is None:
        return (
            False,
            {
                "release_id": None,
                "release_status": "unreleased",
                "reasons": [],
            },
            prev_baselines,
        )

    release_id = str(current_release_doc.get("release_id") or "unknown")
    current_gen_map = {
        str(canon): str(gen)
        for canon, gen in sorted(ctx.aliases.display_generators.items())
    }

    # Resolve baseline Generator Name map for `release_id`
    baseline_entry = prev_baselines.get(release_id)
    if isinstance(current_release_doc.get("generator_aliases"), Mapping):
        baseline_gen_map = {
            str(k): str(v) for k, v in sorted(current_release_doc["generator_aliases"].items())
        }
        baseline_eth_artifacts = (
            dict(baseline_entry.get("eth_artifacts", {}))
            if isinstance(baseline_entry, Mapping) and isinstance(baseline_entry.get("eth_artifacts"), Mapping)
            else dict(pre_eth_artifacts)
        )
    elif isinstance(baseline_entry, Mapping) and isinstance(baseline_entry.get("generator_map"), Mapping):
        baseline_gen_map = {
            str(k): str(v) for k, v in sorted(baseline_entry["generator_map"].items())
        }
        baseline_eth_artifacts = (
            dict(baseline_entry["eth_artifacts"])
            if isinstance(baseline_entry.get("eth_artifacts"), Mapping)
            else dict(pre_eth_artifacts)
        )
    else:
        aliases_file = ctx.project_dir / device_identity.DEVICE_ALIASES_FILENAME
        if (
            aliases_file.is_file()
            and current_release_stat is not None
            and aliases_file.lstat().st_mtime_ns <= current_release_stat.st_mtime_ns
        ):
            baseline_gen_map = dict(current_gen_map)
        else:
            baseline_gen_map = {}
        baseline_eth_artifacts = dict(pre_eth_artifacts) if pre_eth_artifacts else dict(post_eth_artifacts)

    prev_baselines[release_id] = {
        "generator_map": baseline_gen_map,
        "eth_artifacts": baseline_eth_artifacts,
    }

    reasons: list[str] = []
    changed_generators: dict[str, dict[str, str | None]] = {}
    if current_gen_map != baseline_gen_map:
        reasons.append("generator_name_changed")
        for key in sorted(set(current_gen_map) | set(baseline_gen_map)):
            if current_gen_map.get(key) != baseline_gen_map.get(key):
                changed_generators[key] = {
                    "release": baseline_gen_map.get(key),
                    "current": current_gen_map.get(key),
                }

    rel_inputs = current_release_doc.get("inputs") if isinstance(current_release_doc.get("inputs"), Mapping) else {}
    release_p2p_sha = str(rel_inputs.get("p2p") or "") if isinstance(rel_inputs, Mapping) else ""
    current_p2p_sha = str((p2p_info or {}).get("sha256") or "")

    components = (
        current_release_doc.get("components")
        if isinstance(current_release_doc.get("components"), Mapping)
        else {}
    )
    has_eth_switches = (
        isinstance(components, Mapping) and "cumulus" in components
    ) or any(d.type in device_identity.SPX_TYPES or d.type in {"eth", "eth_spx", "air"} for d in ctx.devices)

    if release_p2p_sha and current_p2p_sha and current_p2p_sha != release_p2p_sha and has_eth_switches:
        if not baseline_eth_artifacts or post_eth_artifacts != baseline_eth_artifacts:
            reasons.append("p2p_switch_config_inputs_changed")

    # Also detect breakout profile drift against `splitter_provenance` if recorded in `current-release.json`
    cumulus_comp = components.get("cumulus") if isinstance(components, Mapping) else None
    sp_prov = cumulus_comp.get("splitter_provenance") if isinstance(cumulus_comp, Mapping) else None
    if isinstance(sp_prov, Mapping) and isinstance(sp_prov.get("generator_profiles"), Mapping):
        split_files = sorted((ctx.project_dir / "99-output-p2p").glob("*-splitter-profiles.json"))
        if split_files:
            try:
                split_doc = json.loads(split_files[-1].read_text(encoding="utf-8"))
                cur_profs: dict[str, dict[str, str]] = {}
                for entry in split_doc.get("profiles", []):
                    if isinstance(entry, dict) and entry.get("device") and entry.get("parent") and entry.get("profile"):
                        dev_key = str(entry["device"]).strip().rstrip(".").casefold()
                        parent_key = str(entry["parent"]).strip().casefold()
                        prof_val = str(entry["profile"]).strip().casefold()
                        cur_profs.setdefault(dev_key, {})[parent_key] = prof_val

                def _resolve_cur_splitter_profile(raw_host_key: object) -> dict[str, str]:
                    raw_fold = str(raw_host_key or "").strip().rstrip(".").casefold()
                    if not raw_fold:
                        return {}
                    cands: set[str] = {raw_fold, device_identity.short_key(raw_fold)}
                    for item in list(cands):
                        if item.startswith("air-"):
                            stripped = item[len("air-"):]
                            if stripped:
                                cands.add(stripped)
                                cands.add(device_identity.short_key(stripped))
                    alias_cands: set[str] = set()
                    for seed in list(cands):
                        for mapping in (
                            ctx.aliases.alias_to_canonical,
                            ctx.aliases.generator_to_canonical,
                            ctx.aliases.canonical_to_generator,
                            ctx.aliases.generator_to_alias,
                        ):
                            mapped = mapping.get(seed)
                            if mapped:
                                mf = str(mapped).strip().rstrip(".").casefold()
                                alias_cands.add(mf)
                                alias_cands.add(device_identity.short_key(mf))
                        for alt in ctx.aliases.canonical_to_aliases.get(seed, ()):
                            af = str(alt).strip().rstrip(".").casefold()
                            alias_cands.add(af)
                            alias_cands.add(device_identity.short_key(af))
                    cands.update(alias_cands)
                    for item in list(cands):
                        if item.startswith("air-"):
                            stripped = item[len("air-"):]
                            if stripped:
                                cands.add(stripped)
                                cands.add(device_identity.short_key(stripped))
                    cands.discard("")
                    for cand in cands:
                        if cand in cur_profs:
                            return cur_profs[cand]
                    matched_keys = [
                        k for k in cur_profs
                        if any(
                            device_identity.short_key(k) == cand
                            or k.endswith("-" + cand)
                            or device_identity.short_key(k).endswith("-" + cand)
                            for cand in cands
                        )
                    ]
                    if len(matched_keys) == 1:
                        return cur_profs[matched_keys[0]]
                    if len(matched_keys) > 1:
                        first_prof = cur_profs[matched_keys[0]]
                        if all(cur_profs[mk] == first_prof for mk in matched_keys[1:]):
                            return first_prof
                    return {}

                for host_key, exp_map in sp_prov["generator_profiles"].items():
                    norm_exp = (
                        {str(pk).strip().casefold(): str(pv).strip().casefold() for pk, pv in exp_map.items()}
                        if isinstance(exp_map, Mapping)
                        else exp_map
                    )
                    if _resolve_cur_splitter_profile(host_key) != norm_exp:
                        if "p2p_switch_config_inputs_changed" not in reasons:
                            reasons.append("p2p_switch_config_inputs_changed")
                        break
            except (OSError, UnicodeError, ValueError, KeyError, TypeError):
                pass

    drift_detected = bool(reasons)
    details: dict[str, object] = {
        "release_id": release_id,
        "release_status": "drifted" if drift_detected else "clean",
        "reasons": reasons,
        "changed_generator_names": changed_generators,
        "p2p_sha256_release": release_p2p_sha or None,
        "p2p_sha256_current": current_p2p_sha or None,
    }
    if drift_detected:
        details["notice"] = (
            f"{CONFIG_DRIFT_MARKER} 检测到影响交换机配置生成的输入相对发布基线 ({release_id}) 已变更 "
            f"({', '.join(reasons)})；本地验证报告与 monitor.html 已刷新，待执行 DAY0-Prepare/11-load.py 更新配置发布物。"
        )
    return drift_detected, details, prev_baselines


def _capture_frozen_input_snapshot(
    *,
    project_dir: Path,
    target_archives: Mapping[str, Sequence[tuple[str, Path]]],
) -> tuple[dict[str, object], str, device_identity.DeviceAliasSnapshot]:
    """Capture a byte-bound frozen input digest snapshot across P2P, rules, aliases, host CSV, and archives."""
    rules_dir = project_dir / "p2p-rules"

    def _file_sig(p: Path, *, follow_symlink: bool = False) -> dict[str, object]:
        if not os.path.lexists(p):
            return {"state": "missing", "resolved_path": None, "sha256": None}
        if not follow_symlink and p.is_symlink():
            raise TopologyRefreshError(f"拒绝软链接输入文件：{p}")
        resolved = p.resolve(strict=True)
        if not resolved.is_file():
            raise TopologyRefreshError(f"输入路径不是普通文件：{p}")
        return {
            "state": "present",
            "resolved_path": str(resolved),
            "sha256": _sha256_file(resolved),
        }

    p2p_entry = project_dir / "p2p.xlsx"
    if os.path.lexists(p2p_entry):
        if p2p_entry.is_symlink():
            project_pointer.bound_project_workbook(project_dir)
        p2p_sig = _file_sig(p2p_entry, follow_symlink=True)
    else:
        p2p_sig = {"state": "missing", "resolved_path": None, "sha256": None}

    aliases_snap = device_identity.read_device_aliases(
        project_dir / device_identity.DEVICE_ALIASES_FILENAME,
        allow_missing=True,
    )
    fatal_alias_codes = {
        "invalid_header",
        "wrong_column_count",
        "empty_field",
        "invalid_source",
        "duplicate_source_device",
        "alias_claimed_by_multiple_devices",
        "alias_collides_canonical",
        "alias_conflicts_owner",
        "generator_conflicts_owner",
        *getattr(device_identity, "FATAL_ALIAS_DIAGNOSTIC_CODES", ()),
    }
    bad_alias_diags = [d for d in aliases_snap.diagnostics if d.reason in fatal_alias_codes]
    if bad_alias_diags:
        first = bad_alias_diags[0]
        raise TopologyRefreshError(
            f"04-device-aliases.csv 校验未通过（第 {first.lineno} 行 [{first.reason}]：{first.message}）"
        )

    arch_sigs: dict[str, list[dict[str, str]]] = {}
    for dom in ("eth", "spx", "ib", "nvl"):
        dom_list: list[dict[str, str]] = []
        for env_name, arch_p in target_archives.get(dom, ()):
            res_arch = arch_p.resolve(strict=True)
            dom_list.append({
                "environment": env_name,
                "resolved_path": str(res_arch),
                "sha256": _sha256_file(res_arch),
            })
        arch_sigs[dom] = dom_list

    frozen_doc: dict[str, object] = {
        "p2p": p2p_sig,
        "devices_config": _file_sig(project_dir / "02-devices_config.csv"),
        "p2p_rules": {
            "inventory": _file_sig(rules_dir / "01-inventory.log"),
            "port_mapping": _file_sig(rules_dir / "02-port-mapping.log"),
            "splitter": _file_sig(rules_dir / "03-splitter.log"),
            "cvt_template": _file_sig(rules_dir / "cvt-template.xlsx"),
            "lldpq_template": _file_sig(rules_dir / "lldpq-template.dot"),
            "air_template": _file_sig(rules_dir / "air-template-no-oob.json"),
            "air_policy": _file_sig(project_dir / "03-air-topology-policy.json"),
        },
        "device_aliases_manual": {
            "state": aliases_snap.state,
            "path": str(aliases_snap.path) if aliases_snap.path is not None else None,
            "manual_sha256": aliases_snap.manual_sha256,
        },
        "host_interfaces": _file_sig(project_dir / project_contract.HOST_INTERFACES_FILENAME),
        "archives": arch_sigs,
    }
    digest = hashlib.sha256(
        json.dumps(frozen_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return frozen_doc, digest, aliases_snap


def _publish_active_topology_snapshot(
    *,
    ctx: project_loader.ProjectContext,
    effective_scope: str,
    topo_artifacts: Mapping[str, object],
    host_ifaces_info: Mapping[str, object],
    release_baselines: Mapping[str, object],
    aliases_snap: device_identity.DeviceAliasSnapshot | None = None,
    input_snapshot_sha256: str | None = None,
) -> Path:
    project_dir = ctx.project_dir
    out_p2p = project_dir / "99-output-p2p"
    rules_dir = project_dir / "p2p-rules"
    eff_aliases = aliases_snap if aliases_snap is not None else ctx.aliases

    def _opt_sha(p: Path) -> str | None:
        return _sha256_file(p) if p.is_file() and not p.is_symlink() else None

    snapshot_doc = {
        "schema": ACTIVE_TOPOLOGY_SNAPSHOT_SCHEMA,
        "schema_version": 1,
        "refreshed_at": _utc_now_iso(),
        "project": project_dir.name,
        "project_key": project_contract.collection_cycle_project_key(str(project_dir.resolve())),
        "scope": effective_scope,
        "input_snapshot_sha256": input_snapshot_sha256,
        "p2p": topo_artifacts.get("p2p"),
        "p2p_conversion_reused": bool(topo_artifacts.get("p2p_conversion_reused", False)),
        "p2p_conversion_signature": topo_artifacts.get("p2p_conversion_signature"),
        "p2p_rules": {
            "inventory_sha256": _opt_sha(rules_dir / "01-inventory.log"),
            "port_mapping_sha256": _opt_sha(rules_dir / "02-port-mapping.log"),
            "splitter_sha256": _opt_sha(rules_dir / "03-splitter.log"),
        },
        "device_aliases": {
            "path": str(eff_aliases.path) if eff_aliases.path is not None else None,
            "state": eff_aliases.state,
            "sha256": eff_aliases.sha256,
            "manual_sha256": eff_aliases.manual_sha256,
        },
        "host_interfaces": dict(host_ifaces_info),
        "artifacts": {
            "lldpq_dot": topo_artifacts.get("lldpq_dot"),
            "air_dot": topo_artifacts.get("air_dot"),
            "splitter_profiles": topo_artifacts.get("splitter_profiles"),
            "description_intent": topo_artifacts.get("description_intent"),
            "location_json": topo_artifacts.get("location_json"),
            "ib_cvt": topo_artifacts.get("ib_cvt"),
        },
        "release_baselines": dict(release_baselines),
    }
    target = out_p2p / ACTIVE_TOPOLOGY_SNAPSHOT_NAME
    _atomic_write_json(target, snapshot_doc, mode=0o640)
    return target


def _run_local_post_collect(
    cmd: list[str],
    *,
    cwd: Path,
    label: str,
    record_trace: bool = True,
    allow_sim_sources: bool = False,
    raise_on_nonzero: bool = True,
) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
    child_env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "HTTP_ZTP_ETH_HANDOFF": "foreground",
        "HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY": "1",
        "HTTP_TOPOLOGY_REFRESH_DEFER_HTML": "1",
    }
    if allow_sim_sources:
        child_env["HTTP_ALLOW_SIM_SOURCES"] = "1"
    else:
        child_env.pop("HTTP_ALLOW_SIM_SOURCES", None)
    t0 = time.monotonic()
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=child_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        trace_ev = {
            "cmd": list(cmd),
            "returncode": 124,
            "elapsed_ms": elapsed_ms,
            "timed_out": True,
            "error": exc,
            "name": label,
        }
        if record_trace:
            _record_trace_subprocess(cmd, returncode=124, elapsed_ms=elapsed_ms, timed_out=True, error=exc, name=label)
        raise TopologyRefreshError(f"{label} 执行超时（>{exc.timeout}s）") from exc
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    trace_ev = {
        "cmd": list(cmd),
        "returncode": completed.returncode,
        "elapsed_ms": elapsed_ms,
        "timed_out": False,
        "error": None,
        "name": label,
    }
    if record_trace:
        _record_trace_subprocess(cmd, returncode=completed.returncode, elapsed_ms=elapsed_ms, name=label)
    if raise_on_nonzero and completed.returncode != 0:
        tail = "\n".join((completed.stderr or completed.stdout or "").splitlines()[-12:])
        raise TopologyRefreshError(f"{label} 返回退出码 {completed.returncode}：\n{tail}")
    return completed, trace_ev


def _discover_validation_targets(
    *,
    ctx: project_loader.ProjectContext,
    http_root: Path,
    target_envs: Sequence[str],
) -> tuple[dict[str, list[tuple[str, Path]]], dict[str, Path]]:
    project_dir = ctx.project_dir
    targets: dict[str, list[tuple[str, Path]]] = {"eth": [], "spx": [], "ib": [], "nvl": []}

    eth_post_script = http_root / "ethernet/monitor/post-collect.py"
    eth_info_dir = project_dir / "99-output-monitor/ethernet/eth-info"
    eth_status_dir = project_dir / "99-output-monitor/ethernet/eth-status"
    spx_root = project_dir / "99-output-monitor/spectrumX"
    if eth_post_script.is_file():
        eth_mod = _load_script_module("_http_dyn1_eth_post", eth_post_script)
        for network, directory in (("eth", eth_info_dir), ("spx", spx_root / "spx-info")):
            if not directory.is_dir():
                continue
            if network == "spx":
                if "spx" not in project_contract.validation_switch_networks(project_dir).values():
                    continue
            for env_name in target_envs:
                if network == "spx" and env_name != "prod":
                    continue
                try:
                    newest_arch, _inf_env = eth_mod.discover_newest_eth_archive(directory, env_name)
                except ValueError:
                    continue
                targets[network].append((env_name, newest_arch))

    ib_post_script = http_root / "infiniband/monitor/post-collect.py"
    ib_arch_dir = project_dir / "99-output-monitor/infiniband/ufm-ibdiagnet"
    ib_status_dir = project_dir / "99-output-monitor/infiniband/ib-status"
    if ib_post_script.is_file() and ib_arch_dir.is_dir():
        for env_name in target_envs:
            candidates = [
                p
                for p in ib_arch_dir.iterdir()
                if p.is_file()
                and (m := IB_ARCHIVE_NAME_RE.fullmatch(p.name)) is not None
                and m.group("env") == env_name
            ]
            if not candidates:
                continue
            newest_ib = max(candidates, key=lambda p: (p.name[:13], p.stat().st_mtime_ns, p.name))
            targets["ib"].append((env_name, newest_ib))

    nvl_post_script = http_root / "nvlink/monitor/post-collect.py"
    nvl_info_dir = project_dir / "99-output-monitor/nvlink/nvsw-info"
    nvl_status_dir = (
        project_dir / "99-output-monitor/nvlink/nvsw-status"
        if (project_dir / "99-output-monitor/nvlink/nvsw-status").is_dir()
        or not (project_dir / "99-output-monitor/nvlink/nvl-status").is_dir()
        else project_dir / "99-output-monitor/nvlink/nvl-status"
    )
    if nvl_post_script.is_file() and nvl_info_dir.is_dir():
        nvl_mod = _load_script_module("_http_dyn1_nvl_post", nvl_post_script)
        for env_name in target_envs:
            try:
                newest_nvl, _inf_env = nvl_mod.discover_newest_nvl_archive(nvl_info_dir, env_name)
            except ValueError:
                continue
            targets["nvl"].append((env_name, newest_nvl))

    status_dirs = {
        "eth": eth_status_dir,
        "spx": spx_root / "spx-status",
        "ib": ib_status_dir,
        "nvl": nvl_status_dir,
    }
    return targets, status_dirs


def _refresh_local_validation_reports(
    *,
    ctx: project_loader.ProjectContext,
    http_root: Path,
    target_envs: Sequence[str],
    discovered_targets: Mapping[str, Sequence[tuple[str, Path]]] | None = None,
    status_dirs: Mapping[str, Path] | None = None,
    allow_sim_sources: bool = False,
    defer_raise: bool = False,
) -> dict[str, list[dict[str, object]]] | tuple[dict[str, list[dict[str, object]]], list[str], dict[str, str], bool]:
    project_dir = ctx.project_dir
    if discovered_targets is None or status_dirs is None:
        discovered_targets, status_dirs = _discover_validation_targets(
            ctx=ctx, http_root=http_root, target_envs=target_envs
        )

    eth_post_script = http_root / "ethernet/monitor/post-collect.py"
    ib_post_script = http_root / "infiniband/monitor/post-collect.py"
    nvl_post_script = http_root / "nvlink/monitor/post-collect.py"

    def _run_domain(dom: str) -> tuple[list[dict[str, object]], list[dict[str, object]], str | None]:
        dom_reports: list[dict[str, object]] = []
        dom_traces: list[dict[str, object]] = []
        dom_errs: list[str] = []
        st_dir = status_dirs[dom]
        for env_name, arch_path in discovered_targets.get(dom, ()):
            if dom in {"eth", "spx"}:
                cmd = [
                    sys.executable, "-B", str(eth_post_script),
                    *(["--network", "spx"] if dom == "spx" else []),
                    "--archive", str(arch_path),
                    "--scope", env_name,
                    "--project-dir", str(project_dir),
                    "--status-dir", str(st_dir),
                    "--no-p2p-convert",
                    "--topology-only",
                ]
            elif dom == "ib":
                cmd = [
                    sys.executable, "-B", str(ib_post_script),
                    "--archive", str(arch_path),
                    "--project-dir", str(project_dir),
                    "--status-dir", str(st_dir),
                    "--topology-only",
                ]
            else:
                cmd = [
                    sys.executable, "-B", str(nvl_post_script),
                    "--archive", str(arch_path),
                    "--scope", env_name,
                    "--project-dir", str(project_dir),
                    "--status-dir", str(st_dir),
                    "--no-p2p-convert",
                    "--topology-only",
                ]
            label = f"{dom}-post-collect({env_name})"
            comp, trace_ev = _run_local_post_collect(
                cmd,
                cwd=http_root,
                label=label,
                record_trace=False,
                allow_sim_sources=allow_sim_sources,
                raise_on_nonzero=False,
            )
            dom_traces.append(trace_ev)
            if comp.returncode != 0:
                tail = "\n".join((comp.stderr or comp.stdout or "").splitlines()[-12:])
                dom_errs.append(f"{label} 返回退出码 {comp.returncode}：\n{tail}".rstrip())
            dom_reports.append({
                "environment": env_name,
                "archive": str(arch_path),
                "returncode": int(comp.returncode),
                "latest_b": str(st_dir / "latest-b.json") if (st_dir / "latest-b.json").is_file() else None,
            })
        return dom_reports, dom_traces, ("; ".join(dom_errs) if dom_errs else None)

    reports: dict[str, list[dict[str, object]]] = {"eth": [], "spx": [], "ib": [], "nvl": []}
    active_domains = [d for d in ("eth", "spx", "ib", "nvl") if discovered_targets.get(d)]
    if not active_domains:
        if defer_raise:
            return reports, [], {}, True
        return reports

    succeeded_domains: list[str] = []
    failed_errors: dict[str, str] = {}
    all_traces: list[dict[str, object]] = []

    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="topo-refresh") as pool:
        future_by_dom = {dom: pool.submit(_run_domain, dom) for dom in active_domains}
        for dom in active_domains:
            fut = future_by_dom[dom]
            try:
                dom_reps, dom_tr, dom_err = fut.result()
                all_traces.extend(dom_tr)
                if dom_err is not None or any(int(r.get("returncode", 1)) != 0 for r in dom_reps):
                    failed_errors[dom] = dom_err or f"{dom} child exited non-zero"
                else:
                    reports[dom] = dom_reps
                    succeeded_domains.append(dom)
            except Exception as exc:
                failed_errors[dom] = str(exc)

    for tr in all_traces:
        _record_trace_subprocess(
            tr["cmd"],  # type: ignore[arg-type]
            returncode=tr["returncode"],  # type: ignore[arg-type]
            elapsed_ms=tr["elapsed_ms"],  # type: ignore[arg-type]
            timed_out=bool(tr["timed_out"]),
            error=tr["error"],  # type: ignore[arg-type]
            name=str(tr["name"]),
        )

    all_rc_zero = (not failed_errors) and all(int(tr.get("returncode", 1)) == 0 for tr in all_traces)
    if defer_raise:
        return reports, succeeded_domains, failed_errors, all_rc_zero

    if not all_rc_zero:
        err_summary = "; ".join(f"{d}: {msg}" for d, msg in failed_errors.items())
        raise PartialRefreshError(
            f"[partial_refresh_failed] 多网并行验证重算部分失败（成功={succeeded_domains}, 失败={list(failed_errors)}）：{err_summary}",
            failed_domains=list(failed_errors),
            succeeded_domains=succeeded_domains,
            reason="domain_post_collect_failed",
        )

    return reports


def _emit_progress(as_json: bool, step: int, total: int, message: str) -> None:
    if not as_json:
        sys.stdout.write(f"[{step}/{total}] {message}\n")
        sys.stdout.flush()


def _is_stat_writable_by_nonroot(st: os.stat_result, euid: int, groups: set[int]) -> bool:
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid == euid:
        return bool(mode & stat.S_IWUSR)
    if st.st_gid in groups:
        return bool(mode & stat.S_IWGRP)
    return bool(mode & stat.S_IWOTH)


def _monitor_dir_requires_sudo(mon_dir: Path) -> bool:
    euid = os.geteuid()
    if euid == 0 or not mon_dir.is_dir():
        return False
    try:
        mon_st = mon_dir.stat()
    except OSError:
        return False
    try:
        groups = {os.getegid(), *os.getgroups()}
    except OSError:
        groups = {os.getegid()}

    if mon_st.st_uid == 0 and not _is_stat_writable_by_nonroot(mon_st, euid, groups):
        return True
    if not os.access(mon_dir, os.W_OK | os.X_OK):
        return True

    for child_name in (".generate-monitor-html.lock", "monitor.html"):
        child = mon_dir / child_name
        if os.path.lexists(child):
            try:
                cst = child.stat()
                if cst.st_uid == 0 and not _is_stat_writable_by_nonroot(cst, euid, groups):
                    return True
                if not os.access(child, os.W_OK):
                    return True
            except OSError:
                pass
    return False


def _project_monitor_inventories(project: Path) -> tuple[Path, Path, Path]:
    if (project / ".devices-classified.json").is_file():
        from tools.inventory_subset import network_path
        return tuple(network_path(project, project, name) for name in ("eth.csv","ib.csv","nvsw.csv"))
    master = project / "02-devices_config.csv"
    ib = project / "ib.csv"
    return master, ib if ib.is_file() else master, master


def _refresh_monitor_html(
    *,
    ctx: project_loader.ProjectContext,
    http_root: Path,
    effective_scope: str,
    log_sink: io.StringIO,
    warnings_out: list[str] | None = None,
) -> Path | None:
    html_script = http_root / "monitor/generate-monitor-html.py"
    if not html_script.is_file():
        return None

    project_dir = ctx.project_dir
    try:
        active_proj = project_contract.active_project_dir(http_root)
    except Exception:
        active_proj = None

    mon_p2p_link = http_root / "monitor/99-output-p2p"
    is_active_bound = (
        active_proj is not None
        and active_proj.resolve() == project_dir.resolve()
        and mon_p2p_link.is_dir()
        and mon_p2p_link.resolve() == (project_dir / "99-output-p2p").resolve()
    )

    fallback_warn: str | None = None
    if is_active_bound:
        cmd = [
            sys.executable,
            "-B",
            str(html_script),
            "--scope",
            effective_scope,
            "--no-p2p-convert",
        ]
        mon_dir = http_root / "monitor"
        if not _monitor_dir_requires_sudo(mon_dir):
            _run_local_post_collect(cmd, cwd=http_root, label="generate-monitor-html")
            out_html = mon_dir / "monitor.html"
            return out_html if out_html.is_file() else None

        is_tty = bool(sys.stdin is not None and sys.stdin.isatty())
        sudo_cmd = ["sudo", *cmd] if is_tty else ["sudo", "-n", *cmd]
        child_env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "HTTP_ZTP_ETH_HANDOFF": "foreground",
            "HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY": "1",
            "HTTP_TOPOLOGY_REFRESH_DEFER_HTML": "1",
        }
        t0 = time.monotonic()
        sudo_ok = False
        try:
            completed = subprocess.run(
                sudo_cmd,
                cwd=str(http_root),
                env=child_env,
                stdin=None if is_tty else subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            _record_trace_subprocess(sudo_cmd, returncode=completed.returncode, elapsed_ms=elapsed_ms, name="sudo-generate-monitor-html")
            sudo_ok = completed.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            _record_trace_subprocess(sudo_cmd, returncode=1, elapsed_ms=elapsed_ms, error=exc, name="sudo-generate-monitor-html")
            sudo_ok = False

        if sudo_ok:
            out_html = mon_dir / "monitor.html"
            return out_html if out_html.is_file() else None

        fallback_warn = (
            f"[WARN] {mon_dir} 归属 root 且当前会话无法执行 sudo -n，"
            f"已回退输出至项目目录 {project_dir / '99-output-monitor/monitor.html'}"
        )
        if warnings_out is not None:
            warnings_out.append(fallback_warn)

    # Standalone / non-active project `-p <proj>` (or root `monitor/` sudo fallback):
    # render into `<project>/99-output-monitor/monitor.html` so `<http_root>/monitor` requires zero write access!
    mon_out_root = project_dir / "99-output-monitor"
    mon_out_root.mkdir(parents=True, exist_ok=True)
    target_html = mon_out_root / "monitor.html"
    html_mod = _load_script_module("_http_dyn1_html_generator", html_script)

    eth_mon = mon_out_root / "ethernet"
    ib_mon = mon_out_root / "infiniband"
    nvl_mon = mon_out_root / "nvlink"
    nvl_status = (
        nvl_mon / "nvsw-status"
        if (nvl_mon / "nvsw-status").is_dir() or not (nvl_mon / "nvl-status").is_dir()
        else nvl_mon / "nvl-status"
    )
    dev_csv = project_dir / "02-devices_config.csv"
    eth_csv, ib_csv, nv_csv = _project_monitor_inventories(project_dir)
    global_yaml = project_dir / "01-global.yaml"
    overrides: dict[str, object] = {
        "BASE_DIR": mon_out_root,
        "GLOBAL_FILE": global_yaml,
        "DEVICES_CSV": dev_csv,
        "ETH_LOG": eth_csv,
        "IB_LOG": ib_csv,
        "NV_LOG": nv_csv,
        "ACTIVE_AIR_JSON": project_dir / "99-output-p2p/p2p-air.json",
        "P2P_OUTPUT_DIR": project_dir / "99-output-p2p",
        "P2P_INPUT_LINK": project_dir / "p2p.xlsx",
        "ZTP_STATUS_DIR": project_dir / "99-output-ztp",
        "ETH_MON_DIR": eth_mon,
        "IB_MON_DIR": ib_mon,
        "NV_MON_DIR": nvl_mon,
        "ETH_INFO_DIR": eth_mon / "eth-info",
        "ETH_STATUS_DIR": eth_mon / "eth-status",
        "SPX_LINK_DIR": eth_mon / "eth_spx-link",
        "SPX_LOG": dev_csv,
        "SPX_MON_DIR": mon_out_root / "spectrumX",
        "SPX_STATUS_DIR": mon_out_root / "spectrumX/spx-status",
        "SPX_INFO_DIR": mon_out_root / "spectrumX/spx-info",
        "COMPUTE_LINK_DIR": mon_out_root / "spectrumX/spx-link",
        "BCM_STATUS_DIR": eth_mon / "bcm-status",
        "MINERVA_STATUS_DIR": mon_out_root / "spectrumX/minerva-status",
        "IB_INFO_DIR": ib_mon / "ib-info",
        "IB_STATUS_DIR": ib_mon / "ib-status",
        "IBL_LINK_DIR": ib_mon / "ib-link",
        "UFM_INFO_DIR": ib_mon / "ufm-info",
        "UFM_STATUS_DIR": ib_mon / "ufm-status",
        "NV_INFO_DIR": nvl_mon / "nvsw-info",
        "NV_STATUS_DIR": nvl_status,
        "NVL_LINK_DIR": nvl_mon / "nvsw-link",
        "_DEFAULT_STATUS_DIRS": {
            "eth": eth_mon / "eth-status",
            "spx": mon_out_root / "spectrumX/spx-status",
            "bcm": eth_mon / "bcm-status",
            "minerva": mon_out_root / "spectrumX/minerva-status",
            "ib": ib_mon / "ib-status",
            "ufm": ib_mon / "ufm-status",
            "nvl": nvl_status,
        },
        "OUTPUT": target_html,
        "LOG_FILE": mon_out_root / "generate-monitor.log",
        "GENERATION_LOCK": mon_out_root / ".generate-monitor-html.lock",
    }
    if hasattr(html_mod, "load_display_timezone"):
        overrides["DISPLAY_TZ"] = html_mod.load_display_timezone(global_yaml)
    saved: dict[str, object] = {}
    for attr, val in overrides.items():
        if hasattr(html_mod, attr):
            saved[attr] = getattr(html_mod, attr)
            setattr(html_mod, attr, val)
    try:
        with redirect_stdout(log_sink), redirect_stderr(log_sink):
            html_mod.main(effective_scope, convert_p2p=False)
    finally:
        for attr, old_val in saved.items():
            setattr(html_mod, attr, old_val)
    return target_html if target_html.is_file() else None


def run_topology_refresh(
    *,
    project: str | Path | None = None,
    scope: str = "auto",
    as_json: bool = False,
    argv: list[str] | None = None,
    http_root: str | Path | None = None,
    allow_sim_sources: bool = False,
) -> int:
    """Execute sudo-free topology & host validation baseline hot refresh (`DYN-1`)."""
    started_mono = time.monotonic()
    root = Path(http_root).resolve() if http_root is not None else HTTP_ROOT.resolve()
    eff_argv = list(argv) if argv is not None else [str(Path(__file__).resolve())]
    eff_allow_sim = bool(allow_sim_sources or os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1")

    try:
        resolved_proj = project_loader.resolve_project_dir(
            cli_project=project,
            caller_file=__file__ if http_root is None else str(root / "tools/topology_refresh.py"),
            http_root=root,
        )
        _install_entrypoint_trace(eff_argv, project_dir=resolved_proj, http_root=root)

        with _trace_stage("load_and_validate_inputs", project=resolved_proj.name):
            _emit_progress(as_json, 1, 4, f"加载并校验项目输入 (project={resolved_proj.name})...")
            ctx = project_loader.load_project_context(
                cli_project=resolved_proj,
                http_root=root,
                allow_missing_subnets=True,
            )
            host_ifaces_info = _validate_aliases_and_host_interfaces(
                ctx,
                allow_sim_sources=eff_allow_sim,
            )
            duplicate_warnings = host_ifaces_info.get("duplicate_mac_warnings", [])
            for warning in duplicate_warnings:
                print(f"[WARN] {project_contract.HOST_INTERFACES_FILENAME} {warning}", file=sys.stderr)
            rel_doc, rel_stat = _read_current_release_readonly(ctx.project_dir)
            effective_scope, target_envs = _resolve_effective_scope(scope, ctx, rel_doc)

        out_p2p = ctx.project_dir / "99-output-p2p"
        log_sink = io.StringIO()

        with _acquire_refresh_locks(out_p2p) as downgrade_report_lock:
            prev_snapshot = _read_previous_snapshot(out_p2p)
            pre_eth_artifacts = _snapshot_eth_config_artifacts(out_p2p)

            with _trace_stage("convert_p2p_and_provenance", scope=effective_scope):
                _emit_progress(as_json, 2, 4, f"转换/校验 P2P 拓扑与来源绑定 (scope={effective_scope})...")
                topo_artifacts = _refresh_project_topology_artifacts(
                    ctx=ctx,
                    http_root=root,
                    effective_scope=effective_scope,
                    log_sink=log_sink,
                    prev_snapshot=prev_snapshot,
                )
                post_eth_artifacts = _snapshot_eth_config_artifacts(out_p2p)
                drift_notice, drift_details, updated_baselines = _evaluate_config_drift(
                    ctx=ctx,
                    current_release_doc=rel_doc,
                    current_release_stat=rel_stat,
                    prev_snapshot=prev_snapshot,
                    pre_eth_artifacts=pre_eth_artifacts,
                    post_eth_artifacts=post_eth_artifacts,
                    p2p_info=topo_artifacts.get("p2p") if isinstance(topo_artifacts.get("p2p"), Mapping) else None,
                )

            discovered_targets, status_dirs = _discover_validation_targets(
                ctx=ctx,
                http_root=root,
                target_envs=target_envs,
            )
            frozen_before, frozen_digest, _aliases_before = _capture_frozen_input_snapshot(
                project_dir=ctx.project_dir,
                target_archives=discovered_targets,
            )

            # Downgrade `.report-writer.lock` `LOCK_EX -> LOCK_SH` while keeping `.topology-refresh.lock` `LOCK_EX`
            downgrade_report_lock()

            with _trace_stage("recompute_validation_reports", scope=effective_scope):
                _emit_progress(as_json, 3, 4, "冻结输入快照并多网并行重算验证报告 (--topology-only)...")
                join_result = _refresh_local_validation_reports(
                    ctx=ctx,
                    http_root=root,
                    target_envs=target_envs,
                    discovered_targets=discovered_targets,
                    status_dirs=status_dirs,
                    allow_sim_sources=eff_allow_sim,
                    defer_raise=True,
                )
                assert isinstance(join_result, tuple)
                validation_reports, succeeded_domains, failed_errors, all_rc_zero = join_result

                # Post-join gate: FIRST verify frozen input snapshot did not mutate AND all child rcs == 0
                # BEFORE invoking generate-monitor-html.py or committing active-topology-snapshot.json!
                frozen_mid, frozen_mid_digest, aliases_after = _capture_frozen_input_snapshot(
                    project_dir=ctx.project_dir,
                    target_archives=discovered_targets,
                )
                if frozen_mid != frozen_before or frozen_mid_digest != frozen_digest:
                    raise PartialRefreshError(
                        "[partial_refresh_failed] 刷新期间检测到项目拓扑/采集输入被并发修改，拒绝刷新 monitor.html 或发布跨代混杂快照",
                        failed_domains=list(failed_errors),
                        succeeded_domains=succeeded_domains,
                        reason="inputs_mutated_during_refresh",
                    )
                if failed_errors or not all_rc_zero:
                    err_summary = "; ".join(f"{d}: {msg}" for d, msg in failed_errors.items())
                    raise PartialRefreshError(
                        f"[partial_refresh_failed] 多网并行验证重算部分失败（成功={succeeded_domains}, 失败={list(failed_errors)}）：{err_summary}",
                        failed_domains=list(failed_errors),
                        succeeded_domains=succeeded_domains,
                        reason="domain_post_collect_failed",
                    )

            with _trace_stage("refresh_monitor_html", scope=effective_scope):
                _emit_progress(as_json, 4, 4, "刷新监控面板 monitor.html 并提交同代拓扑快照...")
                html_warns: list[str] = []
                html_path = _refresh_monitor_html(
                    ctx=ctx,
                    http_root=root,
                    effective_scope=effective_scope,
                    log_sink=log_sink,
                    warnings_out=html_warns,
                )
                for html_warn in html_warns:
                    if not as_json:
                        sys.stdout.write(f"{html_warn}\n")
                        sys.stdout.flush()

            frozen_final, frozen_final_digest, final_aliases = _capture_frozen_input_snapshot(
                project_dir=ctx.project_dir,
                target_archives=discovered_targets,
            )
            if frozen_final != frozen_before or frozen_final_digest != frozen_digest:
                raise PartialRefreshError(
                    "[partial_refresh_failed] [stale_or_mutated_during_html_refresh] "
                    "生成面板期间检测到项目输入被并发修改：monitor.html/域包可能已写出而 "
                    "active-topology-snapshot.json 已阻断提交并保留上一代，请待输入稳定后重新执行 topology_refresh.py",
                    failed_domains=[],
                    succeeded_domains=[d for d in ("eth", "spx", "ib", "nvl") if validation_reports.get(d)],
                    reason="stale_or_mutated_during_html_refresh",
                    risk_flag="stale_or_mutated_during_html_refresh",
                    html_published_before_abort=(html_path is not None),
                    active_topology_snapshot_preserved=True,
                )

            snap_file = _publish_active_topology_snapshot(
                ctx=ctx,
                effective_scope=effective_scope,
                topo_artifacts=topo_artifacts,
                host_ifaces_info=host_ifaces_info,
                release_baselines=updated_baselines,
                aliases_snap=final_aliases,
                input_snapshot_sha256=frozen_digest,
            )

        elapsed_ms = max(0, int((time.monotonic() - started_mono) * 1000))
        p2p_info_out = topo_artifacts.get("p2p") if isinstance(topo_artifacts.get("p2p"), Mapping) else None
        payload = {
            "schema": TOPOLOGY_REFRESH_SCHEMA,
            "schema_version": 1,
            "ok": True,
            "status": "ok",
            "project": ctx.project_dir.name,
            "project_dir": str(ctx.project_dir),
            "scope": effective_scope,
            "target_environments": list(target_envs),
            "elapsed_ms": elapsed_ms,
            "input_snapshot_sha256": frozen_digest,
            "p2p_workbook": dict(p2p_info_out) if p2p_info_out is not None else None,
            "p2p_conversion_reused": bool(topo_artifacts.get("p2p_conversion_reused", False)),
            "topology_artifacts": {
                **topo_artifacts,
                "active_topology_snapshot": str(snap_file),
            },
            "validation_reports": validation_reports,
            "monitor_html": str(html_path) if html_path is not None else None,
            "issue_tracker_sync_invoked": False,
            "duplicate_mac_warnings": duplicate_warnings,
            "config_drift_notice": drift_notice,
            "config_drift_details": drift_details,
        }

        if as_json:
            sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        else:
            sys.stdout.write(
                f"[OK] 拓扑与验证基准热刷新完成：project={ctx.project_dir.name}, "
                f"scope={effective_scope}, elapsed={elapsed_ms}ms\n"
            )
            if p2p_info_out is not None:
                cache_tag = " [cached]" if topo_artifacts.get("p2p_conversion_reused") else ""
                sys.stdout.write(
                    f"  - P2P Workbook : {p2p_info_out['name']} (sha256={p2p_info_out['sha256']}){cache_tag}\n"
                )
                if p2p_info_out.get("unbound_newer_notice"):
                    sys.stdout.write(f"  {p2p_info_out['unbound_newer_notice']}\n")
            if topo_artifacts.get("lldpq_dot"):
                sys.stdout.write(f"  - ETH DOT      : {topo_artifacts['lldpq_dot']['path']}\n")  # type: ignore[index]
            if topo_artifacts.get("ib_cvt"):
                sys.stdout.write(f"  - IB CVT       : {topo_artifacts['ib_cvt']['path']}\n")  # type: ignore[index]
            if topo_artifacts.get("location_json"):
                sys.stdout.write(f"  - Location JSON: {topo_artifacts['location_json']['path']}\n")  # type: ignore[index]
            sys.stdout.write(
                f"  - Reports      : eth={len(validation_reports['eth'])}, "
                f"spx={len(validation_reports.get('spx', ()))}, ib={len(validation_reports['ib'])}, nvl={len(validation_reports['nvl'])}\n"
            )
            if html_path is not None:
                sys.stdout.write(f"  - Monitor HTML : {html_path}\n")
            if drift_notice:
                sys.stdout.write(f"{drift_details['notice']}\n")
        return 0
    except PartialRefreshError as exc:
        if as_json:
            err_doc: dict[str, Any] = {
                "schema": TOPOLOGY_REFRESH_SCHEMA,
                "schema_version": 1,
                "ok": False,
                "status": exc.status,
                "reason": exc.reason,
                "failed_domains": exc.failed_domains,
                "succeeded_domains": exc.succeeded_domains,
                "active_topology_snapshot_preserved": exc.active_topology_snapshot_preserved,
                "html_published_before_abort": exc.html_published_before_abort,
                "error": str(exc),
            }
            if exc.risk_flag is not None:
                err_doc["risk_flag"] = exc.risk_flag
            sys.stdout.write(json.dumps(err_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1
    except ValueError as exc:
        if as_json:
            err_doc = {
                "schema": TOPOLOGY_REFRESH_SCHEMA,
                "schema_version": 1,
                "ok": False,
                "error": str(exc),
            }
            sys.stdout.write(json.dumps(err_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 2 if isinstance(exc, project_loader.ProjectResolutionError) is False and "--scope" in str(exc) else 1
    except Exception as exc:
        if as_json:
            err_doc = {
                "schema": TOPOLOGY_REFRESH_SCHEMA,
                "schema_version": 1,
                "ok": False,
                "error": str(exc),
            }
            sys.stdout.write(json.dumps(err_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        description=(
            "免 sudo 2 秒拓扑转换与连线验证基准热刷新工具（重签 99-output-p2p/ DOT/CVT/location.json "
            "与 worker 快照，并基于磁盘最新采集归档本地更新验证报告与 monitor.html，零服务中断、不触碰 latest_yaml）。"
        ),
        epilog=HELP_EPILOG,
    )
    cli_args.reject_retired_flag(parser, "--type", "--scope")
    cli_args.add_project_arg(parser)
    cli_args.add_scope_arg(parser, choices=("auto", "all", "prod", "air"), default="auto")
    parser.add_argument(
        "--allow-sim-sources",
        dest="allow_sim_sources",
        action="store_true",
        default=False,
        help=(
            "允许启用 04-host-interfaces.csv 中的 oem_lom_sim / *_sim 仿真来源行并透传 HTTP_ALLOW_SIM_SOURCES=1 给子进程。 "
            "取值格式：布尔开关（无参数值）。 "
            "默认行为：默认关闭，生产预检与多网重算严格拒绝仿真来源。 "
            "约束：仅用于离线仿真测试环境，严禁在生产物理环境启用。"
        ),
    )
    cli_args.add_json_arg(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    _install_entrypoint_trace(["topology_refresh.py", *effective_argv], http_root=HTTP_ROOT)
    args = build_parser().parse_args(effective_argv)
    return run_topology_refresh(
        project=args.project,
        scope=args.scope or "auto",
        as_json=bool(args.json),
        argv=["topology_refresh.py", *effective_argv],
        allow_sim_sources=bool(args.allow_sim_sources),
    )


if __name__ == "__main__":
    raise SystemExit(main())
