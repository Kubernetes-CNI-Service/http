#!/usr/bin/env python3
"""Single/Multi-Device DOA/RMA Replacement & Identity Remediation Engine (`v3.1.23` `DYN-3` + `FB10-D4`).

Implements:
1. Unified CLI via `tools/cli_args.py` (`allow_abbrev=False`, zero `-v/--verbose`,
   retired-flag exit `2`, `--help` zero side effects):
   `python3 tools/device_lifecycle.py replace --devices <host[,host2]> [-p/--project PROJECT] [--plan | --apply] [--reset-state] [-y/--yes] [--json]`
2. Frozen Cross-Lane API for `DAY0-Prepare/11-load.py --replace-device` (`WT-23-1B`):
   `run_replace_device(*, devices, project=None, plan_only=False, auto_yes=False, reset_state=False, as_json=False, ...)`
   and `main(argv=None) -> int`.
3. Lazy fail-open `exec_trace.install_entrypoint_trace(__file__, argv)` integration (`ET-2`).
4. Four Identity-Change Classification Modes & Anti-Damage Rules:
   - Mode A (`MAC_A -> MAC_B`, pure MAC), Mode B (`SN_A -> SN_B`, pure SN),
     Mode C (`MAC_A+SN_A -> MAC_B+SN_B`, dual-key hardware replacement): full 5-step pipeline.
   - Mode D (second-key enrichment `SN_A -> MAC_A+SN_A` / `MAC_A -> MAC_A+SN_A` or zero-history
     pre-boot typo fix): updates `latest_yaml/` + DHCP + `current-release.json` ONLY, preserving
     healthy `known_hosts` and `device-state.json` unless `--reset-state` is passed.
   - Conflict hard-block (`rc != 0`, 0 writes): duplicate `new_mac`/`new_sn` across inventory or
     contradictory partial dual-key edit against a live hardware receipt.
5. Five-Step Idempotent Re-Entrant Pipeline inside `deployment_lock` (`FB10-D4`):
   - Freezes BOTH `(old_mac, old_sn, old_gen)` AND `(new_mac, new_sn, target_csv_sha256, target_release_id, effective_at)`
     in `0600` `99-output-ztp/replaced-history/<ts>-<host>/replace-journal.json`.
   - Marks each step bit `True` ONLY after an independent post-condition disk check passes.
   - Detects `B -> C` target edits during `jump_pending` / incomplete runs, marking `A -> B`
     `"superseded_by_new_target"` without wiping `C`'s new mappings or receipts.
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import importlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
HTTP_ROOT = SCRIPT_DIR.parent
for _path_cand in (str(HTTP_ROOT), str(SCRIPT_DIR)):
    if _path_cand not in sys.path:
        sys.path.insert(0, _path_cand)

import cli_args  # noqa: E402

JOURNAL_SCHEMA_VERSION = 1
REPLACEMENTS_SCHEMA_VERSION = 1
LIFECYCLE_REPORT_SCHEMA = "http-device-lifecycle-replace-v1"

CUMULUS_SWITCH_TYPES = frozenset({"eth", "eth_spx", "spx", "air"})
NVOS_SWITCH_TYPES = frozenset({"ib", "nvl"})
REPLACEABLE_SWITCH_TYPES = CUMULUS_SWITCH_TYPES | NVOS_SWITCH_TYPES

TERMINAL_JOURNAL_STATUSES = frozenset({
    "completed",
    "superseded_by_new_target",
    "superseded",
    "aborted",
    "cancelled",
})

_BRACKET_HOST_PORT_RE = re.compile(r"^\[([^\[\]]+)\]:(\d+)$")
_DHCP_HOST_OPEN_RE = re.compile(r"^\s*host\s+([A-Za-z0-9._-]+)\s*\{\s*$")
_DHCP_HOST_NAME_OPT_RE = re.compile(r'option\s+host-name\s+"([^"]+)"\s*;')
_DHCP_HW_ETH_RE = re.compile(r"hardware\s+ethernet\s+([0-9A-Fa-f:.-]+)\s*;")
_DHCP_OPT61_SN_RE = re.compile(r'option\s+dhcp-client-identifier\s+"NVOS##([^"]+)"\s*;')
_DHCP_FIXED_ADDR_RE = re.compile(r"fixed-address\s+([0-9.]+)\s*;")


def _scoped_device_key(device_type: str, hostname: str) -> tuple[str, str, str]:
    from tools import device_identity

    dtype = str(device_type or "eth").strip().casefold()
    env_tag = "air" if dtype == "air" else "prod"
    return (env_tag, device_identity.device_network_from_type(dtype), device_identity.short_key(hostname))

_SWITCH_STATUS_MOD_CACHE: Any = None

HELP_EPILOG = """
示例：
  # 只读预览单机或多机换机/身份补全分类计划（零写入）
  python3 tools/device_lifecycle.py replace --devices ib-leaf-01 --plan

  # 执行 DOA/RMA 换机五步幂等清障流水线（支持主机名范围表达式）
  sudo python3 tools/device_lifecycle.py replace --devices eth-leaf-01,ib-leaf-0[1-2] -p <project> --apply -y

  # 对同机补录第二标识（Mode D）显式强制重置 known_hosts 与开局状态并以 JSON 输出
  sudo python3 tools/device_lifecycle.py replace --devices ib-leaf-01 -p <project> --apply --reset-state -y --json
"""


class DeviceLifecycleError(RuntimeError):
    """Raised when validation, conflict gates, ownership checks, or pipeline steps fail."""


def _reject_json_nan(constant: str) -> None:
    raise ValueError(f"JSON constant {constant!r} is not permitted")


def _parse_iso_utc(value: str | datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    if isinstance(value, datetime):
        dt = value.astimezone(timezone.utc) if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.replace(microsecond=0)
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise DeviceLifecycleError("时间戳字符串不能为空")
        norm = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        try:
            dt = datetime.fromisoformat(norm)
        except ValueError as exc:
            raise DeviceLifecycleError(f"无效的 ISO-8601 时间戳：{value!r}") from exc
        dt = dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        return dt.replace(microsecond=0)
    raise DeviceLifecycleError(f"不支持的时间戳类型：{type(value).__name__}")


def _format_iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_compact_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y%m%dT%H%M%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_host_slug(hostname: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", hostname.strip()).strip("-")
    return cleaned or "device"


def _ensure_private_dir(path: Path, *, mode: int = 0o700) -> Path:
    if os.path.lexists(path):
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise DeviceLifecycleError(f"路径必须是普通目录（拒绝软链接或非目录）：{path}")
        if st.st_uid == os.geteuid() and (stat.S_IMODE(st.st_mode) & 0o077) != 0 and mode == 0o700:
            os.chmod(path, 0o700)
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    os.mkdir(path, mode)
    if mode == 0o700:
        os.chmod(path, 0o700)
    return path


def _atomic_write_bytes(target: Path, data: bytes, *, mode: int = 0o600) -> Path:
    if os.path.lexists(target) and target.is_symlink():
        raise DeviceLifecycleError(f"拒绝覆盖软链接目标：{target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=os.fspath(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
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
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(os.fspath(target.parent), dir_flags)
    except OSError:
        dir_fd = -1
    if dir_fd >= 0:
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)
    return target


def _atomic_write_json(
    target: Path,
    payload: object,
    *,
    mode: int = 0o600,
    compact_ascii: bool = False,
) -> Path:
    if compact_ascii:
        text = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        return _atomic_write_bytes(target, text.encode("ascii"), mode=mode)
    text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
    return _atomic_write_bytes(target, text.encode("utf-8"), mode=mode)


def _atomic_symlink(link_path: Path, target_rel: str) -> None:
    if os.path.lexists(link_path) and not link_path.is_symlink():
        raise DeviceLifecycleError(f"拒绝将非软链接文件替换为软链接：{link_path}")
    tmp_link = link_path.parent / f".{link_path.name}.{secrets.token_hex(8)}.tmp"
    try:
        os.symlink(target_rel, tmp_link)
        os.replace(tmp_link, link_path)
    except BaseException:
        try:
            if os.path.lexists(tmp_link):
                os.unlink(tmp_link)
        except OSError:
            pass
        raise


import tempfile  # noqa: E402


def _register_all_retired_flags(parser: argparse.ArgumentParser) -> None:
    for flag, (repl, rsn) in cli_args.STANDARD_RETIRED_FLAGS.items():
        cli_args.reject_retired_flag(parser, flag, repl, reason=rsn)


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        prog="python3 tools/device_lifecycle.py",
        description=(
            "HTTP-ZTP 单机/多机 DOA/RMA 换机与身份纠错清障工具（支持纯 MAC、纯 SN、MAC+SN 双填换机与同机补录，"
            "五步幂等可重入流水线）。"
        ),
        epilog=HELP_EPILOG,
    )
    _register_all_retired_flags(parser)

    subparsers = parser.add_subparsers(dest="subcommand", required=True)
    p_replace = subparsers.add_parser(
        "replace",
        help="执行或预览设备身份更换（MAC / SN / MAC+SN）与已知主机密钥、ZTP 回执、监控及开局状态清障。",
        description="对指定交换机执行 DOA/RMA 换机清障或同机身份补全（Mode A/B/C/D）。",
        epilog=HELP_EPILOG,
    )
    _register_all_retired_flags(p_replace)

    cli_args.add_devices_arg(
        p_replace,
        required=True,
        help_extra="支持单台、逗号列表或范围表达式（如 eth-leaf-01,ib-leaf-0[1-2]）。",
    )
    cli_args.add_project_arg(p_replace)

    mode_group = p_replace.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--plan",
        action="store_true",
        dest="plan",
        help=(
            "只读预览每台目标设备的身份变更分类（Mode A/B/C/D）与拟执行清障步骤。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：未指定 --plan 时进入执行流程。"
            " 约束：与 --apply 互斥；预览模式零磁盘写入。"
        ),
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        dest="apply",
        help=(
            "显式声明执行换机/身份更新动作。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：未传 --plan 时默认执行（交互模式提示确认，批处理配合 -y/--yes）。"
            " 约束：与 --plan 互斥。"
        ),
    )
    p_replace.add_argument(
        "--reset-state",
        action="store_true",
        dest="reset_state",
        help=(
            "在形态 D（同机补录第二标识或预录入纠错）下显式强制清理 known_hosts 并重置开局/监控状态。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：形态 A/B/C 自动执行完整五步清障；形态 D 默认保留健康状态。"
            " 约束：不会绕过重复 MAC/SN 或实机回执冲突硬阻断。"
        ),
    )
    cli_args.add_yes_arg(p_replace)
    cli_args.add_json_arg(p_replace)
    return parser


def _infer_lock_and_trace_root(project_dir: Path) -> Path:
    resolved = project_dir.resolve()
    if resolved.parent.name == "DAY0-Prepare":
        return resolved.parent.parent.resolve()
    return HTTP_ROOT.resolve()


def _install_entrypoint_trace(
    argv: Sequence[str] | None,
    *,
    project_dir: Path | None = None,
) -> Any:
    try:
        import exec_trace

        eff_argv = [__file__, *(sys.argv[1:] if argv is None else list(argv))]
        http_root = _infer_lock_and_trace_root(project_dir) if project_dir is not None else HTTP_ROOT
        return exec_trace.install_entrypoint_trace(
            __file__,
            eff_argv,
            project_dir=project_dir,
            periodic=False,
            http_root=http_root,
        )
    except Exception:
        return None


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
    cmd: Sequence[object],
    *,
    returncode: int | None = None,
    elapsed_ms: int | None = None,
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


def _load_global_yaml_doc(global_path: Path) -> dict[str, Any]:
    if not global_path.is_file():
        raise DeviceLifecycleError(f"项目缺少全局配置文件：{global_path}")
    text = global_path.read_text(encoding="utf-8")
    try:
        pc = importlib.import_module("tools.project_contract")
        doc = pc.safe_load_global_yaml(text)
        if not isinstance(doc, dict):
            raise DeviceLifecycleError(f"{global_path}: 顶层必须是 YAML mapping")
        return doc
    except ModuleNotFoundError:
        schema_ver = 2
        m_ver = re.search(r"(?m)^\s*schema_version\s*:\s*(\d+)\s*$", text)
        if m_ver:
            schema_ver = int(m_ver.group(1), 10)
        m_addr = re.search(r"(?m)^\s*address\s*:\s*([^\s#]+)", text)
        m_port = re.search(r"(?m)^\s*port\s*:\s*(\d+)", text)
        return {
            "schema_version": schema_ver,
            "common": {
                "mgmt": {
                    "http": {
                        "address": m_addr.group(1).strip("'\"") if m_addr else "127.0.0.1",
                        "port": int(m_port.group(1), 10) if m_port else 80,
                    }
                }
            },
        }


def _extract_nvos_bootfile_url(global_doc: Mapping[str, Any]) -> str:
    common = global_doc.get("common") if isinstance(global_doc.get("common"), Mapping) else {}
    mgmt = common.get("mgmt") if isinstance(common, Mapping) and isinstance(common.get("mgmt"), Mapping) else {}  # type: ignore[union-attr]
    http_cfg = mgmt.get("http") if isinstance(mgmt, Mapping) and isinstance(mgmt.get("http"), Mapping) else {}  # type: ignore[union-attr]
    ztp_cfg = mgmt.get("ztp") if isinstance(mgmt, Mapping) and isinstance(mgmt.get("ztp"), Mapping) else {}  # type: ignore[union-attr]

    addr = str(http_cfg.get("address") or "127.0.0.1").strip()  # type: ignore[union-attr]
    port_raw = http_cfg.get("port", 80)  # type: ignore[union-attr]
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        port = 80
    prefix = str(ztp_cfg.get("ztp_url_prefix") or "/ztp").strip()  # type: ignore[union-attr]
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    prefix = prefix.rstrip("/")
    host_part = addr if port == 80 else f"{addr}:{port}"
    return f"http://{host_part}{prefix}/ztp-bootstrap_oob.sh"


def _resolve_default_operator_known_hosts() -> list[Path]:
    paths: list[Path] = []
    seen: set[Path] = set()
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if sudo_user and sudo_user != "root":
        try:
            pw_ent = pwd.getpwnam(sudo_user)
            cand = Path(pw_ent.pw_dir) / ".ssh/known_hosts"
            seen.add(cand)
            paths.append(cand)
        except KeyError:
            pass
    try:
        cur_home = Path.home() / ".ssh/known_hosts"
        if cur_home not in seen:
            seen.add(cur_home)
            paths.append(cur_home)
    except RuntimeError:
        pass
    return paths


def _normalize_mac_quiet(val: object) -> str:
    from tools import device_identity

    try:
        return device_identity.normalize_mac(str(val or ""))
    except ValueError:
        return ""


def _normalize_sn_quiet(val: object) -> str:
    from tools import device_identity

    try:
        return device_identity.normalize_sn(str(val or ""), allow_empty=True)
    except ValueError:
        return ""


@dataclass
class _ReceiptEvidence:
    path: Path
    category: str  # "applied" | "manual-config-sync" | "configuration-methods"
    archive_rel: Path
    mac: str
    sn: str
    state: str


def _collect_host_receipts(project_dir: Path, hostname: str) -> list[_ReceiptEvidence]:
    """Discover ZTP receipts belonging to `hostname` without matching prefix neighbors (`eth-leaf-010`)."""
    from tools import device_identity

    target_skey = device_identity.short_key(hostname)
    target_folded = hostname.strip().casefold()
    ztp_dir = project_dir / "99-output-ztp"
    found: list[_ReceiptEvidence] = []
    if not ztp_dir.is_dir():
        return found

    def _parse_receipt_meta(json_path: Path) -> tuple[str, str, str, str]:
        try:
            doc = json.loads(json_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        except (OSError, UnicodeDecodeError, ValueError):
            return "", "", "", ""
        if not isinstance(doc, Mapping):
            return "", "", "", ""
        r_host = str(doc.get("hostname") or doc.get("device") or "").strip()
        r_mac = _normalize_mac_quiet(
            doc.get("eth0_mac") or doc.get("mac") or doc.get("observed_mac") or doc.get("expected_mac")
        )
        r_sn = _normalize_sn_quiet(
            doc.get("sn") or doc.get("serial") or doc.get("observed_sn") or doc.get("expected_sn")
        )
        r_state = str(doc.get("state") or doc.get("status") or "").strip()
        return r_host, r_mac, r_sn, r_state

    # 1) `99-output-ztp/applied`
    applied_dir = ztp_dir / "applied"
    if applied_dir.is_dir() and not applied_dir.is_symlink():
        for entry in sorted(applied_dir.iterdir(), key=lambda p: p.name):
            if entry.is_symlink():
                continue
            if entry.is_file() and entry.suffix.lower() == ".json":
                r_host, r_mac, r_sn, r_state = _parse_receipt_meta(entry)
                if r_host:
                    if device_identity.short_key(r_host) != target_skey:
                        continue
                else:
                    if entry.stem.casefold() != target_folded and device_identity.short_key(entry.stem) != target_skey:
                        continue
                found.append(
                    _ReceiptEvidence(
                        path=entry,
                        category="applied",
                        archive_rel=Path("applied") / entry.name,
                        mac=r_mac,
                        sn=r_sn,
                        state=r_state,
                    )
                )
            elif entry.is_dir() and device_identity.short_key(entry.name) == target_skey:
                res_json = entry / "result.json"
                r_mac = r_sn = r_state = ""
                if res_json.is_file():
                    _, r_mac, r_sn, r_state = _parse_receipt_meta(res_json)
                found.append(
                    _ReceiptEvidence(
                        path=entry,
                        category="applied",
                        archive_rel=Path("applied") / entry.name,
                        mac=r_mac,
                        sn=r_sn,
                        state=r_state,
                    )
                )

    # 2) `99-output-ztp/manual-config-sync/<run>/<host>`
    mcs_root = ztp_dir / "manual-config-sync"
    if mcs_root.is_dir() and not mcs_root.is_symlink():
        for run_dir in sorted(mcs_root.iterdir(), key=lambda p: p.name):
            if run_dir.is_symlink() or not run_dir.is_dir() or run_dir.name.startswith("."):
                continue
            for dev_entry in sorted(run_dir.iterdir(), key=lambda p: p.name):
                if dev_entry.is_symlink() or not dev_entry.is_dir():
                    continue
                if device_identity.short_key(dev_entry.name) != target_skey:
                    continue
                res_json = dev_entry / "result.json"
                r_mac = r_sn = r_state = ""
                if res_json.is_file():
                    _, r_mac, r_sn, r_state = _parse_receipt_meta(res_json)
                found.append(
                    _ReceiptEvidence(
                        path=dev_entry,
                        category="manual-config-sync",
                        archive_rel=Path("manual-config-sync") / run_dir.name / dev_entry.name,
                        mac=r_mac,
                        sn=r_sn,
                        state=r_state,
                    )
                )

    # 3) `99-output-ztp/configuration-methods/<run_or_host>`
    cm_root = ztp_dir / "configuration-methods"
    if cm_root.is_dir() and not cm_root.is_symlink():
        for item in sorted(cm_root.iterdir(), key=lambda p: p.name):
            if item.is_symlink() or item.name.startswith("."):
                continue
            if item.is_file() and item.suffix.lower() == ".json":
                r_host, r_mac, r_sn, r_state = _parse_receipt_meta(item)
                if r_host and device_identity.short_key(r_host) == target_skey:
                    found.append(
                        _ReceiptEvidence(
                            path=item,
                            category="configuration-methods",
                            archive_rel=Path("configuration-methods") / item.name,
                            mac=r_mac,
                            sn=r_sn,
                            state=r_state,
                        )
                    )
            elif item.is_dir() and device_identity.short_key(item.name) == target_skey:
                res_json = item / "result.json"
                r_mac = r_sn = r_state = ""
                if res_json.is_file():
                    _, r_mac, r_sn, r_state = _parse_receipt_meta(res_json)
                found.append(
                    _ReceiptEvidence(
                        path=item,
                        category="configuration-methods",
                        archive_rel=Path("configuration-methods") / item.name,
                        mac=r_mac,
                        sn=r_sn,
                        state=r_state,
                    )
                )

    return found


def _receipt_matches_new_target(rec: _ReceiptEvidence, *, new_mac: str, new_sn: str) -> bool:
    """Return True ONLY when `rec` carries verified identity matching `(new_mac, new_sn)` (`FB10-D4`)."""
    if not rec.mac and not rec.sn:
        return False
    if rec.mac and (not new_mac or rec.mac != new_mac):
        return False
    if rec.sn and (not new_sn or rec.sn != new_sn):
        return False
    return bool((rec.mac and rec.mac == new_mac) or (rec.sn and rec.sn == new_sn))


def _collect_live_observed_pairs(
    project_dir: Path,
    hostname: str,
    receipts: Sequence[_ReceiptEvidence],
) -> list[tuple[str, str, str]]:
    """Collect `(live_mac, live_sn, source_desc)` hardware bindings from receipts and switch-status history."""
    from tools import device_identity

    target_skey = device_identity.short_key(hostname)
    pairs: list[tuple[str, str, str]] = []
    for rec in receipts:
        if rec.mac or rec.sn:
            pairs.append((rec.mac, rec.sn, str(rec.path)))

    mon_root = project_dir / "99-output-monitor"
    if mon_root.is_dir():
        for hist_file in sorted(mon_root.glob("*/*-status/*-device-status.json")):
            if hist_file.is_symlink() or not hist_file.is_file():
                continue
            try:
                doc = json.loads(hist_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            except (OSError, UnicodeDecodeError, ValueError):
                continue
            if not isinstance(doc, Mapping) or not isinstance(doc.get("devices"), list):
                continue
            for dev in doc["devices"]:
                if not isinstance(dev, Mapping):
                    continue
                dh = str(dev.get("hostname") or "").strip()
                if not dh or device_identity.short_key(dh) != target_skey:
                    continue
                if not dev.get("collected") and dev.get("last_known_snapshot") is None:
                    continue
                phys = dev.get("physical_identity")
                if isinstance(phys, Mapping):
                    omac = _normalize_mac_quiet(phys.get("observed_mac"))
                    osn = _normalize_sn_quiet(phys.get("observed_serial"))
                    if omac or osn:
                        pairs.append((omac, osn, str(hist_file)))
    return pairs


def _known_hosts_token_matches_endpoints(token: str, endpoints: Sequence[str]) -> bool:
    """Exact OpenSSH `known_hosts` token matcher (plain, `[host]:port`, and `|1|salt|sha1` HMAC)."""
    cleaned = token.strip()
    if not cleaned:
        return False
    if cleaned.startswith("!"):
        cleaned = cleaned[1:].strip()
        if not cleaned:
            return False

    if cleaned.startswith("|1|"):
        parts = cleaned.split("|")
        if len(parts) != 4 or parts[1] != "1":
            return False
        try:
            salt = base64.b64decode(parts[2], validate=True)
            target_digest = base64.b64decode(parts[3], validate=True)
        except (ValueError, base64.binascii.Error):
            return False
        if not salt or len(target_digest) != 20:
            return False
        probes: set[str] = set()
        for ep in endpoints:
            ep_s = ep.strip()
            if not ep_s:
                continue
            probes.add(ep_s)
            probes.add(ep_s.lower())
            probes.add(f"[{ep_s}]:22")
            probes.add(f"[{ep_s.lower()}]:22")
        for cand in probes:
            cand_digest = hmac.new(salt, cand.encode("utf-8"), hashlib.sha1).digest()
            if hmac.compare_digest(cand_digest, target_digest):
                return True
        return False

    ep_folded = {ep.strip().casefold() for ep in endpoints if ep.strip()}
    m_bracket = _BRACKET_HOST_PORT_RE.fullmatch(cleaned)
    if m_bracket is not None:
        return m_bracket.group(1).strip().casefold() in ep_folded
    return cleaned.casefold() in ep_folded


def _filter_known_hosts_text(raw_text: str, endpoints: Sequence[str]) -> tuple[str, int]:
    """Surgically strip only `endpoints` from `known_hosts` text, preserving neighbors & comments byte-for-byte."""
    if not raw_text or not endpoints:
        return raw_text, 0

    out_lines: list[str] = []
    removed_count = 0

    for line in raw_text.splitlines(keepends=True):
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith("#") or stripped in {"\n", "\r\n", "\r"}:
            out_lines.append(line)
            continue

        # Preserve trailing newline sequence (`\n` or `\r\n` or empty)
        line_ending = ""
        body = line
        if body.endswith("\r\n"):
            line_ending = "\r\n"
            body = body[:-2]
        elif body.endswith("\n") or body.endswith("\r"):
            line_ending = body[-1]
            body = body[:-1]

        # Handle optional `@cert-authority` / `@revoked` marker
        lead_ws_len = len(body) - len(body.lstrip(" \t"))
        lead_ws = body[:lead_ws_len]
        rem = body[lead_ws_len:]
        marker_prefix = ""
        if rem.startswith("@"):
            m_ws = re.match(r"^(@\S+[ \t]+)(.*)$", rem)
            if m_ws is None:
                out_lines.append(line)
                continue
            marker_prefix = m_ws.group(1)
            rem = m_ws.group(2)

        m_host_field = re.match(r"^(\S+)([ \t]+.+)$", rem)
        if m_host_field is None:
            out_lines.append(line)
            continue

        host_field = m_host_field.group(1)
        rest_of_line = m_host_field.group(2)

        if host_field.startswith("|1|"):
            if _known_hosts_token_matches_endpoints(host_field, endpoints):
                removed_count += 1
                continue
            out_lines.append(line)
            continue

        tokens = host_field.split(",")
        kept_tokens = [tok for tok in tokens if not _known_hosts_token_matches_endpoints(tok, endpoints)]
        if len(kept_tokens) == len(tokens):
            out_lines.append(line)
        elif not kept_tokens:
            removed_count += 1
        else:
            removed_count += len(tokens) - len(kept_tokens)
            out_lines.append(f"{lead_ws}{marker_prefix}{','.join(kept_tokens)}{rest_of_line}{line_ending}")

    return "".join(out_lines), removed_count


def _known_hosts_file_has_endpoints(path: Path, endpoints: Sequence[str]) -> bool:
    if not os.path.lexists(path) or path.is_symlink() or not path.is_file():
        return False
    try:
        raw = path.read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return True
    _, hits = _filter_known_hosts_text(raw, endpoints)
    return hits > 0


def _device_endpoints_for_known_hosts(dev_row: Any, aliases: Any = None) -> tuple[str, ...]:
    from tools import device_identity

    items: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        cleaned = str(val or "").strip()
        if not cleaned or cleaned.casefold() in {"na", "n/a", "-"}:
            return
        key = cleaned.casefold()
        if key not in seen:
            seen.add(key)
            items.append(cleaned)

    _add(dev_row.hostname)
    _add(device_identity.short_name(dev_row.hostname))
    _add(getattr(dev_row, "eth0_ip", ""))
    _add(getattr(dev_row, "eth1_ip", ""))
    if aliases is not None:
        canon_key = device_identity.normalize_alias_token(dev_row.hostname)
        for al in aliases.display_aliases.get(canon_key, ()):
            _add(al)
    return tuple(items)


def _has_any_runtime_history(
    project_dir: Path,
    hostname: str,
    endpoints: Sequence[str],
    kh_paths: Sequence[Path],
    receipts: Sequence[_ReceiptEvidence],
) -> bool:
    """Return True if `hostname` has any ZTP receipt, `known_hosts` pin, or non-initial bringup progress."""
    if receipts:
        return True
    for kh in kh_paths:
        if _known_hosts_file_has_endpoints(kh, endpoints):
            return True

    from tools import bringup_state as bs
    from tools import device_identity

    try:
        bdoc = bs.load_device_state(project_dir)
    except Exception:
        bdoc = None
    if isinstance(bdoc, Mapping) and isinstance(bdoc.get("devices"), Mapping):
        target_skey = device_identity.short_key(hostname)
        for bh, bentry in bdoc["devices"].items():
            if device_identity.short_key(str(bh)) != target_skey or not isinstance(bentry, Mapping):
                continue
            stages = bentry.get("stages")
            if isinstance(stages, Mapping):
                for st_obj in stages.values():
                    if isinstance(st_obj, Mapping):
                        if st_obj.get("state") in {"in-progress", "finished", "manual"} or int(st_obj.get("attempts") or 0) > 0:
                            return True
    return False


def _classify_identity_change(
    *,
    hostname: str,
    old_mac: str,
    old_sn: str,
    new_mac: str,
    new_sn: str,
    live_pairs: Sequence[tuple[str, str, str]],
    has_history: bool,
) -> str:
    """Classify `(old_mac, old_sn) -> (new_mac, new_sn)` into `mode_a | mode_b | mode_c | mode_d` or raise on conflict."""
    if not new_mac and not new_sn:
        raise DeviceLifecycleError(
            f"{hostname}: 新身份不能为空（02-devices_config.csv 中 eth0_mac 与 sn 不能同时为空）"
        )

    # Conflict gate against verified live dual-key hardware receipts / observations:
    for l_mac, l_sn, l_src in live_pairs:
        if l_mac and l_sn:
            # If one key still claims the old live hardware while the other key was changed to a different value,
            # that is a contradictory partial edit against live hardware!
            if new_mac and new_sn:
                mac_same = new_mac == l_mac
                sn_same = new_sn == l_sn
                if mac_same != sn_same:
                    raise DeviceLifecycleError(
                        f"{hostname}: 实机回执冲突硬阻断——回执 ({l_src}) 已绑定同机双标识 "
                        f"({l_mac}, {l_sn})，但当前 CSV 仅修改了其中一项为 ({new_mac}, {new_sn})；"
                        "若整机更换请同时更新 eth0_mac 与 sn，若误改请恢复原值"
                    )
            elif new_mac and not new_sn and old_sn and new_mac != l_mac:
                raise DeviceLifecycleError(
                    f"{hostname}: 实机回执冲突硬阻断——回执 ({l_src}) 已绑定 ({l_mac}, {l_sn})，"
                    f"拒绝在抹除 sn 的同时单独改写 MAC 为 {new_mac}"
                )
            elif new_sn and not new_mac and old_mac and new_sn != l_sn:
                raise DeviceLifecycleError(
                    f"{hostname}: 实机回执冲突硬阻断——回执 ({l_src}) 已绑定 ({l_mac}, {l_sn})，"
                    f"拒绝在抹除 eth0_mac 的同时单独改写 SN 为 {new_sn}"
                )

    # Unchanged identity (idempotent re-entry or Mode D `--reset-state`)
    if old_mac == new_mac and old_sn == new_sn:
        return "mode_d"

    # Initial identity fill from `identity_pending` (`("", "") -> ...`)
    if not old_mac and not old_sn:
        return "mode_d"

    # Mode D: Same-switch second-key enrichment (`SN_A -> MAC_A + SN_A` or `MAC_A -> MAC_A + SN_A`)
    if not old_mac and old_sn and new_mac and new_sn == old_sn:
        return "mode_d"
    if old_mac and not old_sn and new_sn and new_mac == old_mac:
        return "mode_d"

    # Mode A: Pure MAC hardware replacement (`MAC_A -> MAC_B`, no SN)
    if old_mac and new_mac and not old_sn and not new_sn and old_mac != new_mac:
        return "mode_a"

    # Mode B: Pure SN hardware replacement (`SN_A -> SN_B`, no MAC)
    if old_sn and new_sn and not old_mac and not new_mac and old_sn != new_sn:
        return "mode_b"

    # Mode C: Dual-key hardware replacement (`MAC_A+SN_A -> MAC_B+SN_B`) or full cross-key replacement
    if old_mac and old_sn and new_mac and new_sn and old_mac != new_mac and old_sn != new_sn:
        return "mode_c"

    # Partial dual-key edit (`(MAC_A, SN_A) -> (MAC_B, SN_A)` or `(MAC_A, SN_B)`):
    # Note: if a live dual-key receipt existed, the hard-block above already rejected it!
    if old_mac and old_sn and new_mac and new_sn and ((old_mac == new_mac) != (old_sn == new_sn)):
        if not has_history:
            # Zero-history pre-boot typo correction (`§5.2.2`)
            return "mode_d"
        raise DeviceLifecycleError(
            f"{hostname}: 双标识部分变更冲突——原发布身份为 ({old_mac}, {old_sn})，"
            f"当前 CSV 为 ({new_mac}, {new_sn}) 且已存在运行/SSH/开局记录；"
            "整机更换请同时更新 eth0_mac 与 sn"
        )

    # Remaining key-drop on same remaining key without live conflict (`(MAC_A, SN_A) -> (MAC_A, "")` / `("", SN_A)`)
    if (old_mac and new_mac == old_mac and not new_sn) or (old_sn and new_sn == old_sn and not new_mac):
        if not has_history:
            return "mode_d"

    # Cross-mode hardware replacement (e.g. `MAC_A -> MAC_B + SN_B`, `SN_A -> MAC_B + SN_B`, `MAC_A -> SN_B`)
    return "mode_c"


def _find_open_journals_for_host(
    project_dir: Path,
    hostname: str,
    *,
    device_type: str | None = None,
) -> list[tuple[Path, dict[str, Any]]]:
    from tools import device_identity

    hist_root = project_dir / "99-output-ztp/replaced-history"
    if not hist_root.is_dir() or hist_root.is_symlink():
        return []
    target_skey = device_identity.short_key(hostname)
    target_scoped = _scoped_device_key(device_type, hostname) if device_type else None
    matches: list[tuple[Path, dict[str, Any]]] = []
    for jpath in sorted(hist_root.glob("*/replace-journal.json")):
        if jpath.is_symlink() or not jpath.is_file():
            continue
        try:
            doc = json.loads(jpath.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        jh = str(doc.get("hostname") or "").strip()
        if not jh:
            continue
        if target_scoped is not None:
            j_type = str(doc.get("device_type") or "").strip().casefold()
            if j_type:
                if _scoped_device_key(j_type, jh) != target_scoped:
                    continue
            elif jh.casefold() != hostname.casefold():
                continue
        elif device_identity.short_key(jh) != target_skey:
            continue
        if str(doc.get("status") or "") in TERMINAL_JOURNAL_STATUSES:
            continue
        matches.append((jpath, doc))
    return matches


@dataclass
class _DeviceReplacePlan:
    hostname: str
    dev_row: Any
    family: str  # "cumulus" | "nvos"
    dhcp_family: str  # "eth" | "ib" | "nvl"
    release_dir: Path
    old_mac: str
    old_eth1_mac: str
    old_sn: str
    old_gen: str
    new_mac: str
    new_eth1_mac: str
    new_sn: str
    mode: str  # "mode_a" | "mode_b" | "mode_c" | "mode_d"
    apply_mode: str  # "replace" | "patch"
    needs_5step: bool
    endpoints: tuple[str, ...]
    resume_journal_path: Path | None = None
    resume_journal_doc: dict[str, Any] | None = None
    supersede_journals: list[tuple[Path, dict[str, Any]]] = field(default_factory=list)


def _resolve_child_release_dir(
    project_dir: Path,
    parent_doc: Mapping[str, Any],
    family: str,
) -> tuple[Path, str]:
    components = parent_doc.get("components")
    comp = components.get(family) if isinstance(components, Mapping) else None
    latest_rel = Path("99-output-eth/latest") if family == "cumulus" else Path("99-output-ib_nvl/latest")
    latest_link = project_dir / latest_rel
    if os.path.lexists(latest_link):
        try:
            resolved = latest_link.resolve(strict=True)
        except OSError as exc:
            raise DeviceLifecycleError(f"{family} latest 软链接损坏：{latest_link}: {exc}") from exc
    elif isinstance(comp, Mapping) and comp.get("release_dir"):
        resolved = (project_dir / str(comp["release_dir"])).resolve(strict=True)
    else:
        raise DeviceLifecycleError(f"未找到已发布的 {family} 配置目录（请先执行 11-load.py）")

    if not resolved.is_dir():
        raise DeviceLifecycleError(f"{family} 发布路径不是有效目录：{resolved}")

    old_gen = ""
    rel_id_file = resolved / "release.id"
    if rel_id_file.is_file() and not rel_id_file.is_symlink():
        try:
            rid_doc = json.loads(rel_id_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(rid_doc, Mapping):
                old_gen = str(rid_doc.get("generation") or "").strip()
        except (OSError, UnicodeDecodeError, ValueError):
            old_gen = ""
    if not old_gen and isinstance(comp, Mapping):
        old_gen = str(comp.get("release_id") or "").strip()
    return resolved, old_gen


def _stems_for_identity(eth0_mac: str, eth1_mac: str, sn: str) -> list[str]:
    stems: list[str] = []
    if eth0_mac:
        stems.append(eth0_mac.replace(":", ""))
    if eth1_mac and eth1_mac != eth0_mac:
        stems.append(eth1_mac.replace(":", ""))
    if sn:
        stems.append(f"sn-{sn}")
    return stems


def _verify_sidecar_ownership_precheck(plan: _DeviceReplacePlan) -> None:
    """Verify `<host>.yaml` exists and neither old nor new stems belong to another hostname."""
    from tools import device_identity

    host_yaml = plan.release_dir / f"{plan.hostname}.yaml"
    if host_yaml.is_symlink() or not host_yaml.is_file():
        raise DeviceLifecycleError(
            f"{plan.hostname}: 发布目录缺少专属普通文件 {host_yaml}"
        )

    target_skey = device_identity.short_key(plan.hostname)
    old_stems = _stems_for_identity(plan.old_mac, plan.old_eth1_mac, plan.old_sn)
    new_stems = _stems_for_identity(plan.new_mac, plan.new_eth1_mac, plan.new_sn)

    for kind_label, stem_list in (("原身份", old_stems), ("新身份", new_stems)):
        for stem in stem_list:
            id_file = plan.release_dir / f"{stem}.id"
            if os.path.lexists(id_file):
                if id_file.is_symlink() or not id_file.is_file():
                    raise DeviceLifecycleError(f"{plan.hostname}: {kind_label}侧车不是普通文件：{id_file}")
                try:
                    id_doc = json.loads(id_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    raise DeviceLifecycleError(f"{plan.hostname}: {kind_label}侧车 JSON 损坏：{id_file}: {exc}") from exc
                owner_host = str((id_doc or {}).get("hostname") or "").strip() if isinstance(id_doc, Mapping) else ""
                if owner_host and device_identity.short_key(owner_host) != target_skey:
                    raise DeviceLifecycleError(
                        f"{plan.hostname}: 归属校验阻断——{id_file.name} 属于其他主机 {owner_host!r}，拒绝覆盖或删除"
                    )
            yaml_link = plan.release_dir / f"{stem}.yaml"
            if os.path.lexists(yaml_link):
                if not yaml_link.is_symlink():
                    raise DeviceLifecycleError(f"{plan.hostname}: {yaml_link} 不是软链接")
                link_target = os.readlink(yaml_link)
                owner_stem = Path(link_target).stem
                if link_target != f"{plan.hostname}.yaml" and device_identity.short_key(owner_stem) != target_skey:
                    raise DeviceLifecycleError(
                        f"{plan.hostname}: 归属校验阻断——软链接 {yaml_link.name} -> {link_target!r} 属于其他主机"
                    )


def _detect_device_apply_mode(release_dir: Path, hostname: str, family: str, old_stems: Sequence[str]) -> str:
    if family == "nvos":
        return "replace"
    mf_path = release_dir / "release-manifest.json"
    if mf_path.is_file() and not mf_path.is_symlink():
        try:
            mf = json.loads(mf_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(mf, Mapping) and isinstance(mf.get("devices"), list):
                for item in mf["devices"]:
                    if isinstance(item, Mapping) and str(item.get("hostname") or "").casefold() == hostname.casefold():
                        am = str(item.get("apply_mode") or "").strip()
                        if am in {"replace", "patch"}:
                            return am
        except (OSError, UnicodeDecodeError, ValueError):
            pass
    for stem in old_stems:
        mode_file = release_dir / f"{stem}.mode"
        if mode_file.is_file() and not mode_file.is_symlink():
            try:
                txt = mode_file.read_text(encoding="ascii").strip()
                if txt in {"replace", "patch"}:
                    return txt
            except (OSError, UnicodeDecodeError):
                pass
    return "replace"


def _format_dhcp_host_block(
    *,
    label: str,
    hostname: str,
    dhcp_family: str,
    eth0_ip: str,
    new_mac: str,
    new_sn: str,
    nvos_bootfile_url: str,
    preserved_extra_lines: Sequence[str] = (),
) -> str:
    lines = [f"host {label} {{\n"]
    if new_mac:
        lines.append(f"        hardware ethernet {new_mac};\n")
    elif new_sn and dhcp_family in {"ib", "nvl"}:
        lines.append(f'        option dhcp-client-identifier "NVOS##{new_sn}";\n')
    if eth0_ip and eth0_ip.casefold() not in {"na", "n/a", "-"}:
        lines.append(f"        fixed-address {eth0_ip};\n")
    lines.append(f'        option host-name "{hostname}";\n')
    for extra in preserved_extra_lines:
        lines.append(extra if extra.endswith("\n") else extra + "\n")
    if not new_mac and new_sn and dhcp_family in {"ib", "nvl"}:
        if not any("option bootfile-name" in ln for ln in preserved_extra_lines):
            lines.append(f'        option bootfile-name "{nvos_bootfile_url}";\n')
    lines.append("}\n")
    return "".join(lines)


def _update_dhcp_hosts_file_for_plan(
    dhcp_dir: Path,
    plan: _DeviceReplacePlan,
    *,
    nvos_bootfile_url: str,
) -> None:
    from tools import device_identity

    hosts_filename = f"dhcpd_{plan.dhcp_family}.hosts"
    hosts_path = dhcp_dir / hosts_filename
    raw_text = hosts_path.read_text(encoding="utf-8") if hosts_path.is_file() else "##### Generated\n\n"

    target_skey = device_identity.short_key(plan.hostname)
    eth1_ip_clean = str(getattr(plan.dev_row, "eth1_ip", "") or "").strip()
    if eth1_ip_clean.casefold() in {"na", "n/a", "-"}:
        eth1_ip_clean = ""

    should_declare_eth0 = bool(plan.new_mac or (plan.new_sn and plan.dhcp_family in {"ib", "nvl"}))
    should_declare_eth1 = bool(plan.new_eth1_mac and eth1_ip_clean)

    default_eth0_label = (
        f"{plan.hostname}-eth0"
        if (plan.dhcp_family in {"ib", "nvl"} or should_declare_eth1)
        else plan.hostname
    )
    default_eth1_label = f"{plan.hostname}-eth1"

    src_lines = raw_text.splitlines(keepends=True)
    out_chunks: list[str] = []
    replaced_eth0 = False
    replaced_eth1 = False
    last_eth0_chunk_idx: int | None = None
    idx = 0
    total = len(src_lines)

    while idx < total:
        m_open = _DHCP_HOST_OPEN_RE.match(src_lines[idx])
        if m_open is None:
            out_chunks.append(src_lines[idx])
            idx += 1
            continue

        block_label = m_open.group(1)
        block_lines = [src_lines[idx]]
        brace_depth = src_lines[idx].count("{") - src_lines[idx].count("}")
        idx += 1
        while idx < total and brace_depth > 0:
            ln = src_lines[idx]
            block_lines.append(ln)
            brace_depth += ln.count("{") - ln.count("}")
            idx += 1

        block_text = "".join(block_lines)
        m_hn = _DHCP_HOST_NAME_OPT_RE.search(block_text)
        m_mac = _DHCP_HW_ETH_RE.search(block_text)
        m_sn = _DHCP_OPT61_SN_RE.search(block_text)
        m_ip = _DHCP_FIXED_ADDR_RE.search(block_text)
        block_mac = _normalize_mac_quiet(m_mac.group(1)) if m_mac else ""
        block_sn = _normalize_sn_quiet(m_sn.group(1)) if m_sn else ""
        block_ip = m_ip.group(1).strip() if m_ip else ""

        matches_target = False
        if m_hn and (
            m_hn.group(1).strip().casefold() == plan.hostname.casefold()
            or device_identity.short_key(m_hn.group(1)) == target_skey
        ):
            matches_target = True
        elif block_label.casefold() in {
            plan.hostname.casefold(),
            f"{plan.hostname}-eth0".casefold(),
            f"{plan.hostname}-eth1".casefold(),
            f"{plan.dhcp_family}-{plan.hostname}-eth0".casefold(),
            f"{plan.dhcp_family}-{plan.hostname}-eth1".casefold(),
        }:
            matches_target = True
        elif plan.old_mac and block_mac == plan.old_mac:
            matches_target = True
        elif plan.old_eth1_mac and block_mac == plan.old_eth1_mac:
            matches_target = True
        elif plan.old_sn and block_sn == plan.old_sn:
            matches_target = True

        if not matches_target:
            out_chunks.append(block_text)
            continue

        # Classify interface (`eth1` vs `eth0`) without merging or dropping the second NIC (`FB11-L2`)
        is_eth1_block = bool(
            block_label.casefold().endswith("-eth1")
            or (plan.old_eth1_mac and block_mac == plan.old_eth1_mac)
            or (eth1_ip_clean and block_ip == eth1_ip_clean and block_ip != plan.dev_row.eth0_ip)
        )

        # Preserve vendor provision URL clauses if present (excluding identity/ip/host-name/old-sn-bootfile)
        preserved_extras: list[str] = []
        inner = block_lines[1:-1] if len(block_lines) >= 2 else []
        skip_cumulus_if = False
        for iln in inner:
            s_iln = iln.strip()
            if skip_cumulus_if:
                preserved_extras.append(iln)
                if s_iln == "}":
                    skip_cumulus_if = False
                continue
            if s_iln.startswith("if substring("):
                skip_cumulus_if = True
                preserved_extras.append(iln)
                continue
            if (
                s_iln.startswith("hardware ethernet ")
                or s_iln.startswith("option dhcp-client-identifier ")
                or s_iln.startswith("fixed-address ")
                or s_iln.startswith("option host-name ")
                or (s_iln.startswith("option bootfile-name ") and (plan.new_mac or is_eth1_block))
            ):
                continue
            if s_iln:
                preserved_extras.append(iln)

        if is_eth1_block:
            if should_declare_eth1 and not replaced_eth1:
                out_chunks.append(
                    _format_dhcp_host_block(
                        label=block_label or default_eth1_label,
                        hostname=plan.hostname,
                        dhcp_family=plan.dhcp_family,
                        eth0_ip=eth1_ip_clean,
                        new_mac=plan.new_eth1_mac,
                        new_sn="",
                        nvos_bootfile_url="",
                        preserved_extra_lines=preserved_extras,
                    )
                )
                replaced_eth1 = True
            else:
                if idx < total and src_lines[idx].strip() == "":
                    idx += 1
        else:
            if should_declare_eth0 and not replaced_eth0:
                out_chunks.append(
                    _format_dhcp_host_block(
                        label=block_label or default_eth0_label,
                        hostname=plan.hostname,
                        dhcp_family=plan.dhcp_family,
                        eth0_ip=plan.dev_row.eth0_ip,
                        new_mac=plan.new_mac,
                        new_sn=plan.new_sn,
                        nvos_bootfile_url=nvos_bootfile_url,
                        preserved_extra_lines=preserved_extras,
                    )
                )
                last_eth0_chunk_idx = len(out_chunks) - 1
                replaced_eth0 = True
            else:
                if idx < total and src_lines[idx].strip() == "":
                    idx += 1

    def _insert_new_host_block(block_str: str, *, after_chunk_idx: int | None = None) -> int:
        if after_chunk_idx is not None and 0 <= after_chunk_idx < len(out_chunks):
            ins_pos = after_chunk_idx + 1
            out_chunks.insert(ins_pos, "\n" + block_str)
            return ins_pos
        for pos in range(len(out_chunks) - 1, -1, -1):
            if out_chunks[pos].startswith("##### Production ") and "entries" in out_chunks[pos]:
                out_chunks.insert(pos, block_str + "\n")
                return pos
        if out_chunks and not out_chunks[-1].endswith("\n"):
            out_chunks[-1] += "\n"
        out_chunks.append("\n" + block_str)
        return len(out_chunks) - 1

    if should_declare_eth0 and not replaced_eth0:
        new_eth0_block = _format_dhcp_host_block(
            label=default_eth0_label,
            hostname=plan.hostname,
            dhcp_family=plan.dhcp_family,
            eth0_ip=plan.dev_row.eth0_ip,
            new_mac=plan.new_mac,
            new_sn=plan.new_sn,
            nvos_bootfile_url=nvos_bootfile_url,
        )
        last_eth0_chunk_idx = _insert_new_host_block(new_eth0_block)

    if should_declare_eth1 and not replaced_eth1:
        new_eth1_block = _format_dhcp_host_block(
            label=default_eth1_label,
            hostname=plan.hostname,
            dhcp_family=plan.dhcp_family,
            eth0_ip=eth1_ip_clean,
            new_mac=plan.new_eth1_mac,
            new_sn="",
            nvos_bootfile_url="",
        )
        _insert_new_host_block(new_eth1_block, after_chunk_idx=last_eth0_chunk_idx)

    # Recompute `##### Production N entries; AIR M entries` summary line if present
    decl_count = sum(1 for ln in "".join(out_chunks).splitlines() if _DHCP_HOST_OPEN_RE.match(ln))
    for pos in range(len(out_chunks) - 1, -1, -1):
        if out_chunks[pos].startswith("##### Production ") and "entries;" in out_chunks[pos]:
            m_air = re.search(r";\s*AIR\s+(\d+)\s+entries", out_chunks[pos])
            air_n = int(m_air.group(1)) if m_air else 0
            prod_n = max(0, decl_count - air_n)
            out_chunks[pos] = f"##### Production {prod_n} entries; AIR {air_n} entries\n"
            break

    updated_text = "".join(out_chunks)
    _atomic_write_bytes(hosts_path, updated_text.encode("utf-8"), mode=0o644)


def _refresh_dhcp_manifest(dhcp_dir: Path, *, new_dhcp_rel_id: str, plans: Sequence[_DeviceReplacePlan]) -> Path | None:
    from tools import device_identity

    mf_path = dhcp_dir / "dhcp-release-manifest.json"
    if not mf_path.is_file() or mf_path.is_symlink():
        return None
    try:
        mf_doc = json.loads(mf_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise DeviceLifecycleError(f"dhcp-release-manifest.json 解析失败：{mf_path}: {exc}") from exc
    if not isinstance(mf_doc, dict):
        raise DeviceLifecycleError(f"dhcp-release-manifest.json 顶层必须是 object：{mf_path}")

    mf_doc["release_id"] = new_dhcp_rel_id
    outputs = mf_doc.get("outputs")
    if isinstance(outputs, dict):
        for fname in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
            fpath = dhcp_dir / fname
            if fpath.is_file() and not fpath.is_symlink():
                entry = dict(outputs.get(fname)) if isinstance(outputs.get(fname), Mapping) else {}
                entry["sha256"] = _sha256_file(fpath)
                outputs[fname] = entry

    counts = mf_doc.get("host_declarations_by_family")
    if isinstance(counts, dict):
        for fam in ("eth", "ib", "nvl"):
            hp = dhcp_dir / f"dhcpd_{fam}.hosts"
            if hp.is_file():
                counts[fam] = sum(
                    1 for ln in hp.read_text(encoding="utf-8").splitlines() if _DHCP_HOST_OPEN_RE.match(ln)
                )

    devs_list = mf_doc.get("devices")
    if isinstance(devs_list, list):
        plans_by_scoped = {_scoped_device_key(p.dev_row.type, p.hostname): p for p in plans}
        seen_eth1_for_plan: set[tuple[str, str, str]] = set()
        new_devs_list: list[Any] = []
        for dev_item in devs_list:
            if not isinstance(dev_item, dict):
                new_devs_list.append(dev_item)
                continue
            dh = str(dev_item.get("hostname") or "").strip()
            dtype = str(dev_item.get("type") or "eth").strip().casefold()
            skey_Scoped = _scoped_device_key(dtype, dh) if dh else None
            matched_p = plans_by_scoped.get(skey_Scoped) if skey_Scoped is not None else None
            if matched_p is None:
                new_devs_list.append(dev_item)
                continue
            iface = str(dev_item.get("interface") or "eth0").strip().casefold()
            if iface == "eth0":
                dev_item["mac"] = matched_p.new_mac or None
                if matched_p.new_sn:
                    dev_item["sn"] = matched_p.new_sn
                elif "sn" in dev_item:
                    dev_item["sn"] = None
                dev_item["identity_state"] = (
                    "identified" if (matched_p.new_mac or matched_p.new_sn) else "identity_pending"
                )
                new_devs_list.append(dev_item)
            elif iface == "eth1":
                eth1_ip_val = str(getattr(matched_p.dev_row, "eth1_ip", "") or "").strip()
                if matched_p.new_eth1_mac and eth1_ip_val and eth1_ip_val.casefold() not in {"na", "n/a", "-"}:
                    dev_item["mac"] = matched_p.new_eth1_mac
                    dev_item["identity_state"] = "identified"
                    new_devs_list.append(dev_item)
                    if skey_Scoped is not None:
                        seen_eth1_for_plan.add(skey_Scoped)
                # else: eth1 MAC was removed -> omit stale eth1 manifest entry
            else:
                new_devs_list.append(dev_item)

        for skey_Scoped, mp in plans_by_scoped.items():
            eth1_ip_val = str(getattr(mp.dev_row, "eth1_ip", "") or "").strip()
            if (
                skey_Scoped not in seen_eth1_for_plan
                and mp.new_eth1_mac
                and eth1_ip_val
                and eth1_ip_val.casefold() not in {"na", "n/a", "-"}
            ):
                new_devs_list.append({
                    "hostname": mp.hostname,
                    "identity_state": "identified",
                    "interface": "eth1",
                    "ip": eth1_ip_val,
                    "mac": mp.new_eth1_mac,
                    "sn": None,
                    "type": mp.dev_row.type,
                })
        mf_doc["devices"] = new_devs_list

    _atomic_write_json(mf_path, mf_doc, mode=0o644)
    return mf_path


def _execute_step1_publish_mappings(
    project_dir: Path,
    plans: Sequence[_DeviceReplacePlan],
    *,
    parent_doc: dict[str, Any],
    global_doc: Mapping[str, Any],
    target_csv_sha256: str,
    target_release_id: str,
    compact_ts: str,
    eff_iso: str,
) -> None:
    """Step 1: Atomically update child release sidecars/symlinks, `release.id`, DHCP hosts, and `current-release.json`."""
    from tools import device_identity

    plans_by_family: dict[str, list[_DeviceReplacePlan]] = {}
    for p in plans:
        plans_by_family.setdefault(p.family, []).append(p)

    components = dict(parent_doc.get("components") or {})
    nvos_bootfile_url = _extract_nvos_bootfile_url(global_doc)

    for family, fam_plans in sorted(plans_by_family.items()):
        rel_dir = fam_plans[0].release_dir
        new_child_gen = f"{compact_ts}-{family}-{secrets.token_hex(3)}"

        # 1a) Publish new `.yaml` symlinks, `.mode`, `.spx`, and `.id` for each target device
        retired_stems_to_delete: list[tuple[_DeviceReplacePlan, str]] = []
        new_stems_written: set[str] = set()

        for p in fam_plans:
            host_yaml = rel_dir / f"{p.hostname}.yaml"
            ysha = _sha256_file(host_yaml)
            old_stems = _stems_for_identity(p.old_mac, p.old_eth1_mac, p.old_sn)
            new_stems = _stems_for_identity(p.new_mac, p.new_eth1_mac, p.new_sn)
            new_stems_set = set(new_stems)

            spx_payload: bytes | None = None
            if family == "cumulus" and p.dev_row.type in {"eth_spx", "spx"}:
                spx_payload = f"{p.dev_row.type}\n".encode("ascii")
                for ost in old_stems:
                    old_spx = rel_dir / f"{ost}.spx"
                    if old_spx.is_file() and not old_spx.is_symlink():
                        spx_payload = old_spx.read_bytes()
                        break

            eth1_stem = p.new_eth1_mac.replace(":", "").lower() if p.new_eth1_mac else ""
            for nst in new_stems:
                _atomic_symlink(rel_dir / f"{nst}.yaml", f"{p.hostname}.yaml")
                if family == "cumulus":
                    _atomic_write_bytes(rel_dir / f"{nst}.mode", f"{p.apply_mode}\n".encode("ascii"), mode=0o644)
                    spx_path = rel_dir / f"{nst}.spx"
                    if spx_payload is not None:
                        _atomic_write_bytes(spx_path, spx_payload, mode=0o644)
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
                _atomic_write_json(rel_dir / f"{nst}.id", id_doc, mode=0o644, compact_ascii=True)
                new_stems_written.add(nst)

            for ost in old_stems:
                if ost not in new_stems_set:
                    retired_stems_to_delete.append((p, ost))

        # 1b) Coherently bump `generation` across ALL neighbor `<stem>.id` files in `rel_dir` (`FB9-J2` / `K1`)
        retired_stem_names = {ost for _p, ost in retired_stems_to_delete}
        for entry in sorted(rel_dir.iterdir(), key=lambda x: x.name):
            if entry.name == "release.id" or not entry.name.endswith(".id"):
                continue
            stem_name = entry.name[: -len(".id")]
            if stem_name in new_stems_written or stem_name in retired_stem_names:
                continue
            if entry.is_symlink() or not entry.is_file():
                continue
            nb_doc = json.loads(entry.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(nb_doc, dict) and nb_doc.get("schema_version") == 1 and "generation" in nb_doc:
                nb_doc["generation"] = new_child_gen
                _atomic_write_json(entry, nb_doc, mode=0o644, compact_ascii=True)

        # 1c) Atomically update `release.id` generation anchor
        _atomic_write_json(
            rel_dir / "release.id",
            {"generation": new_child_gen, "schema_version": 1},
            mode=0o644,
            compact_ascii=True,
        )

        # 1d) Remove retired `<old_stem>.{yaml,id,mode,spx}`
        for _p, ost in retired_stems_to_delete:
            for ext in (".yaml", ".id", ".mode", ".spx"):
                cand = rel_dir / f"{ost}{ext}"
                if os.path.lexists(cand):
                    os.unlink(cand)

        # 1e) Update child `release-manifest.json` and `.published-complete`
        mf_path = rel_dir / "release-manifest.json"
        if mf_path.is_file() and not mf_path.is_symlink():
            mf_doc = json.loads(mf_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(mf_doc, dict):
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
                        ditem["config_sha256"] = _sha256_file(rel_dir / f"{mp.hostname}.yaml")
                        ditem["identity_state"] = (
                            "managed" if (mac_list or mp.new_sn) else "identity_pending"
                        )
                        if mp.new_sn:
                            ditem["sn"] = mp.new_sn
                        else:
                            ditem.pop("sn", None)
                _atomic_write_json(mf_path, mf_doc, mode=0o644)

        pub_marker = rel_dir / ".published-complete"
        if os.path.lexists(pub_marker) or mf_path.is_file():
            _atomic_write_bytes(pub_marker, f"{new_child_gen}\n".encode("utf-8"), mode=0o644)

        if family in components and isinstance(components[family], Mapping):
            comp_entry = dict(components[family])
            comp_entry["release_id"] = new_child_gen
            if mf_path.is_file():
                comp_entry["manifest_sha256"] = _sha256_file(mf_path)
            if pub_marker.is_file():
                comp_entry["published_marker_sha256"] = _sha256_file(pub_marker)
            components[family] = comp_entry

    # 1f) Smoothly update `99-output-dhcp/dhcpd_*.hosts` and `dhcp-release-manifest.json`
    dhcp_dir = project_dir / "99-output-dhcp"
    if dhcp_dir.is_dir() and not dhcp_dir.is_symlink():
        for p in plans:
            _update_dhcp_hosts_file_for_plan(dhcp_dir, p, nvos_bootfile_url=nvos_bootfile_url)
        new_dhcp_rel_id = f"{target_release_id[:12]}-dhcp"
        dhcp_mf = _refresh_dhcp_manifest(dhcp_dir, new_dhcp_rel_id=new_dhcp_rel_id, plans=plans)
        if dhcp_mf is not None and "dhcp" in components and isinstance(components["dhcp"], Mapping):
            dhcp_comp = dict(components["dhcp"])
            dhcp_comp["release_id"] = new_dhcp_rel_id
            dhcp_comp["manifest_sha256"] = _sha256_file(dhcp_mf)
            components["dhcp"] = dhcp_comp

    # 1g) Smoothly update `99-output-ztp/current-release.json` (zero Apache restart)
    parent_updated = dict(parent_doc)
    parent_updated["release_id"] = target_release_id
    parent_updated["generated_at"] = eff_iso
    parent_updated["components"] = components

    inputs_map = dict(parent_updated.get("inputs") or {})
    inputs_map["devices"] = target_csv_sha256
    parent_updated["inputs"] = inputs_map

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
        updated_inv = dict(inv_item)
        updated_inv["eth0_mac"] = mp.new_mac or None
        updated_inv["eth1_mac"] = mp.new_eth1_mac or None
        if mp.new_sn:
            updated_inv["sn"] = mp.new_sn
        else:
            updated_inv.pop("sn", None)
        updated_inv["identity_state"] = (
            "managed" if (mp.new_mac or mp.new_eth1_mac or mp.new_sn) else "identity_pending"
        )
        inv_list[idx] = updated_inv
    for sk_key, cnt in matched_counts.items():
        if cnt != 1:
            raise DeviceLifecycleError(
                f"{plans_by_scoped[sk_key].hostname}: current-release.json inventory 匹配数量异常 (expected=1, actual={cnt})"
            )
    parent_updated["inventory"] = inv_list

    _atomic_write_json(project_dir / "99-output-ztp/current-release.json", parent_updated, mode=0o644)


def _verify_step1_postconditions(
    project_dir: Path,
    plan: _DeviceReplacePlan,
    *,
    target_csv_sha256: str,
) -> None:
    """Independently verify on disk that Step 1 mappings, `.id` digests, DHCP hosts, and `current-release.json` match."""
    from tools import device_identity

    rel_dir = plan.release_dir
    host_yaml = rel_dir / f"{plan.hostname}.yaml"
    if not host_yaml.is_file() or host_yaml.is_symlink():
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——缺少 {host_yaml}")
    actual_yaml_sha = _sha256_file(host_yaml)

    rel_id_path = rel_dir / "release.id"
    if not rel_id_path.is_file() or rel_id_path.is_symlink():
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——缺少 {rel_id_path}")
    rel_id_doc = json.loads(rel_id_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    rel_gen = str((rel_id_doc or {}).get("generation") or "").strip()
    if not rel_gen:
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——release.id generation 为空")

    old_stems = set(_stems_for_identity(plan.old_mac, plan.old_eth1_mac, plan.old_sn))
    new_stems = set(_stems_for_identity(plan.new_mac, plan.new_eth1_mac, plan.new_sn))

    for retired in sorted(old_stems - new_stems):
        for ext in (".yaml", ".id", ".mode", ".spx"):
            if os.path.lexists(rel_dir / f"{retired}{ext}"):
                raise DeviceLifecycleError(
                    f"{plan.hostname}: Step 1 复核失败——旧身份文件未清除：{retired}{ext}"
                )

    eth1_stem = plan.new_eth1_mac.replace(":", "").lower() if plan.new_eth1_mac else ""
    for nst in sorted(new_stems):
        ylink = rel_dir / f"{nst}.yaml"
        if not ylink.is_symlink() or os.readlink(ylink) != f"{plan.hostname}.yaml":
            raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——新软链接无效：{ylink}")
        id_path = rel_dir / f"{nst}.id"
        if not id_path.is_file() or id_path.is_symlink():
            raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——新 .id 缺失：{id_path}")
        id_doc = json.loads(id_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        expected_stem_mac = plan.new_eth1_mac if (eth1_stem and nst == eth1_stem) else plan.new_mac
        if (
            not isinstance(id_doc, Mapping)
            or id_doc.get("generation") != rel_gen
            or id_doc.get("hostname") != plan.hostname
            or id_doc.get("expected_mac") != expected_stem_mac
            or id_doc.get("expected_sn") != plan.new_sn
            or id_doc.get("yaml_sha256") != actual_yaml_sha
            or id_doc.get("apply_mode") != plan.apply_mode
        ):
            raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——{id_path.name} 字段不一致")
        if plan.family == "cumulus":
            mpath = rel_dir / f"{nst}.mode"
            if not mpath.is_file() or mpath.read_text(encoding="ascii").strip() != plan.apply_mode:
                raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——{mpath.name} 缺失或不匹配")
            if plan.dev_row.type in {"eth_spx", "spx"} and not (rel_dir / f"{nst}.spx").is_file():
                raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——{nst}.spx 缺失")

    # Verify EVERY `.id` sidecar in `rel_dir` shares `rel_gen`
    for entry in rel_dir.iterdir():
        if entry.name != "release.id" and entry.name.endswith(".id") and entry.is_file():
            edoc = json.loads(entry.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(edoc, Mapping) and edoc.get("generation") != rel_gen:
                raise DeviceLifecycleError(
                    f"{plan.hostname}: Step 1 复核失败——邻居侧车 {entry.name} 代次与 release.id 不一致"
                )

    dhcp_hosts = project_dir / f"99-output-dhcp/dhcpd_{plan.dhcp_family}.hosts"
    if dhcp_hosts.is_file():
        dtxt = dhcp_hosts.read_text(encoding="utf-8")
        new_macs_set = {m for m in (plan.new_mac, plan.new_eth1_mac) if m}
        if plan.old_mac and plan.old_mac not in new_macs_set and plan.old_mac in dtxt:
            raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP 仍残留旧 eth0 MAC {plan.old_mac}")
        if plan.old_eth1_mac and plan.old_eth1_mac not in new_macs_set and plan.old_eth1_mac in dtxt:
            raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP 仍残留旧 eth1 MAC {plan.old_eth1_mac}")
        if plan.old_sn and plan.old_sn != plan.new_sn and f"NVOS##{plan.old_sn}" in dtxt:
            raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP 仍残留旧 SN {plan.old_sn}")
        if plan.new_mac and plan.new_mac not in dtxt:
            raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP 未写入新 eth0 MAC {plan.new_mac}")
        eth1_ip_chk = str(getattr(plan.dev_row, "eth1_ip", "") or "").strip()
        if plan.new_eth1_mac and eth1_ip_chk and eth1_ip_chk.casefold() not in {"na", "n/a", "-"}:
            if plan.new_eth1_mac not in dtxt or eth1_ip_chk not in dtxt:
                raise DeviceLifecycleError(
                    f"{plan.hostname}: Step 1 复核失败——DHCP 未完整写入新 eth1 ({eth1_ip_chk} / {plan.new_eth1_mac})"
                )
        if not plan.new_mac and plan.new_sn and plan.dhcp_family in {"ib", "nvl"} and f"NVOS##{plan.new_sn}" not in dtxt:
            raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP 未写入新 SN {plan.new_sn}")

    cur_rel = json.loads(
        (project_dir / "99-output-ztp/current-release.json").read_text(encoding="utf-8"),
        parse_constant=_reject_json_nan,
    )
    if not isinstance(cur_rel, Mapping) or (cur_rel.get("inputs") or {}).get("devices") != target_csv_sha256:
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——current-release.json 输入摘要未同步")
    target_scoped = _scoped_device_key(plan.dev_row.type, plan.hostname)
    matched_inv = [
        item
        for item in (cur_rel.get("inventory") or [])
        if isinstance(item, Mapping)
        and _scoped_device_key(str(item.get("type") or "eth"), str(item.get("hostname") or "")) == target_scoped
    ]
    if len(matched_inv) != 1:
        raise DeviceLifecycleError(
            f"{plan.hostname}: Step 1 复核失败——current-release.json 设备条目数量异常 ({len(matched_inv)})"
        )
    inv0 = matched_inv[0]
    if (
        (inv0.get("eth0_mac") or "") != plan.new_mac
        or (inv0.get("eth1_mac") or "") != plan.new_eth1_mac
        or (inv0.get("sn") or "") != plan.new_sn
    ):
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——current-release.json 设备身份未更新")


def _default_jump_ssh_runner(
    jump_host: str,
    endpoints: tuple[str, ...],
    *,
    jump_ip: str = "",
    **_kw: object,
) -> tuple[bool, str]:
    target = jump_ip.strip() if jump_ip and jump_ip.casefold() not in {"na", "n/a", "-"} else jump_host
    if not endpoints:
        return True, "no endpoints"
    remote_cmds = " && ".join(
        f"ssh-keygen -f ~/.ssh/known_hosts -R {shlex_quote(ep)} >/dev/null 2>&1 || true"
        for ep in endpoints
    )
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        "-o", "StrictHostKeyChecking=yes",
        target,
        f"if [ -f ~/.ssh/known_hosts ]; then cp -p ~/.ssh/known_hosts ~/.ssh/known_hosts.bak && chmod 600 ~/.ssh/known_hosts.bak && {remote_cmds}; fi",
    ]
    import time

    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        elapsed = int((time.monotonic() - t0) * 1000)
        _record_trace_subprocess(cmd, returncode=proc.returncode, elapsed_ms=elapsed, name="ssh-jump-known-hosts")
        if proc.returncode == 0:
            return True, "cleaned"
        detail = (proc.stderr or proc.stdout or f"ssh exit {proc.returncode}").strip().splitlines()[0]
        return False, detail
    except (OSError, subprocess.SubprocessError) as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        _record_trace_subprocess(cmd, returncode=None, elapsed_ms=elapsed, timed_out=isinstance(exc, subprocess.TimeoutExpired), error=exc, name="ssh-jump-known-hosts")
        return False, str(exc)


def shlex_quote(value: str) -> str:
    import shlex

    return shlex.quote(value)


def _execute_step2_clean_known_hosts(
    project_dir: Path,
    plan: _DeviceReplacePlan,
    *,
    journal_dir: Path,
    local_kh_paths: Sequence[Path],
    jump_rows: Sequence[Any],
    jump_runner: Callable[..., tuple[bool, str]] | None,
) -> tuple[bool, bool, str, str]:
    """Step 2: Back up (`0600`) & surgically strip target endpoints from local and jump `known_hosts`."""
    backup_dir = _ensure_private_dir(journal_dir / "known-hosts-backups", mode=0o700)

    for idx, kh_path in enumerate(local_kh_paths):
        if not os.path.lexists(kh_path):
            continue
        st = kh_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise DeviceLifecycleError(f"{plan.hostname}: 拒绝修改非普通文件的 known_hosts：{kh_path}")
        raw_bytes = kh_path.read_bytes()
        raw_text = raw_bytes.decode("utf-8", errors="surrogateescape")
        filtered_text, removed = _filter_known_hosts_text(raw_text, plan.endpoints)
        if removed > 0:
            bak_file = backup_dir / f"{idx:02d}-{kh_path.name}.bak"
            if not bak_file.exists():
                _atomic_write_bytes(bak_file, raw_bytes, mode=0o600)
            keep_mode = stat.S_IMODE(st.st_mode) & 0o644
            if keep_mode == 0 or kh_path.parent.name == ".ssh":
                keep_mode = 0o600
            _atomic_write_bytes(kh_path, filtered_text.encode("utf-8", errors="surrogateescape"), mode=keep_mode)

    # Also clean any per-endpoint `.known_hosts` pin files in `<project>/.ssh-known-hosts`
    pin_dir = project_dir / ".ssh-known-hosts"
    if pin_dir.is_dir() and not pin_dir.is_symlink():
        for pin_file in sorted(pin_dir.glob("*.known_hosts")):
            if pin_file.is_symlink() or not pin_file.is_file():
                continue
            raw_b = pin_file.read_bytes()
            raw_t = raw_b.decode("utf-8", errors="surrogateescape")
            filt_t, rem_cnt = _filter_known_hosts_text(raw_t, plan.endpoints)
            if rem_cnt > 0:
                bak_pin = backup_dir / f"pin-{pin_file.name}.bak"
                if not bak_pin.exists():
                    _atomic_write_bytes(bak_pin, raw_b, mode=0o600)
                if filt_t.strip():
                    _atomic_write_bytes(pin_file, filt_t.encode("utf-8", errors="surrogateescape"), mode=0o600)
                else:
                    os.unlink(pin_file)

    if not jump_rows:
        return True, False, "", ""

    runner = jump_runner if jump_runner is not None else _default_jump_ssh_runner
    pending_reasons: list[str] = []
    jump_labels: list[str] = []
    for jrow in jump_rows:
        j_host = str(jrow.hostname)
        j_ip = str(getattr(jrow, "eth0_ip", "") or "")
        jump_labels.append(j_host)
        ok, detail = runner(
            j_host,
            plan.endpoints,
            jump_hostname=j_host,
            jump_ip=j_ip,
            project_dir=project_dir,
        )
        if not ok:
            pending_reasons.append(f"{j_host}: {detail}")

    if pending_reasons:
        return False, True, ",".join(jump_labels), "; ".join(pending_reasons)
    return True, False, ",".join(jump_labels), "cleaned"


def _verify_step2_local_postconditions(
    project_dir: Path,
    plan: _DeviceReplacePlan,
    local_kh_paths: Sequence[Path],
) -> None:
    for kh_path in local_kh_paths:
        if _known_hosts_file_has_endpoints(kh_path, plan.endpoints):
            raise DeviceLifecycleError(
                f"{plan.hostname}: Step 2 复核失败——known_hosts 仍残留目标主机公钥：{kh_path}"
            )
    pin_dir = project_dir / ".ssh-known-hosts"
    if pin_dir.is_dir() and not pin_dir.is_symlink():
        for pin_file in sorted(pin_dir.glob("*.known_hosts")):
            if _known_hosts_file_has_endpoints(pin_file, plan.endpoints):
                raise DeviceLifecycleError(
                    f"{plan.hostname}: Step 2 复核失败——.ssh-known-hosts 仍残留目标公钥：{pin_file}"
                )


def _execute_step3_archive_stale_receipts(
    project_dir: Path,
    plan: _DeviceReplacePlan,
    *,
    journal_dir: Path,
) -> list[str]:
    """Step 3: Move stale ZTP receipts for `plan.hostname` into `journal_dir/archived-receipts/`, sparing target `C`."""
    receipts = _collect_host_receipts(project_dir, plan.hostname)
    archived_rels: list[str] = []
    archive_root = _ensure_private_dir(journal_dir / "archived-receipts", mode=0o700)

    for rec in receipts:
        if _receipt_matches_new_target(rec, new_mac=plan.new_mac, new_sn=plan.new_sn):
            continue
        dest = archive_root / rec.archive_rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(dest):
            dest = archive_root / f"{rec.archive_rel.as_posix().replace('/', '__')}-{secrets.token_hex(3)}"
        shutil.move(os.fspath(rec.path), os.fspath(dest))
        archived_rels.append(rec.archive_rel.as_posix())
    return archived_rels


def _verify_step3_postconditions(project_dir: Path, plan: _DeviceReplacePlan) -> None:
    remaining = _collect_host_receipts(project_dir, plan.hostname)
    for rec in remaining:
        if not _receipt_matches_new_target(rec, new_mac=plan.new_mac, new_sn=plan.new_sn):
            raise DeviceLifecycleError(
                f"{plan.hostname}: Step 3 复核失败——仍存在未归档的旧硬件 ZTP 回执：{rec.path}"
            )


def _load_switch_status_module() -> Any:
    global _SWITCH_STATUS_MOD_CACHE
    if _SWITCH_STATUS_MOD_CACHE is not None:
        return _SWITCH_STATUS_MOD_CACHE
    sw_path = HTTP_ROOT / "monitor/issue-tracker/switch-status.py"
    loader = importlib.machinery.SourceFileLoader("_device_lifecycle_switch_status", os.fspath(sw_path))
    spec = importlib.util.spec_from_loader("_device_lifecycle_switch_status", loader)
    if spec is None or spec.loader is None:
        raise DeviceLifecycleError(f"无法加载 switch-status 模块：{sw_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _SWITCH_STATUS_MOD_CACHE = mod
    return mod


def _invoke_switch_status_reset(
    project_dir: Path,
    hostnames: Sequence[str],
    *,
    effective_at: str,
) -> dict[str, object]:
    """Step 4 hook: delegate cached history/issue reset to `monitor/issue-tracker/switch-status.py`."""
    sw_mod = _load_switch_status_module()
    res = sw_mod.reset_replaced_device_history(project_dir, list(hostnames), effective_at=effective_at)
    return dict(res) if isinstance(res, Mapping) else {"effective_at": effective_at}


def _persist_device_replacement_entry(
    project_dir: Path,
    plan: _DeviceReplacePlan,
    *,
    effective_at: str,
    target_release_id: str,
) -> Path:
    from tools import device_identity

    ztp_dir = project_dir / "99-output-ztp"
    ztp_dir.mkdir(parents=True, exist_ok=True)
    rep_path = ztp_dir / "device-replacements.json"

    existing_devs: dict[str, dict[str, Any]] = {}
    if rep_path.is_file() and not rep_path.is_symlink():
        try:
            old_doc = json.loads(rep_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(old_doc, Mapping) and isinstance(old_doc.get("devices"), Mapping):
                for k, v in old_doc["devices"].items():
                    if isinstance(v, Mapping):
                        existing_devs[str(k)] = dict(v)
        except (OSError, UnicodeDecodeError, ValueError):
            existing_devs = {}

    by_folded = {k.casefold(): k for k in existing_devs}
    canon_key = by_folded.get(plan.hostname.casefold(), plan.hostname)
    entry = dict(existing_devs.get(canon_key, {}))
    entry.update(
        {
            "hostname": plan.hostname,
            "short_key": device_identity.short_key(plan.hostname),
            "type": plan.dev_row.type,
            "mode": plan.mode,
            "old_mac": plan.old_mac,
            "old_sn": plan.old_sn,
            "new_mac": plan.new_mac,
            "new_eth0_mac": plan.new_mac,
            "new_sn": plan.new_sn,
            "effective_at": effective_at,
            "replaced_effective_at": effective_at,
            "target_release_id": target_release_id,
        }
    )
    existing_devs[canon_key] = entry

    doc = {
        "schema_version": REPLACEMENTS_SCHEMA_VERSION,
        "project": project_dir.name,
        "updated_at": effective_at,
        "devices": existing_devs,
    }
    _atomic_write_json(rep_path, doc, mode=0o644)
    return rep_path


def _verify_step4_postconditions(
    project_dir: Path,
    plan: _DeviceReplacePlan,
    *,
    effective_at: str,
) -> None:
    from tools import device_identity

    rep_path = project_dir / "99-output-ztp/device-replacements.json"
    if not rep_path.is_file() or rep_path.is_symlink():
        raise DeviceLifecycleError(f"{plan.hostname}: Step 4 复核失败——缺少 {rep_path}")
    rep_doc = json.loads(rep_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    devs = rep_doc.get("devices") if isinstance(rep_doc, Mapping) else None
    if not isinstance(devs, Mapping):
        raise DeviceLifecycleError(f"{plan.hostname}: Step 4 复核失败——device-replacements.json 格式无效")
    target_skey = device_identity.short_key(plan.hostname)
    matched = [
        v for k, v in devs.items()
        if isinstance(v, Mapping)
        and (
            device_identity.short_key(str(k)) == target_skey
            or device_identity.short_key(str(v.get("hostname") or "")) == target_skey
        )
    ]
    if not matched:
        raise DeviceLifecycleError(f"{plan.hostname}: Step 4 复核失败——device-replacements.json 缺少目标记录")
    rec0 = matched[0]
    if (
        rec0.get("effective_at") != effective_at
        or rec0.get("replaced_effective_at") != effective_at
        or rec0.get("new_mac") != plan.new_mac
        or rec0.get("new_sn") != plan.new_sn
    ):
        raise DeviceLifecycleError(f"{plan.hostname}: Step 4 复核失败——device-replacements.json 字段不匹配")

    mon_root = project_dir / "99-output-monitor"
    if mon_root.is_dir():
        for hist_path in sorted(mon_root.glob("*/*-status/*-device-status.json")):
            if hist_path.is_symlink() or not hist_path.is_file():
                continue
            try:
                hdoc = json.loads(hist_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            except (OSError, UnicodeDecodeError, ValueError):
                continue
            if not isinstance(hdoc, Mapping) or not isinstance(hdoc.get("devices"), list):
                continue
            for drec in hdoc["devices"]:
                if not isinstance(drec, Mapping):
                    continue
                dh = str(drec.get("hostname") or "").strip()
                if dh and device_identity.short_key(dh) == target_skey:
                    if (
                        drec.get("availability_state") != "Never collected"
                        or drec.get("last_known_snapshot") is not None
                        or drec.get("replaced_effective_at") != effective_at
                    ):
                        raise DeviceLifecycleError(
                            f"{plan.hostname}: Step 4 复核失败——{hist_path.name} 旧硬件历史未重置"
                        )


def _execute_step5_reset_bringup_state(
    project_dir: Path,
    plan: _DeviceReplacePlan,
    *,
    effective_at: str,
) -> bool:
    """Step 5: Reset ONLY `plan.hostname` to `ready` in `99-output-bringup/device-state.json` if present."""
    from tools import bringup_state as bs
    from tools import device_identity

    state_file = bs.device_state_path(project_dir)
    if not os.path.lexists(state_file):
        return False

    if bs.is_bringup_running(project_dir):
        raise DeviceLifecycleError(
            f"{plan.hostname}: 检测到 bringup.py 正在运行并持有 .bringup.lock，拒绝并发改写 device-state.json"
        )

    with bs.acquire_bringup_lock(project_dir):
        raw_doc = json.loads(state_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        if not isinstance(raw_doc, dict) or not isinstance(raw_doc.get("devices"), dict):
            raise DeviceLifecycleError(f"device-state.json 结构无效：{state_file}")

        devices_map = raw_doc["devices"]
        target_skey = device_identity.short_key(plan.hostname)
        matched_key = next(
            (k for k in devices_map if device_identity.short_key(str(k)) == target_skey),
            None,
        )
        if matched_key is None:
            return False

        dev_entry = devices_map[matched_key]
        if not isinstance(dev_entry, dict):
            raise DeviceLifecycleError(f"{plan.hostname}: device-state 条目无效")

        family = str(dev_entry.get("family") or "ib")
        stage_names = bs.FAMILY_STAGES.get(family, bs.IB_STAGES)
        ufm_cluster = raw_doc.get("ufm_cluster")
        is_single_ufm = isinstance(ufm_cluster, Mapping) and ufm_cluster.get("mode") == "single"

        old_stages = dev_entry.get("stages") if isinstance(dev_entry.get("stages"), Mapping) else {}
        new_stages: dict[str, dict[str, Any]] = {}
        for idx, sname in enumerate(stage_names):
            prev_st = old_stages.get(sname) if isinstance(old_stages, Mapping) else None
            if family == bs.FAMILY_UFM and sname == "ha" and is_single_ufm:
                st_entry: dict[str, Any] = {
                    "state": bs.STATE_FINISHED,
                    "updated_at": effective_at,
                    "reason": bs.SINGLE_NODE_HA_REASON,
                    "attempts": 0,
                    "next_at": None,
                }
            else:
                st_entry = {
                    "state": bs.STATE_READY if idx == 0 else bs.STATE_NOT_READY,
                    "updated_at": effective_at,
                    "reason": "",
                    "attempts": 0,
                    "next_at": None,
                }
            # Forward-compatible with schema_version 2 (`WT-23-1D`) stage evidence keys if present
            if isinstance(prev_st, Mapping):
                if "completed_target_version" in prev_st:
                    st_entry["completed_target_version"] = None
                if "verified_component_evidence" in prev_st:
                    st_entry["verified_component_evidence"] = None
                if "recheck_required" in prev_st:
                    st_entry["recheck_required"] = False
            new_stages[sname] = st_entry

        dev_entry["stages"] = new_stages
        if isinstance(dev_entry.get("bound_identity"), dict):
            bi = dict(dev_entry["bound_identity"])
            bi["eth0_mac"] = plan.new_mac
            bi["sn"] = plan.new_sn
            bi["identity_mode"] = (
                "mac+sn" if (plan.new_mac and plan.new_sn) else ("mac" if plan.new_mac else "sn")
            )
            dev_entry["bound_identity"] = bi

        # If paired UFM HA node was reset, pull peer UFM's `ha`/`collect` back to `not-ready` to keep HA gate valid
        if family == bs.FAMILY_UFM and not is_single_ufm:
            for peer_host, peer_entry in devices_map.items():
                if peer_host == matched_key or not isinstance(peer_entry, dict):
                    continue
                if peer_entry.get("family") != bs.FAMILY_UFM:
                    continue
                p_stages = peer_entry.get("stages")
                if isinstance(p_stages, dict):
                    for dep_st in ("ha", "collect"):
                        if dep_st in p_stages and isinstance(p_stages[dep_st], dict):
                            if p_stages[dep_st].get("state") in {bs.STATE_READY, bs.STATE_IN_PROGRESS, bs.STATE_FINISHED}:
                                p_stages[dep_st]["state"] = bs.STATE_NOT_READY
                                p_stages[dep_st]["updated_at"] = effective_at
                                p_stages[dep_st]["reason"] = ""
                                p_stages[dep_st]["attempts"] = 0
                                p_stages[dep_st]["next_at"] = None
                                p_stages[dep_st].pop("peer_blocked", None)

        raw_doc["updated_at"] = effective_at
        if raw_doc.get("schema_version") == bs.STATE_SCHEMA_VERSION:
            bs.write_device_state(project_dir, raw_doc)
        else:
            _atomic_write_json(state_file, raw_doc, mode=0o600)
    return True


def _verify_step5_postconditions(project_dir: Path, plan: _DeviceReplacePlan) -> None:
    from tools import bringup_state as bs
    from tools import device_identity

    state_file = bs.device_state_path(project_dir)
    if not os.path.lexists(state_file):
        return
    doc = json.loads(state_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    devices_map = doc.get("devices") if isinstance(doc, Mapping) else None
    if not isinstance(devices_map, Mapping):
        raise DeviceLifecycleError(f"{plan.hostname}: Step 5 复核失败——device-state.json 损坏")
    target_skey = device_identity.short_key(plan.hostname)
    matched_key = next(
        (k for k in devices_map if device_identity.short_key(str(k)) == target_skey),
        None,
    )
    if matched_key is None:
        return
    entry = devices_map[matched_key]
    family = str((entry or {}).get("family") or "ib")
    stage_names = bs.FAMILY_STAGES.get(family, bs.IB_STAGES)
    stages = (entry or {}).get("stages") if isinstance(entry, Mapping) else None
    if not isinstance(stages, Mapping):
        raise DeviceLifecycleError(f"{plan.hostname}: Step 5 复核失败——缺少 stages")
    first_st = stages.get(stage_names[0])
    if not isinstance(first_st, Mapping) or first_st.get("state") != bs.STATE_READY:
        raise DeviceLifecycleError(
            f"{plan.hostname}: Step 5 复核失败——首阶段 {stage_names[0]} 未重置为 ready"
        )
    ufm_cluster = doc.get("ufm_cluster") if isinstance(doc, Mapping) else None
    is_single_ufm = isinstance(ufm_cluster, Mapping) and ufm_cluster.get("mode") == "single"
    for sname in stage_names[1:]:
        if family == bs.FAMILY_UFM and sname == "ha" and is_single_ufm:
            continue
        st_obj = stages.get(sname)
        if not isinstance(st_obj, Mapping) or st_obj.get("state") != bs.STATE_NOT_READY:
            raise DeviceLifecycleError(
                f"{plan.hostname}: Step 5 复核失败——下游阶段 {sname} 未重置为 not-ready"
            )


def _next_step_command(project_dir: Path, plan: _DeviceReplacePlan, *, in_bringup_state: bool) -> str:
    if in_bringup_state or plan.dev_row.type == "ib":
        return f"python3 infiniband/bringup/bringup.py --devices {plan.hostname} -p {project_dir.name} --plan"
    return f"python3 DAY0-Prepare/12-ztp-monitor.py --devices {plan.hostname} -p {project_dir.name}"


def _allocate_journal_path(project_dir: Path, compact_ts: str, hostname: str) -> Path:
    hist_root = _ensure_private_dir(project_dir / "99-output-ztp/replaced-history", mode=0o700)
    slug = _safe_host_slug(hostname)
    cand_dir = hist_root / f"{compact_ts}-{slug}"
    seq = 2
    while os.path.lexists(cand_dir):
        cand_dir = hist_root / f"{compact_ts}-{seq}-{slug}"
        seq += 1
    _ensure_private_dir(cand_dir, mode=0o700)
    return cand_dir / "replace-journal.json"


def _build_initial_journal_doc(
    plan: _DeviceReplacePlan,
    *,
    target_csv_sha256: str,
    target_release_id: str,
    eff_iso: str,
    reset_state: bool,
) -> dict[str, Any]:
    return {
        "schema_version": JOURNAL_SCHEMA_VERSION,
        "hostname": plan.hostname,
        "device_type": plan.dev_row.type,
        "mode": plan.mode,
        "reset_state": bool(reset_state),
        "old_mac": plan.old_mac,
        "old_eth1_mac": plan.old_eth1_mac,
        "old_sn": plan.old_sn,
        "old_gen": plan.old_gen,
        "original": {
            "old_mac": plan.old_mac,
            "old_eth1_mac": plan.old_eth1_mac,
            "old_sn": plan.old_sn,
            "old_gen": plan.old_gen,
        },
        "new_mac": plan.new_mac,
        "new_eth1_mac": plan.new_eth1_mac,
        "new_sn": plan.new_sn,
        "target_csv_sha256": target_csv_sha256,
        "target_release_id": target_release_id,
        "effective_at": eff_iso,
        "target": {
            "new_mac": plan.new_mac,
            "new_eth1_mac": plan.new_eth1_mac,
            "new_sn": plan.new_sn,
            "target_csv_sha256": target_csv_sha256,
            "target_release_id": target_release_id,
            "effective_at": eff_iso,
        },
        "published_mapping": False,
        "local_known_hosts_cleaned": False,
        "jump_known_hosts_cleaned": False,
        "jump_pending": False,
        "receipts_archived": False,
        "switch_status_reset": False,
        "bringup_state_reset": False,
        "local_completed": False,
        "status": "in_progress",
        "created_at": eff_iso,
        "updated_at": eff_iso,
        "archived_receipts": [],
    }


def _render_human_summary(payload: Mapping[str, Any]) -> str:
    action = str(payload.get("action") or "apply")
    proj = str(payload.get("project") or "")
    lines = [
        f"=== Device Lifecycle ({action.upper()}) — project={proj} effective_at={payload.get('effective_at')} ==="
    ]
    for item in payload.get("devices") or []:  # type: ignore[union-attr]
        if not isinstance(item, Mapping):
            continue
        host = item.get("hostname")
        mode = item.get("mode")
        old_desc = f"mac={item.get('old_mac') or '-'},sn={item.get('old_sn') or '-'}"
        new_desc = f"mac={item.get('new_mac') or '-'},sn={item.get('new_sn') or '-'}"
        st = item.get("status")
        lines.append(f"  - {host} [{mode}] ({old_desc}) -> ({new_desc}) status={st}")
        if item.get("jump_pending"):
            lines.append(
                f"    [JUMP-PENDING] {host}: 跳板机 ({item.get('jump_host') or 'eth_jump'}) 暂不可达 "
                f"({item.get('jump_detail') or 'unreachable'})；网络恢复后请重跑："
                f"{item.get('jump_retry_command')}"
            )
        if item.get("next_command") and action == "apply":
            lines.append(f"    Next step: {item.get('next_command')}")
    return "\n".join(lines) + "\n"


def _prepare_and_validate_plans(
    project_dir: Path,
    *,
    devices_expr: str,
    reset_state: bool,
    local_kh_paths: Sequence[Path],
) -> tuple[
    list[_DeviceReplacePlan],
    dict[str, Any],
    dict[str, Any],
    str,
    list[Any],
]:
    from tools import bringup_state as bs
    from tools import device_identity
    from tools import devices_csv
    from tools import hostname_ranges

    global_doc = _load_global_yaml_doc(project_dir / "01-global.yaml")
    csv_path = project_dir / "02-devices_config.csv"
    if not csv_path.is_file():
        raise DeviceLifecycleError(f"项目缺少设备清单文件：{csv_path}")

    csv_bytes = csv_path.read_bytes()
    target_csv_sha256 = _sha256_bytes(csv_bytes)
    all_rows = devices_csv.read_columns(csv_path)

    # Global CSV uniqueness check (hostname, scoped short_key, non-AIR MACs, AIR MACs, SNs)
    seen_hosts: set[str] = set()
    seen_scoped: dict[tuple[str, str], str] = {}
    prod_mac_owners: dict[str, str] = {}
    air_mac_owners: dict[str, str] = {}
    sn_owners: dict[str, str] = {}

    for r in all_rows:
        hf = r.hostname.casefold()
        if hf in seen_hosts:
            raise DeviceLifecycleError(f"{csv_path}: 第 {r.lineno} 行 hostname 重复：{r.hostname!r}")
        seen_hosts.add(hf)
        skey_pair = device_identity.scoped_short_key(r.network, r.hostname)
        if skey_pair in seen_scoped and r.type != "air":
            raise DeviceLifecycleError(
                f"{csv_path}: 同网络({r.network})短名冲突：{r.hostname!r} 与 {seen_scoped[skey_pair]!r}"
            )
        seen_scoped.setdefault(skey_pair, r.hostname)

        mac_table = air_mac_owners if r.type == "air" else prod_mac_owners
        for m_attr in ("eth0_mac", "eth1_mac"):
            m_val = getattr(r, m_attr, "")
            if m_val:
                prev_owner = mac_table.get(m_val)
                if prev_owner is not None and prev_owner.casefold() != hf:
                    raise DeviceLifecycleError(
                        f"MAC 冲突硬阻断：{m_val} 在 02-devices_config.csv 中同时归属 {prev_owner!r} 与 {r.hostname!r}"
                    )
                mac_table[m_val] = r.hostname
        if r.sn:
            prev_sn_owner = sn_owners.get(r.sn)
            if prev_sn_owner is not None and prev_sn_owner.casefold() != hf:
                raise DeviceLifecycleError(
                    f"SN 冲突硬阻断：{r.sn} 在 02-devices_config.csv 中同时归属 {prev_sn_owner!r} 与 {r.hostname!r}"
                )
            sn_owners[r.sn] = r.hostname

    eligible_rows = [r for r in all_rows if r.type in REPLACEABLE_SWITCH_TYPES]
    eligible_by_host = {r.hostname: r for r in eligible_rows}
    selector = hostname_ranges.parse_selector(devices_expr, option="--devices", allow_all=False)
    selected_names = hostname_ranges.select(selector, list(eligible_by_host.keys()))
    if not selected_names:
        raise DeviceLifecycleError(f"--devices {devices_expr!r} 未匹配任何可换机交换机")

    # Reject ambiguous bare short-name selectors that match multiple networks (`FB11-L1`)
    for raw_tok in (t.strip() for t in devices_expr.split(",") if t.strip()):
        if "." not in raw_tok and "[" not in raw_tok:
            sub_sel = hostname_ranges.parse_selector(raw_tok, option="--devices", allow_all=False)
            sub_matches = hostname_ranges.select(sub_sel, list(eligible_by_host.keys()))
            if len({(eligible_by_host[m].type == "air", eligible_by_host[m].network) for m in sub_matches}) > 1:
                raise DeviceLifecycleError(
                    f"歧义短名选择器 {raw_tok!r} 同时命中多网络/环境设备 {sub_matches!r}；请使用完整主机名（FQDN）明确指定"
                )

    cur_rel_path = project_dir / "99-output-ztp/current-release.json"
    if not cur_rel_path.is_file() or cur_rel_path.is_symlink():
        raise DeviceLifecycleError(f"缺少已发布清单 {cur_rel_path}（请先运行 DAY0-Prepare/11-load.py）")
    try:
        parent_doc = json.loads(cur_rel_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise DeviceLifecycleError(f"current-release.json 解析失败：{exc}") from exc
    if not isinstance(parent_doc, dict):
        raise DeviceLifecycleError("current-release.json 顶层必须是 JSON object")

    old_inv_by_scoped: dict[tuple[str, str, str], Mapping[str, Any]] = {}
    for item in parent_doc.get("inventory") or []:
        if isinstance(item, Mapping) and item.get("hostname"):
            itype = str(item.get("type") or "eth").strip().casefold()
            old_inv_by_scoped[_scoped_device_key(itype, str(item["hostname"]))] = item

    aliases = device_identity.read_device_aliases(
        project_dir / device_identity.DEVICE_ALIASES_FILENAME,
        allow_missing=True,
        known_canonicals=[r.hostname for r in all_rows],
        strict_header=False,
    )

    selected_scoped_keys = {_scoped_device_key(eligible_by_host[h].type, h) for h in selected_names}
    eligible_by_scoped = {_scoped_device_key(r.type, r.hostname): r for r in eligible_rows}

    # `FB11-L6`: Reject partial `--replace-device` when unselected switches in `02-devices_config.csv`
    # were added, removed, or also modified their hardware identities!
    for sk_row, r_unsel in eligible_by_scoped.items():
        if sk_row in selected_scoped_keys:
            continue
        old_u = old_inv_by_scoped.get(sk_row)
        if old_u is None:
            raise DeviceLifecycleError(
                f"检测到未选中的新增设备 {r_unsel.hostname!r}；--replace-device 不可替代整表新增发布，请先执行 DAY0-Prepare/11-load.py"
            )
        if (
            _normalize_mac_quiet(old_u.get("eth0_mac")) != r_unsel.eth0_mac
            or _normalize_mac_quiet(old_u.get("eth1_mac")) != r_unsel.eth1_mac
            or _normalize_sn_quiet(old_u.get("sn")) != r_unsel.sn
        ):
            raise DeviceLifecycleError(
                f"检测到未选中设备 {r_unsel.hostname!r} 在 02-devices_config.csv 中也存在未发布的身份变更；"
                "请将其一并加入 --devices 或执行完整 DAY0-Prepare/11-load.py，禁止部分换机冒充整表已同步"
            )

    for sk_old, inv_other in old_inv_by_scoped.items():
        if sk_old in selected_scoped_keys:
            continue
        other_host = str(inv_other.get("hostname") or "")
        other_type = str(inv_other.get("type") or "eth").strip().casefold()
        if other_type in REPLACEABLE_SWITCH_TYPES and sk_old not in eligible_by_scoped:
            raise DeviceLifecycleError(
                f"检测到已发布设备 {other_host!r} 从 02-devices_config.csv 中移除；删减设备请执行完整 DAY0-Prepare/11-load.py"
            )
        for mf in ("eth0_mac", "eth1_mac"):
            om = _normalize_mac_quiet(inv_other.get(mf))
            if om:
                for sel_h in selected_names:
                    sr = eligible_by_host[sel_h]
                    if (sr.type == "air") == (other_type == "air") and om in {sr.eth0_mac, sr.eth1_mac}:
                        raise DeviceLifecycleError(
                            f"MAC 冲突硬阻断：{sel_h} 的新 MAC {om} 仍被已发布设备 {other_host!r} 占用"
                        )
        osn = _normalize_sn_quiet(inv_other.get("sn"))
        if osn:
            for sel_h in selected_names:
                sr = eligible_by_host[sel_h]
                if sr.sn and sr.sn == osn:
                    raise DeviceLifecycleError(
                        f"SN 冲突硬阻断：{sel_h} 的新 SN {osn} 仍被已发布设备 {other_host!r} 占用"
                    )

    jump_rows = [
        r
        for r in all_rows
        if r.type == "eth_jump" and _scoped_device_key(r.type, r.hostname) not in selected_scoped_keys
    ]

    # Load DHCP manifest / hosts IP map for `FB11-L6` non-identity IP drift check on selected devices
    dhcp_dir = project_dir / "99-output-dhcp"
    dhcp_mf_ips: dict[tuple[str, str, str, str], str] = {}
    dhcp_mf_file = dhcp_dir / "dhcp-release-manifest.json"
    if dhcp_mf_file.is_file() and not dhcp_mf_file.is_symlink():
        try:
            dmf = json.loads(dhcp_mf_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(dmf, Mapping) and isinstance(dmf.get("devices"), list):
                for ditem in dmf["devices"]:
                    if isinstance(ditem, Mapping) and ditem.get("hostname") and ditem.get("ip"):
                        dt_s = str(ditem.get("type") or "eth").strip().casefold()
                        dsk = _scoped_device_key(dt_s, str(ditem["hostname"]))
                        dif = str(ditem.get("interface") or "eth0").strip().casefold()
                        dhcp_mf_ips[(*dsk, dif)] = str(ditem["ip"]).strip()
        except (OSError, UnicodeDecodeError, ValueError):
            pass

    plans: list[_DeviceReplacePlan] = []
    for host in selected_names:
        row = eligible_by_host[host]
        row_scoped = _scoped_device_key(row.type, host)
        family = "cumulus" if row.type in CUMULUS_SWITCH_TYPES else "nvos"
        dhcp_family = "eth" if family == "cumulus" else ("nvl" if row.type == "nvl" else "ib")
        rel_dir, cur_child_gen = _resolve_child_release_dir(project_dir, parent_doc, family)

        old_inv = old_inv_by_scoped.get(row_scoped)
        if old_inv is None:
            raise DeviceLifecycleError(
                f"{host}: 未在 current-release.json 中找到同网络已发布记录；新增设备请先运行 DAY0-Prepare/11-load.py"
            )
        rel_old_mac = _normalize_mac_quiet(old_inv.get("eth0_mac"))
        rel_old_eth1_mac = _normalize_mac_quiet(old_inv.get("eth1_mac"))
        rel_old_sn = _normalize_sn_quiet(old_inv.get("sn"))

        # `FB11-L6`: Reject management IP changes on selected devices (`--replace-device` does not re-render YAML)
        cur_ip0 = str(row.eth0_ip or "").split("/", 1)[0].strip()
        cur_ip1 = str(getattr(row, "eth1_ip", "") or "").split("/", 1)[0].strip()
        if cur_ip1.casefold() in {"na", "n/a", "-"}:
            cur_ip1 = ""
        mf_ip0 = dhcp_mf_ips.get((*row_scoped, "eth0"))
        if mf_ip0 and cur_ip0 and mf_ip0 != cur_ip0:
            raise DeviceLifecycleError(
                f"{host}: 检测到管理地址 eth0_ip 变更 ({mf_ip0} -> {cur_ip0})；"
                "--replace-device 仅更新硬件身份 (MAC/SN) 而不重渲染 YAML，修改 IP/网络参数请执行完整 DAY0-Prepare/11-load.py"
            )
        mf_ip1 = dhcp_mf_ips.get((*row_scoped, "eth1"))
        if mf_ip1 and cur_ip1 and mf_ip1 != cur_ip1:
            raise DeviceLifecycleError(
                f"{host}: 检测到管理地址 eth1_ip 变更 ({mf_ip1} -> {cur_ip1})；"
                "修改 IP/网络参数请执行完整 DAY0-Prepare/11-load.py"
            )
        dhcp_hosts_p = dhcp_dir / f"dhcpd_{dhcp_family}.hosts"
        if dhcp_hosts_p.is_file() and not dhcp_hosts_p.is_symlink():
            h_lines = dhcp_hosts_p.read_text(encoding="utf-8", errors="replace").splitlines()
            h_idx = 0
            while h_idx < len(h_lines):
                mo = _DHCP_HOST_OPEN_RE.match(h_lines[h_idx])
                if mo is None:
                    h_idx += 1
                    continue
                blbl = mo.group(1)
                blk = [h_lines[h_idx]]
                bd = h_lines[h_idx].count("{") - h_lines[h_idx].count("}")
                h_idx += 1
                while h_idx < len(h_lines) and bd > 0:
                    blk.append(h_lines[h_idx])
                    bd += h_lines[h_idx].count("{") - h_lines[h_idx].count("}")
                    h_idx += 1
                btxt = "\n".join(blk)
                mhn = _DHCP_HOST_NAME_OPT_RE.search(btxt)
                mip = _DHCP_FIXED_ADDR_RE.search(btxt)
                if mhn and mip and mhn.group(1).strip().casefold() == host.casefold():
                    bip = mip.group(1).strip()
                    if blbl.casefold().endswith("-eth1"):
                        if cur_ip1 and bip != cur_ip1:
                            raise DeviceLifecycleError(
                                f"{host}: 检测到 eth1_ip 变更 ({bip} -> {cur_ip1})；请执行完整 DAY0-Prepare/11-load.py"
                            )
                    elif cur_ip0 and bip != cur_ip0:
                        raise DeviceLifecycleError(
                            f"{host}: 检测到 eth0_ip 变更 ({bip} -> {cur_ip0})；请执行完整 DAY0-Prepare/11-load.py"
                        )

        new_mac = row.eth0_mac
        new_eth1_mac = row.eth1_mac
        new_sn = row.sn

        open_journals = _find_open_journals_for_host(project_dir, host, device_type=row.type)
        resume_jpath: Path | None = None
        resume_jdoc: dict[str, Any] | None = None
        supersede_list: list[tuple[Path, dict[str, Any]]] = []

        eff_old_mac = rel_old_mac
        eff_old_eth1_mac = rel_old_eth1_mac
        eff_old_sn = rel_old_sn
        eff_old_gen = cur_child_gen

        if open_journals:
            # Check newest open journal against current CSV `(new_mac, new_eth1_mac, new_sn)` (`FB10-D4`)
            for jp, jd in open_journals[:-1]:
                supersede_list.append((jp, jd))
            latest_jp, latest_jd = open_journals[-1]
            j_target_mac = _normalize_mac_quiet(latest_jd.get("new_mac"))
            j_target_eth1_mac = _normalize_mac_quiet(latest_jd.get("new_eth1_mac"))
            j_target_sn = _normalize_sn_quiet(latest_jd.get("new_sn"))
            eth1_matches_journal = (
                (j_target_eth1_mac == new_eth1_mac)
                if "new_eth1_mac" in latest_jd
                else True
            )
            if j_target_mac == new_mac and j_target_sn == new_sn and eth1_matches_journal:
                resume_jpath = latest_jp
                resume_jdoc = latest_jd
                eff_old_mac = _normalize_mac_quiet(latest_jd.get("old_mac"))
                if "old_eth1_mac" in latest_jd:
                    eff_old_eth1_mac = _normalize_mac_quiet(latest_jd.get("old_eth1_mac"))
                eff_old_sn = _normalize_sn_quiet(latest_jd.get("old_sn"))
                eff_old_gen = str(latest_jd.get("old_gen") or cur_child_gen)
            else:
                # Target changed (`B -> C`) while `A -> B` was `jump_pending` / incomplete!
                supersede_list.append((latest_jp, latest_jd))
                if latest_jd.get("published_mapping"):
                    eff_old_mac = j_target_mac
                    if "new_eth1_mac" in latest_jd:
                        eff_old_eth1_mac = j_target_eth1_mac
                    eff_old_sn = j_target_sn

        endpoints = _device_endpoints_for_known_hosts(row, aliases)
        receipts = _collect_host_receipts(project_dir, host)
        live_pairs = _collect_live_observed_pairs(project_dir, host, receipts)
        has_hist = _has_any_runtime_history(project_dir, host, endpoints, local_kh_paths, receipts)

        if resume_jdoc is not None and str(resume_jdoc.get("mode") or "") in {"mode_a", "mode_b", "mode_c", "mode_d"}:
            # Still enforce live-receipt conflict check even on resume
            _classify_identity_change(
                hostname=host,
                old_mac=eff_old_mac,
                old_sn=eff_old_sn,
                new_mac=new_mac,
                new_sn=new_sn,
                live_pairs=live_pairs,
                has_history=has_hist,
            )
            mode = str(resume_jdoc["mode"])
        else:
            mode = _classify_identity_change(
                hostname=host,
                old_mac=eff_old_mac,
                old_sn=eff_old_sn,
                new_mac=new_mac,
                new_sn=new_sn,
                live_pairs=live_pairs,
                has_history=has_hist,
            )

        needs_5step = (mode in {"mode_a", "mode_b", "mode_c"}) or bool(reset_state)
        if resume_jdoc is not None and bool(resume_jdoc.get("reset_state")):
            needs_5step = True

        old_stems = _stems_for_identity(eff_old_mac, eff_old_eth1_mac, eff_old_sn)
        apply_mode = _detect_device_apply_mode(rel_dir, host, family, old_stems)

        plan_item = _DeviceReplacePlan(
            hostname=host,
            dev_row=row,
            family=family,
            dhcp_family=dhcp_family,
            release_dir=rel_dir,
            old_mac=eff_old_mac,
            old_eth1_mac=eff_old_eth1_mac,
            old_sn=eff_old_sn,
            old_gen=eff_old_gen,
            new_mac=new_mac,
            new_eth1_mac=new_eth1_mac,
            new_sn=new_sn,
            mode=mode,
            apply_mode=apply_mode,
            needs_5step=needs_5step,
            endpoints=endpoints,
            resume_journal_path=resume_jpath,
            resume_journal_doc=resume_jdoc,
            supersede_journals=supersede_list,
        )
        _verify_sidecar_ownership_precheck(plan_item)
        if needs_5step and os.path.lexists(bs.device_state_path(project_dir)) and bs.is_bringup_running(project_dir):
            raise DeviceLifecycleError(
                f"{host}: bringup.py 正在运行（.bringup.lock 已占用），请等待其结束或停止后再执行换机状态重置"
            )
        plans.append(plan_item)

    return plans, parent_doc, global_doc, target_csv_sha256, jump_rows


def _confirm_apply_interactive(plans: Sequence[_DeviceReplacePlan], *, as_json: bool) -> bool:
    if sys.stdin is None or not sys.stdin.isatty():
        raise DeviceLifecycleError(
            "非交互终端执行换机/身份变更须显式传入 -y/--yes（或使用 --plan 只读预览）"
        )
    prompt_stream = sys.stderr if as_json else sys.stdout
    prompt_stream.write("即将对以下设备执行身份更新/换机清障：\n")
    for p in plans:
        prompt_stream.write(
            f"  - {p.hostname} [{p.mode}] ({p.old_mac or '-'}, {p.old_sn or '-'}) -> "
            f"({p.new_mac or '-'}, {p.new_sn or '-'})\n"
        )
    prompt_stream.write("确认继续执行？[y/N]: ")
    prompt_stream.flush()
    ans = sys.stdin.readline().strip().casefold()
    return ans in {"y", "yes"}


def _dhcp_enabled_in_global(global_doc: Mapping[str, Any], parent_doc: Mapping[str, Any]) -> bool:
    if str(parent_doc.get("dhcp_status") or "").strip().casefold() == "disabled":
        return False
    common = global_doc.get("common")
    mgmt = common.get("mgmt") if isinstance(common, Mapping) else None
    dhcp_blk = mgmt.get("dhcp-server") if isinstance(mgmt, Mapping) else None
    if isinstance(dhcp_blk, Mapping):
        st = str(dhcp_blk.get("status") or "").strip().casefold()
        if st == "disabled":
            return False
        if st == "enabled":
            return True
    return str(parent_doc.get("dhcp_status") or "enabled").strip().casefold() == "enabled"


def _enforce_replace_dhcp_lease_gate(
    project_dir: Path,
    *,
    global_doc: Mapping[str, Any],
    parent_doc: Mapping[str, Any],
    leases_path: str | Path | None = None,
) -> None:
    """Run authoritative `dhcp_lease_audit` inside `deployment_lock` BEFORE any replace mutation (`FB11-L3`)."""
    if not _dhcp_enabled_in_global(global_doc, parent_doc):
        return
    ztp_tools_dir = str(HTTP_ROOT / "ztp/tools")
    if ztp_tools_dir not in sys.path:
        sys.path.insert(0, ztp_tools_dir)
    import dhcp_lease_audit

    env_leases = os.environ.get("HTTP_DHCP_LEASES_PATH", "").strip()
    eff_leases = (
        Path(leases_path)
        if leases_path is not None
        else Path(env_leases if env_leases else "/var/lib/dhcp/dhcpd.leases")
    )
    is_auth = bool(leases_path is not None or env_leases or sys.platform.startswith("linux"))
    report = dhcp_lease_audit.audit_project_dhcp_leases(
        project_dir=project_dir,
        subnet_file=project_dir / "02-dhcp-subnet_config.csv",
        devices_file=project_dir / "02-devices_config.csv",
        leases_path=eff_leases,
        authoritative=is_auth,
    )
    state = str(report.get("verification_state") or "")
    if state in dhcp_lease_audit.BLOCKING_LEASE_STATES or report.get("blocking"):
        conflict_lines: list[str] = []
        for item in (report.get("conflicts") or [])[:10]:
            if isinstance(item, Mapping):
                conflict_lines.append(
                    f"host={item.get('hostname') or '-'} iface={item.get('interface') or 'eth0'} "
                    f"ip={item.get('ip') or '-'} [{item.get('verification_state')}] "
                    f"holder_mac={item.get('holder_mac') or '-'} holder_sn={item.get('holder_sn') or '-'}: "
                    f"{item.get('detail')}"
                )
        joined = "\n  - ".join(conflict_lines) if conflict_lines else str(report.get("file_error") or state)
        raise DeviceLifecycleError(
            f"DHCP 活跃租约冲突门禁阻断换机发布 (state={state})：\n  - {joined}\n"
            "处理指引：请核实占用该静态管理 IP 的在线设备或等待租约释放后再执行 --replace-device"
        )


def run_replace_device(
    *,
    devices: str,
    project: str | Path | None = None,
    plan_only: bool = False,
    auto_yes: bool = False,
    reset_state: bool = False,
    as_json: bool = False,
    operator_known_hosts: str | Path | None = None,
    jump_runner: Callable[..., tuple[bool, str]] | None = None,
    leases_path: str | Path | None = None,
    now: str | datetime | None = None,
) -> int:
    """Execute or preview (`plan_only=True`) single/multi-device replacement & remediation (`DYN-3` / `FB10-D4`)."""
    from tools import bringup_state as bs
    from tools import deployment_lock
    from tools import hostname_ranges
    from tools import project_loader

    try:
        cleaned_devices = str(devices or "").strip()
        if not cleaned_devices:
            raise DeviceLifecycleError("--devices 不能为空字符串")

        eff_dt = _parse_iso_utc(now)
        eff_iso = _format_iso_utc(eff_dt)
        compact_ts = _format_compact_utc(eff_dt)

        with _trace_stage("resolve_project"):
            project_dir = project_loader.resolve_project_dir(
                cli_project=project,
                caller_file=__file__,
                http_root=HTTP_ROOT,
            )

        local_kh_paths: list[Path] = []
        if operator_known_hosts is not None:
            local_kh_paths.append(Path(operator_known_hosts).expanduser())
        else:
            local_kh_paths.extend(_resolve_default_operator_known_hosts())
        proj_kh = project_dir / "99-output-ztp/ztp-known-hosts"
        if proj_kh not in local_kh_paths:
            local_kh_paths.append(proj_kh)

        with _trace_stage("precheck_and_classify", devices=cleaned_devices):
            plans, _pre_parent, _pre_global, pre_csv_sha, _pre_jumps = _prepare_and_validate_plans(
                project_dir,
                devices_expr=cleaned_devices,
                reset_state=bool(reset_state),
                local_kh_paths=local_kh_paths,
            )

        if plan_only:
            has_bstate = os.path.lexists(bs.device_state_path(project_dir))
            plan_payload = {
                "schema": LIFECYCLE_REPORT_SCHEMA,
                "schema_version": 1,
                "action": "plan",
                "project": project_dir.name,
                "project_dir": os.fspath(project_dir),
                "effective_at": eff_iso,
                "reset_state": bool(reset_state),
                "status": "planned",
                "jump_pending": False,
                "devices": [
                    {
                        "hostname": p.hostname,
                        "type": p.dev_row.type,
                        "mode": p.mode,
                        "hardware_replacement": p.mode in {"mode_a", "mode_b", "mode_c"},
                        "state_reset_planned": p.needs_5step,
                        "old_mac": p.old_mac,
                        "old_sn": p.old_sn,
                        "new_mac": p.new_mac,
                        "new_sn": p.new_sn,
                        "effective_at": eff_iso,
                        "status": "planned",
                        "jump_pending": False,
                        "resuming_journal": os.fspath(p.resume_journal_path) if p.resume_journal_path else None,
                        "superseding_journals": [os.fspath(jp) for jp, _ in p.supersede_journals],
                        "next_command": _next_step_command(project_dir, p, in_bringup_state=has_bstate),
                    }
                    for p in plans
                ],
            }
            if as_json:
                sys.stdout.write(json.dumps(plan_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(_render_human_summary(plan_payload))
            return 0

        if not auto_yes:
            if not _confirm_apply_interactive(plans, as_json=as_json):
                sys.stderr.write("已取消执行（零写入）。\n")
                return 1

        lock_root = _infer_lock_and_trace_root(project_dir)
        with _trace_stage("deployment_lock_apply"), deployment_lock.deployment_lock(lock_root, dry_run=False):
            # Re-validate inside deployment_lock to prevent TOCTOU drift
            plans, parent_doc, global_doc, target_csv_sha256, jump_rows = _prepare_and_validate_plans(
                project_dir,
                devices_expr=cleaned_devices,
                reset_state=bool(reset_state),
                local_kh_paths=local_kh_paths,
            )
            if target_csv_sha256 != pre_csv_sha and not auto_yes:
                raise DeviceLifecycleError(
                    "02-devices_config.csv 在确认后发生变化，已中止本次换机操作（请重新核对后重试）"
                )

            with _trace_stage("dhcp_lease_conflict_gate"):
                _enforce_replace_dhcp_lease_gate(
                    project_dir,
                    global_doc=global_doc,
                    parent_doc=parent_doc,
                    leases_path=leases_path,
                )

            old_parent_rel_id = str(parent_doc.get("release_id") or "")
            target_release_id = (
                hashlib.sha256(f"{old_parent_rel_id}:{target_csv_sha256}:{eff_iso}".encode("utf-8")).hexdigest()[:40]
            )

            # 0a) Mark any target-changed prior open journals as `"superseded_by_new_target"` (`FB10-D4`)
            for p in plans:
                for sup_path, sup_doc in p.supersede_journals:
                    updated_sup = dict(sup_doc)
                    updated_sup["status"] = "superseded_by_new_target"
                    updated_sup["jump_pending"] = False
                    updated_sup["updated_at"] = eff_iso
                    updated_sup["superseded_at"] = eff_iso
                    updated_sup["superseded_by_target"] = {
                        "new_mac": p.new_mac,
                        "new_sn": p.new_sn,
                        "effective_at": eff_iso,
                    }
                    _atomic_write_json(sup_path, updated_sup, mode=0o600)

            # 0b) Freeze dual-end `0600` `replace-journal.json` BEFORE Step 1 mutates live outputs (`FB10-D4`)
            active_journals: dict[str, tuple[Path, dict[str, Any]]] = {}
            for p in plans:
                if not p.needs_5step:
                    continue
                if p.resume_journal_path is not None and p.resume_journal_doc is not None:
                    jpath = p.resume_journal_path
                    jdoc = dict(p.resume_journal_doc)
                    jdoc["updated_at"] = eff_iso
                    jdoc.pop("last_error", None)
                    if jdoc.get("status") == "failed_retryable":
                        jdoc["status"] = "in_progress"
                    target_release_id = str(jdoc.get("target_release_id") or target_release_id)
                else:
                    jpath = _allocate_journal_path(project_dir, compact_ts, p.hostname)
                    jdoc = _build_initial_journal_doc(
                        p,
                        target_csv_sha256=target_csv_sha256,
                        target_release_id=target_release_id,
                        eff_iso=eff_iso,
                        reset_state=bool(reset_state),
                    )
                _atomic_write_json(jpath, jdoc, mode=0o600)
                active_journals[p.hostname] = (jpath, jdoc)

            current_active_host: str | None = None
            try:
                # Step 1: Publish mappings + DHCP + `current-release.json` & verify independently per device
                with _trace_stage("step1_publish_mappings"):
                    plans_needing_step1: list[_DeviceReplacePlan] = []
                    for p in plans:
                        already_pub = bool(
                            p.hostname in active_journals
                            and active_journals[p.hostname][1].get("published_mapping")
                            and not reset_state
                        )
                        if already_pub:
                            try:
                                _verify_step1_postconditions(
                                    project_dir,
                                    p,
                                    target_csv_sha256=target_csv_sha256,
                                )
                                continue
                            except DeviceLifecycleError:
                                pass
                        plans_needing_step1.append(p)

                    if plans_needing_step1:
                        _execute_step1_publish_mappings(
                            project_dir,
                            plans_needing_step1,
                            parent_doc=parent_doc,
                            global_doc=global_doc,
                            target_csv_sha256=target_csv_sha256,
                            target_release_id=target_release_id,
                            compact_ts=compact_ts,
                            eff_iso=eff_iso,
                        )
                    for p in plans:
                        current_active_host = p.hostname
                        _verify_step1_postconditions(
                            project_dir,
                            p,
                            target_csv_sha256=target_csv_sha256,
                        )
                        if p.hostname in active_journals:
                            jpath, jdoc = active_journals[p.hostname]
                            jdoc["published_mapping"] = True
                            jdoc["updated_at"] = eff_iso
                            _atomic_write_json(jpath, jdoc, mode=0o600)

                device_results: list[dict[str, Any]] = []
                any_jump_pending = False

                for p in plans:
                    current_active_host = p.hostname
                    if not p.needs_5step:
                        has_bstate = os.path.lexists(bs.device_state_path(project_dir))
                        device_results.append(
                            {
                                "hostname": p.hostname,
                                "type": p.dev_row.type,
                                "mode": p.mode,
                                "hardware_replacement": False,
                                "state_reset_applied": False,
                                "old_mac": p.old_mac,
                                "old_sn": p.old_sn,
                                "new_mac": p.new_mac,
                                "new_sn": p.new_sn,
                                "effective_at": eff_iso,
                                "status": "completed",
                                "jump_pending": False,
                                "journal_path": None,
                                "next_command": _next_step_command(project_dir, p, in_bringup_state=has_bstate),
                            }
                        )
                        continue

                    jpath, jdoc = active_journals[p.hostname]
                    jdir = jpath.parent
                    dev_eff_iso = str(jdoc.get("effective_at") or eff_iso)

                    # Step 2: Back up (`0600`) & surgically clean local + jump `known_hosts`
                    with _trace_stage("step2_clean_known_hosts", host=p.hostname):
                        jump_ok, jump_pend, jump_host_lbl, jump_detail = _execute_step2_clean_known_hosts(
                            project_dir,
                            p,
                            journal_dir=jdir,
                            local_kh_paths=local_kh_paths,
                            jump_rows=jump_rows,
                            jump_runner=jump_runner,
                        )
                        _verify_step2_local_postconditions(project_dir, p, local_kh_paths)
                        jdoc["local_known_hosts_cleaned"] = True
                        jdoc["jump_known_hosts_cleaned"] = bool(jump_ok)
                        jdoc["jump_pending"] = bool(jump_pend)
                        if jump_host_lbl:
                            jdoc["jump_host"] = jump_host_lbl
                            jdoc["jump_detail"] = jump_detail
                        jdoc["updated_at"] = eff_iso
                        _atomic_write_json(jpath, jdoc, mode=0o600)

                    # Step 3: Archive stale ZTP receipts (never wiping target `C`'s new receipts!)
                    with _trace_stage("step3_archive_receipts", host=p.hostname):
                        newly_archived = _execute_step3_archive_stale_receipts(
                            project_dir,
                            p,
                            journal_dir=jdir,
                        )
                        _verify_step3_postconditions(project_dir, p)
                        prev_arch = list(jdoc.get("archived_receipts") or [])
                        for rel_arc in newly_archived:
                            if rel_arc not in prev_arch:
                                prev_arch.append(rel_arc)
                        jdoc["archived_receipts"] = prev_arch
                        jdoc["receipts_archived"] = True
                        jdoc["updated_at"] = eff_iso
                        _atomic_write_json(jpath, jdoc, mode=0o600)

                    # Step 4: Reset `switch-status.py` cached history & write `device-replacements.json` cutoff
                    with _trace_stage("step4_reset_switch_status", host=p.hostname):
                        if not jdoc.get("switch_status_reset") or reset_state:
                            _invoke_switch_status_reset(
                                project_dir,
                                [p.hostname],
                                effective_at=dev_eff_iso,
                            )
                            _persist_device_replacement_entry(
                                project_dir,
                                p,
                                effective_at=dev_eff_iso,
                                target_release_id=target_release_id,
                            )
                            _verify_step4_postconditions(
                                project_dir,
                                p,
                                effective_at=dev_eff_iso,
                            )
                            jdoc["switch_status_reset"] = True
                            jdoc["updated_at"] = eff_iso
                            _atomic_write_json(jpath, jdoc, mode=0o600)

                    # Step 5: Reset ONLY `p.hostname` in `99-output-bringup/device-state.json` (if present)
                    with _trace_stage("step5_reset_bringup_state", host=p.hostname):
                        if not jdoc.get("bringup_state_reset") or reset_state:
                            was_in_bstate = _execute_step5_reset_bringup_state(
                                project_dir,
                                p,
                                effective_at=dev_eff_iso,
                            )
                            _verify_step5_postconditions(project_dir, p)
                            jdoc["bringup_state_reset"] = True
                        else:
                            was_in_bstate = os.path.lexists(bs.device_state_path(project_dir))

                    # Finalize journal ONLY when all 5 local step post-conditions are verified True
                    all_local_ok = all(
                        bool(jdoc.get(k))
                        for k in (
                            "published_mapping",
                            "local_known_hosts_cleaned",
                            "receipts_archived",
                            "switch_status_reset",
                            "bringup_state_reset",
                        )
                    )
                    if not all_local_ok:
                        raise DeviceLifecycleError(f"{p.hostname}: 内部一致性错误——本地五步状态位未全部核验通过")

                    jdoc["local_completed"] = True
                    if jdoc.get("jump_pending"):
                        jdoc["status"] = "jump_pending"
                        any_jump_pending = True
                    else:
                        jdoc["status"] = "completed"
                        jdoc["completed_at"] = eff_iso
                    jdoc["updated_at"] = eff_iso
                    _atomic_write_json(jpath, jdoc, mode=0o600)

                    retry_cmd = (
                        f"sudo python3 tools/device_lifecycle.py replace --devices {p.hostname} "
                        f"-p {project_dir.name} --apply -y"
                    )
                    device_results.append(
                        {
                            "hostname": p.hostname,
                            "type": p.dev_row.type,
                            "mode": p.mode,
                            "hardware_replacement": p.mode in {"mode_a", "mode_b", "mode_c"},
                            "state_reset_applied": True,
                            "old_mac": p.old_mac,
                            "old_sn": p.old_sn,
                            "new_mac": p.new_mac,
                            "new_sn": p.new_sn,
                            "effective_at": dev_eff_iso,
                            "status": jdoc["status"],
                            "jump_pending": bool(jdoc.get("jump_pending")),
                            "jump_host": jdoc.get("jump_host"),
                            "jump_detail": jdoc.get("jump_detail"),
                            "jump_retry_command": retry_cmd if jdoc.get("jump_pending") else None,
                            "journal_path": os.fspath(jpath),
                            "next_command": _next_step_command(project_dir, p, in_bringup_state=was_in_bstate),
                        }
                    )

            except BaseException as step_exc:
                if current_active_host and current_active_host in active_journals:
                    jpath, jdoc = active_journals[current_active_host]
                    jdoc["status"] = "failed_retryable"
                    jdoc["last_error"] = str(step_exc)
                    jdoc["updated_at"] = eff_iso
                    try:
                        _atomic_write_json(jpath, jdoc, mode=0o600)
                    except OSError:
                        pass
                if isinstance(step_exc, DeviceLifecycleError):
                    raise
                raise DeviceLifecycleError(
                    f"{current_active_host or 'replace'}: 执行中断（已保留幂等恢复日志）：{step_exc}"
                ) from step_exc

        overall_status = "jump_pending" if any_jump_pending else "completed"
        apply_payload = {
            "schema": LIFECYCLE_REPORT_SCHEMA,
            "schema_version": 1,
            "action": "apply",
            "project": project_dir.name,
            "project_dir": os.fspath(project_dir),
            "effective_at": eff_iso,
            "reset_state": bool(reset_state),
            "status": overall_status,
            "jump_pending": any_jump_pending,
            "devices": device_results,
        }
        if as_json:
            sys.stdout.write(json.dumps(apply_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        else:
            sys.stdout.write(_render_human_summary(apply_payload))
        return 0

    except hostname_ranges.SelectorError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2
    except (
        DeviceLifecycleError,
        deployment_lock.DeploymentLockError,
        project_loader.ProjectResolutionError,
        FileNotFoundError,
        ValueError,
    ) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1


def main(argv: list[str] | None = None) -> int:
    effective_raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(effective_raw_argv)

    resolved_proj_hint: Path | None = None
    try:
        from tools import project_loader

        resolved_proj_hint = project_loader.resolve_project_dir(
            cli_project=args.project,
            caller_file=__file__,
            http_root=HTTP_ROOT,
        )
    except Exception:
        resolved_proj_hint = None

    sess = _install_entrypoint_trace(effective_raw_argv, project_dir=resolved_proj_hint)
    rc = run_replace_device(
        devices=args.devices,
        project=args.project,
        plan_only=bool(args.plan),
        auto_yes=bool(args.yes),
        reset_state=bool(args.reset_state),
        as_json=bool(args.json),
    )
    if sess is not None:
        try:
            sess.rc = int(rc)
        except Exception:
            pass
    return rc


if __name__ == "__main__":
    sys.exit(main())
