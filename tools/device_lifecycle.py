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
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import importlib
import importlib.machinery
import importlib.util
import io
import ipaddress
import itertools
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
try:
    from tools import release_publisher as _release_publisher
except ModuleNotFoundError:
    import release_publisher as _release_publisher  # type: ignore[no-redef]

diff_devices_csv_identity_only = _release_publisher.diff_devices_csv_identity_only

JOURNAL_SCHEMA_VERSION = 1
REPLACEMENTS_SCHEMA_VERSION = 1
LIFECYCLE_REPORT_SCHEMA = "http-device-lifecycle-replace-v1"

CUMULUS_SWITCH_TYPES = frozenset({"eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "air"})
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
        "--new-mac",
        dest="new_mac",
        default=None,
        metavar="MAC",
        help=(
            "指定单台目标交换机的新主管理口 MAC 地址（eth0_mac）。"
            " 取值格式：6 组十六进制 MAC（如 02:00:00:00:01:99；传空字符串或 NA 表示单独清空该字段）。"
            " 默认行为：省略时严格保留该设备原有 eth0_mac 不变。"
            " 约束：仅支持单台目标设备，严禁将全部非空身份清空，且与 --from-csv 互斥。"
        ),
    )
    p_replace.add_argument(
        "--new-sn",
        dest="new_sn",
        default=None,
        metavar="SN",
        help=(
            "指定单台目标交换机的新硬件序列号（sn）。"
            " 取值格式：合法设备序列号字符串（如 MT2401IB001；传空字符串或 NA 表示单独清空该字段）。"
            " 默认行为：省略时严格保留该设备原有 sn 不变。"
            " 约束：仅支持单台目标设备，严禁将全部非空身份清空，且与 --from-csv 互斥。"
        ),
    )
    p_replace.add_argument(
        "--new-eth1-mac",
        dest="new_eth1_mac",
        default=None,
        metavar="MAC",
        help=(
            "指定单台目标交换机的新第二管理口 MAC 地址（eth1_mac）。"
            " 取值格式：6 组十六进制 MAC（传空字符串或 NA 表示单独清空该字段）。"
            " 默认行为：省略时严格保留该设备原有 eth1_mac 不变。"
            " 约束：仅支持单台目标设备，且与 --from-csv 互斥。"
        ),
    )
    p_replace.add_argument(
        "--from-csv",
        dest="from_csv",
        nargs="?",
        const="",
        default=None,
        metavar="CSV_PATH",
        help=(
            "从候选 CSV 文件读取目标交换机身份变更并执行 73+ 列全表位置差分校验。"
            " 取值格式：可选 CSV 文件路径（无参数值时默认读取项目 02-devices_config.csv）。"
            " 默认行为：未指定 --new-* 参数时默认对照项目 02-devices_config.csv。"
            " 约束：严禁非身份列或非目标行漂移，且与 --new-mac/--new-sn/--new-eth1-mac 互斥。"
        ),
    )
    p_replace.add_argument(
        "--intent",
        dest="intent",
        choices=("auto", "enroll", "rma"),
        default="auto",
        help=(
            "显式声明本次身份变更意图。"
            " 合法取值：auto（依据运行历史与实机回执自动判定）、enroll（空值补录或无历史预录入纠错，仅更新身份不清理状态）、"
            "rma（真整机更换，清理目标机 known_hosts、归档旧开局回执并标记 identity_published_pending_verify）。"
            " 默认行为：auto。"
            " 约束：全表重复 MAC/SN 始终硬阻断；有双标识可信回执而单改冲突时未显式指定 --intent rma 则阻断。"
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
        try:
            from tools import exec_trace
        except ImportError:
            import exec_trace  # type: ignore[no-redef]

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


def _strip_receipt_name_suffix(name: str) -> str:
    cleaned = str(name or "").strip()
    lower = cleaned.casefold()
    for suffix in (".method.json", ".receipt.json", ".status.json", ".result.json", ".json"):
        if lower.endswith(suffix) and len(cleaned) > len(suffix):
            return cleaned[: -len(suffix)]
    return cleaned


def _collect_host_receipts(
    project_dir: Path,
    hostname: str,
    *,
    known_macs: Sequence[str] = (),
    known_sns: Sequence[str] = (),
    short_key_is_unique: bool = True,
) -> list[_ReceiptEvidence]:
    """Discover ZTP receipts belonging to `hostname` without cross-network short_key contamination (`FB13-N1`)."""
    from tools import device_identity

    target_skey = device_identity.short_key(hostname)
    target_folded = hostname.strip().casefold()
    mac_pool = {_normalize_mac_quiet(m) for m in known_macs if _normalize_mac_quiet(m)}
    sn_pool = {_normalize_sn_quiet(s) for s in known_sns if _normalize_sn_quiet(s)}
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

    def _matches_target(raw_name: str, r_host: str, r_mac: str, r_sn: str) -> bool:
        nc = _strip_receipt_name_suffix(raw_name)
        rh = str(r_host or "").strip()
        # Any explicit FQDN (`.` present) must match `target_folded` exactly — never fall back to short_key!
        if rh and "." in rh:
            if rh.casefold() != target_folded:
                return False
            if "." in nc and nc.casefold() != target_folded:
                return False
            return True
        if "." in nc:
            if nc.casefold() != target_folded:
                return False
            return True

        # Bare shortname candidate (neither `rh` nor `nc` carries an explicit domain `.`)
        if rh:
            if rh.casefold() != target_folded and device_identity.short_key(rh) != target_skey:
                return False
        else:
            if nc.casefold() != target_folded and device_identity.short_key(nc) != target_skey:
                return False

        if short_key_is_unique:
            return True
        return bool((r_mac and r_mac in mac_pool) or (r_sn and r_sn in sn_pool))

    # 1) `99-output-ztp/applied`
    applied_dir = ztp_dir / "applied"
    if applied_dir.is_dir() and not applied_dir.is_symlink():
        for entry in sorted(applied_dir.iterdir(), key=lambda p: p.name):
            if entry.is_symlink():
                continue
            if entry.is_file() and entry.suffix.lower() == ".json":
                r_host, r_mac, r_sn, r_state = _parse_receipt_meta(entry)
                if not _matches_target(entry.name, r_host, r_mac, r_sn):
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
            elif entry.is_dir():
                res_json = entry / "result.json"
                r_host = r_mac = r_sn = r_state = ""
                if res_json.is_file():
                    r_host, r_mac, r_sn, r_state = _parse_receipt_meta(res_json)
                if not _matches_target(entry.name, r_host, r_mac, r_sn):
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

    # 2) `99-output-ztp/manual-config-sync/<run>/<host>` (and top-level `*.receipt.json` if present)
    mcs_root = ztp_dir / "manual-config-sync"
    if mcs_root.is_dir() and not mcs_root.is_symlink():
        for mcs_item in sorted(mcs_root.iterdir(), key=lambda p: p.name):
            if mcs_item.is_symlink() or mcs_item.name.startswith("."):
                continue
            if mcs_item.is_file() and mcs_item.suffix.lower() == ".json":
                r_host, r_mac, r_sn, r_state = _parse_receipt_meta(mcs_item)
                if _matches_target(mcs_item.name, r_host, r_mac, r_sn):
                    found.append(
                        _ReceiptEvidence(
                            path=mcs_item,
                            category="manual-config-sync",
                            archive_rel=Path("manual-config-sync") / mcs_item.name,
                            mac=r_mac,
                            sn=r_sn,
                            state=r_state,
                        )
                    )
                continue
            if not mcs_item.is_dir():
                continue
            for dev_entry in sorted(mcs_item.iterdir(), key=lambda p: p.name):
                if dev_entry.is_symlink() or not dev_entry.is_dir():
                    continue
                res_json = dev_entry / "result.json"
                r_host = r_mac = r_sn = r_state = ""
                if res_json.is_file():
                    r_host, r_mac, r_sn, r_state = _parse_receipt_meta(res_json)
                if not _matches_target(dev_entry.name, r_host, r_mac, r_sn):
                    continue
                found.append(
                    _ReceiptEvidence(
                        path=dev_entry,
                        category="manual-config-sync",
                        archive_rel=Path("manual-config-sync") / mcs_item.name / dev_entry.name,
                        mac=r_mac,
                        sn=r_sn,
                        state=r_state,
                    )
                )

    # 3) `99-output-ztp/configuration-methods/<run_or_host>` (including `.authority/*.method.json`)
    cm_root = ztp_dir / "configuration-methods"
    if cm_root.is_dir() and not cm_root.is_symlink():
        for item in sorted(cm_root.iterdir(), key=lambda p: p.name):
            if item.is_symlink():
                continue
            if item.name == ".authority" and item.is_dir():
                for auth_item in sorted(item.iterdir(), key=lambda p: p.name):
                    if auth_item.is_symlink() or not auth_item.is_file() or auth_item.suffix.lower() != ".json":
                        continue
                    r_host, r_mac, r_sn, r_state = _parse_receipt_meta(auth_item)
                    stem_name = auth_item.name[: -len(".method.json")] if auth_item.name.endswith(".method.json") else auth_item.name
                    if _matches_target(stem_name, r_host, r_mac, r_sn):
                        found.append(
                            _ReceiptEvidence(
                                path=auth_item,
                                category="configuration-methods",
                                archive_rel=Path("configuration-methods/.authority") / auth_item.name,
                                mac=r_mac,
                                sn=r_sn,
                                state=r_state,
                            )
                        )
                continue
            if item.name.startswith("."):
                continue
            if item.is_file() and item.suffix.lower() == ".json":
                r_host, r_mac, r_sn, r_state = _parse_receipt_meta(item)
                if _matches_target(item.name, r_host, r_mac, r_sn):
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
            elif item.is_dir():
                res_json = item / "result.json"
                r_host = r_mac = r_sn = r_state = ""
                if res_json.is_file():
                    r_host, r_mac, r_sn, r_state = _parse_receipt_meta(res_json)
                if _matches_target(item.name, r_host, r_mac, r_sn):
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


def _monitor_history_files_for_device_type(project_dir: Path, device_type: str) -> list[Path]:
    """Return the strictly network/environment-scoped `<kind>-device-status.json` path(s) for `device_type`."""
    dtype = str(device_type or "eth").strip().casefold()
    rel_map = {
        "air": "ethernet/eth-status/eth-air-device-status.json",
        "eth": "ethernet/eth-status/eth-device-status.json",
        "eth_spx": "ethernet/eth-status/eth-device-status.json",
        **{kind: "spectrumX/spx-status/spx-device-status.json" for kind in ("spx", "spx_leaf", "spx_spine")},
        "ib": "infiniband/ib-status/ib-device-status.json",
        "nvl": "nvlink/nvsw-status/nvl-device-status.json",
    }
    rel_str = rel_map.get(dtype)
    if not rel_str:
        return []
    cand = project_dir / "99-output-monitor" / rel_str
    return [cand] if (cand.is_file() and not cand.is_symlink()) else []


def _history_device_matches_target(
    drec: Mapping[str, Any],
    *,
    hostname: str,
    device_type: str,
    short_key_is_unique: bool,
) -> bool:
    from tools import device_identity

    dh = str(drec.get("hostname") or "").strip()
    if not dh:
        return False
    if dh.casefold() == hostname.strip().casefold():
        return True
    if "." in dh:
        return False
    if device_identity.short_key(dh) != device_identity.short_key(hostname):
        return False
    return bool(
        short_key_is_unique
        or str(drec.get("csv_type") or "").strip().casefold() == str(device_type or "").strip().casefold()
    )


def _collect_live_observed_pairs(
    project_dir: Path,
    hostname: str,
    receipts: Sequence[_ReceiptEvidence],
    *,
    device_type: str = "eth",
    short_key_is_unique: bool = True,
) -> list[tuple[str, str, str]]:
    """Collect `(live_mac, live_sn, source_desc)` hardware bindings from receipts and scoped switch-status history."""
    pairs: list[tuple[str, str, str]] = []
    for rec in receipts:
        if rec.mac or rec.sn:
            pairs.append((rec.mac, rec.sn, str(rec.path)))

    for hist_file in _monitor_history_files_for_device_type(project_dir, device_type):
        try:
            doc = json.loads(hist_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if not isinstance(doc, Mapping) or not isinstance(doc.get("devices"), list):
            continue
        for dev in doc["devices"]:
            if not isinstance(dev, Mapping):
                continue
            if not _history_device_matches_target(
                dev,
                hostname=hostname,
                device_type=device_type,
                short_key_is_unique=short_key_is_unique,
            ):
                continue
            if not dev.get("collected") and dev.get("last_known_snapshot") is None:
                continue
            phys = dev.get("physical_identity")
            if isinstance(phys, Mapping):
                omac = _normalize_mac_quiet(phys.get("observed_mac"))
                osn = _normalize_sn_quiet(phys.get("observed_serial"))
                if omac or osn:
                    pairs.append((omac, osn, str(hist_file)))

    ztp_status_path = project_dir / "99-output-ztp/ztp-status.json"
    if ztp_status_path.is_file() and not ztp_status_path.is_symlink():
        try:
            sdoc = json.loads(ztp_status_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            devs_node = sdoc.get("devices") if isinstance(sdoc, Mapping) else None
            items = devs_node.values() if isinstance(devs_node, Mapping) else (devs_node if isinstance(devs_node, list) else ())
            for item in items:
                if not isinstance(item, Mapping):
                    continue
                sh = str(item.get("hostname") or "").strip()
                if not sh:
                    continue
                if "." in sh or "." in hostname:
                    if sh.casefold() != hostname.casefold():
                        continue
                elif not short_key_is_unique:
                    if sh.casefold() != hostname.casefold():
                        continue
                else:
                    from tools import device_identity as _di_mod
                    if _di_mod.short_key(sh) != _di_mod.short_key(hostname):
                        continue
                if str(item.get("status") or "").strip() == "identity_published_pending_verify":
                    continue
                smac = _normalize_mac_quiet(item.get("observed_mac") or item.get("eth0_mac") or item.get("mac"))
                ssn = _normalize_sn_quiet(item.get("observed_sn") or item.get("sn") or item.get("serial"))
                if smac or ssn:
                    pairs.append((smac, ssn, str(ztp_status_path)))
        except (OSError, UnicodeDecodeError, ValueError):
            pass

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


def _device_endpoints_for_known_hosts(
    dev_row: Any,
    aliases: Any = None,
    *,
    short_key_is_unique: bool = True,
) -> tuple[str, ...]:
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
    if short_key_is_unique:
        _add(device_identity.short_name(dev_row.hostname))
    _add(getattr(dev_row, "eth0_ip", ""))
    _add(getattr(dev_row, "eth1_ip", ""))
    if aliases is not None:
        canon_key = device_identity.normalize_alias_token(dev_row.hostname)
        for al in aliases.display_aliases.get(canon_key, ()):
            _add(al)
    return tuple(items)


def _find_bringup_state_key(
    devices_map: Mapping[str, Any],
    *,
    hostname: str,
    device_type: str,
    family_short_key_unique: bool = True,
) -> str | None:
    """Locate `hostname` in `device-state.json["devices"]` strictly for `ib`/`nvl` (`FB13-N1`)."""
    from tools import device_identity

    dtype = str(device_type or "").strip().casefold()
    if dtype not in {"ib", "nvl"}:
        return None
    target_folded = hostname.strip().casefold()
    for k, entry in devices_map.items():
        if not isinstance(entry, Mapping):
            continue
        if str(k).strip().casefold() == target_folded and str(entry.get("family") or "ib").strip().casefold() == dtype:
            return str(k)
    if not family_short_key_unique:
        return None
    target_skey = device_identity.short_key(hostname)
    bare_hits = [
        str(k)
        for k, entry in devices_map.items()
        if isinstance(entry, Mapping)
        and "." not in str(k).strip()
        and str(entry.get("family") or "ib").strip().casefold() == dtype
        and device_identity.short_key(str(k)) == target_skey
    ]
    return bare_hits[0] if len(bare_hits) == 1 else None


def _has_any_runtime_history(
    project_dir: Path,
    hostname: str,
    endpoints: Sequence[str],
    kh_paths: Sequence[Path],
    receipts: Sequence[_ReceiptEvidence],
    *,
    device_type: str = "eth",
    family_short_key_unique: bool = True,
) -> bool:
    """Return True if `hostname` has any ZTP receipt, `known_hosts` pin, or non-initial bringup progress."""
    if receipts:
        return True
    for kh in kh_paths:
        if _known_hosts_file_has_endpoints(kh, endpoints):
            return True

    if str(device_type or "").strip().casefold() not in {"ib", "nvl"}:
        return False

    from tools import bringup_state as bs

    try:
        bdoc = bs.load_device_state(project_dir)
    except Exception:
        bdoc = None
    if isinstance(bdoc, Mapping) and isinstance(bdoc.get("devices"), Mapping):
        bkey = _find_bringup_state_key(
            bdoc["devices"],
            hostname=hostname,
            device_type=device_type,
            family_short_key_unique=family_short_key_unique,
        )
        if bkey is not None:
            bentry = bdoc["devices"].get(bkey)
            stages = bentry.get("stages") if isinstance(bentry, Mapping) else None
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
    old_eth1_mac: str = "",
    new_eth1_mac: str = "",
    intent: str = "auto",
) -> str:
    """Classify `(old_mac, old_sn) -> (new_mac, new_sn)` into `mode_a | mode_b | mode_c | mode_d` under `intent` (`auto | enroll | rma`)."""
    norm_intent = str(intent or "auto").strip().casefold()
    if norm_intent not in {"auto", "enroll", "rma"}:
        raise DeviceLifecycleError(f"{hostname}: --intent 取值无效：{intent!r}（支持 auto / enroll / rma）")

    if not new_mac and not new_sn and not new_eth1_mac:
        raise DeviceLifecycleError(
            f"{hostname}: 新身份不能为空（02-devices_config.csv 中 eth0_mac、eth1_mac 与 sn 不能同时为空）"
        )

    # Conflict gate against verified live dual-key hardware receipts / observations (unless explicit `--intent rma`):
    if norm_intent != "rma":
        for l_mac, l_sn, l_src in live_pairs:
            if l_mac and l_sn:
                if new_mac and new_sn:
                    mac_same = new_mac == l_mac
                    sn_same = new_sn == l_sn
                    if mac_same != sn_same:
                        raise DeviceLifecycleError(
                            f"{hostname}: 实机回执冲突硬阻断——回执 ({l_src}) 已绑定同机双标识 "
                            f"({l_mac}, {l_sn})，但当前仅修改了其中一项为 ({new_mac}, {new_sn})；"
                            "若确为整机更换请同时更新双标识或显式指定 --intent rma，若误改请恢复原值"
                        )
                elif new_mac and not new_sn and old_sn and new_mac != l_mac:
                    raise DeviceLifecycleError(
                        f"{hostname}: 实机回执冲突硬阻断——回执 ({l_src}) 已绑定 ({l_mac}, {l_sn})，"
                        f"拒绝在抹除 sn 的同时单独改写 MAC 为 {new_mac}（整机更换请显式传入 --intent rma）"
                    )
                elif new_sn and not new_mac and old_mac and new_sn != l_sn:
                    raise DeviceLifecycleError(
                        f"{hostname}: 实机回执冲突硬阻断——回执 ({l_src}) 已绑定 ({l_mac}, {l_sn})，"
                        f"拒绝在抹除 eth0_mac 的同时单独改写 SN 为 {new_sn}（整机更换请显式传入 --intent rma）"
                    )
            elif l_mac and not old_mac and old_sn and new_sn == old_sn and new_mac and new_mac != l_mac:
                raise DeviceLifecycleError(
                    f"{hostname}: 实机回执冲突硬阻断——回执 ({l_src}) 观测 MAC 为 {l_mac}，"
                    f"与同 SN 补录的 MAC {new_mac} 冲突（若为换机请显式传入 --intent rma）"
                )

    if norm_intent == "enroll":
        primary_replaced = (bool(old_mac) and new_mac != old_mac) or (bool(old_sn) and new_sn != old_sn)
        if has_history and primary_replaced:
            raise DeviceLifecycleError(
                f"{hostname}: 已存在运行/SSH/开局历史记录，替换既有硬件身份不可使用 --intent enroll；"
                "整机更换请使用 --intent rma 或 --intent auto"
            )
        return "mode_d"

    if norm_intent == "rma":
        if old_mac and new_mac and not old_sn and not new_sn and old_mac != new_mac:
            return "mode_a"
        if old_sn and new_sn and not old_mac and not new_mac and old_sn != new_sn:
            return "mode_b"
        return "mode_c"

    # Unchanged primary identity (idempotent re-entry, eth1_mac enrollment, or Mode D `--reset-state`)
    if old_mac == new_mac and old_sn == new_sn:
        if old_eth1_mac and new_eth1_mac and old_eth1_mac != new_eth1_mac and has_history:
            return "mode_a"
        return "mode_d"

    # State 1: Initial identity fill from `identity_pending` (`("", "") -> ...`)
    if not old_mac and not old_sn:
        return "mode_d"

    # State 2: Same-switch second-key enrichment (`SN_A -> MAC_A + SN_A` or `MAC_A -> MAC_A + SN_A`)
    # Preserves monitor history, bringup state, and SSH `known_hosts` even when `has_history` is True!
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
    if old_mac and old_sn and new_mac and new_sn and ((old_mac == new_mac) != (old_sn == new_sn)):
        if not has_history:
            # Zero-history pre-boot typo correction (`§5.2.2`)
            return "mode_d"
        raise DeviceLifecycleError(
            f"{hostname}: 双标识部分变更冲突——原发布身份为 ({old_mac}, {old_sn})，"
            f"当前目标身份为 ({new_mac}, {new_sn}) 且已存在运行/SSH/开局记录；"
            "整机更换请同时更新 eth0_mac 与 sn（或显式指定 --intent rma）"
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
    release_dir: Path | None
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
    effective_intent: str = "enroll"
    short_key_is_unique: bool = True
    family_short_key_unique: bool = True
    eth0_dhcp_assignment: str = "fixed"
    eth1_dhcp_assignment: str = "fixed"
    eth0_served_subnet: str | None = None
    eth1_served_subnet: str | None = None
    eth0_transit_reason: str | None = None
    eth1_transit_reason: str | None = None
    resume_journal_path: Path | None = None
    resume_journal_doc: dict[str, Any] | None = None
    supersede_journals: list[tuple[Path, dict[str, Any]]] = field(default_factory=list)


def _resolve_child_release_dir(
    project_dir: Path,
    parent_doc: Mapping[str, Any] | None,
    family: str,
) -> tuple[Path | None, str]:
    if parent_doc is None:
        return None, ""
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
    elif comp is None:
        # Pure-monitor dual-disabled or scoped release without this child component
        return None, ""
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
    if plan.release_dir is None:
        return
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
                if owner_host and owner_host.casefold() != plan.hostname.casefold():
                    if "." in owner_host or not plan.short_key_is_unique or device_identity.short_key(owner_host) != target_skey:
                        raise DeviceLifecycleError(
                            f"{plan.hostname}: 归属校验阻断——{id_file.name} 属于其他主机 {owner_host!r}，拒绝覆盖或删除"
                        )
            yaml_link = plan.release_dir / f"{stem}.yaml"
            if os.path.lexists(yaml_link):
                if not yaml_link.is_symlink():
                    raise DeviceLifecycleError(f"{plan.hostname}: {yaml_link} 不是软链接")
                link_target = os.readlink(yaml_link)
                owner_stem = Path(link_target).stem
                if link_target != f"{plan.hostname}.yaml":
                    if "." in owner_stem or not plan.short_key_is_unique or device_identity.short_key(owner_stem) != target_skey:
                        raise DeviceLifecycleError(
                            f"{plan.hostname}: 归属校验阻断——软链接 {yaml_link.name} -> {link_target!r} 属于其他主机"
                        )


def _detect_device_apply_mode(release_dir: Path | None, hostname: str, family: str, old_stems: Sequence[str]) -> str:
    if release_dir is None or family == "nvos":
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
    dhcp_assignment: str = "fixed",
    preserved_extra_lines: Sequence[str] = (),
) -> str:
    lines = [f"host {label} {{\n"]
    if new_mac:
        lines.append(f"        hardware ethernet {new_mac};\n")
    elif new_sn and dhcp_family in {"ib", "nvl"}:
        lines.append(f'        option dhcp-client-identifier "NVOS##{new_sn}";\n')
    if dhcp_assignment == "fixed" and eth0_ip and eth0_ip.casefold() not in {"na", "n/a", "-"}:
        lines.append(f"        fixed-address {eth0_ip};\n")
    lines.append(f'        option host-name "{hostname}";\n')
    for extra in preserved_extra_lines:
        lines.append(extra if extra.endswith("\n") else extra + "\n")
    if not new_mac and new_sn and dhcp_family in {"ib", "nvl"} and dhcp_assignment == "fixed" and nvos_bootfile_url:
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
    raw_text = hosts_path.read_text(encoding="utf-8") if hosts_path.is_file() else ""
    if not raw_text.strip():
        raw_text = "##### Generated\n\n"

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
        if m_hn:
            hn_opt = m_hn.group(1).strip()
            if hn_opt.casefold() == plan.hostname.casefold() or (
                "." not in hn_opt and plan.short_key_is_unique and device_identity.short_key(hn_opt) == target_skey
            ):
                matches_target = True
        if not matches_target and block_label.casefold() in {
            plan.hostname.casefold(),
            f"{plan.hostname}-eth0".casefold(),
            f"{plan.hostname}-eth1".casefold(),
            f"{plan.dhcp_family}-{plan.hostname}-eth0".casefold(),
            f"{plan.dhcp_family}-{plan.hostname}-eth1".casefold(),
        }:
            matches_target = True
        elif not matches_target and plan.old_mac and block_mac == plan.old_mac:
            matches_target = True
        elif not matches_target and plan.old_eth1_mac and block_mac == plan.old_eth1_mac:
            matches_target = True
        elif not matches_target and plan.old_sn and block_sn == plan.old_sn:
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
                or (s_iln.startswith("option bootfile-name ") and (plan.new_mac or is_eth1_block or plan.eth0_dhcp_assignment != "fixed"))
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
                        dhcp_assignment=plan.eth1_dhcp_assignment,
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
                        dhcp_assignment=plan.eth0_dhcp_assignment,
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
            dhcp_assignment=plan.eth0_dhcp_assignment,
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
            dhcp_assignment=plan.eth1_dhcp_assignment,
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
    mf_path = dhcp_dir / "dhcp-release-manifest.json"
    if not mf_path.is_file() or mf_path.is_symlink():
        return None
    try:
        mf_doc = json.loads(mf_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise DeviceLifecycleError(f"dhcp-release-manifest.json 解析失败：{mf_path}: {exc}") from exc
    if not isinstance(mf_doc, dict):
        raise DeviceLifecycleError(f"dhcp-release-manifest.json 顶层必须是 object：{mf_path}")

    devs_list = mf_doc.get("devices")
    if isinstance(devs_list, list):
        plans_by_scoped = {_scoped_device_key(p.dev_row.type, p.hostname): p for p in plans}
        seen_eth1_for_plan: set[tuple[str, str, str]] = set()
        new_devs_list: list[Any] = []

        def _build_canonical_dhcp_iface_entry(
            mp: _DeviceReplacePlan,
            iface: str,
            *,
            base_entry: Mapping[str, Any] | None = None,
        ) -> dict[str, Any]:
            dtype = str(mp.dev_row.type or "eth").strip().casefold()
            platform = "nvos" if dtype in {"ib", "nvl"} else "cumulus"
            if iface == "eth0":
                ip_val = str(mp.dev_row.eth0_ip or "").strip()
                nm_val = str(mp.dev_row.eth0_netmask or "").strip()
                mac_val = mp.new_mac or None
                sn_val = mp.new_sn or ""
                assign = mp.eth0_dhcp_assignment
                served_sub = mp.eth0_served_subnet
                transit_rsn = mp.eth0_transit_reason
                ident_pending = not bool(mp.new_mac or mp.new_sn)
                host_decl = bool(mp.new_mac or (mp.new_sn and dtype in {"ib", "nvl"}))
            else:
                ip_val = str(getattr(mp.dev_row, "eth1_ip", "") or "").strip()
                nm_val = str(getattr(mp.dev_row, "eth1_netmask", "") or "").strip()
                mac_val = mp.new_eth1_mac or None
                sn_val = ""
                assign = mp.eth1_dhcp_assignment
                served_sub = mp.eth1_served_subnet
                transit_rsn = mp.eth1_transit_reason
                ident_pending = not bool(mp.new_eth1_mac)
                host_decl = bool(mp.new_eth1_mac and ip_val and ip_val.casefold() not in {"na", "n/a", "-"})

            if ip_val.casefold() in {"na", "n/a", "-"}:
                ip_val = ""
            if nm_val.casefold() in {"na", "n/a", "-"}:
                nm_val = ""

            entry_out = dict(base_entry) if isinstance(base_entry, Mapping) else {}
            src_str = str(entry_out.get("source") or f"02-devices_config.csv:{getattr(mp.dev_row, 'lineno', 2)}")
            entry_out.update(
                {
                    "hostname": mp.hostname,
                    "type": dtype,
                    "platform": platform,
                    "interface": iface,
                    "mac": mac_val,
                    "planned_ip": ip_val or None,
                    "planned_netmask": nm_val or None,
                    "identity_state": "identity_pending" if ident_pending else "identified",
                    "pending_reason": entry_out.get("pending_reason") if ident_pending else None,
                    "dhcp_assignment": assign,
                    "host_declared": host_decl,
                    "fixed_address": ip_val if (assign == "fixed" and ip_val) else None,
                    "served_subnet": served_sub,
                    "transit_reason": transit_rsn,
                    "source": src_str,
                }
            )
            entry_out.pop("ip", None)
            if sn_val:
                entry_out["sn"] = sn_val
            else:
                entry_out.pop("sn", None)
            return entry_out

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
                new_devs_list.append(_build_canonical_dhcp_iface_entry(matched_p, "eth0", base_entry=dev_item))
            elif iface == "eth1":
                eth1_ip_val = str(getattr(matched_p.dev_row, "eth1_ip", "") or "").strip()
                if matched_p.new_eth1_mac and eth1_ip_val and eth1_ip_val.casefold() not in {"na", "n/a", "-"}:
                    new_devs_list.append(_build_canonical_dhcp_iface_entry(matched_p, "eth1", base_entry=dev_item))
                    if skey_Scoped is not None:
                        seen_eth1_for_plan.add(skey_Scoped)
                # else: eth1 MAC was removed -> omit retired eth1 manifest entry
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
                new_devs_list.append(_build_canonical_dhcp_iface_entry(mp, "eth1"))

        new_devs_list.sort(
            key=lambda item: (
                str((item or {}).get("hostname") or "").casefold() if isinstance(item, Mapping) else "",
                str((item or {}).get("interface") or "").casefold() if isinstance(item, Mapping) else "",
                str((item or {}).get("type") or "") if isinstance(item, Mapping) else "",
            )
        )
        mf_doc["devices"] = new_devs_list

    fam_decl_counts: dict[str, int] = {}
    for fam in ("eth", "ib", "nvl"):
        hp = dhcp_dir / f"dhcpd_{fam}.hosts"
        if hp.is_file() and not hp.is_symlink():
            fam_decl_counts[fam] = sum(
                1 for ln in hp.read_text(encoding="utf-8", errors="replace").splitlines() if _DHCP_HOST_OPEN_RE.match(ln)
            )
        else:
            fam_decl_counts[fam] = 0

    if "host_declarations_by_family" in mf_doc and isinstance(mf_doc.get("host_declarations_by_family"), dict):
        mf_doc["host_declarations_by_family"] = dict(fam_decl_counts)

    cur_devs = mf_doc.get("devices")
    if isinstance(cur_devs, list):
        mf_doc["counts"] = {
            "inventory_interfaces": len(cur_devs),
            "host_declarations": sum(1 for item in cur_devs if isinstance(item, Mapping) and bool(item.get("host_declared"))),
            "identity_pending": sum(
                1 for item in cur_devs if isinstance(item, Mapping) and item.get("identity_state") == "identity_pending"
            ),
            "fixed": sum(1 for item in cur_devs if isinstance(item, Mapping) and item.get("dhcp_assignment") == "fixed"),
            "transit_dynamic": sum(
                1 for item in cur_devs if isinstance(item, Mapping) and item.get("dhcp_assignment") == "transit_dynamic"
            ),
            "dynamic_known": sum(
                1 for item in cur_devs if isinstance(item, Mapping) and item.get("dhcp_assignment") == "dynamic_known"
            ),
            "host_declarations_by_family": dict(fam_decl_counts),
        }
    elif isinstance(mf_doc.get("counts"), dict):
        mf_doc["counts"]["host_declarations_by_family"] = dict(fam_decl_counts)

    outputs = mf_doc.get("outputs")
    if not isinstance(outputs, dict):
        outputs = {}
        mf_doc["outputs"] = outputs
    for fname in ("dhcpd.conf", "dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
        fpath = dhcp_dir / fname
        if fpath.is_file() and not fpath.is_symlink():
            entry = dict(outputs.get(fname)) if isinstance(outputs.get(fname), Mapping) else {}
            entry["sha256"] = _sha256_file(fpath)
            outputs[fname] = entry

    mf_doc["release_id"] = new_dhcp_rel_id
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
            if family == "cumulus" and p.dev_row.type in {"eth_spx", "spx", "spx_leaf", "spx_spine"}:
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

    # 1f) Smoothly update `99-output-dhcp/dhcpd_*.hosts` and `dhcp-release-manifest.json` ONLY when published DHCP is enabled (`FB13-N4`)
    pub_dhcp_enabled = str(parent_doc.get("dhcp_status") or "enabled").strip().casefold() != "disabled"
    dhcp_dir = project_dir / "99-output-dhcp"
    if pub_dhcp_enabled and dhcp_dir.is_dir() and not dhcp_dir.is_symlink():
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
    try:
        from tools import devices_csv as _step1_csv_mod

        cur_rows_snap = _step1_csv_mod.read_columns(project_dir / "02-devices_config.csv")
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
            for r in cur_rows_snap
        ]
    except Exception:
        pass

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
    etc_dhcp_dir: Path | None = None,
    etc_dhcp_root: Path | None = None,
    dhcp_syntax_checker: Callable[[Path], Any] | None = None,
    dhcp_service_reloader: Callable[..., Any] | None = None,
) -> None:
    """Independently verify on disk that Step 1 mappings, `.id` digests, DHCP hosts, and `current-release.json` match."""
    from tools import device_identity

    active_csv = project_dir / "02-devices_config.csv"
    if not active_csv.is_file() or _sha256_file(active_csv) != target_csv_sha256:
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——活动 02-devices_config.csv 摘要未更新")

    rel_dir = plan.release_dir
    if rel_dir is not None:
        # Always verify through active `latest` symlink if present
        latest_sub = "99-output-eth/latest" if plan.family == "cumulus" else "99-output-ib_nvl/latest"
        if os.path.lexists(project_dir / latest_sub):
            rel_dir = (project_dir / latest_sub).resolve(strict=True)
            plan.release_dir = rel_dir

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
                if plan.dev_row.type in {"eth_spx", "spx", "spx_leaf", "spx_spine"} and not (rel_dir / f"{nst}.spx").is_file():
                    raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——{nst}.spx 缺失")

        # Verify EVERY `.id` sidecar in `rel_dir` shares `rel_gen`
        for entry in rel_dir.iterdir():
            if entry.name not in {"release.id", "fabricstudio_web.id"} and entry.name.endswith(".id") and entry.is_file():
                edoc = json.loads(entry.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
                if isinstance(edoc, Mapping) and edoc.get("generation") != rel_gen:
                    raise DeviceLifecycleError(
                        f"{plan.hostname}: Step 1 复核失败——邻居侧车 {entry.name} 代次与 release.id 不一致"
                    )

    cur_rel_file = project_dir / "99-output-ztp/current-release.json"
    if not cur_rel_file.is_file():
        return

    cur_rel = json.loads(
        cur_rel_file.read_text(encoding="utf-8"),
        parse_constant=_reject_json_nan,
    )
    if not isinstance(cur_rel, Mapping) or (cur_rel.get("inputs") or {}).get("devices") != target_csv_sha256:
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——current-release.json 输入摘要未同步")
    cur_rid = str(cur_rel.get("release_id") or "")
    if not _release_publisher.RELEASE_ID_20_RE.fullmatch(cur_rid):
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——release_id 不是标准 20 位格式：{cur_rid!r}")
    if os.path.lexists(project_dir / "99-output-ztp/generations" / cur_rid / "generation-report.json"):
        raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——generation-report.json 严禁写入 generations/{cur_rid}/ 内部")

    pub_dhcp_enabled = str(cur_rel.get("dhcp_status") or "enabled").strip().casefold() != "disabled"
    auth_sys_dhcp = _release_publisher._resolve_authoritative_system_dhcp(
        project_dir,
        dhcp_enabled=pub_dhcp_enabled,
        etc_dhcp_dir=etc_dhcp_dir,
        dhcp_syntax_checker=dhcp_syntax_checker,
        dhcp_service_reloader=dhcp_service_reloader,
        etc_dhcp_root=etc_dhcp_root,
    )
    target_sys_etc = _release_publisher._resolve_target_etc_dhcp_dir(
        etc_dhcp_dir=etc_dhcp_dir,
        authoritative_system_dhcp=auth_sys_dhcp,
        etc_dhcp_root=etc_dhcp_root,
    )
    dhcp_check_paths = [project_dir / f"99-output-dhcp/dhcpd_{plan.dhcp_family}.hosts"]
    if pub_dhcp_enabled and target_sys_etc is not None:
        if auth_sys_dhcp:
            sys_conf = target_sys_etc / "dhcpd.conf"
            if sys_conf.is_symlink() or not sys_conf.is_file():
                raise DeviceLifecycleError(
                    f"{plan.hostname}: Step 1 复核失败——系统 DHCP 配置文件缺失：{sys_conf}（标准路径 /etc/dhcp/dhcpd.conf）"
                )
            if (project_dir / f"99-output-dhcp/dhcpd_{plan.dhcp_family}.hosts").is_file():
                sys_hosts = target_sys_etc / f"dhcpd_{plan.dhcp_family}.hosts"
                if sys_hosts.is_symlink() or not sys_hosts.is_file():
                    raise DeviceLifecycleError(
                        f"{plan.hostname}: Step 1 复核失败——系统 DHCP hosts 文件缺失：{sys_hosts}"
                    )
        dhcp_check_paths.append(target_sys_etc / f"dhcpd_{plan.dhcp_family}.hosts")
    for dhcp_hosts in dhcp_check_paths:
        if pub_dhcp_enabled and dhcp_hosts.is_file():
            dtxt = dhcp_hosts.read_text(encoding="utf-8")
            new_macs_set = {m for m in (plan.new_mac, plan.new_eth1_mac) if m}
            if plan.old_mac and plan.old_mac not in new_macs_set and plan.old_mac in dtxt:
                raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP ({dhcp_hosts}) 仍残留旧 eth0 MAC {plan.old_mac}")
            if plan.old_eth1_mac and plan.old_eth1_mac not in new_macs_set and plan.old_eth1_mac in dtxt:
                raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP ({dhcp_hosts}) 仍残留旧 eth1 MAC {plan.old_eth1_mac}")
            if plan.old_sn and plan.old_sn != plan.new_sn and f"NVOS##{plan.old_sn}" in dtxt:
                raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP ({dhcp_hosts}) 仍残留旧 SN {plan.old_sn}")
            if plan.new_mac and plan.new_mac not in dtxt:
                raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP ({dhcp_hosts}) 未写入新 eth0 MAC {plan.new_mac}")
            eth0_ip_chk = str(plan.dev_row.eth0_ip or "").strip()
            if plan.eth0_dhcp_assignment != "fixed" and eth0_ip_chk and f"fixed-address {eth0_ip_chk};" in dtxt:
                raise DeviceLifecycleError(
                    f"{plan.hostname}: Step 1 复核失败——非固定地址策略 ({plan.eth0_dhcp_assignment}) 不得写入 fixed-address {eth0_ip_chk}"
                )
            eth1_ip_chk = str(getattr(plan.dev_row, "eth1_ip", "") or "").strip()
            if plan.new_eth1_mac and eth1_ip_chk and eth1_ip_chk.casefold() not in {"na", "n/a", "-"}:
                if plan.new_eth1_mac not in dtxt or (plan.eth1_dhcp_assignment == "fixed" and eth1_ip_chk not in dtxt):
                    raise DeviceLifecycleError(
                        f"{plan.hostname}: Step 1 复核失败——DHCP ({dhcp_hosts}) 未完整写入新 eth1 ({eth1_ip_chk} / {plan.new_eth1_mac})"
                    )
            if not plan.new_mac and plan.new_sn and plan.dhcp_family in {"ib", "nvl"} and f"NVOS##{plan.new_sn}" not in dtxt:
                raise DeviceLifecycleError(f"{plan.hostname}: Step 1 复核失败——DHCP ({dhcp_hosts}) 未写入新 SN {plan.new_sn}")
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
    effective_at: str = "",
) -> list[str]:
    """Step 3: Move stale ZTP receipts for `plan.hostname` into `journal_dir/archived-receipts/`, sparing target `C`, and mark `ztp-status.json` `identity_published_pending_verify`."""
    from tools import device_identity

    receipts = _collect_host_receipts(
        project_dir,
        plan.hostname,
        known_macs=(plan.old_mac, plan.old_eth1_mac, plan.new_mac, plan.new_eth1_mac),
        known_sns=(plan.old_sn, plan.new_sn),
        short_key_is_unique=plan.short_key_is_unique,
    )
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

    # Update `99-output-ztp/ztp-status.json` target entry if present and not already verified for new target
    ztp_status_path = project_dir / "99-output-ztp/ztp-status.json"
    if ztp_status_path.is_file() and not ztp_status_path.is_symlink():
        try:
            sdoc = json.loads(ztp_status_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        except (OSError, UnicodeDecodeError, ValueError):
            sdoc = None
        if isinstance(sdoc, dict) and isinstance(sdoc.get("devices"), dict):
            devs_map = sdoc["devices"]
            target_skey = device_identity.short_key(plan.hostname)
            mutated_status = False
            for dk, dv in list(devs_map.items()):
                if not isinstance(dv, dict):
                    continue
                sh = str(dv.get("hostname") or dk).strip()
                if "." in sh or "." in plan.hostname or not plan.short_key_is_unique:
                    if sh.casefold() != plan.hostname.casefold():
                        continue
                elif device_identity.short_key(sh) != target_skey:
                    continue
                smac = _normalize_mac_quiet(dv.get("observed_mac") or dv.get("eth0_mac") or dv.get("mac"))
                ssn = _normalize_sn_quiet(dv.get("observed_sn") or dv.get("sn") or dv.get("serial"))
                matches_new = bool(
                    (smac or ssn)
                    and (not smac or smac == plan.new_mac)
                    and (not ssn or ssn == plan.new_sn)
                    and str(dv.get("status") or "") == "completed"
                    and (smac == plan.new_mac if plan.new_mac and smac else True)
                )
                if matches_new and ((plan.new_mac and smac == plan.new_mac) or (plan.new_sn and ssn == plan.new_sn)):
                    if (not plan.old_mac or smac != plan.old_mac) and (not plan.old_sn or ssn != plan.old_sn):
                        continue
                bak_rel = f"ztp-status/{_safe_host_slug(plan.hostname)}.json"
                bak_dst = archive_root / bak_rel
                bak_dst.parent.mkdir(parents=True, exist_ok=True)
                if not bak_dst.exists():
                    _atomic_write_json(bak_dst, dv, mode=0o600)
                    archived_rels.append(bak_rel)
                upd_dv = dict(dv)
                upd_dv["completed"] = False
                upd_dv["status"] = "identity_published_pending_verify"
                upd_dv["state"] = "identity_published_pending_verify"
                upd_dv["verification_state"] = "identity_published_pending_verify"
                upd_dv["eth0_mac"] = plan.new_mac
                upd_dv["sn"] = plan.new_sn
                upd_dv.pop("observed_mac", None)
                upd_dv.pop("observed_sn", None)
                if effective_at:
                    upd_dv["replaced_effective_at"] = effective_at
                devs_map[dk] = upd_dv
                mutated_status = True
            if mutated_status:
                _atomic_write_json(ztp_status_path, sdoc, mode=0o644)

    return archived_rels


def _verify_step3_postconditions(project_dir: Path, plan: _DeviceReplacePlan) -> None:
    remaining = _collect_host_receipts(
        project_dir,
        plan.hostname,
        known_macs=(plan.old_mac, plan.old_eth1_mac, plan.new_mac, plan.new_eth1_mac),
        known_sns=(plan.old_sn, plan.new_sn),
        short_key_is_unique=plan.short_key_is_unique,
    )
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


def _execute_step4_reset_monitor_history(
    project_dir: Path,
    plan: _DeviceReplacePlan,
    *,
    effective_at: str,
) -> dict[str, object]:
    """Step 4: Reset ONLY the target device's own network monitor history (`FB13-N1`)."""
    from tools import device_identity

    target_net_code = device_identity.device_network_from_type(plan.dev_row.type)
    target_mon_dir = {"eth": "ethernet", "ib": "infiniband", "nvl": "nvlink"}.get(target_net_code, "")
    mon_root = project_dir / "99-output-monitor"
    protected_snapshots: list[tuple[Path, bytes, int, int, int]] = []
    if mon_root.is_dir() and not mon_root.is_symlink():
        for net_dir in sorted(mon_root.iterdir(), key=lambda p: p.name):
            if net_dir.is_symlink() or not net_dir.is_dir():
                continue
            for cand in sorted(net_dir.rglob("*.json")):
                if cand.is_symlink() or not cand.is_file():
                    continue
                is_own_file = net_dir.name == target_mon_dir and (
                    (plan.dev_row.type == "air" and cand.name.startswith("eth-air-"))
                    or (plan.dev_row.type != "air" and not cand.name.startswith("eth-air-") and not cand.name.startswith("ufm-"))
                )
                if not is_own_file:
                    try:
                        st = cand.stat()
                        protected_snapshots.append(
                            (cand, cand.read_bytes(), st.st_atime_ns, st.st_mtime_ns, stat.S_IMODE(st.st_mode))
                        )
                    except OSError:
                        continue

    res = _invoke_switch_status_reset(project_dir, [plan.hostname], effective_at=effective_at)

    for fpath, orig_bytes, atime_ns, mtime_ns, fmode in protected_snapshots:
        try:
            if fpath.is_file() and not fpath.is_symlink() and fpath.read_bytes() != orig_bytes:
                _atomic_write_bytes(fpath, orig_bytes, mode=fmode or 0o644)
                os.utime(fpath, ns=(atime_ns, mtime_ns))
        except OSError:
            pass
    return res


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

    target_skey = device_identity.short_key(plan.hostname)
    by_folded = {k.casefold(): k for k in existing_devs}
    canon_key = by_folded.get(plan.hostname.casefold())
    entry: dict[str, Any] = {}
    if canon_key is not None:
        entry = dict(existing_devs.pop(canon_key))
    elif plan.short_key_is_unique:
        for k in list(existing_devs.keys()):
            if "." not in k and device_identity.short_key(k) == target_skey:
                v_type = str(existing_devs[k].get("type") or "").strip().casefold()
                if not v_type or v_type == plan.dev_row.type:
                    entry = dict(existing_devs.pop(k))
                    break

    entry.update(
        {
            "hostname": plan.hostname,
            "short_key": target_skey,
            "type": plan.dev_row.type,
            "mode": plan.mode,
            "intent": plan.effective_intent,
            "state": "identity_published_pending_verify",
            "verification_state": "identity_published_pending_verify",
            "old_mac": plan.old_mac,
            "old_eth1_mac": plan.old_eth1_mac,
            "old_sn": plan.old_sn,
            "new_mac": plan.new_mac,
            "new_eth0_mac": plan.new_mac,
            "new_eth1_mac": plan.new_eth1_mac,
            "new_sn": plan.new_sn,
            "effective_at": effective_at,
            "replaced_effective_at": effective_at,
            "target_release_id": target_release_id,
        }
    )
    existing_devs[plan.hostname] = entry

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
    target_folded = plan.hostname.strip().casefold()
    target_skey = device_identity.short_key(plan.hostname)
    matched = [
        v
        for k, v in devs.items()
        if isinstance(v, Mapping)
        and (
            str(k).strip().casefold() == target_folded
            or str(v.get("hostname") or "").strip().casefold() == target_folded
        )
    ]
    if not matched and plan.short_key_is_unique:
        matched = [
            v
            for k, v in devs.items()
            if isinstance(v, Mapping)
            and "." not in str(k).strip()
            and "." not in str(v.get("hostname") or "").strip()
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

    for hist_path in _monitor_history_files_for_device_type(project_dir, plan.dev_row.type):
        try:
            hdoc = json.loads(hist_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if not isinstance(hdoc, Mapping) or not isinstance(hdoc.get("devices"), list):
            continue
        for drec in hdoc["devices"]:
            if not isinstance(drec, Mapping):
                continue
            if _history_device_matches_target(
                drec,
                hostname=plan.hostname,
                device_type=plan.dev_row.type,
                short_key_is_unique=plan.short_key_is_unique,
            ):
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
    """Step 5: Reset ONLY `plan.hostname` (`ib`/`nvl` only) to `ready` in `99-output-bringup/device-state.json`."""
    if plan.dev_row.type not in {"ib", "nvl"}:
        return False

    from tools import bringup_state as bs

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
        matched_key = _find_bringup_state_key(
            devices_map,
            hostname=plan.hostname,
            device_type=plan.dev_row.type,
            family_short_key_unique=plan.family_short_key_unique,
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
    if plan.dev_row.type not in {"ib", "nvl"}:
        return

    from tools import bringup_state as bs

    state_file = bs.device_state_path(project_dir)
    if not os.path.lexists(state_file):
        return
    doc = json.loads(state_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
    devices_map = doc.get("devices") if isinstance(doc, Mapping) else None
    if not isinstance(devices_map, Mapping):
        raise DeviceLifecycleError(f"{plan.hostname}: Step 5 复核失败——device-state.json 损坏")
    matched_key = _find_bringup_state_key(
        devices_map,
        hostname=plan.hostname,
        device_type=plan.dev_row.type,
        family_short_key_unique=plan.family_short_key_unique,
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
    if plan.dev_row.type == "ib" or (plan.dev_row.type == "nvl" and in_bringup_state):
        return f"python3 infiniband/bringup/bringup.py --devices {plan.hostname} --project-dir DAY0-Prepare/{project_dir.name} --plan"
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
        "intent": plan.effective_intent,
        "verification_state": "identity_published_pending_verify" if plan.needs_5step else "identity_enrolled",
        "status": "in_progress",
        "created_at": eff_iso,
        "updated_at": eff_iso,
        "archived_receipts": [],
    }


def _render_human_summary(payload: Mapping[str, Any]) -> str:
    action = str(payload.get("action") or "apply")
    proj = str(payload.get("project") or "")
    rel_suffix = f" release_id={payload.get('release_id')}" if payload.get("release_id") else ""
    lines = [
        f"=== Device Lifecycle ({action.upper()}) — project={proj} effective_at={payload.get('effective_at')}{rel_suffix} ==="
    ]
    for item in payload.get("devices") or []:  # type: ignore[union-attr]
        if not isinstance(item, Mapping):
            continue
        host = item.get("hostname")
        mode = item.get("mode")
        old_desc = f"mac={item.get('old_mac') or '-'},sn={item.get('old_sn') or '-'}"
        new_desc = f"mac={item.get('new_mac') or '-'},sn={item.get('new_sn') or '-'}"
        st = item.get("status")
        vst = f" verify={item.get('verification_state')}" if item.get("verification_state") else ""
        lines.append(f"  - {host} [{mode}] ({old_desc}) -> ({new_desc}) status={st}{vst}")
        if item.get("jump_pending"):
            lines.append(
                f"    [JUMP-PENDING] {host}: 跳板机 ({item.get('jump_host') or 'eth_jump'}) 暂不可达 "
                f"({item.get('jump_detail') or 'unreachable'})；网络恢复后请重跑："
                f"{item.get('jump_retry_command')}"
            )
        if item.get("next_command") and action == "apply":
            lines.append(f"    Next step: {item.get('next_command')}")
    return "\n".join(lines) + "\n"


def _compute_project_input_digest(
    project_dir: Path,
    *,
    p2p_file: str | None = None,
) -> str:
    """Compute the exact 5-input SHA-256 snapshot matching `11-load.py::compute_project_input_digest` (`FB13-M10`)."""
    proj_dir = project_dir.resolve()
    manifest_map: dict[str, str] = {}
    fixed_rel_names = (
        "01-global.yaml",
        "02-devices_config.csv",
        "02-dhcp-subnet_config.csv",
        "03-air-topology-policy.json",
        "04-air-mini-devices.txt",
        "04-device-aliases.csv",
        "04-host-interfaces.csv",
        "p2p-rules/01-inventory.log",
        "p2p-rules/02-port-mapping.log",
        "p2p-rules/03-splitter.log",
        "p2p-rules/cvt-template.xlsx",
        "p2p-rules/lldpq-template.dot",
    )
    for rel in fixed_rel_names:
        cand = proj_dir / rel
        if cand.is_file():
            resolved_cand = cand.resolve()
            if rel in _release_publisher.AUXILIARY_RULE_TABLES:
                canon_sha = _release_publisher.canonicalize_auxiliary_table_bytes(rel, resolved_cand.read_bytes())
                if canon_sha is not None:
                    manifest_map[rel] = canon_sha
            else:
                manifest_map[rel] = _sha256_file(resolved_cand)

    p2p_cand: Path | None = None
    if p2p_file:
        explicit_p = proj_dir / p2p_file
        if explicit_p.is_file():
            p2p_cand = explicit_p
    else:
        canon_p2p = proj_dir / "p2p.xlsx"
        if canon_p2p.is_file():
            p2p_cand = canon_p2p
        else:
            try:
                pc = importlib.import_module("tools.project_contract")
                p2p_cand = pc.select_project_p2p_source(proj_dir, None)
            except Exception:
                p2p_cand = None
    if p2p_cand is not None and p2p_cand.is_file():
        manifest_map["__selected_p2p__"] = _sha256_file(p2p_cand.resolve())

    for pub in sorted(proj_dir.glob("*.pub")):
        if pub.name == "mgmt-server.pub":
            continue
        if pub.is_file() and pub.stat().st_size > 0:
            manifest_map[f"pubkey/{pub.name}"] = _sha256_file(pub.resolve())

    for ext_sub in ("fabricstudio", "import-configs"):
        sub_dir = proj_dir / ext_sub
        if not sub_dir.is_dir():
            continue
        for root_str, dirs, files in os.walk(sub_dir, followlinks=False):
            dirs.sort()
            files.sort()
            cur = Path(root_str)
            for fn in files:
                fp = cur / fn
                if fp.is_file():
                    manifest_map[fp.relative_to(proj_dir).as_posix()] = _sha256_file(fp.resolve())

    canonical_bytes = json.dumps(
        manifest_map, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def _verify_expected_input_digest_gate(
    project_dir: Path,
    expected_digest: str | None,
    *,
    p2p_file: str | None = None,
) -> None:
    if expected_digest is None:
        return
    cleaned = str(expected_digest).strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", cleaned):
        raise DeviceLifecycleError(
            f"--expected-input-digest 必须是 64 位十六进制 SHA-256 摘要：{expected_digest!r}"
        )
    actual = _compute_project_input_digest(project_dir, p2p_file=p2p_file)
    if actual != cleaned:
        raise DeviceLifecycleError(
            f"项目输入摘要与 --expected-input-digest 不一致 (expected={cleaned}, actual={actual})；"
            "已阻断换机操作（零写入），请重新执行预览确认当前输入"
        )


def _extract_normalized_status_token(val: object) -> str | None:
    if isinstance(val, bool):
        return "enabled" if val else "disabled"
    if isinstance(val, str):
        s = val.strip().casefold()
        if s in {"enabled", "true", "yes", "on"}:
            return "enabled"
        if s in {"disabled", "false", "no", "off"}:
            return "disabled"
    return None


def _resolve_published_dhcp_status_and_validate_global(
    project_dir: Path,
    parent_doc: Mapping[str, Any],
    global_doc: Mapping[str, Any],
) -> bool:
    """Enforce published `dhcp_status` authority and reject unpublished `01-global.yaml` policy flips (`FB13-N4`)."""
    pub_raw = str(parent_doc.get("dhcp_status") or "enabled").strip().casefold()
    if pub_raw not in {"enabled", "disabled"}:
        raise DeviceLifecycleError(f"current-release.json 中 dhcp_status 无效：{pub_raw!r}")

    common = global_doc.get("common") if isinstance(global_doc.get("common"), Mapping) else {}
    mgmt = common.get("mgmt") if isinstance(common, Mapping) and isinstance(common.get("mgmt"), Mapping) else {}  # type: ignore[union-attr]
    dhcp_blk = (
        mgmt.get("dhcp-server")
        if isinstance(mgmt, Mapping) and "dhcp-server" in mgmt
        else (mgmt.get("dhcp") if isinstance(mgmt, Mapping) else None)
    )
    cand_dhcp = _extract_normalized_status_token(dhcp_blk.get("status")) if isinstance(dhcp_blk, Mapping) else None
    if cand_dhcp is not None and cand_dhcp != pub_raw:
        raise DeviceLifecycleError(
            f"检测到 01-global.yaml 中 dhcp-server.status={cand_dhcp!r} 与已发布状态 dhcp_status={pub_raw!r} 不一致；"
            "启停策略变更不可通过局部 --replace-device 生效，请先执行完整 DAY0-Prepare/11-load.py"
        )

    old_inputs = parent_doc.get("inputs") if isinstance(parent_doc.get("inputs"), Mapping) else {}
    old_global_sha = str((old_inputs or {}).get("global") or "").strip()
    cur_global_path = project_dir / "01-global.yaml"
    cur_global_sha = _sha256_file(cur_global_path) if cur_global_path.is_file() else ""
    if old_global_sha and cur_global_sha and old_global_sha != cur_global_sha:
        if cand_dhcp is None and pub_raw == "disabled":
            raise DeviceLifecycleError(
                "检测到 01-global.yaml 已修改且未保留 dhcp-server.status=disabled，与已发布 dhcp_status='disabled' 冲突；"
                "请先执行完整 DAY0-Prepare/11-load.py"
            )
        ztp_blk = mgmt.get("ztp") if isinstance(mgmt, Mapping) else None
        cand_ztp = _extract_normalized_status_token(ztp_blk.get("status")) if isinstance(ztp_blk, Mapping) else None
        if cand_ztp == "disabled" and pub_raw == "enabled":
            raise DeviceLifecycleError(
                "检测到 01-global.yaml 中 ztp.status 存在未发布的禁用变更；请先执行完整 DAY0-Prepare/11-load.py"
            )
        old_ztp_dom = str(parent_doc.get("ztp_delivery_sha256") or "").strip()
        try:
            pc = importlib.import_module("tools.project_contract")
            rel_id = parent_doc.get("release_id")
            if isinstance(rel_id, str) and len(rel_id) == 20:
                frozen_global = project_dir / "99-output-ztp/generations" / rel_id / "inputs/global"
                if frozen_global.is_file():
                    raw_frozen = frozen_global.read_bytes()
                    if not old_global_sha or hashlib.sha256(raw_frozen).hexdigest() == old_global_sha:
                        old_doc = pc.safe_load_global_yaml(raw_frozen.decode("utf-8-sig", errors="strict"))
                        if isinstance(old_doc, Mapping):
                            old_ztp_dom = pc.compute_global_yaml_domain_hashes(old_doc)["ztp_delivery_sha256"]
            if old_ztp_dom:
                cur_dom = pc.compute_global_yaml_domain_hashes(global_doc)
                if cur_dom.get("ztp_delivery_sha256") != old_ztp_dom:
                    raise DeviceLifecycleError(
                        "检测到 01-global.yaml 的 ZTP/DHCP 交付策略存在未发布变更；请先执行完整 DAY0-Prepare/11-load.py"
                    )
        except DeviceLifecycleError:
            raise
        except Exception:
            pass

    return pub_raw == "enabled"


def _load_project_dhcp_subnets(
    project_dir: Path,
    dhcp_mf_doc: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    subnets: list[dict[str, Any]] = []
    if isinstance(dhcp_mf_doc, Mapping) and isinstance(dhcp_mf_doc.get("subnets"), list):
        for item in dhcp_mf_doc["subnets"]:
            if not isinstance(item, Mapping) or not item.get("network"):
                continue
            try:
                net_obj = ipaddress.IPv4Network(str(item["network"]), strict=False)
            except ValueError:
                continue
            subnets.append(
                {
                    "network": net_obj,
                    "range_start": str(item.get("range_start") or "").strip(),
                    "range_end": str(item.get("range_end") or "").strip(),
                }
            )
        if subnets:
            return subnets

    sub_csv = project_dir / "02-dhcp-subnet_config.csv"
    if not sub_csv.is_file() or sub_csv.is_symlink():
        return subnets
    try:
        with sub_csv.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                if not row:
                    continue
                norm = {str(k or "").strip().lower().replace(" ", "_"): str(v or "").strip() for k, v in row.items()}
                s_val = norm.get("subnet", "")
                m_val = norm.get("netmask", "")
                if not s_val or not m_val:
                    continue
                try:
                    net_obj = ipaddress.IPv4Network(f"{s_val}/{m_val}", strict=False)
                except ValueError:
                    continue
                subnets.append(
                    {
                        "network": net_obj,
                        "range_start": norm.get("range_start", ""),
                        "range_end": norm.get("range_end", ""),
                    }
                )
    except OSError:
        pass
    return subnets


def _classify_iface_dhcp_assignment(
    *,
    hostname: str,
    iface: str,
    device_type: str,
    ip_str: str,
    netmask_str: str,
    has_mac: bool,
    has_sn: bool,
    subnets: Sequence[Mapping[str, Any]],
    old_ditem: Mapping[str, Any] | None = None,
) -> tuple[str, str | None, str | None]:
    ip_clean = str(ip_str or "").strip()
    if ip_clean.casefold() in {"na", "n/a", "-"}:
        ip_clean = ""
    nm_clean = str(netmask_str or "").strip()
    if nm_clean.casefold() in {"na", "n/a", "-"}:
        nm_clean = ""

    address: ipaddress.IPv4Address | None = None
    if ip_clean:
        try:
            address = ipaddress.IPv4Address(ip_clean)
        except ValueError as exc:
            raise DeviceLifecycleError(f"{hostname}/{iface}: 管理 IP 格式无效 {ip_clean!r}: {exc}") from exc

    matches = [sub for sub in subnets if address is not None and address in sub["network"]]
    if len(matches) > 1:
        raise DeviceLifecycleError(f"{hostname}/{iface}: 计划 IP {ip_clean} 同时匹配多个 DHCP 子网")

    served_subnet: str | None = None
    transit_reason: str | None = None
    if matches:
        sub0 = matches[0]
        served_subnet = str(sub0["network"])
        r_start = str(sub0.get("range_start") or "").strip()
        r_end = str(sub0.get("range_end") or "").strip()
        if address is not None and r_start and r_end and r_start.casefold() not in {"na", "n/a", "-"}:
            try:
                if ipaddress.IPv4Address(r_start) <= address <= ipaddress.IPv4Address(r_end):
                    raise DeviceLifecycleError(
                        f"{hostname}/{iface}: 计划静态 IP {ip_clean} 落入 DHCP 动态池 {r_start}-{r_end}"
                    )
            except ValueError:
                pass
        if ip_clean and nm_clean:
            try:
                planned_net = ipaddress.ip_interface(f"{ip_clean}/{nm_clean}").network
            except ValueError as exc:
                raise DeviceLifecycleError(
                    f"{hostname}/{iface}: IP/netmask 无效 {ip_clean}/{nm_clean}: {exc}"
                ) from exc
            if planned_net != sub0["network"]:
                raise DeviceLifecycleError(
                    f"{hostname}/{iface}: IP/netmask 网络 {planned_net} 与所属 DHCP 子网 {sub0['network']} 不一致"
                )
    else:
        transit_reason = "planned_ip_missing" if address is None else "planned_ip_outside_served_subnets"

    dtype = str(device_type or "eth").strip().casefold()
    if iface == "eth0":
        if not has_mac and not has_sn:
            return "identity_pending", served_subnet, transit_reason
        if has_sn and not has_mac:
            if dtype in {"ib", "nvl"}:
                return ("fixed" if matches else "transit_dynamic"), served_subnet, (None if matches else transit_reason)
            return "dynamic_range", served_subnet, None
        if isinstance(old_ditem, Mapping) and old_ditem.get("dhcp_assignment") == "dynamic_known":
            return "dynamic_known", served_subnet, None
        if not subnets and isinstance(old_ditem, Mapping) and old_ditem.get("dhcp_assignment") in {"fixed", "transit_dynamic"}:
            prev_a = str(old_ditem["dhcp_assignment"])
            return prev_a, (served_subnet if prev_a == "fixed" else None), (None if prev_a == "fixed" else transit_reason)
        if not subnets:
            return "fixed", None, None
        return ("fixed" if matches else "transit_dynamic"), served_subnet, (None if matches else transit_reason)

    # `eth1`
    if not subnets and isinstance(old_ditem, Mapping) and old_ditem.get("dhcp_assignment") in {"fixed", "transit_dynamic"}:
        prev_a = str(old_ditem["dhcp_assignment"])
        return prev_a, (served_subnet if prev_a == "fixed" else None), (None if prev_a == "fixed" else transit_reason)
    if not subnets:
        return "fixed", None, None
    return ("fixed" if matches else "transit_dynamic"), served_subnet, (None if matches else transit_reason)


def _extract_eth0_from_published_yaml(yaml_path: Path) -> tuple[str, str, str]:
    """Extract `(eth0_ip, eth0_prefix, eth0_gw)` from a published Cumulus/NVOS `<host>.yaml`."""
    if not yaml_path.is_file() or yaml_path.is_symlink():
        return "", "", ""
    try:
        raw_txt = yaml_path.read_text(encoding="utf-8")
    except OSError:
        return "", "", ""

    ip_val = pfx_val = gw_val = ""
    try:
        import yaml  # type: ignore[import-untyped]

        parsed = yaml.safe_load(raw_txt)
        items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, Mapping) else [])
        for blk in items:
            if not isinstance(blk, Mapping):
                continue
            set_node = blk.get("set") if isinstance(blk.get("set"), Mapping) else blk
            if not isinstance(set_node, Mapping):
                continue
            ifaces = set_node.get("interface")
            eth0 = ifaces.get("eth0") if isinstance(ifaces, Mapping) else None
            ip_node = eth0.get("ip") if isinstance(eth0, Mapping) else None
            if isinstance(ip_node, Mapping):
                addr_map = ip_node.get("address")
                if isinstance(addr_map, Mapping) and addr_map:
                    first_cidr = str(next(iter(addr_map.keys()))).strip()
                    if "/" in first_cidr:
                        ip_val, pfx_val = first_cidr.split("/", 1)
                    else:
                        ip_val = first_cidr
                gw_map = ip_node.get("gateway")
                if isinstance(gw_map, Mapping) and gw_map:
                    gw_val = str(next(iter(gw_map.keys()))).strip()
    except Exception:
        pass

    if not ip_val:
        m_addr = re.search(r"eth0:\s+ip:\s+address:\s+['\"]?([0-9.]+)(?:/(\d+))?['\"]?\s*:", raw_txt)
        if m_addr:
            ip_val = m_addr.group(1) or ""
            pfx_val = m_addr.group(2) or ""
        m_gw = re.search(r"gateway:\s+['\"]?([0-9.]+)['\"]?\s*:", raw_txt)
        if m_gw:
            gw_val = m_gw.group(1) or ""
    return ip_val.strip(), pfx_val.strip(), gw_val.strip()


def _load_published_baseline_rows(
    project_dir: Path,
    parent_doc: Mapping[str, Any],
) -> list[dict[str, str]] | None:
    """Load full per-row baseline snapshot from `parent_doc` or frozen `generations/<id>/inputs/devices` if present."""
    from tools import devices_csv

    snap = parent_doc.get("published_devices_snapshot")
    if isinstance(snap, list) and snap and all(isinstance(x, Mapping) for x in snap):
        return [{str(k): str(v or "") for k, v in item.items()} for item in snap]

    expected_sha = str((parent_doc.get("inputs") or {}).get("devices") or "").strip()
    rel_id = str(parent_doc.get("release_id") or "").strip()
    cand_paths: list[Path] = []
    cur_link = project_dir / "99-output-ztp/current"
    if cur_link.is_symlink():
        cand_paths.append(cur_link / "inputs/devices")
    if rel_id:
        cand_paths.append(project_dir / "99-output-ztp/generations" / rel_id / "inputs/devices")

    for cp in cand_paths:
        if cp.is_file():
            try:
                resolved = cp.resolve(strict=True)
                if expected_sha and _sha256_file(resolved) != expected_sha:
                    continue
                parsed_rows = devices_csv.read_columns(resolved)
                return [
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
                    for r in parsed_rows
                ]
            except Exception:
                continue
    return None


def _verify_csv_preimage_against_published_digest(
    csv_bytes: bytes,
    *,
    expected_old_sha256: str,
    selected_old_identities: Mapping[str, tuple[str, str, str, str]],
) -> bool:
    """When no row-level baseline snapshot exists, prove `csv_bytes` differs from `expected_old_sha256` ONLY in allowed selected-row fields (`FB13-N3`)."""
    if _sha256_bytes(csv_bytes) == expected_old_sha256:
        return True
    if not expected_old_sha256 or not re.fullmatch(r"[0-9a-f]{64}", expected_old_sha256):
        return True
    if len(selected_old_identities) > 6:
        return True

    try:
        raw_text = csv_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return False

    line_sep = "\r\n" if "\r\n" in raw_text else "\n"
    trailing_nl = raw_text.endswith(("\n", "\r"))
    raw_lines = raw_text.splitlines()
    if not raw_lines:
        return False

    try:
        parsed_rows = list(csv.reader(raw_lines))
    except csv.Error:
        return False
    if not parsed_rows:
        return False

    header = [c.strip().lower() for c in parsed_rows[0]]
    try:
        hn_idx = header.index("hostname")
        m0_idx = header.index("eth0_mac")
        sn_idx = header.index("sn")
    except ValueError:
        return False

    e1_ip_idx = header.index("eth1_ip") if "eth1_ip" in header else -1
    e1_gw_idx = header.index("eth1_gw") if "eth1_gw" in header else -1
    e1_mac_idx = header.index("eth1_mac") if "eth1_mac" in header else -1
    nm_indices = [i for i, col in enumerate(header) if col == "netmask"]
    e1_nm_idx = nm_indices[1] if len(nm_indices) >= 2 else (header.index("eth1_netmask") if "eth1_netmask" in header else -1)

    sel_by_folded = {k.casefold(): v for k, v in selected_old_identities.items()}
    row_variants: list[list[str]] = []

    def _fmt_csv_line(cells: Sequence[str]) -> str:
        buf = io.StringIO()
        csv.writer(buf, lineterminator="").writerow(cells)
        return buf.getvalue()

    for r_idx, cells in enumerate(parsed_rows):
        orig_line = raw_lines[r_idx]
        if r_idx == 0 or not cells or hn_idx >= len(cells):
            row_variants.append([orig_line])
            continue
        h_fold = cells[hn_idx].strip().casefold()
        if h_fold not in sel_by_folded:
            row_variants.append([orig_line])
            continue

        old_m0, old_m1, old_sn, old_e1_ip = sel_by_folded[h_fold]
        m0_opts = ([old_m0.lower(), old_m0.upper()] if old_m0 else ["", "NA"])
        sn_opts = ([old_sn] if old_sn else ["", "NA"])
        m0_opts = list(dict.fromkeys(m0_opts))
        sn_opts = list(dict.fromkeys(sn_opts))

        e1_tuples: list[tuple[str | None, str | None, str | None, str]] = []
        if e1_mac_idx >= 0 and e1_mac_idx < len(cells):
            m1_opts = list(dict.fromkeys([old_m1.lower(), old_m1.upper()] if old_m1 else ["", "NA"]))
            for m1_v in m1_opts:
                e1_tuples.append((None, None, None, m1_v))
            cur_e1_ip = cells[e1_ip_idx].strip() if 0 <= e1_ip_idx < len(cells) else ""
            if not old_m1 and not old_e1_ip and cur_e1_ip and cur_e1_ip.upper() != "NA":
                e1_tuples.append(("NA", "NA", "NA", "NA"))
                e1_tuples.append(("", "", "", ""))
            elif old_m1 and old_e1_ip and (not cur_e1_ip or cur_e1_ip.upper() == "NA"):
                cur_gw0 = cells[header.index("eth0_gw")].strip() if "eth0_gw" in header and header.index("eth0_gw") < len(cells) else "NA"
                for m1_v in m1_opts:
                    e1_tuples.append((old_e1_ip, "24", cur_gw0, m1_v))
                    e1_tuples.append((old_e1_ip, "24", "NA", m1_v))
        else:
            e1_tuples.append((None, None, None, ""))

        cand_lines: list[str] = []
        for m0_v in m0_opts:
            for sn_v in sn_opts:
                for e1_ip_v, e1_nm_v, e1_gw_v, e1_m_v in e1_tuples:
                    mut = list(cells)
                    if m0_idx < len(mut):
                        mut[m0_idx] = m0_v
                    if sn_idx < len(mut):
                        mut[sn_idx] = sn_v
                    if e1_mac_idx >= 0 and e1_mac_idx < len(mut):
                        mut[e1_mac_idx] = e1_m_v
                    if e1_ip_v is not None and 0 <= e1_ip_idx < len(mut):
                        mut[e1_ip_idx] = e1_ip_v
                    if e1_nm_v is not None and 0 <= e1_nm_idx < len(mut):
                        mut[e1_nm_idx] = e1_nm_v
                    if e1_gw_v is not None and 0 <= e1_gw_idx < len(mut):
                        mut[e1_gw_idx] = e1_gw_v
                    rendered = _fmt_csv_line(mut)
                    if rendered not in cand_lines:
                        cand_lines.append(rendered)
        row_variants.append(cand_lines or [orig_line])

    total_combos = 1
    for rv in row_variants:
        total_combos *= len(rv)
        if total_combos > 4096:
            return True

    for combo in itertools.product(*row_variants):
        rebuilt = line_sep.join(combo) + (line_sep if trailing_nl else "")
        if _sha256_bytes(rebuilt.encode("utf-8")) == expected_old_sha256:
            return True
    return False


def _read_columns_from_bytes(csv_bytes: bytes, *, fallback_path: Path) -> list[Any]:
    from tools import devices_csv

    if hasattr(devices_csv, "parse_columns_bytes"):
        return list(devices_csv.parse_columns_bytes(csv_bytes))  # type: ignore[attr-defined]
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".csv", delete=True) as tf:
        tf.write(csv_bytes)
        tf.flush()
        try:
            return list(devices_csv.read_columns(Path(tf.name)))
        except ValueError as exc:
            raise DeviceLifecycleError(f"{fallback_path}: {exc}") from exc


def _resolve_candidate_csv_bytes(
    project_dir: Path,
    *,
    active_csv_bytes: bytes,
    baseline_csv_bytes: bytes | None,
    devices_expr: str,
    new_mac: str | None = None,
    new_sn: str | None = None,
    new_eth1_mac: str | None = None,
    from_csv: str | Path | None = None,
) -> bytes:
    has_cli_new = any(v is not None for v in (new_mac, new_sn, new_eth1_mac))
    if from_csv is not None and has_cli_new:
        raise DeviceLifecycleError(
            "--from-csv 与 --new-mac/--new-sn/--new-eth1-mac 互斥，不能同时指定"
        )

    if has_cli_new:
        # First verify active CSV has zero unauthorized drift relative to frozen baseline (if available)
        if baseline_csv_bytes is not None:
            try:
                _release_publisher.diff_devices_csv_identity_only(
                    baseline_csv_bytes,
                    active_csv_bytes,
                    devices_expr,
                )
            except _release_publisher.ReleasePublishError as exc:
                raise DeviceLifecycleError(str(exc)) from exc
        try:
            cand = _release_publisher.apply_cli_identity_overrides_to_csv_bytes(
                active_csv_bytes,
                target_host=devices_expr,
                new_mac=new_mac,
                new_sn=new_sn,
                new_eth1_mac=new_eth1_mac,
            )
        except _release_publisher.ReleasePublishError as exc:
            raise DeviceLifecycleError(str(exc)) from exc
        eff_base = baseline_csv_bytes if baseline_csv_bytes is not None else active_csv_bytes
        try:
            _release_publisher.diff_devices_csv_identity_only(eff_base, cand, devices_expr)
        except _release_publisher.ReleasePublishError as exc:
            raise DeviceLifecycleError(str(exc)) from exc
        return cand

    if from_csv is not None:
        raw_from = os.fspath(from_csv).strip()
        if raw_from == "":
            cand = active_csv_bytes
        else:
            src_csv = Path(raw_from).expanduser()
            if not src_csv.is_absolute() and not src_csv.is_file() and (project_dir / src_csv).is_file():
                src_csv = project_dir / src_csv
            if not src_csv.is_file() or src_csv.is_symlink():
                raise DeviceLifecycleError(f"--from-csv 指定的 CSV 文件不存在或不是普通文件：{src_csv}")
            cand = src_csv.read_bytes()
        eff_base = baseline_csv_bytes if baseline_csv_bytes is not None else (active_csv_bytes if raw_from != "" else None)
        if eff_base is not None:
            try:
                _release_publisher.diff_devices_csv_identity_only(eff_base, cand, devices_expr)
            except _release_publisher.ReleasePublishError as exc:
                raise DeviceLifecycleError(str(exc)) from exc
        return cand

    if baseline_csv_bytes is not None:
        try:
            _release_publisher.diff_devices_csv_identity_only(
                baseline_csv_bytes,
                active_csv_bytes,
                devices_expr,
            )
        except _release_publisher.ReleasePublishError as exc:
            raise DeviceLifecycleError(str(exc)) from exc
    return active_csv_bytes


def _prepare_and_validate_plans(
    project_dir: Path,
    *,
    devices_expr: str,
    reset_state: bool,
    local_kh_paths: Sequence[Path],
    deployment_scope: str | None = None,
    switch_scope: str | None = None,
    new_mac: str | None = None,
    new_sn: str | None = None,
    new_eth1_mac: str | None = None,
    from_csv: str | Path | None = None,
    intent: str = "auto",
) -> tuple[
    list[_DeviceReplacePlan],
    dict[str, Any] | None,
    dict[str, Any],
    str,
    bytes,
    list[Any],
]:
    from tools import bringup_state as bs
    from tools import device_identity
    from tools import hostname_ranges

    norm_intent = str(intent or "auto").strip().casefold()
    if norm_intent not in {"auto", "enroll", "rma"}:
        raise DeviceLifecycleError(f"--intent 取值无效：{intent!r}（仅支持 auto / enroll / rma）")

    global_doc = _load_global_yaml_doc(project_dir / "01-global.yaml")
    csv_path = project_dir / "02-devices_config.csv"
    if not csv_path.is_file():
        raise DeviceLifecycleError(f"项目缺少设备清单文件：{csv_path}")

    active_csv_bytes = csv_path.read_bytes()

    cur_rel_path = project_dir / "99-output-ztp/current-release.json"
    parent_doc: dict[str, Any] | None = None
    if os.path.lexists(cur_rel_path):
        if cur_rel_path.is_symlink() or not cur_rel_path.is_file():
            raise DeviceLifecycleError(f"current-release.json 不是普通文件：{cur_rel_path}")
        try:
            loaded_parent = json.loads(cur_rel_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise DeviceLifecycleError(f"current-release.json 解析失败：{exc}") from exc
        if not isinstance(loaded_parent, dict):
            raise DeviceLifecycleError("current-release.json 顶层必须是 JSON object")
        parent_doc = loaded_parent

    baseline_csv_bytes = (
        _release_publisher.load_baseline_csv_bytes(project_dir, parent_doc)
        if parent_doc is not None
        else active_csv_bytes
    )
    csv_bytes = _resolve_candidate_csv_bytes(
        project_dir,
        active_csv_bytes=active_csv_bytes,
        baseline_csv_bytes=baseline_csv_bytes,
        devices_expr=devices_expr,
        new_mac=new_mac,
        new_sn=new_sn,
        new_eth1_mac=new_eth1_mac,
        from_csv=from_csv,
    )
    target_csv_sha256 = _sha256_bytes(csv_bytes)
    all_rows = _read_columns_from_bytes(csv_bytes, fallback_path=csv_path)

    # Global CSV uniqueness check + cross-network short_key counts (`FB13-N1` + `R25-29`)
    seen_hosts: set[str] = set()
    seen_scoped: dict[tuple[str, str], str] = {}
    prod_mac_owners: dict[str, str] = {}
    air_mac_owners: dict[str, str] = {}
    global_mac_owners: dict[str, str] = {}
    sn_owners: dict[str, str] = {}
    all_skey_counts: dict[str, int] = {}
    family_skey_counts: dict[tuple[str, str], int] = {}

    for r in all_rows:
        hf = r.hostname.casefold()
        if hf in seen_hosts:
            raise DeviceLifecycleError(f"{csv_path}: 第 {r.lineno} 行 hostname 重复：{r.hostname!r}")
        seen_hosts.add(hf)
        r_skey = device_identity.short_key(r.hostname)
        all_skey_counts[r_skey] = all_skey_counts.get(r_skey, 0) + 1
        family_skey_counts[(r.type, r_skey)] = family_skey_counts.get((r.type, r_skey), 0) + 1

        skey_pair = device_identity.scoped_short_key(r.network, r.hostname)
        if skey_pair in seen_scoped and r.type != "air":
            raise DeviceLifecycleError(
                f"{csv_path}: 同网络({r.network})短名冲突：{r.hostname!r} 与 {seen_scoped[skey_pair]!r}"
            )
        seen_scoped.setdefault(skey_pair, r.hostname)

        if r.eth0_mac and r.eth1_mac and r.eth0_mac == r.eth1_mac:
            raise DeviceLifecycleError(
                f"MAC 冲突硬阻断：{r.hostname!r} 的 eth0_mac 与 eth1_mac 相同 ({r.eth0_mac})"
            )
        mac_table = air_mac_owners if r.type == "air" else prod_mac_owners
        for m_attr in ("eth0_mac", "eth1_mac"):
            m_val = getattr(r, m_attr, "")
            if m_val:
                prev_owner = mac_table.get(m_val) or global_mac_owners.get(m_val)
                if prev_owner is not None and prev_owner.casefold() != hf:
                    raise DeviceLifecycleError(
                        f"MAC 冲突硬阻断：{m_val} 在 02-devices_config.csv 中同时归属 {prev_owner!r} 与 {r.hostname!r}"
                    )
                mac_table[m_val] = r.hostname
                global_mac_owners[m_val] = r.hostname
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
    if any(v is not None for v in (new_mac, new_sn, new_eth1_mac)) and len(selected_names) != 1:
        raise DeviceLifecycleError(
            f"--new-mac/--new-sn/--new-eth1-mac 仅支持单台目标设备，当前匹配 {len(selected_names)} 台：{selected_names!r}"
        )

    # Reject ambiguous bare short-name selectors that match multiple networks (`FB11-L1`)
    for raw_tok in (t.strip() for t in devices_expr.split(",") if t.strip()):
        if "." not in raw_tok and "[" not in raw_tok:
            sub_sel = hostname_ranges.parse_selector(raw_tok, option="--devices", allow_all=False)
            sub_matches = hostname_ranges.select(sub_sel, list(eligible_by_host.keys()))
            if len({(eligible_by_host[m].type == "air", eligible_by_host[m].network) for m in sub_matches}) > 1:
                raise DeviceLifecycleError(
                    f"歧义短名选择器 {raw_tok!r} 同时命中多网络/环境设备 {sub_matches!r}；请使用完整主机名（FQDN）明确指定"
                )

    # `FB13-N8`: Enforce explicit `--deployment-scope` (`prod`/`air`) and `--switch` (`eth`/`ib`/`nvl`) scope consistency
    eff_dep_scope = str(deployment_scope or "all").strip().casefold()
    eff_sw_scope = str(switch_scope or "all").strip().casefold()
    for sel_h in selected_names:
        sr = eligible_by_host[sel_h]
        if eff_dep_scope == "air" and sr.type != "air":
            raise DeviceLifecycleError(
                f"{sel_h}: 目标设备类型为 {sr.type!r} (prod)，与请求的部署范围 --deployment-scope=air 冲突；已拒绝换机"
            )
        if eff_dep_scope == "prod" and sr.type == "air":
            raise DeviceLifecycleError(
                f"{sel_h}: 目标设备类型为 'air'，与请求的部署范围 --deployment-scope=prod 冲突；已拒绝换机"
            )
        if eff_sw_scope == "eth" and sr.type not in CUMULUS_SWITCH_TYPES:
            raise DeviceLifecycleError(
                f"{sel_h}: 目标设备类型为 {sr.type!r}，与请求的设备族范围 --switch=eth 冲突；已拒绝换机"
            )
        if eff_sw_scope in {"ib", "nvl"} and sr.type != eff_sw_scope:
            raise DeviceLifecycleError(
                f"{sel_h}: 目标设备类型为 {sr.type!r}，与请求的设备族范围 --switch={eff_sw_scope} 冲突；已拒绝换机"
            )

    # `FB13-N4`: Validate published `dhcp_status` vs candidate `01-global.yaml` before any write!
    if parent_doc is not None:
        pub_dhcp_enabled = _resolve_published_dhcp_status_and_validate_global(project_dir, parent_doc, global_doc)
    else:
        pub_dhcp_enabled = False

    old_inv_by_scoped: dict[tuple[str, str, str], Mapping[str, Any]] = {}
    if parent_doc is not None:
        for item in parent_doc.get("inventory") or []:
            if isinstance(item, Mapping) and item.get("hostname"):
                itype = str(item.get("type") or "eth").strip().casefold()
                old_inv_by_scoped[_scoped_device_key(itype, str(item["hostname"]))] = item
    else:
        active_rows_for_pre = _read_columns_from_bytes(active_csv_bytes, fallback_path=csv_path)
        for ar in active_rows_for_pre:
            old_inv_by_scoped[_scoped_device_key(ar.type, ar.hostname)] = {
                "hostname": ar.hostname,
                "type": ar.type,
                "eth0_mac": ar.eth0_mac or None,
                "eth1_mac": ar.eth1_mac or None,
                **({"sn": ar.sn} if ar.sn else {}),
            }

    aliases = device_identity.read_device_aliases(
        project_dir / device_identity.DEVICE_ALIASES_FILENAME,
        allow_missing=True,
        known_canonicals=[r.hostname for r in all_rows],
        strict_header=False,
    )

    selected_scoped_keys = {_scoped_device_key(eligible_by_host[h].type, h) for h in selected_names}
    eligible_by_scoped = {_scoped_device_key(r.type, r.hostname): r for r in eligible_rows}

    # Load DHCP manifest (`planned_ip` or legacy `ip`) & served subnets (`FB13-N5`/`N6`)
    dhcp_dir = project_dir / "99-output-dhcp"
    dhcp_mf_doc: dict[str, Any] | None = None
    dhcp_mf_entries: dict[tuple[str, str, str, str], Mapping[str, Any]] = {}
    dhcp_mf_ips: dict[tuple[str, str, str, str], str] = {}
    dhcp_mf_file = dhcp_dir / "dhcp-release-manifest.json"
    if pub_dhcp_enabled and dhcp_mf_file.is_file() and not dhcp_mf_file.is_symlink():
        try:
            dmf = json.loads(dhcp_mf_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(dmf, dict):
                dhcp_mf_doc = dmf
                if isinstance(dmf.get("devices"), list):
                    for ditem in dmf["devices"]:
                        if isinstance(ditem, Mapping) and ditem.get("hostname"):
                            dt_s = str(ditem.get("type") or "eth").strip().casefold()
                            dsk = _scoped_device_key(dt_s, str(ditem["hostname"]))
                            dif = str(ditem.get("interface") or "eth0").strip().casefold()
                            dhcp_mf_entries[(*dsk, dif)] = ditem
                            dip = str(ditem.get("planned_ip") or ditem.get("ip") or "").strip()
                            if dip:
                                dhcp_mf_ips[(*dsk, dif)] = dip
        except (OSError, UnicodeDecodeError, ValueError):
            pass

    dhcp_subnets = _load_project_dhcp_subnets(project_dir, dhcp_mf_doc) if pub_dhcp_enabled else []

    # `FB11-L6` + `FB13-N3`: Reject partial `--replace-device` when unselected rows or non-identity fields drifted!
    baseline_rows_snap = _load_published_baseline_rows(project_dir, parent_doc) if parent_doc is not None else None
    if baseline_rows_snap is not None:
        base_by_scoped = {
            _scoped_device_key(b["type"], b["hostname"]): b
            for b in baseline_rows_snap
            if b.get("hostname")
        }
        cur_all_by_scoped = {_scoped_device_key(r.type, r.hostname): r for r in all_rows}
        if set(base_by_scoped.keys()) != set(cur_all_by_scoped.keys()):
            raise DeviceLifecycleError(
                "检测到 02-devices_config.csv 存在未发布的新增或删减设备行；请先执行完整 DAY0-Prepare/11-load.py"
            )
        for sk_all, cur_r in cur_all_by_scoped.items():
            base_r = base_by_scoped[sk_all]
            if sk_all not in selected_scoped_keys:
                for fld in (
                    "hostname", "type", "template", "eth0_ip", "eth0_netmask", "eth0_gw",
                    "eth0_mac", "eth1_ip", "eth1_netmask", "eth1_gw", "eth1_mac",
                    "lo_ip", "config_method", "sn",
                ):
                    if str(getattr(cur_r, fld, "") or "") != str(base_r.get(fld) or ""):
                        raise DeviceLifecycleError(
                            f"检测到未选中设备 {cur_r.hostname!r} 的字段 {fld} 存在未发布变更 "
                            f"({base_r.get(fld)!r} -> {getattr(cur_r, fld, '')!r})；"
                            "局部 --replace-device 不可掩盖其他配置漂移，请执行完整 DAY0-Prepare/11-load.py"
                        )
            else:
                for fld in ("hostname", "type", "template", "eth0_ip", "eth0_netmask", "eth0_gw", "lo_ip", "config_method"):
                    if str(getattr(cur_r, fld, "") or "") != str(base_r.get(fld) or ""):
                        raise DeviceLifecycleError(
                            f"{cur_r.hostname}: 检测到非身份字段 {fld} 变更 "
                            f"({base_r.get(fld)!r} -> {getattr(cur_r, fld, '')!r})；"
                            "--replace-device 不重渲染 YAML，修改配置/IP/网关/模板请执行完整 DAY0-Prepare/11-load.py"
                        )
                base_e1_ip = str(base_r.get("eth1_ip") or "").strip()
                base_e1_mac = str(base_r.get("eth1_mac") or "").strip()
                cur_e1_ip = str(cur_r.eth1_ip or "").strip()
                if base_e1_mac and base_e1_ip and cur_e1_ip and cur_r.eth1_mac:
                    for efld in ("eth1_ip", "eth1_netmask", "eth1_gw"):
                        if str(getattr(cur_r, efld, "") or "") != str(base_r.get(efld) or ""):
                            raise DeviceLifecycleError(
                                f"{cur_r.hostname}: 检测到已有第二管理口字段 {efld} 变更 "
                                f"({base_r.get(efld)!r} -> {getattr(cur_r, efld, '')!r})；请执行完整 DAY0-Prepare/11-load.py"
                            )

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
        u_family = "cumulus" if r_unsel.type in CUMULUS_SWITCH_TYPES else "nvos"
        try:
            u_rel_dir, _ = _resolve_child_release_dir(project_dir, parent_doc, u_family)
        except DeviceLifecycleError:
            u_rel_dir = None
        if u_rel_dir is not None:
            y_ip, y_pfx, y_gw = _extract_eth0_from_published_yaml(u_rel_dir / f"{r_unsel.hostname}.yaml")
            u_ip0 = str(r_unsel.eth0_ip or "").split("/", 1)[0].strip()
            u_gw0 = str(r_unsel.eth0_gw or "").strip()
            if y_ip and u_ip0 and y_ip != u_ip0:
                raise DeviceLifecycleError(
                    f"检测到未选中设备 {r_unsel.hostname!r} 的 eth0_ip 变更 ({y_ip} -> {u_ip0})；请执行完整 DAY0-Prepare/11-load.py"
                )
            if y_pfx and r_unsel.eth0_netmask.isdigit() and y_pfx != r_unsel.eth0_netmask:
                raise DeviceLifecycleError(
                    f"检测到未选中设备 {r_unsel.hostname!r} 的 netmask 变更 ({y_pfx} -> {r_unsel.eth0_netmask})；请执行完整 DAY0-Prepare/11-load.py"
                )
            if y_gw and u_gw0 and y_gw != u_gw0:
                raise DeviceLifecycleError(
                    f"检测到未选中设备 {r_unsel.hostname!r} 的 eth0_gw 变更 ({y_gw} -> {u_gw0})；请执行完整 DAY0-Prepare/11-load.py"
                )
        u_mf_ip0 = dhcp_mf_ips.get((*sk_row, "eth0"))
        if u_mf_ip0 and r_unsel.eth0_ip and u_mf_ip0 != r_unsel.eth0_ip.split("/", 1)[0].strip():
            raise DeviceLifecycleError(
                f"检测到未选中设备 {r_unsel.hostname!r} 的管理地址变更 ({u_mf_ip0} -> {r_unsel.eth0_ip})；请执行完整 DAY0-Prepare/11-load.py"
            )

    csv_manages_static_air = any(r.type == "air" for r in all_rows)
    baseline_snap_air_scoped: set[tuple[str, str, str]] | None = (
        {
            _scoped_device_key(b["type"], b["hostname"])
            for b in baseline_rows_snap
            if str(b.get("type") or "").strip().casefold() == "air" and b.get("hostname")
        }
        if baseline_rows_snap is not None
        else None
    )

    for sk_old, inv_other in old_inv_by_scoped.items():
        if sk_old in selected_scoped_keys:
            continue
        other_host = str(inv_other.get("hostname") or "")
        other_type = str(inv_other.get("type") or "eth").strip().casefold()
        is_synthesized_air_other = (
            other_type == "air"
            and (
                (baseline_snap_air_scoped is not None and sk_old not in baseline_snap_air_scoped)
                or (baseline_snap_air_scoped is None and not csv_manages_static_air)
            )
        )
        if other_type in REPLACEABLE_SWITCH_TYPES and sk_old not in eligible_by_scoped and not is_synthesized_air_other:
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

    selected_old_for_preimage: dict[str, tuple[str, str, str, str]] = {}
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

        # `FB11-L6` + `FB13-N3`/`N6`: Reject management IP / netmask / gateway changes on selected devices
        cur_ip0 = str(row.eth0_ip or "").split("/", 1)[0].strip()
        cur_gw0 = str(row.eth0_gw or "").strip()
        cur_ip1 = str(getattr(row, "eth1_ip", "") or "").split("/", 1)[0].strip()
        if cur_ip1.casefold() in {"na", "n/a", "-"}:
            cur_ip1 = ""

        y_ip0, y_pfx0, y_gw0 = (
            _extract_eth0_from_published_yaml(rel_dir / f"{host}.yaml")
            if rel_dir is not None
            else ("", "", "")
        )
        if y_ip0 and cur_ip0 and y_ip0 != cur_ip0:
            raise DeviceLifecycleError(
                f"{host}: 检测到管理地址 eth0_ip 变更 ({y_ip0} -> {cur_ip0})；"
                "--replace-device 仅更新硬件身份 (MAC/SN) 而不重渲染 YAML，修改 IP/网络参数请执行完整 DAY0-Prepare/11-load.py"
            )
        if y_pfx0 and row.eth0_netmask.isdigit() and y_pfx0 != row.eth0_netmask:
            raise DeviceLifecycleError(
                f"{host}: 检测到管理掩码 netmask 变更 ({y_pfx0} -> {row.eth0_netmask})；请执行完整 DAY0-Prepare/11-load.py"
            )
        if y_gw0 and cur_gw0 and y_gw0 != cur_gw0:
            raise DeviceLifecycleError(
                f"{host}: 检测到管理网关 eth0_gw 变更 ({y_gw0} -> {cur_gw0})；请执行完整 DAY0-Prepare/11-load.py"
            )

        mf_ip0 = dhcp_mf_ips.get((*row_scoped, "eth0"))
        if mf_ip0 and cur_ip0 and mf_ip0 != cur_ip0:
            raise DeviceLifecycleError(
                f"{host}: 检测到管理地址 eth0_ip 变更 ({mf_ip0} -> {cur_ip0})；"
                "--replace-device 仅更新硬件身份 (MAC/SN) 而不重渲染 YAML，修改 IP/网络参数请执行完整 DAY0-Prepare/11-load.py"
            )
        mf_ip1 = dhcp_mf_ips.get((*row_scoped, "eth1"))
        if mf_ip1 and cur_ip1 and row.eth1_mac and mf_ip1 != cur_ip1:
            raise DeviceLifecycleError(
                f"{host}: 检测到管理地址 eth1_ip 变更 ({mf_ip1} -> {cur_ip1})；"
                "修改 IP/网络参数请执行完整 DAY0-Prepare/11-load.py"
            )
        selected_old_for_preimage[host] = (rel_old_mac, rel_old_eth1_mac, rel_old_sn, mf_ip1 or "")

        dhcp_hosts_p = dhcp_dir / f"dhcpd_{dhcp_family}.hosts"
        if pub_dhcp_enabled and dhcp_hosts_p.is_file() and not dhcp_hosts_p.is_symlink():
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
                        if cur_ip1 and row.eth1_mac and bip != cur_ip1:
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

        eth0_assign = "fixed"
        eth1_assign = "fixed"
        eth0_sub: str | None = None
        eth1_sub: str | None = None
        eth0_tr: str | None = None
        eth1_tr: str | None = None
        if pub_dhcp_enabled:
            eth0_assign, eth0_sub, eth0_tr = _classify_iface_dhcp_assignment(
                hostname=host,
                iface="eth0",
                device_type=row.type,
                ip_str=cur_ip0,
                netmask_str=row.eth0_netmask,
                has_mac=bool(new_mac),
                has_sn=bool(new_sn),
                subnets=dhcp_subnets,
                old_ditem=dhcp_mf_entries.get((*row_scoped, "eth0")),
            )
            if new_eth1_mac:
                if not cur_ip1:
                    raise DeviceLifecycleError(
                        f"{host}: 填写了 eth1_mac ({new_eth1_mac}) 但缺少有效 eth1_ip"
                    )
                eth1_assign, eth1_sub, eth1_tr = _classify_iface_dhcp_assignment(
                    hostname=host,
                    iface="eth1",
                    device_type=row.type,
                    ip_str=cur_ip1,
                    netmask_str=row.eth1_netmask,
                    has_mac=True,
                    has_sn=False,
                    subnets=dhcp_subnets,
                    old_ditem=dhcp_mf_entries.get((*row_scoped, "eth1")),
                )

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

        skey_for_host = device_identity.short_key(host)
        skey_unique = all_skey_counts.get(skey_for_host, 0) <= 1
        fam_skey_unique = family_skey_counts.get((row.type, skey_for_host), 0) <= 1

        endpoints = _device_endpoints_for_known_hosts(row, aliases, short_key_is_unique=skey_unique)
        receipts = _collect_host_receipts(
            project_dir,
            host,
            known_macs=(eff_old_mac, eff_old_eth1_mac, new_mac, new_eth1_mac),
            known_sns=(eff_old_sn, new_sn),
            short_key_is_unique=skey_unique,
        )
        live_pairs = _collect_live_observed_pairs(
            project_dir,
            host,
            receipts,
            device_type=row.type,
            short_key_is_unique=skey_unique,
        )
        has_hist = _has_any_runtime_history(
            project_dir,
            host,
            endpoints,
            local_kh_paths,
            receipts,
            device_type=row.type,
            family_short_key_unique=fam_skey_unique,
        )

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
                old_eth1_mac=eff_old_eth1_mac,
                new_eth1_mac=new_eth1_mac,
                intent=norm_intent,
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
                old_eth1_mac=eff_old_eth1_mac,
                new_eth1_mac=new_eth1_mac,
                intent=norm_intent,
            )

        needs_5step = (mode in {"mode_a", "mode_b", "mode_c"}) or bool(reset_state) or (norm_intent == "rma")
        if resume_jdoc is not None and bool(resume_jdoc.get("reset_state")):
            needs_5step = True
        eff_intent_label = "rma" if needs_5step else "enroll"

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
            effective_intent=eff_intent_label,
            short_key_is_unique=skey_unique,
            family_short_key_unique=fam_skey_unique,
            eth0_dhcp_assignment=eth0_assign,
            eth1_dhcp_assignment=eth1_assign,
            eth0_served_subnet=eth0_sub,
            eth1_served_subnet=eth1_sub,
            eth0_transit_reason=eth0_tr,
            eth1_transit_reason=eth1_tr,
            resume_journal_path=resume_jpath,
            resume_journal_doc=resume_jdoc,
            supersede_journals=supersede_list,
        )
        _verify_sidecar_ownership_precheck(plan_item)
        if (
            needs_5step
            and row.type in {"ib", "nvl"}
            and os.path.lexists(bs.device_state_path(project_dir))
            and bs.is_bringup_running(project_dir)
        ):
            raise DeviceLifecycleError(
                f"{host}: bringup.py 正在运行（.bringup.lock 已占用），请等待其结束或停止后再执行换机状态重置"
            )
        plans.append(plan_item)

    if parent_doc is not None and baseline_rows_snap is None and baseline_csv_bytes is None:
        expected_old_csv_sha = str((parent_doc.get("inputs") or {}).get("devices") or "").strip()
        if not _verify_csv_preimage_against_published_digest(
            csv_bytes,
            expected_old_sha256=expected_old_csv_sha,
            selected_old_identities=selected_old_for_preimage,
        ):
            raise DeviceLifecycleError(
                "检测到 02-devices_config.csv 中存在未选中行或非身份字段（模板/IP/网关等）的未发布修改；"
                "局部 --replace-device 仅允许更新选中设备的硬件身份，请执行完整 DAY0-Prepare/11-load.py"
            )

    return plans, parent_doc, global_doc, target_csv_sha256, csv_bytes, jump_rows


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


def _dhcp_enabled_in_global(global_doc: Mapping[str, Any], parent_doc: Mapping[str, Any] | None) -> bool:
    if parent_doc is None:
        return False
    _ = global_doc
    return str(parent_doc.get("dhcp_status") or "enabled").strip().casefold() != "disabled"


def _enforce_replace_dhcp_lease_gate(
    project_dir: Path,
    *,
    global_doc: Mapping[str, Any],
    parent_doc: Mapping[str, Any] | None,
    candidate_csv_bytes: bytes | None = None,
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
    tmp_csv: tempfile.NamedTemporaryFile[bytes] | None = None
    try:
        if candidate_csv_bytes is not None:
            tmp_csv = tempfile.NamedTemporaryFile(mode="wb", suffix=".csv", delete=True)
            tmp_csv.write(candidate_csv_bytes)
            tmp_csv.flush()
            devices_csv_for_audit = Path(tmp_csv.name)
        else:
            devices_csv_for_audit = project_dir / "02-devices_config.csv"
        report = dhcp_lease_audit.audit_project_dhcp_leases(
            project_dir=project_dir,
            subnet_file=project_dir / "02-dhcp-subnet_config.csv",
            devices_file=devices_csv_for_audit,
            leases_path=eff_leases,
            authoritative=is_auth,
        )
    finally:
        if tmp_csv is not None:
            tmp_csv.close()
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


def _plans_are_zero_change_noop(
    project_dir: Path,
    plans: Sequence[_DeviceReplacePlan],
    *,
    candidate_csv_bytes: bytes,
    reset_state: bool,
    intent: str,
) -> bool:
    if reset_state or str(intent or "auto").strip().casefold() == "rma":
        return False
    if _release_publisher.read_incomplete_replace_journal(project_dir) is not None:
        return False
    active_csv = project_dir / "02-devices_config.csv"
    if not active_csv.is_file() or active_csv.read_bytes() != candidate_csv_bytes:
        return False
    cur_rel_file = project_dir / "99-output-ztp/current-release.json"
    if cur_rel_file.is_file():
        try:
            cdoc = json.loads(cur_rel_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if isinstance(cdoc, Mapping) and (cdoc.get("inputs") or {}).get("devices") != _sha256_bytes(candidate_csv_bytes):
                return False
        except Exception:
            return False
    for p in plans:
        if p.resume_journal_path is not None or p.supersede_journals:
            return False
        if (p.new_mac != p.old_mac) or (p.new_eth1_mac != p.old_eth1_mac) or (p.new_sn != p.old_sn):
            return False
    return True


def run_replace_device(
    *,
    devices: str,
    project: str | Path | None = None,
    plan_only: bool = False,
    auto_yes: bool = False,
    reset_state: bool = False,
    as_json: bool = False,
    new_mac: str | None = None,
    new_sn: str | None = None,
    new_eth1_mac: str | None = None,
    from_csv: str | Path | None = None,
    intent: str = "auto",
    operator_known_hosts: str | Path | None = None,
    jump_runner: Callable[..., tuple[bool, str]] | None = None,
    leases_path: str | Path | None = None,
    etc_dhcp_dir: str | Path | None = None,
    etc_dhcp_root: str | Path | None = None,
    dhcp_syntax_checker: Callable[[Path], Any] | None = None,
    dhcp_service_reloader: Callable[..., Any] | None = None,
    pre_cutover_hook: Callable[[dict[str, Any]], None] | None = None,
    now: str | datetime | None = None,
    expected_input_digest: str | None = None,
    p2p_file: str | None = None,
    deployment_scope: str | None = None,
    switch_scope: str | None = None,
) -> int:
    """Execute or preview (`plan_only=True`) single/multi-device replacement & remediation (`DYN-3` / `FB10-D4` / `R25-29`)."""
    from tools import bringup_state as bs
    from tools import deployment_lock
    from tools import hostname_ranges
    from tools import project_loader

    try:
        cleaned_devices = str(devices or "").strip()
        if not cleaned_devices:
            raise DeviceLifecycleError("--devices 不能为空字符串")
        eff_intent = str(intent or "auto").strip().casefold()
        if eff_intent not in {"auto", "enroll", "rma"}:
            raise DeviceLifecycleError(f"--intent 取值无效：{intent!r}")

        eff_dt = _parse_iso_utc(now)
        eff_iso = _format_iso_utc(eff_dt)
        compact_ts = _format_compact_utc(eff_dt)

        with _trace_stage("resolve_project"):
            project_dir = project_loader.resolve_project_dir(
                cli_project=project,
                caller_file=__file__,
                http_root=HTTP_ROOT,
            )

        resolved_etc_dhcp_dir = Path(etc_dhcp_dir) if etc_dhcp_dir is not None else None
        resolved_etc_dhcp_root = Path(etc_dhcp_root) if etc_dhcp_root is not None else None
        incomplete_pre = _release_publisher.read_incomplete_replace_journal(project_dir)
        if incomplete_pre is not None:
            _release_publisher.verify_incomplete_cutover_csv_guard(
                project_dir,
                incomplete_pre[1],
                etc_dhcp_dir=resolved_etc_dhcp_dir,
                etc_dhcp_root=resolved_etc_dhcp_root,
                dhcp_syntax_checker=dhcp_syntax_checker,
                dhcp_service_reloader=dhcp_service_reloader,
            )
        else:
            _verify_expected_input_digest_gate(
                project_dir,
                expected_input_digest,
                p2p_file=p2p_file,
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
            plans, _pre_parent, _pre_global, pre_csv_sha, pre_csv_bytes, _pre_jumps = _prepare_and_validate_plans(
                project_dir,
                devices_expr=cleaned_devices,
                reset_state=bool(reset_state),
                local_kh_paths=local_kh_paths,
                deployment_scope=deployment_scope,
                switch_scope=switch_scope,
                new_mac=new_mac,
                new_sn=new_sn,
                new_eth1_mac=new_eth1_mac,
                from_csv=from_csv,
                intent=eff_intent,
            )

        is_noop = _plans_are_zero_change_noop(
            project_dir,
            plans,
            candidate_csv_bytes=pre_csv_bytes,
            reset_state=bool(reset_state),
            intent=eff_intent,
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
                "intent": eff_intent,
                "noop": is_noop,
                "resuming_transaction_journal": os.fspath(incomplete_pre[0]) if incomplete_pre else None,
                "status": "planned",
                "jump_pending": False,
                "devices": [
                    {
                        "hostname": p.hostname,
                        "type": p.dev_row.type,
                        "mode": p.mode,
                        "intent": p.effective_intent,
                        "hardware_replacement": p.mode in {"mode_a", "mode_b", "mode_c"},
                        "state_reset_planned": p.needs_5step and not is_noop,
                        "verification_state": (
                            "unchanged"
                            if is_noop
                            else ("identity_published_pending_verify" if p.needs_5step else "identity_enrolled")
                        ),
                        "old_mac": p.old_mac,
                        "old_eth1_mac": p.old_eth1_mac,
                        "old_sn": p.old_sn,
                        "new_mac": p.new_mac,
                        "new_eth1_mac": p.new_eth1_mac,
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

        # Idempotent zero-change fast path when there is no open/incomplete journal!
        if is_noop:
            has_bstate = os.path.lexists(bs.device_state_path(project_dir))
            cur_rid = str((_pre_parent or {}).get("release_id") or "") or None
            noop_payload = {
                "schema": LIFECYCLE_REPORT_SCHEMA,
                "schema_version": 1,
                "action": "apply",
                "project": project_dir.name,
                "project_dir": os.fspath(project_dir),
                "release_id": cur_rid,
                "effective_at": eff_iso,
                "reset_state": bool(reset_state),
                "intent": eff_intent,
                "noop": True,
                "status": "completed",
                "jump_pending": False,
                "devices": [
                    {
                        "hostname": p.hostname,
                        "type": p.dev_row.type,
                        "mode": p.mode,
                        "intent": "noop",
                        "hardware_replacement": False,
                        "state_reset_applied": False,
                        "verification_state": "unchanged",
                        "old_mac": p.old_mac,
                        "old_eth1_mac": p.old_eth1_mac,
                        "old_sn": p.old_sn,
                        "new_mac": p.new_mac,
                        "new_eth1_mac": p.new_eth1_mac,
                        "new_sn": p.new_sn,
                        "effective_at": eff_iso,
                        "status": "completed",
                        "jump_pending": False,
                        "journal_path": None,
                        "next_command": _next_step_command(project_dir, p, in_bringup_state=has_bstate),
                    }
                    for p in plans
                ],
            }
            if as_json:
                sys.stdout.write(json.dumps(noop_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(_render_human_summary(noop_payload))
            return 0

        if not auto_yes:
            if not _confirm_apply_interactive(plans, as_json=as_json):
                sys.stderr.write("已取消执行（零写入）。\n")
                return 1

        lock_root = _infer_lock_and_trace_root(project_dir)
        with _trace_stage("deployment_lock_apply"), deployment_lock.deployment_lock(lock_root, dry_run=False):
            # Resume any interrupted `.replace-journal.json` cutover first inside lock
            inc_in_lock = _release_publisher.read_incomplete_replace_journal(project_dir)
            resumed_rel_id: str | None = None
            if inc_in_lock is not None:
                inc_doc = inc_in_lock[1]
                if not _release_publisher.is_cutover_complete(
                    project_dir,
                    inc_doc,
                    etc_dhcp_dir=resolved_etc_dhcp_dir,
                    etc_dhcp_root=resolved_etc_dhcp_root,
                    dhcp_syntax_checker=dhcp_syntax_checker,
                    dhcp_service_reloader=dhcp_service_reloader,
                ):
                    _release_publisher.verify_incomplete_cutover_csv_guard(
                        project_dir,
                        inc_doc,
                        etc_dhcp_dir=resolved_etc_dhcp_dir,
                        etc_dhcp_root=resolved_etc_dhcp_root,
                        dhcp_syntax_checker=dhcp_syntax_checker,
                        dhcp_service_reloader=dhcp_service_reloader,
                    )
                    inc_rel_id = str(inc_doc.get("target_release_id") or "").strip()
                    inc_frozen_csv = project_dir / "99-output-ztp/generations" / inc_rel_id / "inputs/devices"
                    if inc_doc.get("dhcp_enabled") and inc_frozen_csv.is_file():
                        with _trace_stage("dhcp_lease_conflict_gate_resume"):
                            _enforce_replace_dhcp_lease_gate(
                                project_dir,
                                global_doc=_pre_global,
                                parent_doc=_pre_parent or {"dhcp_status": "enabled"},
                                candidate_csv_bytes=inc_frozen_csv.read_bytes(),
                                leases_path=leases_path,
                            )
                resumed_rel_id = _release_publisher.resume_incomplete_cutover_if_needed(
                    project_dir,
                    inc_doc,
                    eff_iso=eff_iso,
                    etc_dhcp_dir=resolved_etc_dhcp_dir,
                    etc_dhcp_root=resolved_etc_dhcp_root,
                    dhcp_syntax_checker=dhcp_syntax_checker,
                    dhcp_service_reloader=dhcp_service_reloader,
                )

            # Re-verify expected input digest & full semantic plan inside `deployment_lock` BEFORE any write (`FB13-M10`)
            if inc_in_lock is None:
                _verify_expected_input_digest_gate(
                    project_dir,
                    expected_input_digest,
                    p2p_file=p2p_file,
                )
            plans, parent_doc, global_doc, target_csv_sha256, candidate_csv_bytes, jump_rows = _prepare_and_validate_plans(
                project_dir,
                devices_expr=cleaned_devices,
                reset_state=bool(reset_state),
                local_kh_paths=local_kh_paths,
                deployment_scope=deployment_scope,
                switch_scope=switch_scope,
                new_mac=new_mac,
                new_sn=new_sn,
                new_eth1_mac=new_eth1_mac,
                from_csv=from_csv,
                intent=eff_intent,
            )
            from tools.inventory_subset import refresh_classifications
            refresh_classifications(project_dir / "02-devices_config.csv", dry_run=True, identity_only=True)
            if target_csv_sha256 != pre_csv_sha and not auto_yes and inc_in_lock is None:
                raise DeviceLifecycleError(
                    "02-devices_config.csv 在确认后发生变化，已中止本次换机操作（请重新核对后重试）"
                )

            with _trace_stage("dhcp_lease_conflict_gate"):
                _enforce_replace_dhcp_lease_gate(
                    project_dir,
                    global_doc=global_doc,
                    parent_doc=parent_doc,
                    candidate_csv_bytes=candidate_csv_bytes,
                    leases_path=leases_path,
                )

            target_release_id = resumed_rel_id or (
                str(parent_doc.get("release_id") or "") if parent_doc is not None else ""
            )
            if target_release_id and not _release_publisher.RELEASE_ID_20_RE.fullmatch(target_release_id):
                target_release_id = hashlib.sha256(target_release_id.encode("utf-8")).hexdigest()[:20]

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
                    prev_trid = str(jdoc.get("target_release_id") or "")
                    if (
                        resumed_rel_id is None
                        and bool(jdoc.get("published_mapping"))
                        and _release_publisher.RELEASE_ID_20_RE.fullmatch(prev_trid)
                    ):
                        target_release_id = prev_trid
                    elif _release_publisher.RELEASE_ID_20_RE.fullmatch(target_release_id):
                        jdoc["target_release_id"] = target_release_id
                        if isinstance(jdoc.get("target"), dict):
                            jdoc["target"]["target_release_id"] = target_release_id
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
                # Step 1: Publish standard 20-char release generation + DHCP + `current-release.json`
                with _trace_stage("step1_publish_mappings"):
                    plans_needing_step1: list[_DeviceReplacePlan] = []
                    for p in plans:
                        already_pub = bool(
                            (
                                p.hostname in active_journals
                                and active_journals[p.hostname][1].get("published_mapping")
                                and not reset_state
                            )
                            or resumed_rel_id is not None
                        )
                        if already_pub:
                            try:
                                _verify_step1_postconditions(
                                    project_dir,
                                    p,
                                    target_csv_sha256=target_csv_sha256,
                                    etc_dhcp_dir=resolved_etc_dhcp_dir,
                                    etc_dhcp_root=resolved_etc_dhcp_root,
                                    dhcp_syntax_checker=dhcp_syntax_checker,
                                    dhcp_service_reloader=dhcp_service_reloader,
                                )
                                continue
                            except DeviceLifecycleError:
                                pass
                        elif (
                            p.new_mac == p.old_mac
                            and p.new_eth1_mac == p.old_eth1_mac
                            and p.new_sn == p.old_sn
                            and (project_dir / "02-devices_config.csv").read_bytes() == candidate_csv_bytes
                        ):
                            try:
                                _verify_step1_postconditions(
                                    project_dir,
                                    p,
                                    target_csv_sha256=target_csv_sha256,
                                    etc_dhcp_dir=resolved_etc_dhcp_dir,
                                    etc_dhcp_root=resolved_etc_dhcp_root,
                                    dhcp_syntax_checker=dhcp_syntax_checker,
                                    dhcp_service_reloader=dhcp_service_reloader,
                                )
                                continue
                            except DeviceLifecycleError:
                                pass
                        plans_needing_step1.append(p)

                    if plans_needing_step1:
                        if parent_doc is not None:
                            nvos_boot_url = _extract_nvos_bootfile_url(global_doc)
                            try:
                                pub_res = _release_publisher.stage_and_publish_identity_release(
                                    project_dir,
                                    plans=plans_needing_step1,
                                    parent_doc=parent_doc,
                                    global_doc=global_doc,
                                    candidate_csv_bytes=candidate_csv_bytes,
                                    compact_ts=compact_ts,
                                    eff_iso=eff_iso,
                                    update_dhcp_hosts_fn=_update_dhcp_hosts_file_for_plan,
                                    refresh_dhcp_manifest_fn=_refresh_dhcp_manifest,
                                    nvos_bootfile_url=nvos_boot_url,
                                    etc_dhcp_dir=resolved_etc_dhcp_dir,
                                    etc_dhcp_root=resolved_etc_dhcp_root,
                                    dhcp_syntax_checker=dhcp_syntax_checker,
                                    dhcp_service_reloader=dhcp_service_reloader,
                                    pre_cutover_hook=pre_cutover_hook,
                                )
                            except _release_publisher.ReleasePublishError as pub_exc:
                                raise DeviceLifecycleError(str(pub_exc)) from pub_exc
                            target_release_id = pub_res.release_id
                        else:
                            # Pre-load project without `current-release.json`: journal + atomic CSV update
                            orig_pre_csv = project_dir / "02-devices_config.csv"
                            orig_pre_sha = _sha256_file(orig_pre_csv) if orig_pre_csv.is_file() else ""
                            txn_pre = {
                                "schema_version": 1,
                                "project": project_dir.name,
                                "old_release_id": None,
                                "target_release_id": None,
                                "sealed_generation": False,
                                "dhcp_enabled": False,
                                "dhcp_bindings_changed": False,
                                "original_csv_sha256": orig_pre_sha,
                                "candidate_csv_sha256": target_csv_sha256,
                                "target_csv_sha256": target_csv_sha256,
                                "effective_at": eff_iso,
                                "status": "in_progress",
                                "created_at": eff_iso,
                                "updated_at": eff_iso,
                            }
                            _release_publisher.write_replace_transaction_journal(project_dir, txn_pre)
                            if pre_cutover_hook is not None:
                                pre_cutover_hook(txn_pre)
                            _atomic_write_bytes(project_dir / "02-devices_config.csv", candidate_csv_bytes, mode=0o644)
                            refresh_classifications(project_dir / "02-devices_config.csv", identity_only=True)
                            if not any(p.needs_5step for p in plans):
                                txn_pre["status"] = "completed"
                                txn_pre["completed_at"] = eff_iso
                                _release_publisher.write_replace_transaction_journal(project_dir, txn_pre)

                    for p in plans:
                        current_active_host = p.hostname
                        _verify_step1_postconditions(
                            project_dir,
                            p,
                            target_csv_sha256=target_csv_sha256,
                            etc_dhcp_dir=resolved_etc_dhcp_dir,
                            etc_dhcp_root=resolved_etc_dhcp_root,
                            dhcp_syntax_checker=dhcp_syntax_checker,
                            dhcp_service_reloader=dhcp_service_reloader,
                        )
                        if p.hostname in active_journals:
                            jpath, jdoc = active_journals[p.hostname]
                            jdoc["published_mapping"] = True
                            if target_release_id:
                                jdoc["target_release_id"] = target_release_id
                                if isinstance(jdoc.get("target"), dict):
                                    jdoc["target"]["target_release_id"] = target_release_id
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
                                "intent": p.effective_intent,
                                "hardware_replacement": False,
                                "state_reset_applied": False,
                                "verification_state": "identity_enrolled",
                                "release_id": target_release_id or None,
                                "old_mac": p.old_mac,
                                "old_eth1_mac": p.old_eth1_mac,
                                "old_sn": p.old_sn,
                                "new_mac": p.new_mac,
                                "new_eth1_mac": p.new_eth1_mac,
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

                    # Step 3: Archive stale ZTP receipts & mark `identity_published_pending_verify`
                    with _trace_stage("step3_archive_receipts", host=p.hostname):
                        newly_archived = _execute_step3_archive_stale_receipts(
                            project_dir,
                            p,
                            journal_dir=jdir,
                            effective_at=dev_eff_iso,
                        )
                        _verify_step3_postconditions(project_dir, p)
                        prev_arch = list(jdoc.get("archived_receipts") or [])
                        for rel_arc in newly_archived:
                            if rel_arc not in prev_arch:
                                prev_arch.append(rel_arc)
                        jdoc["archived_receipts"] = prev_arch
                        jdoc["receipts_archived"] = True
                        jdoc["verification_state"] = "identity_published_pending_verify"
                        jdoc["updated_at"] = eff_iso
                        _atomic_write_json(jpath, jdoc, mode=0o600)

                    # Step 4: Reset `switch-status.py` cached history & write `device-replacements.json` cutoff
                    with _trace_stage("step4_reset_switch_status", host=p.hostname):
                        if not jdoc.get("switch_status_reset") or reset_state:
                            _execute_step4_reset_monitor_history(
                                project_dir,
                                p,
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
                    jdoc["verification_state"] = "identity_published_pending_verify"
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
                            "intent": p.effective_intent,
                            "hardware_replacement": p.mode in {"mode_a", "mode_b", "mode_c"},
                            "state_reset_applied": True,
                            "verification_state": "identity_published_pending_verify",
                            "release_id": target_release_id or None,
                            "old_mac": p.old_mac,
                            "old_eth1_mac": p.old_eth1_mac,
                            "old_sn": p.old_sn,
                            "new_mac": p.new_mac,
                            "new_eth1_mac": p.new_eth1_mac,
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

                # Mark transaction `.replace-journal.json` completed (or `jump_pending`)
                open_txn_after = _release_publisher.read_incomplete_replace_journal(project_dir)
                if open_txn_after is not None:
                    tdoc = dict(open_txn_after[1])
                    tdoc.setdefault("steps", {})["post_cutover_cleanup_completed"] = True
                    tdoc["updated_at"] = eff_iso
                    if any_jump_pending:
                        tdoc["status"] = "jump_pending"
                    else:
                        tdoc["status"] = "completed"
                        tdoc["completed_at"] = eff_iso
                    _release_publisher.write_replace_transaction_journal(project_dir, tdoc)

            except BaseException as step_exc:
                err_hosts = (
                    [current_active_host]
                    if (current_active_host and current_active_host in active_journals)
                    else [h for h, (_, jd) in active_journals.items() if jd.get("status") == "in_progress"]
                )
                for err_h in err_hosts:
                    jpath, jdoc = active_journals[err_h]
                    jdoc["status"] = "failed_retryable"
                    jdoc["last_error"] = str(step_exc)
                    jdoc["updated_at"] = eff_iso
                    try:
                        _atomic_write_json(jpath, jdoc, mode=0o600)
                    except OSError:
                        pass
                open_txn_err = _release_publisher.read_incomplete_replace_journal(project_dir)
                if open_txn_err is not None:
                    tdoc_err = dict(open_txn_err[1])
                    tdoc_err["status"] = "failed_retryable"
                    tdoc_err["last_error"] = str(step_exc)
                    tdoc_err["updated_at"] = eff_iso
                    try:
                        _release_publisher.write_replace_transaction_journal(project_dir, tdoc_err)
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
            "release_id": target_release_id or None,
            "effective_at": eff_iso,
            "reset_state": bool(reset_state),
            "intent": eff_intent,
            "noop": False,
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
        if as_json:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False) + "\n")
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2
    except (
        DeviceLifecycleError,
        _release_publisher.ReleasePublishError,
        deployment_lock.DeploymentLockError,
        project_loader.ProjectResolutionError,
        FileNotFoundError,
        ValueError,
    ) as exc:
        if as_json:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False) + "\n")
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1


def _record_lifecycle_trace_exit(rc: object) -> int:
    norm_rc = int(rc) if isinstance(rc, int) and not isinstance(rc, bool) else (0 if rc is None else 1)
    try:
        try:
            from tools import exec_trace
        except ImportError:
            import exec_trace  # type: ignore[no-redef]

        res = exec_trace.record_exit_code(rc)
        other_et = sys.modules.get("exec_trace") if exec_trace.__name__ == "tools.exec_trace" else sys.modules.get("tools.exec_trace")
        if other_et is not None and hasattr(other_et, "record_exit_code"):
            other_et.record_exit_code(rc)
        return res
    except Exception:
        return norm_rc


def main(argv: list[str] | None = None) -> int:
    effective_raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        args = build_parser().parse_args(effective_raw_argv)
    except SystemExit as exc:
        _record_lifecycle_trace_exit(exc.code)
        raise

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
        new_mac=args.new_mac,
        new_sn=args.new_sn,
        new_eth1_mac=args.new_eth1_mac,
        from_csv=args.from_csv,
        intent=args.intent,
    )
    _record_lifecycle_trace_exit(rc)
    if sess is not None:
        try:
            sess.rc = int(rc)
        except Exception:
            pass
    return rc


if __name__ == "__main__":
    try:
        _main_rc = main()
    except SystemExit as _sys_exc:
        _record_lifecycle_trace_exit(_sys_exc.code)
        raise
    _record_lifecycle_trace_exit(_main_rc)
    sys.exit(_main_rc)
