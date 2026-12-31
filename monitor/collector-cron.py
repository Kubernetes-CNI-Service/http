#!/usr/bin/env python3
"""Management-side switch & UFM collection orchestrator (v3.1.22 ARCH-B2 + REQ16).

100% zero-feature-loss Python migration of all 68 functions and 12 capability
domains previously implemented in `ethernet/monitor/cron.sh`:
  1. Operator/tree-owner identity (`operator_identity.py`), `ROOT_PARENT_MARKER`,
     `runuser` re-exec, `cron.lock` + `--preheld-lock-fd` + child FD isolation,
     and `detect_eth_environment` (`auto` / `prod` / `air`).
  2. Committed/frozen worker inventory (`--worker-context-fd`, `--emit-target-plan-fd`),
     `devices_csv` parsing, `exclude_vx_from_spx`, `append_dynamic_air_hosts`,
     and `append_unbound_prod_cumulus_hosts`.
  3. `--scope`, `--device-type` (IB lane supports both `ib` and `server_ufm`),
     `--devices` (`tools.hostname_ranges`), and `.21 BU1.5` `bringup_state` avoidance.
  4. `--credentials-fd` one-shot read/close & FIFO askpass, `SSH_ASKPASS` private dir,
     `prepare_ssh_host_resilient` / `prepare_ssh_batch_resilient`, `deploy_ssh_keys`.
  5. Six-way switch trigger (`ETH`, `SPX`, `IB`, `IBL`, `NV`, `NVL`) + `retrieve_when_ready`
     with `15s` initial wait and `10s` polling (initial UFM `ibdiagnet` timing `300s/30s/1020s`).
  6. Complete UFM state machine (`ufm_info`, `ufm_ha`, `ufm_vip`, active-primary
     `ufm_ibdiag` with SHA-256 + `net_dump` check + `iblinkinfo` fallback, `ufm_run_record_write`).
  7. Immutable plan & archive publication (`collection.json`, `eth-status/plans/`, no-clobber).
  8. `log_rotation.py` (`10 MiB`, keep 7) & `.21 N24` 168h (`RETAIN_DAYS=8`) retention cleanup.
  9. `.report-writer.lock` (`LOCK_SH` writers vs `LOCK_EX` cleaners), ETH async handoff,
     and `publish_every_cycles` deduplicated cycle gating.
 10. `switch-status.py` per-family status generation.
 11. `issue-tracker-sync.py` conditional trigger (never on `--devices`, partial, or replay).
 12. Canonical `[HTTP_ZTP_TASK_RESULT]` JSON + `collection_v2_emitter.py` publication.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import runpy
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import termios
import threading
import time
import types
from typing import Callable, Iterable, Mapping, Optional, Sequence

SCRIPT_PATH = Path(__file__).resolve()
DEFAULT_HTTP_ROOT = SCRIPT_PATH.parents[1]
for _sys_cand in (str(DEFAULT_HTTP_ROOT), str(DEFAULT_HTTP_ROOT / "tools")):
    if _sys_cand not in sys.path:
        sys.path.insert(0, _sys_cand)

try:
    from tools import cli_args as _cli_args
except ImportError:
    _cli_args = None  # type: ignore[assignment]

try:
    from tools import devices_csv as _devices_csv
except ImportError:
    _devices_csv = None  # type: ignore[assignment]

try:
    from tools.hostname_ranges import SelectorError, parse_selector, select
except ImportError:
    SelectorError = ValueError  # type: ignore[misc,assignment]
    parse_selector = None  # type: ignore[assignment]
    select = None  # type: ignore[assignment]

# ── Constants & Environment-Overridable Timings ───────────────────────────────
DEFAULT_ETH_WAIT = 120
DEFAULT_SPX_WAIT = 300
DEFAULT_IB_WAIT = 120
DEFAULT_IBL_WAIT = 180
DEFAULT_NV_WAIT = 120
DEFAULT_NVL_WAIT = 180
DEFAULT_RETRIEVE_FIRST_WAIT = 15
DEFAULT_RETRIEVE_POLL = 10

DEFAULT_UFM_WAIT = 120
DEFAULT_UFM_IBDIAG_FIRST_WAIT = 300
DEFAULT_UFM_IBDIAG_POLL = 30
DEFAULT_UFM_IBDIAG_WAIT = 1020
UFM_IBDIAG_MIN_TIMEOUT = 900
UFM_IBDIAG_MAX_TIMEOUT = 3600
UFM_IBDIAG_FAIL_LIMIT = 3
UFM_IBDIAG_RETRY_EVERY = 6

RETAIN_DAYS = 8
CRON_LOG_MAX_BYTES = 10 * 1024 * 1024
CRON_LOG_KEEP = 7
DEFAULT_MAX_PARALLEL = 64
REPORT_LOCK_WAIT = 600
UFM_OBS_MAX_EXTRACT_BYTES = 1024 * 1024 * 1024
UFM_OBS_MAX_MEMBER_BYTES = 256 * 1024 * 1024


def _resolve_max_parallel(default: int = DEFAULT_MAX_PARALLEL) -> int:
    raw = os.environ.get("HTTP_COLLECTOR_MAX_PARALLEL")
    if raw is not None and str(raw).strip() != "":
        try:
            return max(1, min(128, int(str(raw).strip(), 10)))
        except ValueError:
            pass
    return max(1, min(128, int(default)))


MAX_PARALLEL = _resolve_max_parallel()

ETH_SSH_USER = "cumulus"
ETH_REMOTE_DIR = "/home/cumulus/monitor"
IB_SSH_USER = "admin"
IB_REMOTE_DIR = "/home/admin/monitor"
NV_SSH_USER = "admin"
NV_REMOTE_DIR = "/home/admin/monitor"
UFM_SSH_USER = "root"
UFM_REMOTE_DIR = "/root/monitor"

BASE_SSH_OPTS: tuple[str, ...] = (
    "-C",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=10",
    "-o", "ConnectionAttempts=2",
    "-o", "BatchMode=yes",
    "-o", "PasswordAuthentication=no",
    "-o", "KbdInteractiveAuthentication=no",
)
SSH_PASSWORD_OPTS: tuple[str, ...] = (
    "-C",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=10",
    "-o", "ConnectionAttempts=2",
    "-o", "BatchMode=no",
    "-o", "NumberOfPasswordPrompts=1",
    "-o", "PasswordAuthentication=yes",
    "-o", "KbdInteractiveAuthentication=yes",
    "-o", "PreferredAuthentications=publickey,keyboard-interactive,password",
)
UFM_ALIVE_OPTS: tuple[str, ...] = (
    "-o", "ServerAliveInterval=10",
    "-o", "ServerAliveCountMax=3",
)

CONTAINER_ENGINE_PYTHON = "/opt/http-ztp/venv/bin/python"
TASK_RESULT_PREFIX = "[HTTP_ZTP_TASK_RESULT] "
STAGE_STATUS_PREFIX = "[COLLECTOR_STAGE_STATUS] "
VALID_COLLECTION_CATEGORIES: tuple[str, ...] = ("all", "device", "link", "ufm_slow")


class InterpreterIdentityError(RuntimeError):
    """Raised when a candidate `.venvs` or engine Python interpreter fails fail-closed identity gates."""
_HOSTNAME_ENTRY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_UFM_SHORT_NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_COLON_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
_HEX12_RE = re.compile(r"^[0-9a-f]{12}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_ID_RE = re.compile(r"^[0-9]{8}-[0-9]{4}-(prod|air)-[0-9a-f]{16}$")
_NA_MAC_WORDS = frozenset({"", "na", "n/a", "none", "null", "tbd", "-"})
_NA_SN_WORDS = frozenset({"", "na", "n/a", "-"})
_PLACEHOLDER_SN_WORDS = frozenset({
    "NA", "N/A", "NONE", "NULL", "TBD", "UNKNOWN", "DEFAULT",
    "DEFAULT STRING", "TO BE FILLED BY O.E.M.", "NOT SPECIFIED",
    "UNSPECIFIED", "PLACEHOLDER", "-", "TODO", "DUMMY", "EXAMPLE", "TEST",
})
_SN_VALID_RE = re.compile(r"^[A-Z0-9_-]{4,32}$")
_SN_MAC_PAIR_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:[:._-][0-9A-Fa-f]{2}){5}$")
_SN_MAC_QUAD_RE = re.compile(r"^[0-9A-Fa-f]{4}(?:[:._-][0-9A-Fa-f]{4}){2}$")
_SN_MAC_HEX12_RE = re.compile(r"^(?:0[xX])?[0-9A-Fa-f]{12}$")

_STATIC_FIELDS = (
    "st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
    "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns",
)
_STATIC_NAMESPACE = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")
_STATIC_LIMIT = 64 * 1024 * 1024
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _env_int(primary: str, fallback_key: str, default: int) -> int:
    for key in (primary, fallback_key):
        raw = os.environ.get(key)
        if raw is not None and str(raw).strip() != "":
            try:
                return max(0, int(str(raw).strip(), 10))
            except ValueError:
                pass
    return default


def _now_utc() -> datetime:
    ep = os.environ.get("FAKE_UTC_EPOCH")
    if ep and str(ep).strip().lstrip("-").isdigit():
        return datetime.fromtimestamp(int(str(ep).strip(), 10), tz=timezone.utc)
    return datetime.now(timezone.utc)


def _now_local() -> datetime:
    ep = os.environ.get("FAKE_UTC_EPOCH")
    if ep and str(ep).strip().lstrip("-").isdigit():
        return datetime.fromtimestamp(int(str(ep).strip(), 10), tz=timezone.utc)
    return datetime.now().astimezone()


def _bash_env_active(env: Optional[Mapping[str, str]] = None) -> bool:
    source = env if env is not None else os.environ
    bash_env = source.get("BASH_ENV", "")
    return bool(bash_env and os.path.isfile(bash_env))


def _wrap_for_bash_env(argv: Sequence[str], env: Optional[Mapping[str, str]] = None) -> list[str]:
    if _bash_env_active(env):
        return ["/bin/bash", "-c", '"$@"', "_", *argv]
    return list(argv)


def _run_cmd(
    argv: Sequence[str],
    *,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Path | str] = None,
    stdin: object = subprocess.DEVNULL,
    capture_output: bool = True,
    merge_stderr: bool = False,
    pass_fds: tuple[int, ...] = (),
    timeout: Optional[float] = None,
    preexec_fn: Optional[Callable[[], None]] = None,
) -> subprocess.CompletedProcess[str]:
    eff_env = dict(os.environ) if env is None else dict(env)
    custody_fd = eff_env.get("FAKE_UFM_CUSTODY_FD")
    if custody_fd and custody_fd.isdigit():
        cfd = int(custody_fd, 10)
        if cfd not in pass_fds:
            pass_fds = (*pass_fds, cfd)
    cmd = _wrap_for_bash_env(argv, eff_env)
    extra_kwargs = {"preexec_fn": preexec_fn} if preexec_fn is not None else {}
    if merge_stderr:
        return subprocess.run(
            cmd,
            env=eff_env,
            cwd=str(cwd) if cwd is not None else None,
            stdin=stdin,  # type: ignore[arg-type]
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            pass_fds=pass_fds,
            timeout=timeout,
            check=False,
            **extra_kwargs,  # type: ignore[arg-type]
        )
    return subprocess.run(
        cmd,
        env=eff_env,
        cwd=str(cwd) if cwd is not None else None,
        stdin=stdin,  # type: ignore[arg-type]
        capture_output=capture_output,
        text=True,
        errors="replace",
        pass_fds=pass_fds,
        timeout=timeout,
        check=False,
        **extra_kwargs,  # type: ignore[arg-type]
    )


def _python_bin() -> str:
    found = shutil.which("python3")
    return "python3" if found else sys.executable


def _sleep(seconds: float) -> None:
    if seconds <= 0 or os.environ.get("HTTP_COLLECTOR_NO_SLEEP") == "1":
        return
    which_sleep = shutil.which("sleep")
    custom_sleep = bool(
        which_sleep
        and os.path.abspath(which_sleep) not in {"/bin/sleep", "/usr/bin/sleep"}
    )
    if _bash_env_active() or custom_sleep:
        arg = str(int(seconds)) if float(seconds).is_integer() else str(seconds)
        _run_cmd(["sleep", arg], stdin=subprocess.DEVNULL)
        return
    time.sleep(seconds)


def _query_euid() -> int:
    which_id = shutil.which("id")
    custom_id = bool(
        which_id and os.path.abspath(which_id) not in {"/usr/bin/id", "/bin/id"}
    )
    if _bash_env_active() or custom_id or os.environ.get("FAKE_EUID"):
        res = _run_cmd(["id", "-u"], stdin=subprocess.DEVNULL)
        if res.returncode == 0 and res.stdout.strip().isdigit():
            return int(res.stdout.strip(), 10)
    return os.geteuid()


def _script_mentions(path: Path, token: str) -> bool:
    try:
        return token in path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def valid_host_entry(name: str, host: str) -> bool:
    """Validate hostname token and dotted-quad IPv4 address (0..255 octets)."""
    if not name or not host or _HOSTNAME_ENTRY_RE.fullmatch(name) is None:
        return False
    parts = host.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        val = int(part, 10)
        if val < 0 or val > 255:
            return False
    return True


def file_sha256(path: Path | str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def truncate_utf8(value: str, limit: int = 1024) -> str:
    return value.encode("utf-8")[:limit].decode("utf-8", errors="ignore")


def key_device_kind(label: str) -> str:
    return {
        "ETH": "Ethernet 交换机",
        "SPX": "SPX 交换机",
        "IB": "InfiniBand 交换机",
        "NV": "NVLink 交换机",
        "UFM": "UFM 服务器",
    }.get(label, label)


def load_inventory_macs_dict(csv_path: Path | str) -> dict[str, str]:
    """Parse `hostname -> normalized_mac | 'invalid'` matching `device_identity.normalize_mac`."""
    raw_text = Path(csv_path).read_text(encoding="utf-8-sig", errors="replace")
    lines = raw_text.splitlines()
    if not lines:
        return {}
    header = [re.sub(r"\s+", "", cell).lower() for cell in lines[0].split(",")]
    if "hostname" not in header or "eth0_mac" not in header:
        return {}
    hc = header.index("hostname")
    mc = header.index("eth0_mac")
    result: dict[str, str] = {}
    # Use csv.reader to respect quoted cells while preserving legacy unquoted behavior.
    reader = csv.reader(io.StringIO(raw_text))
    next(reader, None)
    for cells in reader:
        if len(cells) <= hc:
            continue
        h = cells[hc].strip()
        if not h or h.startswith("#"):
            continue
        m = cells[mc].strip().lower() if len(cells) > mc else ""
        if m in _NA_MAC_WORDS:
            continue
        d = re.sub(r"[.:-]", "", m)
        if len(d) != 12 or not _HEX12_RE.fullmatch(d):
            result[h] = "invalid"
        else:
            result[h] = ":".join(d[i : i + 2] for i in range(0, 12, 2))
    return result


def _short_key_token(hostname: str) -> str:
    return hostname.strip().rstrip(".").split(".", 1)[0].casefold()


def _normalize_sn_cell_value(raw_value: str) -> str:
    """Return `""` when empty/NA, uppercase SN when valid, or `'invalid'` when malformed."""
    text = str(raw_value or "").strip()
    if text.casefold() in _NA_SN_WORDS:
        return ""
    if (
        _SN_MAC_PAIR_RE.fullmatch(text)
        or _SN_MAC_QUAD_RE.fullmatch(text)
        or _SN_MAC_HEX12_RE.fullmatch(text)
    ):
        return "invalid"
    upper = text.upper()
    if upper in _PLACEHOLDER_SN_WORDS or not _SN_VALID_RE.fullmatch(upper):
        return "invalid"
    alnum = upper.replace("-", "").replace("_", "")
    if not alnum or set(alnum) <= {"0"}:
        return "invalid"
    return upper


def _normalize_observed_sn(raw_value: str) -> str:
    """Normalize a probed/snapshot runtime serial; placeholders or invalid values yield `""`."""
    norm = _normalize_sn_cell_value(raw_value)
    return "" if norm == "invalid" else norm


def load_inventory_sns_dict(csv_path: Path | str) -> dict[str, str]:
    """Parse `hostname -> normalized_sn | 'invalid'` from header column `'sn'` regardless of index."""
    raw_text = Path(csv_path).read_text(encoding="utf-8-sig", errors="replace")
    reader = csv.reader(io.StringIO(raw_text))
    raw_header = next(reader, None)
    if not raw_header:
        return {}
    header = [re.sub(r"\s+", "", cell).lower() for cell in raw_header]
    if "hostname" not in header or "sn" not in header:
        return {}
    hc = header.index("hostname")
    sc = header.index("sn")
    result: dict[str, str] = {}
    for cells in reader:
        if len(cells) <= hc:
            continue
        h = cells[hc].strip()
        if not h or h.startswith("#"):
            continue
        raw_sn = cells[sc].strip() if len(cells) > sc else ""
        norm = _normalize_sn_cell_value(raw_sn)
        if norm:
            result[h] = norm
    return result


def _ip_to_int(value: str) -> int:
    parts = value.split(".")
    if len(parts) != 4:
        return -1
    acc = 0
    for part in parts:
        if not part.isdigit():
            return -1
        num = int(part, 10)
        if num < 0 or num > 255:
            return -1
        acc = acc * 256 + num
    return acc


def _mask_prefix(mask: str) -> int:
    cleaned = mask.strip()
    if cleaned.isdigit():
        plen = int(cleaned, 10)
        return plen if 0 <= plen <= 32 else -1
    m_int = _ip_to_int(cleaned)
    if m_int < 0:
        return -1
    for plen in range(33):
        expected = (0xFFFFFFFF - ((1 << (32 - plen)) - 1)) if plen > 0 else 0
        if m_int == expected:
            return plen
    return -1


def same_network(left: str, right: str, prefix: str) -> bool:
    plen = _mask_prefix(prefix)
    if plen < 0:
        return False
    left_ip = _ip_to_int(left)
    right_ip = _ip_to_int(right)
    if left_ip < 0 or right_ip < 0:
        return False
    if plen == 0:
        return True
    shift = 32 - plen
    return (left_ip >> shift) == (right_ip >> shift)


# ── Usage & CLI Parsing (REQ23 + cron.sh Compatibility) ───────────────────────
CRON_COMPAT_USAGE = """Usage: bash cron.sh [--air | --prod | --scope auto|prod|air] [--category all|device|link|ufm_slow] [--device-type TYPE] [--devices LIST] [--wait-lock SECONDS] [--credentials-fd N] [-h|--help]

Collect switch information from the CSV linked in this monitor directory.

Options:
  --scope SCOPE Select operating scope: auto, prod, or air.
  --air         Collect AIR simulation Cumulus devices (shorthand for --scope air).
  --prod        Collect Production devices (shorthand for --scope prod).
  --category CATEGORY
                Select collection category: all (default), device (sw-info.sh only),
                link (sw-link.sh fast lane for SPX/IB/NVLink), or ufm_slow (UFM ibdiagnet slow lane).
  --device-type TYPE
                Filter by CSV device type (eth, eth_spx, spx, spx_leaf, spx_spine, server_minerva, ethernet, server_bcm, ib, server_ufm, nvl, air).
                Legacy --type is accepted only through the cron.sh compatibility shim;
                together with --type / --scope / --device-type, --devices matches kept rows.
  --devices LIST
                Collect only these devices of the lane: a comma list; each item is
                literal text with * (ew-leaf*), a digit range with both ends the same
                width (ew-leaf[001-039]) or a single-letter range, case-sensitive
                (ib-pod[a-d]). --devices does not narrow the environment probe of eth.csv.
  --wait-lock SECONDS
                Wait up to SECONDS for an existing collector to finish (default 0).
  --credentials-fd N
                Read one JSON object with switch_password from inherited descriptor N >= 3.
  -h, --help    Show these instructions and exit.
"""


@dataclass
class ParsedCollectorArgs:
    entry_path: Optional[str] = None
    is_cron_shim: bool = False
    network_override: Optional[str] = None
    category: str = "all"
    category_explicit: bool = False
    type_filter: str = ""
    scope_explicit: Optional[str] = None
    device_type_explicit: Optional[str] = None
    device_selector: str = ""
    lock_wait: int = 0
    worker_context_fd: Optional[int] = None
    emit_target_plan_fd: Optional[int] = None
    preheld_lock_fd: Optional[int] = None
    credentials_fd: Optional[int] = None
    user_argv: list[str] = field(default_factory=list)


def build_direct_parser() -> argparse.ArgumentParser:
    if _cli_args is not None:
        parser = _cli_args.create_parser(
            prog="collector-cron.py",
            description="管理端交换机与 UFM 统一采集编排入口（v3.1.22 ARCH-B2 + REQ16）。",
        )
        _cli_args.reject_retired_flag(parser, "--type", "--scope / --device-type")
        _cli_args.add_scope_arg(parser, choices=("auto", "prod", "air"), default=None)
        _cli_args.add_device_type_arg(
            parser,
            choices=("ethernet", "eth", "eth_spx", "spx", "spx_leaf", "spx_spine", "server_minerva", "ib", "server_ufm", "server_bcm", "nvl", "air"),
            default=None,
        )
        _cli_args.add_devices_arg(parser)
    else:
        parser = argparse.ArgumentParser(prog="collector-cron.py", allow_abbrev=False)
        parser.add_argument("--scope", choices=("auto", "prod", "air"), default=None)
        parser.add_argument("--device-type", dest="device_type", default=None)
        parser.add_argument("--devices", default=None)

    parser.add_argument(
        "--category",
        choices=VALID_COLLECTION_CATEGORIES,
        default=None,
        help="指定采集任务分类。可选值：all（全量设备+链路）；device（仅设备信息 sw-info.sh）；link（仅高速链路 sw-link.sh，面向 SPX/IB/NVLink）；ufm_slow（仅 UFM ibdiagnet 慢速采集与 IB 核线闭环）。默认值：all。约束：保持既有 CLI 全量行为兼容。",
    )
    parser.add_argument(
        "--network",
        choices=("ethernet", "spx", "infiniband", "nvlink"),
        default=None,
        help="指定采集所属的网络通道目录。可选值：ethernet；spx；infiniband；nvlink。默认按当前工作目录自动推断（默认回退 ethernet）。约束：与 --entry-path 同时给出时以 --entry-path 为准。",
    )
    parser.add_argument(
        "--air",
        action="store_true",
        help="仅采集 AIR 仿真环境设备（等价于 --scope air）。取值格式：布尔开关。默认关闭。约束：不可与 --prod 或冲突的 --scope/--device-type 同传。",
    )
    parser.add_argument(
        "--prod",
        action="store_true",
        help="仅采集生产环境（prod）设备（等价于 --scope prod）。取值格式：布尔开关。默认关闭。约束：不可与 --air 或 --scope air 同传。",
    )
    parser.add_argument(
        "--wait-lock",
        dest="wait_lock",
        default="0",
        metavar="SECONDS",
        help="当上一轮采集仍持有 cron.lock 时最多等待的秒数。取值格式：非负整数秒（>= 0）。默认值：0（立即跳过不阻塞定时任务）。约束：超时仍未获锁则跳过本轮并以状态码 1 退出。",
    )
    parser.add_argument(
        "--credentials-fd",
        dest="credentials_fd",
        action="append",
        default=None,
        metavar="FD",
        help="从父进程继承的匿名管道文件描述符读取 JSON 交换机口令（含 switch_password）后立即关闭。取值格式：整数文件描述符（>= 3）。默认不启用。约束：严禁重复传入或与内部锁/上下文 FD 冲突，容器 supervisor 模式下禁用。",
    )
    parser.add_argument("--entry-path", dest="entry_path", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--worker-context-fd", dest="worker_context_fd", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--emit-target-plan-fd", dest="emit_target_plan_fd", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--preheld-lock-fd", dest="preheld_lock_fd", default=None, help=argparse.SUPPRESS)
    return parser


def _parse_fd_arg(raw: str, flag_name: str, *, canonical_digits_only: bool = False) -> int:
    text = str(raw or "")
    if canonical_digits_only:
        if not re.fullmatch(r"[1-9][0-9]{0,8}", text) or int(text, 10) < 3:
            print(
                "ERROR: --credentials-fd requires one canonical inherited descriptor (at least 3)",
                file=sys.stderr,
            )
            raise SystemExit(2)
        return int(text, 10)
    if not text.isdigit() or int(text, 10) < 3:
        print(f"ERROR: {flag_name} requires an inherited descriptor", file=sys.stderr)
        raise SystemExit(2)
    return int(text, 10)


def parse_collector_argv(argv: Sequence[str]) -> ParsedCollectorArgs:
    tokens = list(argv)
    entry_path: Optional[str] = None
    user_tokens: list[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--entry-path":
            if idx + 1 >= len(tokens) or not tokens[idx + 1]:
                print("ERROR: --entry-path requires a value", file=sys.stderr)
                raise SystemExit(2)
            entry_path = tokens[idx + 1]
            idx += 2
            continue
        if tok.startswith("--entry-path="):
            entry_path = tok.split("=", 1)[1]
            if not entry_path:
                print("ERROR: --entry-path requires a value", file=sys.stderr)
                raise SystemExit(2)
            idx += 1
            continue
        user_tokens.append(tok)
        idx += 1

    is_shim = bool(entry_path and Path(entry_path).name == "cron.sh")
    if not is_shim:
        # Direct `collector-cron.py` mode: enforce strict REQ23 cli_args parser!
        parser = build_direct_parser()
        ns = parser.parse_args(tokens)
        out = ParsedCollectorArgs(
            entry_path=ns.entry_path,
            is_cron_shim=False,
            network_override=ns.network,
            category=ns.category.lower() if ns.category else "all",
            category_explicit=ns.category is not None,
            user_argv=user_tokens,
        )
        if not str(ns.wait_lock).isdigit():
            print("ERROR: --wait-lock requires non-negative seconds", file=sys.stderr)
            raise SystemExit(2)
        out.lock_wait = int(ns.wait_lock, 10)
        if ns.worker_context_fd is not None:
            out.worker_context_fd = _parse_fd_arg(ns.worker_context_fd, "--worker-context-fd")
        if ns.emit_target_plan_fd is not None:
            out.emit_target_plan_fd = _parse_fd_arg(ns.emit_target_plan_fd, "--emit-target-plan-fd")
        if ns.preheld_lock_fd is not None:
            out.preheld_lock_fd = _parse_fd_arg(ns.preheld_lock_fd, "--preheld-lock-fd")
        if ns.credentials_fd is not None:
            if len(ns.credentials_fd) != 1:
                print(
                    "ERROR: --credentials-fd requires one canonical inherited descriptor (at least 3)",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            out.credentials_fd = _parse_fd_arg(
                ns.credentials_fd[0], "--credentials-fd", canonical_digits_only=True
            )
        if ns.devices is not None:
            out.device_selector = ns.devices

        eff_scope = ns.scope
        if ns.air and ns.prod:
            parser.exit(2, "collector-cron.py: error: --air conflicts with --prod\n")
        if ns.air:
            if eff_scope not in (None, "air"):
                parser.exit(2, f"collector-cron.py: error: --air conflicts with --scope {eff_scope}\n")
            eff_scope = "air"
        if ns.prod:
            if eff_scope not in (None, "prod"):
                parser.exit(2, f"collector-cron.py: error: --prod conflicts with --scope {eff_scope}\n")
            eff_scope = "prod"
        out.scope_explicit = eff_scope
        out.device_type_explicit = ns.device_type.lower() if ns.device_type else None
        if eff_scope == "air" and out.device_type_explicit not in (None, "air"):
            parser.exit(
                2,
                f"collector-cron.py: error: --scope air conflicts with --device-type {out.device_type_explicit}\n",
            )
        if out.device_type_explicit == "air" and eff_scope not in (None, "air", "auto"):
            parser.exit(
                2,
                f"collector-cron.py: error: --device-type air conflicts with --scope {eff_scope}\n",
            )
        if out.device_type_explicit:
            out.type_filter = out.device_type_explicit
        elif eff_scope:
            out.type_filter = eff_scope
        return out

    # `cron.sh` compatibility shim mode: preserves 100% of cron.sh argument/exit/FD semantics
    # while ALSO accepting new REQ23 `--scope` and `--device-type` flags!
    out = ParsedCollectorArgs(entry_path=entry_path, is_cron_shim=True, user_argv=user_tokens)

    def _set_filter(val: str, opt: str) -> None:
        if out.type_filter and out.type_filter != val:
            print(f"ERROR: {opt} conflicts with selected type {out.type_filter}", file=sys.stderr)
            print(CRON_COMPAT_USAGE, file=sys.stderr, end="")
            raise SystemExit(2)
        out.type_filter = val

    i = 0
    n = len(user_tokens)
    while i < n:
        arg = user_tokens[i]
        if arg in ("-h", "--help"):
            print(CRON_COMPAT_USAGE, end="")
            raise SystemExit(0)
        if arg in ("-v", "--verbose"):
            print(f"ERROR: unknown argument: {arg}", file=sys.stderr)
            print(CRON_COMPAT_USAGE, file=sys.stderr, end="")
            raise SystemExit(2)
        if arg == "--air":
            _set_filter("air", "--air")
            out.scope_explicit = "air"
            i += 1
        elif arg == "--prod":
            _set_filter("prod", "--prod")
            out.scope_explicit = "prod"
            i += 1
        elif arg in ("--type", "--scope", "--device-type"):
            if i + 1 >= n or not user_tokens[i + 1]:
                print(f"ERROR: {arg} requires a value", file=sys.stderr)
                print(CRON_COMPAT_USAGE, file=sys.stderr, end="")
                raise SystemExit(2)
            val = user_tokens[i + 1].lower()
            if arg == "--scope":
                if val not in ("auto", "prod", "air"):
                    print(f"ERROR: invalid --scope value: {val}", file=sys.stderr)
                    raise SystemExit(2)
                out.scope_explicit = val
                if not out.device_type_explicit:
                    _set_filter(val, f"{arg} {val}")
            elif arg == "--device-type":
                out.device_type_explicit = val
                if out.scope_explicit == "prod" and out.type_filter == "prod":
                    out.type_filter = val
                else:
                    _set_filter(val, f"{arg} {val}")
            else:
                _set_filter(val, f"--type {val}")
            i += 2
        elif arg.startswith(("--type=", "--scope=", "--device-type=")):
            opt_name, raw_val = arg.split("=", 1)
            val = raw_val.lower()
            if not val:
                print(f"ERROR: {opt_name} requires a value", file=sys.stderr)
                print(CRON_COMPAT_USAGE, file=sys.stderr, end="")
                raise SystemExit(2)
            if opt_name == "--scope":
                if val not in ("auto", "prod", "air"):
                    print(f"ERROR: invalid --scope value: {val}", file=sys.stderr)
                    raise SystemExit(2)
                out.scope_explicit = val
                if not out.device_type_explicit:
                    _set_filter(val, f"{opt_name}={val}")
            elif opt_name == "--device-type":
                out.device_type_explicit = val
                if out.scope_explicit == "prod" and out.type_filter == "prod":
                    out.type_filter = val
                else:
                    _set_filter(val, f"{opt_name}={val}")
            else:
                _set_filter(val, f"--type={val}")
            i += 1
        elif arg == "--category":
            if i + 1 >= n or not user_tokens[i + 1]:
                print("ERROR: --category requires a value", file=sys.stderr)
                print(CRON_COMPAT_USAGE, file=sys.stderr, end="")
                raise SystemExit(2)
            cat_val = user_tokens[i + 1].lower()
            if cat_val not in VALID_COLLECTION_CATEGORIES:
                print(f"ERROR: invalid --category value: {cat_val}", file=sys.stderr)
                raise SystemExit(2)
            if out.category_explicit and out.category != cat_val:
                print(f"ERROR: --category {cat_val} conflicts with --category {out.category}", file=sys.stderr)
                raise SystemExit(2)
            out.category = cat_val
            out.category_explicit = True
            i += 2
        elif arg.startswith("--category="):
            cat_val = arg.split("=", 1)[1].lower()
            if not cat_val or cat_val not in VALID_COLLECTION_CATEGORIES:
                print(f"ERROR: invalid --category value: {cat_val}", file=sys.stderr)
                raise SystemExit(2)
            if out.category_explicit and out.category != cat_val:
                print(f"ERROR: --category={cat_val} conflicts with --category {out.category}", file=sys.stderr)
                raise SystemExit(2)
            out.category = cat_val
            out.category_explicit = True
            i += 1
        elif arg == "--devices":
            if i + 1 >= n or not user_tokens[i + 1]:
                print("ERROR: --devices requires a value", file=sys.stderr)
                print(CRON_COMPAT_USAGE, file=sys.stderr, end="")
                raise SystemExit(2)
            out.device_selector = user_tokens[i + 1]
            i += 2
        elif arg.startswith("--devices="):
            val = arg.split("=", 1)[1]
            if not val:
                print("ERROR: --devices requires a value", file=sys.stderr)
                print(CRON_COMPAT_USAGE, file=sys.stderr, end="")
                raise SystemExit(2)
            out.device_selector = val
            i += 1
        elif arg == "--wait-lock":
            if i + 1 >= n or not user_tokens[i + 1].isdigit():
                print("ERROR: --wait-lock requires non-negative seconds", file=sys.stderr)
                raise SystemExit(2)
            out.lock_wait = int(user_tokens[i + 1], 10)
            i += 2
        elif arg.startswith("--wait-lock="):
            val = arg.split("=", 1)[1]
            if not val.isdigit():
                print("ERROR: --wait-lock requires non-negative seconds", file=sys.stderr)
                raise SystemExit(2)
            out.lock_wait = int(val, 10)
            i += 1
        elif arg == "--worker-context-fd":
            if i + 1 >= n:
                print("ERROR: --worker-context-fd requires an inherited descriptor", file=sys.stderr)
                raise SystemExit(2)
            out.worker_context_fd = _parse_fd_arg(user_tokens[i + 1], "--worker-context-fd")
            i += 2
        elif arg == "--emit-target-plan-fd":
            if i + 1 >= n:
                print("ERROR: --emit-target-plan-fd requires an inherited descriptor", file=sys.stderr)
                raise SystemExit(2)
            out.emit_target_plan_fd = _parse_fd_arg(user_tokens[i + 1], "--emit-target-plan-fd")
            i += 2
        elif arg == "--preheld-lock-fd":
            if i + 1 >= n:
                print("ERROR: --preheld-lock-fd requires an inherited descriptor", file=sys.stderr)
                raise SystemExit(2)
            out.preheld_lock_fd = _parse_fd_arg(user_tokens[i + 1], "--preheld-lock-fd")
            i += 2
        elif arg == "--credentials-fd":
            if out.credentials_fd is not None or i + 1 >= n:
                print(
                    "ERROR: --credentials-fd requires one canonical inherited descriptor (at least 3)",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            out.credentials_fd = _parse_fd_arg(
                user_tokens[i + 1], "--credentials-fd", canonical_digits_only=True
            )
            i += 2
        else:
            print(f"ERROR: unknown argument: {arg}", file=sys.stderr)
            print(CRON_COMPAT_USAGE, file=sys.stderr, end="")
            raise SystemExit(2)
    return out


# ── Committed Static Inventory Staging & Verification ─────────────────────────
def _static_meta_identity(metadata: os.stat_result, fields: Sequence[str] = _STATIC_FIELDS) -> list[int]:
    return [int(getattr(metadata, f)) for f in fields]


def _directory_binding(directory: Path) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    for path in (*reversed(directory.parents), directory):
        metadata = path.lstat()
        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("selected inventory directory is not canonical")
        result.append({"path": str(path), "identity": _static_meta_identity(metadata, _STATIC_NAMESPACE)})
    return result


def _directory_guard(directory: Path, descriptor: int, expected: Sequence[Mapping[str, object]]) -> None:
    if (
        _directory_binding(directory) != list(expected)
        or _static_meta_identity(os.fstat(descriptor), _STATIC_NAMESPACE) != expected[-1]["identity"]
    ):
        raise ValueError("selected inventory directory binding changed")


def _stage_guard(record: Mapping[str, object], outer_fd: int, stage_dir_fd: int, descriptor: int) -> None:
    stage_dir = Path(str(record["stage_dir"]))
    path = Path(str(record["path"]))
    _directory_guard(stage_dir.parent, outer_fd, record["directories"])  # type: ignore[arg-type]
    stage_stat = os.fstat(stage_dir_fd)
    named_dir = os.stat(stage_dir.name, dir_fd=outer_fd, follow_symlinks=False)
    if (
        _static_meta_identity(stage_stat, _STATIC_NAMESPACE) != record["stage_dir_identity"]
        or _static_meta_identity(named_dir, _STATIC_NAMESPACE) != record["stage_dir_identity"]
        or not stat.S_ISDIR(stage_stat.st_mode)
        or stage_stat.st_uid != os.geteuid()
        or stat.S_IMODE(stage_stat.st_mode) != 0o700
    ):
        raise ValueError("selected inventory stage directory binding changed")
    held = os.fstat(descriptor)
    named = os.stat(path.name, dir_fd=stage_dir_fd, follow_symlinks=False)
    if (
        _static_meta_identity(held) != record["identity"]
        or _static_meta_identity(named) != record["identity"]
        or not stat.S_ISREG(held.st_mode)
        or held.st_nlink != 1
        or held.st_uid != os.geteuid()
        or stat.S_IMODE(held.st_mode) != 0o600
        or not (0 < held.st_size <= _STATIC_LIMIT)
    ):
        raise ValueError("selected inventory stage binding changed")
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    count = 0
    while count <= held.st_size:
        piece = os.read(descriptor, min(65536, held.st_size + 1 - count))
        if not piece:
            break
        count += len(piece)
        digest.update(piece)
    if (
        count != held.st_size
        or digest.hexdigest() != record["sha256"]
        or _static_meta_identity(os.fstat(descriptor)) != record["identity"]
        or _static_meta_identity(os.stat(path.name, dir_fd=stage_dir_fd, follow_symlinks=False)) != record["identity"]
    ):
        raise ValueError("selected inventory stage content changed")
    _directory_guard(stage_dir.parent, outer_fd, record["directories"])  # type: ignore[arg-type]


def static_inventory_check_or_cleanup(action: str, binding_json: str) -> bool:
    if not binding_json:
        return True
    try:
        record = json.loads(binding_json)
        mode = record.get("mode")
        if mode == "legacy":
            return True
        if mode == "managed":
            if action == "check":
                path = Path(str(record["path"]))
                if (
                    path.is_symlink()
                    or not path.is_file()
                    or hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]
                ):
                    print("frozen input inventory digest mismatch", file=sys.stderr)
                    return False
            return True
        if mode == "selected":
            stage_dir = Path(str(record["stage_dir"]))
            path = Path(str(record["path"]))
            outer_fd = os.open(stage_dir.parent, _DIR_FLAGS)
            stage_dir_fd: Optional[int] = None
            descriptor: Optional[int] = None
            try:
                _directory_guard(stage_dir.parent, outer_fd, record["directories"])
                stage_dir_fd = os.open(stage_dir.name, _DIR_FLAGS, dir_fd=outer_fd)
                named = os.stat(path.name, dir_fd=stage_dir_fd, follow_symlinks=False)
                if _static_meta_identity(named) != record["identity"]:
                    raise ValueError("selected inventory named stage changed")
                descriptor = os.open(
                    path.name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=stage_dir_fd,
                )
                _stage_guard(record, outer_fd, stage_dir_fd, descriptor)
                if action == "cleanup":
                    os.unlink(path.name, dir_fd=stage_dir_fd)
                    os.close(descriptor)
                    descriptor = None
                    os.close(stage_dir_fd)
                    stage_dir_fd = None
                    os.rmdir(stage_dir.name, dir_fd=outer_fd)
            except (OSError, ValueError) as exc:
                print(f"[CSV] HOLD: selected inventory stage retained; binding unknown ({exc})", file=sys.stderr)
                return False
            finally:
                if descriptor is not None:
                    os.close(descriptor)
                if stage_dir_fd is not None:
                    os.close(stage_dir_fd)
                os.close(outer_fd)
            return True
        return False
    except Exception as exc:
        print(f"[CSV] ERROR: static inventory {action} failed: {exc}", file=sys.stderr)
        return False


def stage_selected_static_inventory(
    inventory_raw: str,
    context_data: Optional[Mapping[str, object]],
    http_root: Path,
    area: str,
) -> tuple[str, str, str]:
    if context_data is not None:
        artifacts = context_data.get("artifacts")
        if not isinstance(artifacts, dict) or not isinstance(artifacts.get("input_inventory"), str):
            raise ValueError("frozen input inventory path is missing")
        expected_sha = context_data.get("input_inventory_sha256")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise ValueError("frozen input inventory digest is invalid")
        path = Path(artifacts["input_inventory"])
        if path.is_symlink() or not path.is_file():
            raise ValueError("frozen input inventory is not a regular file")
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != expected_sha:
            raise ValueError("frozen input inventory digest mismatch")
        rec = {"mode": "managed", "path": str(path), "sha256": expected_sha}
        return "managed", str(path), json.dumps(rec, separators=(",", ":"))

    inventory = Path(inventory_raw)
    local = None
    if (inventory.parent / "project-files").is_dir():
        from monitor.tools.switch_collection_gate import collector_inventory
        current, master = collector_inventory(inventory.parent, area)
        if master is not None:
            local, inventory = current, master
    logical = Path(os.path.abspath(inventory))
    resolved = logical.resolve(strict=False)

    def _committed(cand: Path) -> bool:
        proj = cand.parent.parent if cand.parent.name.startswith(".load-inventory-") else cand.parent
        for marker in ("current-release.json", "current"):
            try:
                (proj / "99-output-ztp" / marker).lstat()
                return True
            except FileNotFoundError:
                continue
        return False

    if not (_committed(logical) or _committed(resolved)):
        inventory = local or inventory
        rec = {"mode": "legacy", "path": str(inventory)}
        return "legacy", str(inventory), json.dumps(rec, separators=(",", ":"))

    tools_dir = str(http_root.resolve() / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from project_contract import active_project_dir, recheck_release_inventory, release_inventory_for_csv

    try:
        selected = release_inventory_for_csv(inventory)
    except ValueError as exc:
        if area == "infiniband" and str(exc) == "inventory alias is not the committed source/effective CSV":
            active = active_project_dir(http_root.resolve())
            if active is not None and os.path.lexists(active / "ib.csv"):
                if (
                    inventory.resolve(strict=True) == (active / "ib.csv").resolve(strict=True)
                    and (active / "ib.csv").resolve(strict=True) != (active / "02-devices_config.csv").resolve(strict=True)
                ):
                    rec = {"mode": "legacy", "path": str(inventory)}
                    return "legacy", str(inventory), json.dumps(rec, separators=(",", ":"))
        raise
    if selected is None:
        raise ValueError("committed inventory authority is unavailable")

    payload = selected.effective_payload
    if local is not None:
        from tools.inventory_subset import restrict_payload
        payload = restrict_payload(payload, local)
    if area in {"ethernet", "spx"}:
        directory = http_root / ("spectrumX" if area == "spx" else area) / "monitor"
        if (directory / "project-files").is_dir():
            from monitor.tools.switch_collection_gate import with_server_inventory
            payload = with_server_inventory(directory, area, payload, effective=selected.effective_payload)
    outer_dir = Path(tempfile.gettempdir()).resolve(strict=True)
    outer_meta = outer_dir.lstat()
    if (
        outer_meta.st_uid not in {0, os.geteuid()}
        or ((outer_meta.st_mode & 0o022) and not (outer_meta.st_mode & stat.S_ISVTX))
    ):
        raise ValueError("selected inventory temporary directory is not protected")
    directories = _directory_binding(outer_dir)
    outer_fd = os.open(outer_dir, _DIR_FLAGS)
    stage_dir: Optional[Path] = None
    stage_dir_fd: Optional[int] = None
    descriptor: Optional[int] = None
    record: Optional[dict[str, object]] = None
    published = False
    leaf_name = inventory.name if inventory.name.endswith(".csv") else "selected-inventory.csv"
    try:
        _directory_guard(outer_dir, outer_fd, directories)
        stage_dir = Path(tempfile.mkdtemp(prefix="selected-inventory-", dir=outer_dir))
        os.chmod(stage_dir, 0o700)
        stage_dir_fd = os.open(stage_dir.name, _DIR_FLAGS, dir_fd=outer_fd)
        stage_meta = os.fstat(stage_dir_fd)
        if (
            not stat.S_ISDIR(stage_meta.st_mode)
            or stage_meta.st_uid != os.geteuid()
            or stat.S_IMODE(stage_meta.st_mode) != 0o700
        ):
            raise ValueError("selected inventory stage directory is invalid")
        descriptor = os.open(
            leaf_name,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            0o600,
            dir_fd=stage_dir_fd,
        )
        os.fchmod(descriptor, 0o600)
        created = os.fstat(descriptor)
        if (
            not stat.S_ISREG(created.st_mode)
            or created.st_uid != os.geteuid()
            or created.st_nlink != 1
            or created.st_size != 0
        ):
            raise ValueError("selected inventory creation descriptor is invalid")
        path = stage_dir / leaf_name
        with os.fdopen(descriptor, "w+b", closefd=False) as output:
            output.write(payload)
            output.flush()
            written = os.fstat(descriptor)
            if _static_meta_identity(written)[:6] != _static_meta_identity(created)[:6]:
                raise ValueError("selected inventory creation metadata changed")
            os.fsync(descriptor)
            os.fsync(stage_dir_fd)
            record = {
                "mode": "selected",
                "stage_dir": str(stage_dir),
                "path": str(path),
                "directories": directories,
                "stage_dir_identity": _static_meta_identity(os.fstat(stage_dir_fd), _STATIC_NAMESPACE),
                "identity": _static_meta_identity(written),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
            recheck_release_inventory(selected.source_path.parent, selected.binding)
            _stage_guard(record, outer_fd, stage_dir_fd, descriptor)
        published = True
        return "selected", str(path), json.dumps(record, separators=(",", ":"))
    finally:
        if descriptor is not None:
            if not published and record is not None and stage_dir_fd is not None:
                try:
                    _stage_guard(record, outer_fd, stage_dir_fd, descriptor)
                    os.unlink(Path(str(record["path"])).name, dir_fd=stage_dir_fd)
                except (OSError, ValueError):
                    print("[CSV] HOLD: unqualified selected stage retained; binding unknown", file=sys.stderr)
            os.close(descriptor)
        if stage_dir_fd is not None:
            os.close(stage_dir_fd)
            if not published and record is not None and stage_dir is not None:
                try:
                    os.rmdir(stage_dir.name, dir_fd=outer_fd)
                except OSError:
                    pass
        os.close(outer_fd)


def build_collection_result_payload(
    planned: Sequence[str],
    failures_records: Sequence[tuple[str, str, str]],
) -> tuple[dict[str, object], int]:
    """Build canonical v1 `switch_collection` task result payload & status rc (0 or 1)."""
    planned_clean = [name.strip() for name in planned if name.strip()]
    planned_by_key = {name.casefold(): name for name in planned_clean}
    failures: dict[str, dict[str, list[str]]] = {}
    for hostname, operation, reason in failures_records:
        key = hostname.strip().casefold()
        if key not in planned_by_key:
            raise ValueError(f"failure references an unplanned device: {hostname}")
        item = failures.setdefault(key, {"operations": [], "reasons": []})
        if operation not in item["operations"]:
            item["operations"].append(operation)
        if reason not in item["reasons"]:
            item["reasons"].append(reason)

    failed_devices = [
        {
            "hostname": planned_by_key[key],
            "operation": ",".join(sorted(val["operations"])),
            "reason": truncate_utf8("; ".join(val["reasons"]), 1024),
        }
        for key, val in sorted(failures.items())
    ]
    failed_count = len(failed_devices)
    succeeded = len(planned_clean) - failed_count
    state = "success" if not failed_count else ("partial" if succeeded else "failed")
    payload: dict[str, object] = {
        "schema_version": 1,
        "task": "switch_collection",
        "state": state,
        "planned": len(planned_clean),
        "succeeded": succeeded,
        "failed_count": failed_count,
        "failed_devices": failed_devices,
    }
    return payload, (1 if state == "failed" else 0)


def ufm_interface_facts(text: str, vip: str) -> list[dict[str, str]]:
    """Read only this node's command sections. No project lookups or file writes."""
    parts = re.split(r"(?m)^# Execute Command:[ \t]*([^\r\n]+)\r?\n#+\r?\n", text)
    serial = re.search(r"(?m)^Serial:[ \t]*(.*)$", parts[0])
    collected = re.search(r"(?m)^Collect Time:[ \t]*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", parts[0])
    timestamp = collected[1].replace(" ", "T") if collected else ""
    sn = _normalize_observed_sn(serial[1]) if serial else ""
    if not sn:
        for cmd, body in zip(parts[1::2], parts[2::2]):
            if cmd.strip() == "dmidecode -s system-serial-number" and body.strip():
                sn = _normalize_observed_sn(body.strip().splitlines()[0])
    physical = None
    for cmd, body in zip(parts[1::2], parts[2::2]):
        if cmd.strip() == "ls -d /sys/class/net/*/device":
            physical = set(re.findall(r"(?m)^/sys/class/net/([^/\s]+)/device$", body))
    macs: dict[str, str] = {}
    addresses: dict[str, set[str]] = {}
    for cmd, body in zip(parts[1::2], parts[2::2]):
        cmd = cmd.strip()
        if cmd == "ipmitool lan print 1" or cmd.startswith("ipmitool lan print 1 |"):
            match = re.search(r"(?im)^[ \t]*MAC Address[ \t]*:[ \t]*(\S+)[ \t]*$", body)
            if match:
                macs["mgmt"] = match[1].lower()
        elif cmd in {"ip -br link", "ip -br addr"}:
            for line in body.splitlines():
                fields = line.split()
                if len(fields) < 3:
                    continue
                if physical is not None:
                    if fields[0] not in physical:
                        continue
                elif not re.fullmatch(r"(?:eno|enp|ens|eth)\d+[a-z0-9]*", fields[0]):
                    continue
                if cmd == "ip -br link":
                    macs[fields[0]] = fields[2].lower()
                    continue
                for value in fields[2:]:
                    if "/" not in value:
                        continue
                    try:
                        ip = ipaddress.IPv4Interface(value).ip
                    except ValueError:
                        continue
                    if not ip.is_unspecified and not ip.is_loopback and str(ip) != vip:
                        addresses.setdefault(fields[0], set()).add(str(ip))
    rows = []
    for interface, mac in sorted(macs.items()):
        if not _COLON_MAC_RE.fullmatch(mac) or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            continue
        ips = addresses.get(interface, set())
        rows.append(dict(interface=interface, mac=mac, ip=next(iter(ips)) if len(ips) == 1 else "",
                         sn=sn, timestamp=timestamp))
    return rows


def merge_ufm_interfaces(project: Path, nodes: Mapping[str, list[dict[str, str]]],
                         log: Callable[[str], None], *, source: str = "ufm") -> None:
    """Commit this host's own NIC facts after all SSH work has finished."""
    from tools.fs_atomic import exclusive_flock
    with exclusive_flock(project / ".04-host-interfaces.lock"):
        _merge_host_interfaces(project, nodes, log, source)


def _merge_host_interfaces(project, nodes, log, source):

    from tools import device_identity
    from tools.fs_atomic import atomic_write_bytes

    target = project / "04-host-interfaces.csv"
    if target.is_symlink():
        raise ValueError(f"refusing symbolic link {target.name}")
    aliases = device_identity.read_device_aliases(project / "04-device-aliases.csv")

    def canonical(host: str) -> str:
        key = device_identity.normalize_alias_token(host)
        resolved = aliases.alias_to_canonical.get(key) or aliases.alias_to_canonical.get(key.split(".")[0])
        return aliases.display_canonical.get(resolved, resolved or host)

    columns = "source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid".split(",")
    original = target.read_bytes() if target.exists() else b""
    lines = original.decode("utf-8-sig").splitlines(keepends=True)
    header = None
    known: dict[tuple[str, str], tuple[int, list[str]]] = {}
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        row = next(csv.reader([line], strict=True))
        if header is None:
            header = [x.strip().casefold() for x in row]
            if header not in (columns, columns[:-1]):
                raise ValueError("unsupported 04-host-interfaces.csv header")
        elif row[0].strip().casefold() == source and len(row) >= 4:
            key = (canonical(row[1].strip()).casefold(), row[3].strip().casefold())
            known[key] = (i, row)
    nl = "\r\n" if b"\r\n" in original else "\n"

    def encode(values: list[str]) -> str:
        buf = io.StringIO()
        csv.writer(buf, lineterminator=nl).writerow(values)
        return buf.getvalue()

    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += nl
    if header is None:
        header = columns
        lines.append(encode(header))
    changed = 0
    for name, facts in nodes.items():
        host = canonical(name)
        for fact in facts:
            iface, mac = fact["interface"], fact["mac"]
            key = (host.casefold(), iface.casefold())
            if key in known:
                index, row = known[key]
                old = device_identity.normalize_mac(row[4]) if len(row) > 4 else ""
                if old:
                    if old != mac:
                        log(f"[{source.upper()}] WARN: {host} {iface} retained MAC {old}, observed {mac}")
                    continue
                row.extend([""] * (len(header) - len(row)))
                for col in ("mac", "sn", "ip", "timestamp"):
                    pos = header.index(col)
                    if col == "mac" or not row[pos].strip():
                        row[pos] = fact[col]
                lines[index] = encode(row)
            else:
                record = dict(fact, source=source, hostname=host)
                row = [record.get(col, "") for col in header]
                known[key] = (len(lines), row)
                lines.append(encode(row))
            changed += 1
    if changed:
        if target.is_symlink() or (target.read_bytes() if target.exists() else b"") != original:
            raise ValueError("04-host-interfaces.csv changed during collection")
        mode = stat.S_IMODE(target.stat().st_mode) if target.exists() else 0o644
        bom = b"\xef\xbb\xbf" if original.startswith(b"\xef\xbb\xbf") else b""
        atomic_write_bytes(target, bom + "".join(lines).encode("utf-8"), mode=mode)
        log(f"[{source.upper()}] {target.name}: {changed} interface MACs added")



# ── Main Stateful Collector Orchestrator ──────────────────────────────────────
class CollectorRun:
    def __init__(self, args: ParsedCollectorArgs) -> None:
        self.args = args
        self.base, self.http_root, self.area, self.entry_name = self._resolve_paths()
        for p in (str(self.http_root), str(self.http_root / "tools")):
            if p not in sys.path:
                sys.path.insert(0, p)

        self.category: str = args.category or "all"
        self.run_id: str = f"{_now_utc().strftime('%Y%m%d-%H%M%S')}-{self.area}-{self.category}-{secrets.token_hex(6)}"
        self.run_started_epoch: float = 0.0
        self.type_filter: str = args.type_filter
        self.device_selector: str = args.device_selector
        self.collection_env: str = ""
        self.lock_wait: int = args.lock_wait

        self.eth_wait = _env_int("HTTP_COLLECTOR_ETH_WAIT", "ETH_WAIT", DEFAULT_ETH_WAIT)
        self.spx_wait = _env_int("HTTP_COLLECTOR_SPX_WAIT", "SPX_WAIT", DEFAULT_SPX_WAIT)
        self.ib_wait = _env_int("HTTP_COLLECTOR_IB_WAIT", "IB_WAIT", DEFAULT_IB_WAIT)
        self.ibl_wait = _env_int("HTTP_COLLECTOR_IBL_WAIT", "IBL_WAIT", DEFAULT_IBL_WAIT)
        self.nv_wait = _env_int("HTTP_COLLECTOR_NV_WAIT", "NV_WAIT", DEFAULT_NV_WAIT)
        self.nvl_wait = _env_int("HTTP_COLLECTOR_NVL_WAIT", "NVL_WAIT", DEFAULT_NVL_WAIT)
        self.retrieve_first_wait = _env_int(
            "HTTP_COLLECTOR_RETRIEVE_FIRST_WAIT", "RETRIEVE_FIRST_WAIT", DEFAULT_RETRIEVE_FIRST_WAIT
        )
        self.retrieve_poll = max(
            1, _env_int("HTTP_COLLECTOR_RETRIEVE_POLL", "RETRIEVE_POLL", DEFAULT_RETRIEVE_POLL)
        )

        self.ufm_wait = _env_int("HTTP_COLLECTOR_UFM_WAIT", "UFM_WAIT", DEFAULT_UFM_WAIT)
        self.ufm_ibdiag_timeout = UFM_IBDIAG_MIN_TIMEOUT
        self.ufm_ibdiag_rc: Optional[int] = None
        self.ufm_ibdiag_duration: Optional[int] = None
        self.ufm_ibdiag_first_wait = _env_int(
            "HTTP_COLLECTOR_UFM_IBDIAG_FIRST_WAIT", "UFM_IBDIAG_FIRST_WAIT", DEFAULT_UFM_IBDIAG_FIRST_WAIT
        )
        self.ufm_ibdiag_poll = max(
            1, _env_int("HTTP_COLLECTOR_UFM_IBDIAG_POLL", "UFM_IBDIAG_POLL", DEFAULT_UFM_IBDIAG_POLL)
        )
        self.ufm_ibdiag_wait = _env_int(
            "HTTP_COLLECTOR_UFM_IBDIAG_WAIT", "UFM_IBDIAG_WAIT", DEFAULT_UFM_IBDIAG_WAIT
        )

        self.cred_fd_reply: Optional[str] = None
        self.cron_euid: int = -1
        self.cron_collect_only: bool = False
        self.cron_operator_key: str = ""

        self.owned_lock_fd: Optional[int] = None
        self.lock_file: Path = self._resolve_lock_file_for_category(self.category)
        self.log_file: Optional[Path] = None
        self.askpass_file: Optional[Path] = None

        self.context_data: Optional[dict[str, object]] = None
        self.context_file: Optional[Path] = None
        self.unqualified_context_file: Optional[Path] = None
        self.static_inventory_mode: str = ""
        self.static_inventory_file: str = ""
        self.static_inventory_binding: str = ""
        self.inventory_csv: str = ""
        self.inventory_macs: dict[str, str] = {}
        self.inventory_sns: dict[str, str] = {}

        self.server_kind = {"ethernet": "bcm", "spx": "minerva"}.get(self.area, "")
        self.server_hosts: list[str] = []
        self.bcm_pair = False
        self.server_archive = ""
        self.eth_hosts: list[str] = []
        self.spx_hosts: list[str] = []
        self.ib_hosts: list[str] = []
        self.nv_hosts: list[str] = []
        self.ufm_hosts: list[str] = []
        self.ufm_candidates: list[str] = []
        self.dynamic_identities: list[str] = []
        self.planned_devices: list[str] = []
        self._received_devices: dict[str, set[str]] = {}
        self.device_failures: list[tuple[str, str, str]] = []
        self._failure_lock = threading.Lock()

        self.dynamic_air_discovered = 0
        self.dynamic_air_resolved = 0
        self.dynamic_air_unresolved = 0
        self.unbound_prod_discovered = 0
        self.unbound_prod_added = 0
        self.unbound_prod_skipped = 0
        self.ufm_partial_selection = False
        self.bringup_filtered_subset = False

        self.ssh_key: str = ""
        self.ssh_opts: list[str] = list(BASE_SSH_OPTS)

        self.eth_archive: str = ""
        self.info_archive: str = ""
        self.ib_info_archive: str = ""
        self.nv_info_archive: str = ""
        self.link_archive: str = ""
        self.link_csv: str = ""
        self.nvl_link_csv: str = ""
        self.eth_plan_record_file: str = ""
        self.eth_durable_planned_file: str = ""
        self.eth_archive_full_complete: bool = False
        self.eth_post_dispatched_async: bool = False

        self.ufm_planned: int = 0
        self.ufm_collected: bool = False
        self.ufm_info_dir: Optional[Path] = None
        self.ufm_info_archive: str = ""
        self.ufm_info_started: float = 0.0
        self.ufm_triggered: list[tuple[str, str, str]] = []
        self.ufm_ha_vip: str = ""
        self.ufm_ha_node: str = ""
        self.ufm_ha_host: str = ""
        self.ufm_ibdiag_vip: str = ""
        self.ufm_ibdiag_run_id: str = ""
        self.ufm_ibdiag_node: str = ""
        self.ufm_ibdiag_host: str = ""
        self.ufm_ibdiag_kind: str = "ibdiagnet"
        self.ufm_ibdiag_outcome: str = ""
        self.ufm_ibdiag_state_path: str = ""
        self.ufm_success_seq = None
        self.ufm_ibdiag_started: float = 0.0
        self.ufm_ibdiag_archive: str = ""
        self.ufm_ibdiag_done_file: str = ""
        self.ufm_run_status: str = ""
        self.ufm_run_reason: str = ""
        self.ufm_ib_analysis: str = "not_run"
        self.ufm_run_record_file: str = ""
        self.key_failure_reasons: str = ""
        self.issue_tracker_venv_note_logged: bool = False
        self.category_target_plan: Optional[dict[str, object]] = None
        self.frozen_device_counts: Optional[Mapping[str, object]] = None
        self.frozen_collection_payload: Optional[dict[str, object]] = None
        self.postprocess_status: str = "ok"
        self.postprocess_errors: list[str] = []
        self.publication_status: str = "ok"
        self.publication_errors: list[str] = []
        self._temp_files: list[Path] = []
        self._trace_session: object = None

    def _resolve_paths(self) -> tuple[Path, Path, str, str]:
        if self.args.entry_path:
            abs_entry = Path(os.path.abspath(self.args.entry_path))
            base = abs_entry.parent.resolve()
            area = "spx" if base.parent.name == "spectrumX" else base.parent.name
            http_root = base.parent.parent
            return base, http_root, area, abs_entry.name
        if self.args.network_override:
            http_root = SCRIPT_PATH.resolve().parents[1]
            area = self.args.network_override
            return (http_root / ("spectrumX" if area == "spx" else area) / "monitor").resolve(), http_root, area, "collector-cron.py"
        cwd = Path.cwd().resolve()
        if cwd.name == "monitor" and cwd.parent.name in {"ethernet", "spectrumX", "infiniband", "nvlink"}:
            return cwd, cwd.parent.parent, ("spx" if cwd.parent.name == "spectrumX" else cwd.parent.name), "collector-cron.py"
        http_root = SCRIPT_PATH.resolve().parents[1]
        return (http_root / "ethernet/monitor").resolve(), http_root, "ethernet", "collector-cron.py"

    def _resolve_lock_file_for_category(self, category: str) -> Path:
        if str(category or "").strip().casefold() == "ufm_slow":
            ibdiag_dir = self.data_path("ufm-ibdiagnet")
            if ibdiag_dir.is_dir():
                return ibdiag_dir / ".ufm-slow.lock"
            if os.access(self.base, os.W_OK):
                return self.base / ".ufm-slow.lock"
            digest = hashlib.sha256(str(self.base).encode("utf-8")).hexdigest()[:12]
            return Path(tempfile.gettempdir()) / f"http-ztp-ufm-slow-{digest}.lock"
        return self.base / "cron.lock"

    def _mktemp_file(self, prefix: str = "collector-") -> Path:
        fd, raw = tempfile.mkstemp(prefix=prefix)
        os.close(fd)
        p = Path(raw)
        self._temp_files.append(p)
        return p

    def cleanup(self) -> bool:
        ok = True
        if self.askpass_file is not None:
            self.askpass_file.unlink(missing_ok=True)
            self.askpass_file = None
        for p in self._temp_files:
            p.unlink(missing_ok=True)
        self._temp_files.clear()
        if self.static_inventory_binding:
            if not static_inventory_check_or_cleanup("cleanup", self.static_inventory_binding):
                ok = False
            self.static_inventory_binding = ""
        if self.owned_lock_fd is not None:
            try:
                os.close(self.owned_lock_fd)
            except OSError:
                pass
            self.owned_lock_fd = None
        return ok

    def log(self, message: str) -> None:
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{stamp}] {message}"
        print(line, flush=True)
        if os.isatty(1) and self.log_file is not None:
            try:
                with self.log_file.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except OSError:
                pass

    # ── Domain 1 & 4a: Credentials FD, Operator Identity, Lock & Preflight ──
    def read_and_close_credentials_fd(self) -> None:
        cred_fd = self.args.credentials_fd
        if cred_fd is None:
            return
        os.environ.pop("MONITOR_SSH_PASSWORD", None)
        if (
            cred_fd in {self.args.worker_context_fd, self.args.emit_target_plan_fd, self.args.preheld_lock_fd}
            or bool(os.environ.get("HTTP_ZTP_ASKPASS_TMPDIR"))
            or os.environ.get("HTTP_ZTP_RUNTIME_BACKEND") == "supervisor"
        ):
            raise SystemExit(2)
        try:
            from credentials_fd import CredentialsError, read_credentials

            values = read_credentials(
                cred_fd,
                required=("switch_password",),
                optional=("jump_passwords",),
            )
            reply = values["switch_password"]
            if any(ch in reply for ch in "\r\n\x00"):
                raise ValueError("invalid control character in switch_password")
            self.cred_fd_reply = reply
        except (ImportError, OSError, ValueError, Exception) as exc:
            try:
                os.close(cred_fd)
            except OSError:
                pass
            if exc.__class__.__name__ == "CredentialsError" or isinstance(exc, (OSError, ValueError, ImportError)):
                print("ERROR: unsupported or invalid direct switch credential input", file=sys.stderr)
                raise SystemExit(2)
            raise SystemExit(2)

    def enforce_operator_identity(self) -> None:
        pointer = self.http_root / "DAY0-Prepare/activate-project"
        if not (os.path.islink(pointer) or os.path.exists(pointer)):
            return
        if os.environ.get("HTTP_ZTP_ASKPASS_TMPDIR") or os.environ.get("HTTP_ZTP_RUNTIME_BACKEND") == "supervisor":
            return
        self.cron_euid = _query_euid()
        interactive = bool(os.environ.get("SUDO_USER")) or os.isatty(0)
        try:
            import operator_identity

            project = operator_identity.active_project(str(self.http_root))
        except ImportError as exc:
            print(
                f"[IDENTITY] WARN: 无法载入操作员模块（{exc}）；本次不核对身份、不降权，照原方式采集",
                file=sys.stderr,
            )
            return
        except ValueError as exc:
            print(f"[IDENTITY] ERROR: {exc}", file=sys.stderr)
            raise SystemExit(1)

        try:
            resolution = operator_identity.resolve_operator(project, euid=self.cron_euid)
        except Exception as exc:
            print(f"[IDENTITY] ERROR: {exc}", file=sys.stderr)
            raise SystemExit(1)

        print(f"[IDENTITY] {resolution.banner}", file=sys.stderr)
        if resolution.refusal:
            print(f"[IDENTITY] ERROR: {resolution.refusal}", file=sys.stderr)
            raise SystemExit(1)
        if interactive and operator_identity.needs_reexec(resolution):
            if self.args.credentials_fd is not None:
                print(
                    "[IDENTITY] ERROR: FD mode requires the selected operator or the existing managed root parent",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            if self.args.entry_path:
                target_script = self.args.entry_path
                interp = ("bash",)
            else:
                target_script = str(SCRIPT_PATH)
                interp = ("python3", "-B")
            cmd = operator_identity.reexec_command(
                resolution.operator, target_script, [], interpreter=interp
            )
            full_cmd = [*cmd, *self.args.user_argv]
            sys.stdout.flush()
            sys.stderr.flush()
            os.execvp(full_cmd[0], full_cmd)
        elif resolution.action == "represent" and resolution.operator is not None:
            self.cron_operator_key = os.path.join(resolution.operator.home, ".ssh", "id_ed25519")
        elif resolution.action == "self":
            if self.cron_euid != 0 and self.args.worker_context_fd is None:
                self.cron_collect_only = True

    def acquire_collection_lock(self) -> None:
        if self.args.preheld_lock_fd is not None:
            fd = self.args.preheld_lock_fd
            try:
                opened = os.fstat(fd)
                target = os.stat(self.lock_file, follow_symlinks=False)
                if (opened.st_dev, opened.st_ino) != (target.st_dev, target.st_ino):
                    raise ValueError("inherited collection lock is not the active lock file")
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.set_inheritable(fd, False)
            except (OSError, ValueError):
                print("[A4] ERROR: inherited collection lock is invalid", file=sys.stderr)
                raise SystemExit(1)
            return

        try:
            fd = os.open(
                self.lock_file,
                os.O_WRONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0),
                0o666,
            )
        except OSError as exc:
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            reason = exc.strerror or str(exc)
            print(f"[{stamp}] 无法打开采集锁 {self.lock_file}：{reason}", file=sys.stderr)
            raise SystemExit(1)

        os.set_inheritable(fd, False)
        if self.lock_wait > 0:
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{stamp}] 等待采集锁（最多 {self.lock_wait}s）：{self.lock_file}", flush=True)

        # Support custom test `flock` stand-ins when FIXTURE_FLOCK_RECORD is active.
        which_flock = shutil.which("flock")
        if os.environ.get("FIXTURE_FLOCK_RECORD") and which_flock:
            os.set_inheritable(fd, True)
            try:
                fl_args = [which_flock, *(["-w", str(self.lock_wait)] if self.lock_wait > 0 else ["-n"]), str(fd)]
                res = subprocess.run(fl_args, pass_fds=(fd,), capture_output=True, text=True, check=False)
            finally:
                os.set_inheritable(fd, False)
            if res.returncode != 0:
                os.close(fd)
                stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                print(
                    f"[{stamp}] 上一轮采集仍在运行（采集锁 {self.lock_file} 被占用，已等待 {self.lock_wait}s），本轮跳过",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            self.owned_lock_fd = fd
            return

        deadline = time.monotonic() + self.lock_wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.owned_lock_fd = fd
                return
            except OSError as exc:
                if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}:
                    os.close(fd)
                    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    print(f"[{stamp}] 无法锁定采集锁 {self.lock_file}：{exc}", file=sys.stderr)
                    raise SystemExit(1)
                if self.lock_wait <= 0 or time.monotonic() >= deadline:
                    os.close(fd)
                    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    print(
                        f"[{stamp}] 上一轮采集仍在运行（采集锁 {self.lock_file} 被占用，已等待 {self.lock_wait}s），本轮跳过",
                        file=sys.stderr,
                    )
                    raise SystemExit(1)
                time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))

    def read_worker_context_and_preflight(self) -> None:
        if self.args.worker_context_fd is not None:
            wfd = self.args.worker_context_fd
            os.set_inheritable(wfd, False)
            chunks: list[bytes] = []
            try:
                while True:
                    piece = os.read(wfd, 65536)
                    if not piece:
                        break
                    chunks.append(piece)
                try:
                    os.lseek(wfd, 0, os.SEEK_SET)
                except OSError:
                    pass
            except OSError:
                self._init_log_path()
                self.log("[A4] ERROR: failed to read anonymous worker context")
                raise SystemExit(1)
            raw_bytes = b"".join(chunks)
            cfile = self._mktemp_file("worker-ctx-")
            cfile.write_bytes(raw_bytes)
            try:
                loaded = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                loaded = {}
            if isinstance(loaded, dict) and loaded.get("v2_unavailable") == "resolver_unavailable":
                self.unqualified_context_file = cfile
                self.context_file = None
                self.context_data = None
            else:
                self.context_file = cfile
                self.context_data = loaded if isinstance(loaded, dict) else {}
                if isinstance(self.context_data, dict) and "category" in self.context_data:
                    ctx_cat = str(self.context_data["category"] or "").strip().casefold()
                    if ctx_cat not in VALID_COLLECTION_CATEGORIES:
                        self._init_log_path()
                        self.log(f"[A4] ERROR: invalid category in worker context: {ctx_cat!r}")
                        raise SystemExit(1)
                    if self.args.category_explicit and self.category != ctx_cat:
                        self._init_log_path()
                        self.log(f"[A4] ERROR: --category {self.category} disagrees with worker context {ctx_cat}")
                        raise SystemExit(1)
                    self.category = ctx_cat

        if self.area not in {"ethernet", "spx", "infiniband", "nvlink"}:
            print(f"[ERROR] unsupported collector entrypoint area: {self.area}", file=sys.stderr)
            raise SystemExit(1)

        pubkey_file = self.base.parent / "publickey/mgmt-server.pub"
        if not pubkey_file.is_file() or pubkey_file.stat().st_size <= 0:
            print(f"[ERROR] active project mgmt-server.pub is missing or empty: {pubkey_file}", file=sys.stderr)
            raise SystemExit(1)
        chk = _run_cmd(["ssh-keygen", "-l", "-f", str(pubkey_file)], stdin=subprocess.DEVNULL)
        if chk.returncode != 0:
            print(f"[ERROR] invalid management public key: {pubkey_file}", file=sys.stderr)
            raise SystemExit(1)
        ssh_key = ""
        for raw_line in pubkey_file.read_text(encoding="utf-8", errors="replace").splitlines():
            fields = raw_line.split()
            if len(fields) >= 2 and fields[0].startswith(("ssh-", "ecdsa-")):
                ssh_key = f"{fields[0]} {fields[1]}"
                break
        if not ssh_key:
            print(f"[ERROR] no supported SSH public key in {pubkey_file}", file=sys.stderr)
            raise SystemExit(1)
        self.ssh_key = ssh_key
        self.ssh_opts = list(BASE_SSH_OPTS)
        added_keys: set[str] = set()
        if self.cron_operator_key:
            self.ssh_opts.extend(["-i", self.cron_operator_key])
            added_keys.add(self.cron_operator_key)
        eff_euid = self.cron_euid if self.cron_euid >= 0 else _query_euid()
        op_ssh_home = os.environ.get("HTTP_ZTP_OPERATOR_SSH_HOME", "").strip()
        if eff_euid == 0 and op_ssh_home:
            try:
                ssh_dir = Path(op_ssh_home) / ".ssh"
                if os.path.lexists(ssh_dir) and not ssh_dir.is_symlink() and ssh_dir.is_dir():
                    for key_name in ("id_ed25519", "id_rsa"):
                        cand_key = ssh_dir / key_name
                        if (
                            os.path.lexists(cand_key)
                            and not cand_key.is_symlink()
                            and cand_key.is_file()
                            and os.access(cand_key, os.R_OK)
                        ):
                            key_str = str(cand_key)
                            if key_str not in added_keys:
                                self.ssh_opts.extend(["-i", key_str])
                                added_keys.add(key_str)
            except OSError:
                pass
        self._init_log_path()

    def _init_log_path(self) -> None:
        cand = self.base / f"{self.entry_name}-{datetime.now().strftime('%Y%m%d-%H%M')}.log"
        if (cand.exists() and not os.access(cand, os.W_OK)) or (
            not cand.exists() and not os.access(self.base, os.W_OK)
        ):
            self.log_file = None
        else:
            self.log_file = cand

    # ── Askpass Helper ────────────────────────────────────────────────────────
    def create_ssh_askpass_helper(self) -> bool:
        askpass_dir = os.environ.get("HTTP_ZTP_ASKPASS_TMPDIR") or ""
        require_private = False
        if askpass_dir:
            require_private = True
        elif os.environ.get("HTTP_ZTP_RUNTIME_BACKEND") == "supervisor":
            askpass_dir = "/run/http-ztp/askpass"
            require_private = True
        else:
            askpass_dir = os.environ.get("TMPDIR") or "/tmp"

        if require_private:
            canonical = os.path.abspath(askpass_dir)
            try:
                meta = os.lstat(askpass_dir)
            except OSError:
                self.log(f"[KEY] ERROR: unsafe executable SSH askpass directory: {askpass_dir}")
                return False
            if (
                askpass_dir != canonical
                or os.path.realpath(askpass_dir) != canonical
                or not stat.S_ISDIR(meta.st_mode)
                or meta.st_uid != os.geteuid()
                or stat.S_IMODE(meta.st_mode) != 0o700
            ):
                self.log(f"[KEY] ERROR: unsafe executable SSH askpass directory: {askpass_dir}")
                return False

        try:
            fd, raw_path = tempfile.mkstemp(prefix="monitor-ssh-askpass.", dir=askpass_dir.rstrip("/") or "/")
            helper = Path(raw_path)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write('#!/bin/sh\nprintf "%s\\n" "$MONITOR_SSH_PASSWORD"\n')
            os.chmod(helper, 0o700)
        except OSError:
            self.log("[KEY] ERROR: could not prepare the temporary SSH askpass helper")
            return False

        self.askpass_file = helper
        os.environ["SSH_ASKPASS"] = str(helper)
        os.environ["SSH_ASKPASS_REQUIRE"] = "force"
        os.environ.setdefault("DISPLAY", ":0")
        return True

    # ── Domain 2: Static/Frozen Inventory, Environment Probe & Discovery ──────
    def data_path(self, name: str) -> Path:
        pointer = self.base / "project-files"
        if not pointer.is_dir():
            return self.base / name
        from tools.inventory_subset import output_path
        target = name if name in {"99-output-p2p", "01-global.yaml"} else f"99-output-monitor/{self.base.parent.name}/{name}"
        return output_path(self.base, pointer.resolve(), name, target)

    def _ufm_project_inventory(self, project: Path) -> bool:
        if (self.base / "project-files").is_dir():
            from monitor.tools.switch_collection_gate import collector_inventory
            source, master = collector_inventory(self.base, "infiniband")
            return master is None and source.resolve().parent == project.resolve()
        return (self.base / "ib.csv").resolve() == project / "02-devices_config.csv"

    def prepare_static_inventory(self) -> bool:
        expected_name = {"ethernet": "eth.csv", "spx": "spx.csv", "infiniband": "ib.csv", "nvlink": "nvsw.csv"}.get(self.area, "")
        inv = ""
        if expected_name and (self.base / "project-files").is_dir():
            from monitor.tools.switch_collection_gate import collector_inventory
            try:
                inv = str(collector_inventory(self.base, self.area)[0])
            except (OSError, ValueError) as exc:
                print(f"[CSV] ERROR: {exc}", file=sys.stderr)
                return False
        elif expected_name and (self.base / expected_name).is_file():
            inv = str(self.base / expected_name)
        else:
            for name in ("eth.csv", "ib.csv", "nvsw.csv"):
                if (self.base / name).is_file():
                    inv = str(self.base / name)
                    break
        if not inv and self.context_data is None:
            self.static_inventory_mode = ""
            self.static_inventory_file = ""
            self.static_inventory_binding = ""
            return True
        try:
            mode, path, binding = stage_selected_static_inventory(
                inv, self.context_data, self.http_root, self.area
            )
        except Exception as exc:
            print(f"[CSV] ERROR: {exc}", file=sys.stderr)
            return False
        self.static_inventory_mode = mode
        self.static_inventory_file = path
        self.static_inventory_binding = binding
        return bool(mode and binding)

    def _read_active_release_deployment_scope(self) -> Optional[str]:
        pointer = self.http_root / "DAY0-Prepare/activate-project"
        if not os.path.lexists(pointer):
            return None
        try:
            proj: Optional[Path] = None
            try:
                from project_contract import active_project_dir

                proj = active_project_dir(self.http_root)
            except ImportError:
                resolved = pointer.resolve(strict=True)
                if resolved.is_dir():
                    proj = resolved
            if proj is None:
                return None
            rel_path = proj / "99-output-ztp/current-release.json"
            if not os.path.lexists(rel_path):
                return None
            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(rel_path, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 16 * 1024 * 1024:
                    return None
                with os.fdopen(fd, "r", encoding="utf-8") as stream:
                    fd = -1
                    doc = json.load(stream)
            finally:
                if fd >= 0:
                    os.close(fd)
            if isinstance(doc, dict):
                dep = str(doc.get("deployment_scope") or "").strip().lower()
                if dep in {"prod", "air"}:
                    return dep
        except Exception:
            return None
        return None

    def detect_eth_environment(self) -> bool:
        if self.area == "spx":
            if self.type_filter == "air" or self.args.scope_explicit == "air":
                return False
            self.collection_env = "prod"
            if self.type_filter in {"auto", "prod"}:
                self.type_filter = self.args.device_type_explicit or ""
            return True
        prod_csv = Path(self.static_inventory_file) if self.static_inventory_file else self.base / "eth.csv"
        if self.area != "ethernet" or not prod_csv.is_file():
            return True
        if self.static_inventory_binding:
            if not static_inventory_check_or_cleanup("check", self.static_inventory_binding):
                return False
            prod_csv = Path(self.static_inventory_file)

        if self.type_filter == "air" or self.args.scope_explicit == "air":
            self.type_filter = "air"
            self.collection_env = "air"
            return True
        if self.type_filter == "prod" or self.args.scope_explicit == "prod":
            self.type_filter = self.args.device_type_explicit or "ethernet"
            self.collection_env = "prod"
            return True
        # Preserve explicit SPX selectors for parse_csv_hosts to reject on the
        # Ethernet entrypoint. Auto-detection must not silently select AIR.
        if self.type_filter in {"spx", "spx_leaf", "spx_spine", "server_minerva"}:
            self.collection_env = "prod"
            return True
        if self.type_filter in {"eth", "eth_spx", "ethernet", "server_bcm"} and self.args.scope_explicit != "auto":
            self.collection_env = "prod"
            return True
        if self.type_filter == "auto":
            self.type_filter = ""

        if self.args.scope_explicit in (None, "auto"):
            inherited_scope = self._read_active_release_deployment_scope()
            if inherited_scope == "air":
                self.type_filter = "air"
                self.collection_env = "air"
                self.log("[ENV] inherited deployment_scope=air from current-release.json")
                return True
            if inherited_scope == "prod":
                self.type_filter = self.args.device_type_explicit or "ethernet"
                self.collection_env = "prod"
                self.log("[ENV] inherited deployment_scope=prod from current-release.json")
                return True

        probe_script = self.http_root / "ztp/tools/environment_probe.py"
        res = _run_cmd(
            [
                _python_bin(),
                str(probe_script),
                "--inventory",
                str(prod_csv),
                "--user",
                ETH_SSH_USER,
                "--allow-single-environment",
            ],
            stdin=subprocess.DEVNULL,
        )
        if res.stderr:
            sys.stderr.write(res.stderr)
        if res.returncode != 0:
            self.log("[ENV] ERROR: cannot auto-detect reachable environment; verify key SSH or use --scope prod/air")
            return False
        result = res.stdout.strip()
        if result in {"air single-valid-inventory", "air identity-probe"}:
            self.type_filter = "air"
            self.collection_env = "air"
        elif result in {"prod single-valid-inventory", "prod identity-probe"}:
            self.type_filter = self.args.device_type_explicit or "ethernet"
            self.collection_env = "prod"
        else:
            self.log(f"[ENV] ERROR: invalid probe result: {result}")
            return False
        if result.endswith(" single-valid-inventory"):
            self.log(
                f"[ENV] single valid inventory selected: {self.collection_env} "
                "(单一有效清单选择; device identity is still checked at login)"
            )
        else:
            self.log(f"[ENV] auto-detected reachable environment: {self.collection_env}")
        return True

    def load_frozen_target_plan_if_present(self) -> Optional[bool]:
        """Return True if loaded, False on tamper/error, None if no frozen target_plan."""
        if self.context_data is None or self.args.emit_target_plan_fd is not None:
            return None
        if "target_plan" not in self.context_data:
            return None
        try:
            plan = self.context_data.get("target_plan")
            base_keys = {"eth", "spx", "ib", "nv", "dynamic_identities", "ufm"}
            if not isinstance(plan, dict) or set(plan) not in (base_keys, base_keys | {"bcm", "minerva", "spx_switches"}):
                raise ValueError("target plan shape mismatch")
            canonical_bytes = (
                json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
            ).encode("utf-8")
            if hashlib.sha256(canonical_bytes).hexdigest() != self.context_data.get("target_plan_sha256"):
                raise ValueError("target plan digest mismatch")
            validated_lists: dict[str, list[str]] = {}
            for key in plan:
                rows = plan[key]
                if not isinstance(rows, list) or len(rows) > 10000:
                    raise ValueError("invalid target plan rows")
                clean_rows: list[str] = []
                for row in rows:
                    if not isinstance(row, str) or any(c in row for c in "\r\n\x00"):
                        raise ValueError("invalid target plan row")
                    pieces = row.split("|")
                    if not pieces or _HOSTNAME_ENTRY_RE.fullmatch(pieces[0]) is None:
                        raise ValueError("invalid target plan hostname")
                    if key != "dynamic_identities":
                        if len(pieces) not in (2, 3):
                            raise ValueError("invalid target plan endpoint")
                        for ep in pieces[1:]:
                            ipaddress.IPv4Address(ep)
                    clean_rows.append(row)
                validated_lists[key] = clean_rows

            artifacts = self.context_data.get("artifacts")
            if not isinstance(artifacts, dict):
                raise ValueError("missing artifacts")
            inv_path = Path(str(artifacts["input_inventory"]))
            if inv_path.is_symlink() or not inv_path.is_file():
                raise ValueError("frozen input inventory is not a regular file")
            if hashlib.sha256(inv_path.read_bytes()).hexdigest() != self.context_data.get("input_inventory_sha256"):
                raise ValueError("frozen input inventory digest mismatch")

            self.server_hosts = validated_lists.get(self.server_kind, [])
            self.bcm_pair = len(validated_lists.get("bcm", [])) == 2
            if self.area == "spx":
                self.eth_hosts = list(validated_lists["spx_switches"])
                self.spx_hosts = list(self.eth_hosts)
            else:
                self.eth_hosts = validated_lists["eth"]
                self.spx_hosts = validated_lists["spx"]
            self.ib_hosts = validated_lists["ib"]
            self.nv_hosts = validated_lists["nv"]
            self.dynamic_identities = validated_lists["dynamic_identities"]
            self.ufm_hosts = validated_lists["ufm"]
            self.inventory_csv = str(inv_path)
            self.inventory_macs = load_inventory_macs_dict(inv_path)
            self.inventory_sns = load_inventory_sns_dict(inv_path)
            self.log("[A4] loaded frozen target plan without re-reading target sources")
            return True
        except Exception:
            self.log("[A4] ERROR: invalid frozen target plan")
            return False

    def append_dynamic_air_hosts(self, inventory: str) -> bool:
        if self.type_filter != "air":
            return True
        raw_lines: list[str] = []
        if self.context_data is not None:
            rows = self.context_data.get("air_dynamic_rows")
            if not isinstance(rows, list) or any(
                not isinstance(r, str) or any(c in r for c in "\r\n\x00") for r in rows
            ):
                return False
            raw_lines = list(rows)
        else:
            helper = self.http_root / "ztp/tools/dynamic_air_inventory.py"
            air_json = self.http_root / "ztp/config/isc-dhcp-server/p2p-air.json"
            leases = Path(os.environ.get("DHCP_LEASES_FILE") or "/var/lib/dhcp/dhcpd.leases")
            if not helper.is_file():
                self.log(f"[AIR-DYNAMIC] WARN: helper not found: {helper}; static AIR targets only")
                return True
            if not air_json.is_file():
                self.log(f"[AIR-DYNAMIC] WARN: AIR JSON not found: {air_json}; static AIR targets only")
                return True
            if not leases.is_file():
                self.log(
                    f"[AIR-DYNAMIC] WARN: DHCP lease file not found: {leases}; dynamic AIR nodes will remain unresolved"
                )
            res = _run_cmd(
                [
                    _python_bin(),
                    str(helper),
                    "--inventory",
                    inventory,
                    "--air-json",
                    str(air_json),
                    "--leases",
                    str(leases),
                    "--include-static-transitions",
                    "--format",
                    "pipe",
                ],
                stdin=subprocess.DEVNULL,
            )
            if res.returncode != 0:
                detail = " ".join((res.stderr or "").splitlines()).strip()
                self.log(
                    f"[AIR-DYNAMIC] WARN: resolver failed; static AIR targets only{f': {detail}' if detail else ''}"
                )
                return True
            raw_lines = res.stdout.splitlines()

        for line in raw_lines:
            parts = line.split("|", 5)
            parts += [""] * max(0, 6 - len(parts))
            hostname, ip, mac, _tmpl, addr_source, issue = parts[:6]
            if not hostname:
                continue
            self.dynamic_air_discovered += 1
            if not ip:
                self.dynamic_air_unresolved += 1
                self.log(
                    f"[AIR-DYNAMIC] WARN: {hostname} ({mac or 'MAC unknown'}) has no active DHCP lease"
                    f"{f'; {issue}' if issue else ''}; skipping SSH this run"
                )
                continue
            if not valid_host_entry(hostname, ip):
                self.dynamic_air_unresolved += 1
                self.log(f"[AIR-DYNAMIC] WARN: unsafe resolved target {hostname}|{ip}; skipping SSH this run")
                continue
            existing_idx = next(
                (i for i, row in enumerate(self.eth_hosts) if row.split("|", 1)[0].casefold() == hostname.casefold()),
                None,
            )
            if existing_idx is not None:
                if addr_source == "dhcp-lease-transition":
                    orig_name = self.eth_hosts[existing_idx].split("|", 1)[0]
                    self.eth_hosts[existing_idx] = f"{orig_name}|{ip}"
                    self.dynamic_identities.append(f"{hostname}|{mac}|{addr_source}")
                    self.dynamic_air_resolved += 1
                    self.log(
                        f"[AIR-DYNAMIC] transition {hostname}: using old lease {ip} for this SSH collection; "
                        "canonical inventory remains unchanged"
                    )
                else:
                    self.log(
                        f"[AIR-DYNAMIC] WARN: {hostname} already exists in the static AIR target list; "
                        "ignoring runtime duplicate"
                    )
                continue
            src_label = addr_source or "dhcp-lease"
            self.eth_hosts.append(f"{hostname}|{ip}")
            self.dynamic_identities.append(f"{hostname}|{mac}|{src_label}")
            self.dynamic_air_resolved += 1
            self.log(f"[AIR-DYNAMIC] added {hostname} ({ip}, {mac}, source={src_label})")

        if self.dynamic_air_discovered > 0:
            self.log(
                f"[AIR-DYNAMIC] discovered={self.dynamic_air_discovered}, "
                f"resolved={self.dynamic_air_resolved}, unresolved={self.dynamic_air_unresolved}"
            )
        return True

    def append_unbound_prod_cumulus_hosts(self, inventory: str) -> bool:
        if self.collection_env != "prod":
            return True
        raw_lines: list[str] = []
        if self.context_data is not None:
            rows = self.context_data.get("prod_runtime_rows")
            if not isinstance(rows, list) or any(
                not isinstance(r, str) or any(c in r for c in "\r\n\x00") for r in rows
            ):
                return False
            raw_lines = list(rows)
        else:
            helper = self.http_root / "ztp/tools/dhcp_runtime_inventory.py"
            if not helper.is_file():
                self.log(f"[PROD-UNBOUND] WARN: helper not found: {helper}; planned Production targets only")
                return True
            leases = os.environ.get("DHCP_LEASES_FILE") or "/var/lib/dhcp/dhcpd.leases"
            dhcp_log = os.environ.get("DHCP_RUNTIME_LOG_FILE") or ""
            h_args = [_python_bin(), str(helper), "--stdout", "--inventory", inventory, "--leases", leases]
            if dhcp_log:
                h_args.extend(["--dhcp-log", dhcp_log])
            else:
                h_args.append("--journal")
            res = _run_cmd(h_args, stdin=subprocess.DEVNULL)
            if res.returncode != 0:
                detail = " ".join((res.stderr or "").splitlines()).strip()
                self.log(
                    f"[PROD-UNBOUND] WARN: runtime inventory failed; planned Production targets only"
                    f"{f': {detail}' if detail else ''}"
                )
                return True
            try:
                payload = json.loads(res.stdout)
                for item in payload.get("devices", []):
                    vals = [item.get("mac"), item.get("ip"), item.get("platform"), item.get("lease_state")]
                    raw_lines.append("|".join("" if v is None else str(v) for v in vals))
            except Exception as exc:
                self.log(f"[PROD-UNBOUND] WARN: invalid runtime inventory JSON: {exc}")
                return True

        for line in raw_lines:
            parts = line.split("|", 3)
            parts += [""] * max(0, 4 - len(parts))
            mac, ip, platform, lease_state = parts[:4]
            if not mac:
                continue
            self.unbound_prod_discovered += 1
            if platform != "cumulus":
                self.unbound_prod_skipped += 1
                self.log(
                    f"[PROD-UNBOUND] skip {mac}: platform={platform or 'unknown'}; Cumulus collector not applicable"
                )
                continue
            if lease_state not in {"active", "observed"}:
                self.unbound_prod_skipped += 1
                self.log(
                    f"[PROD-UNBOUND] skip {mac}: lease_state={lease_state or 'unknown'} is not active/observed"
                )
                continue
            mac_plain = "".join(ch for ch in mac.lower() if ch in "0123456789abcdef")
            if len(mac_plain) != 12:
                self.unbound_prod_skipped += 1
                self.log(f"[PROD-UNBOUND] WARN: invalid authoritative eth0 MAC '{mac}'; skipping")
                continue
            runtime_name = f"DISCOVERED-CUMULUS-{mac_plain.upper()}"
            if not valid_host_entry(runtime_name, ip):
                self.unbound_prod_skipped += 1
                self.log(f"[PROD-UNBOUND] WARN: unsafe or missing lease target {runtime_name}|{ip}; skipping")
                continue
            dup = any(
                row.split("|")[1] == ip or row.split("|", 1)[0].casefold() == runtime_name.casefold()
                for row in self.eth_hosts
                if "|" in row
            )
            if dup:
                self.unbound_prod_skipped += 1
                self.log(f"[PROD-UNBOUND] WARN: duplicate runtime target {runtime_name}|{ip}; skipping")
                continue
            self.eth_hosts.append(f"{runtime_name}|{ip}")
            self.dynamic_identities.append(f"{runtime_name}|{mac}|dhcp-unbound-cumulus")
            self.unbound_prod_added += 1
            self.log(f"[PROD-UNBOUND] added {runtime_name} ({ip}, {mac}, lease={lease_state})")

        if self.unbound_prod_discovered > 0:
            self.log(
                f"[PROD-UNBOUND] discovered={self.unbound_prod_discovered}, "
                f"added={self.unbound_prod_added}, skipped={self.unbound_prod_skipped}"
            )
        return True

    def parse_csv_hosts(self) -> bool:
        expected_csv = {"ethernet": "eth.csv", "spx": "spx.csv", "infiniband": "ib.csv", "nvlink": "nvsw.csv"}.get(self.area, "")
        csv_file: Optional[Path] = None
        if expected_csv and self.static_inventory_binding:
            csv_file = self.base / expected_csv
        elif expected_csv and (self.base / expected_csv).is_file():
            csv_file = self.base / expected_csv
        else:
            for name in ("eth.csv", "ib.csv", "nvsw.csv"):
                cand = self.base / name
                if cand.is_file():
                    csv_file = cand
                    break
        if csv_file is None:
            self.log(f"[CSV] WARN: no *.csv found in {self.base}, host lists will be empty")
            return False

        csv_name = csv_file.name
        mode_map = {"eth.csv": "eth", "spx.csv": "spx", "ib.csv": "ib", "nvsw.csv": "nvl"}
        if csv_name not in mode_map:
            self.log(f"[CSV] ERROR: unsupported CSV filename '{csv_name}' (expected eth.csv, ib.csv, or nvsw.csv)")
            return False
        mode = mode_map[csv_name]

        actual_csv = str(csv_file)
        if self.static_inventory_binding:
            if not static_inventory_check_or_cleanup("check", self.static_inventory_binding):
                return False
            actual_csv = self.static_inventory_file

        if self.context_data is not None:
            try:
                artifacts = self.context_data.get("artifacts")
                if not isinstance(artifacts, dict):
                    return False
                frozen_p = Path(str(artifacts["input_inventory"]))
                if frozen_p.is_symlink() or not frozen_p.is_file():
                    return False
                if hashlib.sha256(frozen_p.read_bytes()).hexdigest() != self.context_data.get("input_inventory_sha256"):
                    return False
                actual_csv = str(frozen_p)
            except Exception:
                return False

        self.inventory_csv = actual_csv
        self.inventory_macs = load_inventory_macs_dict(actual_csv)
        self.inventory_sns = load_inventory_sns_dict(actual_csv)

        if self.category == "ufm_slow" and mode == "ib" and self.type_filter == "prod":
            self.type_filter = ""
            self.collection_env = "prod"

        if self.type_filter:
            allowed_combos = {
                ("eth", "ethernet"), ("eth", "eth"), ("eth", "eth_spx"), ("eth", "air"), ("eth", "server_bcm"),
                ("spx", "spx"), ("spx", "spx_leaf"), ("spx", "spx_spine"), ("spx", "server_minerva"),
                ("ib", "ib"), ("ib", "server_ufm"),
                ("nvl", "nvl"),
            }
            if (mode, self.type_filter) not in allowed_combos:
                self.log(f"[CSV] ERROR: --type {self.type_filter} is incompatible with {csv_name}")
                return False

        # Validate REQ25 source_metadata row-width alignment if present via devices_csv helper.
        raw_text = Path(actual_csv).read_text(encoding="utf-8-sig", errors="replace")
        if (self.server_kind and self.context_data is None and self.static_inventory_mode != "selected"
                and self.type_filter != "air"
                and ((self.base / "project-files").is_dir() or (self.base / f"{self.server_kind}.csv").is_file())):
            from monitor.tools.switch_collection_gate import with_server_inventory
            try:
                raw_text = with_server_inventory(self.base, self.area, raw_text.encode()).decode()
                merged = self._mktemp_file("collector-inventory-")
                merged.write_text(raw_text, encoding="utf-8")
                self.inventory_macs = load_inventory_macs_dict(merged)
                self.inventory_sns = load_inventory_sns_dict(merged)
            except (OSError, ValueError) as exc:
                self.log(f"[CSV] ERROR: {exc}")
                return False
        reader = csv.reader(io.StringIO(raw_text))
        raw_header = next(reader, None)
        if raw_header is None:
            self.log(f"[CSV] ERROR: {csv_name} must contain hostname, type, and eth0_ip columns")
            return False
        saved_header = [re.sub(r"\s+", "", c) for c in raw_header]
        lower_header = [c.lower() for c in saved_header]
        if "hostname" not in lower_header or "type" not in lower_header or "eth0_ip" not in lower_header:
            self.log(f"[CSV] ERROR: {csv_name} must contain hostname, type, and eth0_ip columns")
            return False

        if _devices_csv is not None and any(
            c in _devices_csv.DEVICE_SOURCE_METADATA_COLUMNS for c in lower_header
        ):
            try:
                _devices_csv.read_columns(actual_csv)
            except ValueError as exc:
                self.log(f"[CSV] ERROR: {csv_name} CSV parsing failed ({exc})")
                return False

        hc = lower_header.index("hostname")
        tc = lower_header.index("type")
        ic = lower_header.index("eth0_ip")
        nc = (ic + 1) if (ic + 1 < len(lower_header) and lower_header[ic + 1] == "netmask") else None

        parsed_rows: list[tuple[str, str, str, str]] = []
        fallback_by_ip: dict[str, str] = {}
        for raw_cells in reader:
            cells = list(raw_cells) + [""] * max(0, len(lower_header) - len(raw_cells))
            h = cells[hc].strip()
            t = cells[tc].strip().lower()
            target = cells[ic].strip()
            if not h or h.startswith("#"):
                continue
            fallback = ""
            prefix = cells[nc].strip() if nc is not None else ""
            if mode in {"eth", "spx"} and t != "air" and target and target.lower() != "na":
                for col_idx, col_name in enumerate(lower_header):
                    if col_name != "svi_ip":
                        continue
                    svi = cells[col_idx].strip()
                    if svi and svi.lower() != "na" and same_network(target, svi, prefix) and svi != target:
                        fallback = svi
                        break
                if fallback:
                    fallback_by_ip[target] = fallback
            parsed_rows.append((h, t, target, fallback))

        bad_missing_ip = False
        flt = self.type_filter
        self.bcm_pair = sum(row[1] == "server_bcm" for row in parsed_rows) == 2
        for h, t, target, fallback in parsed_rows:
            if self.server_kind and t == f"server_{self.server_kind}" and flt in ("", "ethernet", t):
                if not valid_host_entry(h, target):
                    self.log(f"[CSV] ERROR: invalid {t} target {h}")
                    return False
                self.server_hosts.append(f"{h}|{target}")
                continue
            if mode == "eth" and t == "air" and target in fallback_by_ip:
                fallback = fallback_by_ip[target]
            if mode == "ib" and t == "server_ufm" and flt in ("", "server_ufm"):
                if not target or target.lower() == "na":
                    print(f"missing eth0_ip for UFM, not collected: {h}", file=sys.stderr)
                    continue
                self.ufm_hosts.append(f"{h}|{target}")
                continue
            if mode == "spx":
                from tools.device_identity import SPX_TYPES
                selected = t in SPX_TYPES and flt in ("", t)
            elif flt == "ethernet":
                selected = t in {"eth", "eth_spx"}
            elif flt != "":
                selected = t == flt
            else:
                selected = (
                    (mode == "eth" and t in {"eth", "eth_spx"})
                    or (mode == "ib" and t == "ib")
                    or (mode == "nvl" and t == "nvl")
                )
            if not selected:
                continue
            if not target or target.lower() == "na":
                print(f"missing eth0_ip for selected device: {h}", file=sys.stderr)
                bad_missing_ip = True
                continue
            endpoint = f"{h}|{target}" + (f"|{fallback}" if fallback else "")
            if mode in {"eth", "spx"}:
                self.eth_hosts.append(endpoint)
                if mode == "spx" or t == "eth_spx":
                    self.spx_hosts.append(endpoint)
            elif mode == "ib" and t == "ib":
                self.ib_hosts.append(endpoint)
            elif mode == "nvl" and t == "nvl":
                self.nv_hosts.append(endpoint)

        if bad_missing_ip:
            self.log(f"[CSV] ERROR: {csv_name} has selected device(s) missing eth0_ip (see stderr for hostname)")
            return False

        if mode == "eth" and self.type_filter == "air":
            if not self.append_dynamic_air_hosts(actual_csv):
                return False
        if mode == "eth" and self.collection_env == "prod" and self.type_filter == "ethernet":
            if not self.append_unbound_prod_cumulus_hosts(actual_csv):
                return False

        if mode in {"eth", "spx"}:
            sel_types = self.type_filter or ("spx|spx_leaf|spx_spine" if mode == "spx" else "ethernet")
            if sel_types == "ethernet":
                sel_types = "eth|eth_spx"
            selected_count = len(self.eth_hosts) + len(self.server_hosts)
            self.log(
                f"[CSV] {csv_name} selected type={sel_types}; loaded {selected_count} info host(s), "
                f"{len(self.spx_hosts)} SPX link host(s)"
            )
        elif mode == "ib":
            sel_types = self.type_filter or "ib"
            selected_count = len(self.ib_hosts) + len(self.ufm_hosts)
            self.log(
                f"[CSV] {csv_name} selected type={sel_types}; loaded {len(self.ib_hosts)} IB host(s), "
                f"{len(self.ufm_hosts)} UFM(s)"
            )
        else:
            sel_types = self.type_filter or "nvl"
            selected_count = len(self.nv_hosts)
            self.log(f"[CSV] {csv_name} selected type={sel_types}; loaded {selected_count} NVL host(s)")

        if selected_count == 0:
            if self.type_filter == "air" and self.dynamic_air_discovered > 0:
                self.log(
                    "[AIR-DYNAMIC] WARN: no AIR target currently has a resolved address; "
                    "SSH collection skipped without failing the round"
                )
                return True
            self.log(
                f"[CSV] ERROR: lane type {sel_types} selected 0 devices from {actual_csv}; "
                "verify the active project inventory and rerun setup/load"
            )
            return False
        return True

    # ── Domain 3: `--devices`, `.21 BU1.5` Bringup Avoidance & Target Plan ────
    def _all_ufm_names_in_inventory(self) -> set[str]:
        every: set[str] = set()
        if not self.inventory_csv or self.type_filter not in ("", "server_ufm"):
            return every
        try:
            lines = Path(self.inventory_csv).read_text(encoding="utf-8-sig", errors="replace").splitlines()
            if not lines:
                return every
            header = ["".join(c.split()).lower() for c in lines[0].split(",")]
            if "hostname" in header and "type" in header:
                h_idx, t_idx = header.index("hostname"), header.index("type")
                for line in lines[1:]:
                    cells = line.split(",")
                    if (
                        len(cells) > max(h_idx, t_idx)
                        and cells[h_idx].strip()
                        and not cells[h_idx].strip().startswith("#")
                        and cells[t_idx].strip().lower() == "server_ufm"
                    ):
                        every.add(cells[h_idx].strip())
        except OSError:
            pass
        return every

    def apply_device_selector(self) -> None:
        if not self.device_selector:
            return
        if parse_selector is None or select is None:
            self.log("[CSV] ERROR: hostname_ranges module is unavailable")
            raise SystemExit(1)

        lists = (self.eth_hosts, self.spx_hosts, self.ib_hosts, self.nv_hosts, self.ufm_hosts, self.server_hosts)
        union_hosts = list(
            dict.fromkeys(row.split("|", 1)[0] for rows in lists for row in rows if row.strip())
        )
        try:
            chosen = set(select(parse_selector(self.device_selector, option="--devices"), union_hosts))
        except SelectorError as exc:
            self.log(f"[CSV] ERROR: {exc}")
            raise SystemExit(2)

        self.server_hosts = [r for r in self.server_hosts if r.split("|", 1)[0] in chosen]
        self.eth_hosts = [r for r in self.eth_hosts if r.split("|", 1)[0] in chosen]
        self.spx_hosts = [r for r in self.spx_hosts if r.split("|", 1)[0] in chosen]
        self.ib_hosts = [r for r in self.ib_hosts if r.split("|", 1)[0] in chosen]
        self.nv_hosts = [r for r in self.nv_hosts if r.split("|", 1)[0] in chosen]
        self.ufm_hosts = [r for r in self.ufm_hosts if r.split("|", 1)[0] in chosen]

        ufms_chosen = {r.split("|", 1)[0] for r in self.ufm_hosts}
        every_ufm = self._all_ufm_names_in_inventory()
        if ufms_chosen and ufms_chosen != every_ufm:
            self.ufm_partial_selection = True
        self.log(f"[CSV] --devices {self.device_selector}: {len(chosen)} device(s) selected")
        if self.ufm_partial_selection:
            self.log("[CSV] --devices lists one UFM of the HA pair: the HA state and ibdiagnet are skipped")

    def apply_bringup_avoidance_if_standalone(self) -> bool:
        """BU1.5: Filter in-flight IB/UFM targets on standalone runs when .bringup.lock is held.

        Returns True when ALL targets were deferred (`no_devices`).
        """
        if (
            self.area != "infiniband"
            or self.context_data is not None
            or self.args.emit_target_plan_fd is not None
        ):
            return False
        if not self.ib_hosts and not self.ufm_hosts:
            return False
        try:
            from project_contract import active_project_dir
            import bringup_state as bs
        except ImportError:
            return False

        try:
            project = active_project_dir(self.http_root)
        except Exception:
            project = None
        if project is None or not bs.is_bringup_running(project):
            return False

        all_candidates = list(
            dict.fromkeys(
                r.split("|", 1)[0] for r in (*self.ib_hosts, *self.ufm_hosts) if r.strip()
            )
        )
        if not all_candidates:
            return False

        warnings: list[str] = []
        allowed = bs.collectable_ib_devices_during_bringup(
            project, all_candidates, on_warning=warnings.append
        )
        for w in warnings:
            self.log(f"[BRINGUP] WARN: {w}")
        if warnings or not allowed:
            self.ib_hosts = []
            self.ufm_hosts = []
            self.log("[BRINGUP] SKIP: bringup 运行中，当前无可采集 IB/UFM 设备 (no_devices)")
            return True

        allowed_fold = {h.casefold() for h in allowed}
        if len(allowed_fold) < len(all_candidates):
            self.bringup_filtered_subset = True
            self.ib_hosts = [r for r in self.ib_hosts if r.split("|", 1)[0].casefold() in allowed_fold]
            self.ufm_hosts = [r for r in self.ufm_hosts if r.split("|", 1)[0].casefold() in allowed_fold]
            ufms_left = {r.split("|", 1)[0] for r in self.ufm_hosts}
            every_ufm = self._all_ufm_names_in_inventory()
            if ufms_left and ufms_left != every_ufm:
                self.ufm_partial_selection = True
            self.log(
                f"[BRINGUP] filtered in-progress bringup targets: keeping {len(allowed_fold)}/{len(all_candidates)} completed device(s)"
            )
        return False

    def maybe_emit_target_plan_and_exit(self) -> None:
        if self.args.emit_target_plan_fd is None:
            return
        plan = {
            "eth": list(self.eth_hosts),
            "spx": list(self.spx_hosts),
            "ib": list(self.ib_hosts),
            "nv": list(self.nv_hosts),
            "dynamic_identities": list(self.dynamic_identities),
            "ufm": list(self.ufm_hosts),
        }
        if self.server_hosts or self.area == "spx":
            plan.update(bcm=[], minerva=[], spx_switches=[])
            plan[self.server_kind] = list(self.server_hosts)
            if self.area == "spx":
                plan.update(spx_switches=list(self.eth_hosts), eth=[], spx=[])
        line = (json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        try:
            view = memoryview(line)
            written = 0
            while written < len(view):
                written += os.write(self.args.emit_target_plan_fd, view[written:])
        except OSError:
            self.log("[A4] ERROR: target plan write failed")
            raise SystemExit(1)
        raise SystemExit(0)

    def apply_category_filter(self) -> None:
        """Apply `R25-17` / `R25-18` category target filtering (`all`, `device`, `link`, `ufm_slow`) and freeze `category_target_plan`."""
        scope = self.collection_env or ("air" if self.type_filter == "air" else "prod")
        slot = f"{self.area}/{scope}"
        if self.category in {"link", "ufm_slow"}:
            self.server_hosts = []
        if self.category == "ufm_slow":
            self.eth_hosts = []
            self.spx_hosts = []
            self.ib_hosts = []
            self.nv_hosts = []
            if self.area != "infiniband" or scope == "air":
                self.ufm_hosts = []
            ufm_names = [u.split("|", 1)[0].strip() for u in self.ufm_hosts if u.strip() and not u.lstrip().startswith("#")]
            applicable_slow = bool(ufm_names) and self.area == "infiniband" and scope != "air"
            self.category_target_plan = {
                "category": self.category,
                "slot": slot,
                "state": "present" if applicable_slow else "not_applicable",
                "planned_devices": [],
                "planned_count": 0,
                "has_link_targets": False,
            }
            if applicable_slow:
                self.category_target_plan["ufm_targets"] = list(ufm_names)
            return
        if self.category == "device":
            # Device-only: ordinary ETH + SPX + IB + NVL run sw-info.sh; zero Link collection or UFM diagnostics.
            self.spx_hosts = []
            self.ufm_hosts = []
        elif self.category == "link":
            # Link fast-lane: ONLY SPX / IB / NVLink switches (+ IB UFM REST snapshot); ordinary ETH / AIR excluded.
            if self.area in {"ethernet", "spx"}:
                if scope == "air":
                    self.eth_hosts = []
                    self.spx_hosts = []
                else:
                    self.eth_hosts = []
        active_rows = (
            self.spx_hosts
            if (self.area in {"ethernet", "spx"} and self.category == "link")
            else (self.eth_hosts if self.area in {"ethernet", "spx"} else (self.ib_hosts if self.area == "infiniband" else self.nv_hosts))
        )
        seen_names: set[str] = set()
        cat_names: list[str] = []
        for r in [*active_rows, *self.server_hosts]:
            if not r.strip() or r.lstrip().startswith("#"):
                continue
            nm = r.split("|", 1)[0].strip()
            if nm and nm.casefold() not in seen_names:
                seen_names.add(nm.casefold())
                cat_names.append(nm)
        has_link = False if scope == "air" else (
            bool(self.spx_hosts) if self.area in {"ethernet", "spx"} else bool(cat_names)
        )
        applicable = bool(cat_names) and (self.category != "link" or has_link)
        self.category_target_plan = {
            "category": self.category,
            "slot": slot,
            "state": "present" if applicable else "not_applicable",
            "planned_devices": list(cat_names) if applicable else [],
            "planned_count": len(cat_names) if applicable else 0,
            "has_link_targets": has_link,
        }
        if self.area == "infiniband" and self.ufm_hosts:
            self.category_target_plan["ufm_targets"] = [u.split("|", 1)[0] for u in self.ufm_hosts if u.strip()]

    def progress(self, phase: str) -> None:
        if os.environ.get("HTTP_ZTP_LIVE_PROGRESS") != "1" or self.category == "ufm_slow":
            return
        planned = {d.casefold() for d in self.planned_devices}
        failed = planned.intersection(name.casefold() for name, _, _ in self.device_failures)
        if self.frozen_collection_payload:
            succeeded = self.frozen_collection_payload["succeeded"]
            count = self.frozen_collection_payload["failed_count"]
        else:
            spx = {row.partition("|")[0].casefold() for row in self.spx_hosts}
            succeeded = 0
            for name in planned - failed:
                need = {"link"} if self.category == "link" else {"info"}
                if self.category == "all" and (self.area not in {"ethernet", "spx"} or name in spx):
                    need.add("link")
                succeeded += int(need <= self._received_devices.get(name,set()))
            count = len(failed)
        print("[HTTP_ZTP_PROGRESS] "+json.dumps(dict(
            network=self.area,phase=phase,planned=len(planned),succeeded=succeeded,failed_count=count
        )),flush=True)

    def record_planned_devices(self) -> None:
        if self.category == "ufm_slow":
            self.planned_devices = []
            return
        seen: set[str] = set()
        planned: list[str] = []
        source_lists = (
            (self.spx_hosts, self.ib_hosts, self.nv_hosts)
            if self.category == "link"
            else (self.eth_hosts, self.ib_hosts, self.nv_hosts, self.server_hosts)
        )
        for rows in source_lists:
            for row in rows:
                if not row.strip() or row.lstrip().startswith("#"):
                    continue
                name = row.split("|", 1)[0].strip()
                key = name.casefold()
                if key and key not in seen:
                    seen.add(key)
                    planned.append(name)
        self.planned_devices = planned
        self.progress("ssh")

    def freeze_device_collection_counts(self) -> tuple[dict[str, object], int]:
        """Freeze `(planned, succeeded, failed_count, failed_devices)` immediately after SSH collection ends."""
        payload, rc = build_collection_result_payload(self.planned_devices, self.device_failures)
        self.frozen_collection_payload = json.loads(json.dumps(payload))
        self.frozen_device_counts = types.MappingProxyType({
            "planned": payload["planned"],
            "succeeded": payload["succeeded"],
            "failed_count": payload["failed_count"],
            "failed_devices": tuple(types.MappingProxyType(dict(item)) for item in payload["failed_devices"]),  # type: ignore[union-attr]
        })
        return payload, rc

    def build_run_outcome_summary(self) -> dict[str, object]:
        """Return separated SSH device counts vs postprocess_status vs publication_status."""
        counts = dict(self.frozen_device_counts) if self.frozen_device_counts is not None else {
            "planned": len(self.planned_devices),
            "succeeded": 0,
            "failed_count": len(self.planned_devices),
            "failed_devices": (),
        }
        counts["failed_devices"] = [dict(d) for d in counts["failed_devices"]]  # type: ignore[union-attr]
        any_stage_failed = (
            self.postprocess_status == "failed"
            or self.publication_status == "failed"
            or (counts["planned"] > 0 and counts["succeeded"] == 0)
        )
        return {
            "run_id": self.run_id,
            "category": self.category,
            "frozen_device_counts": counts,
            "postprocess_status": self.postprocess_status,
            "postprocess_errors": list(self.postprocess_errors),
            "publication_status": self.publication_status,
            "publication_errors": list(self.publication_errors),
            "advances_last_success_at": not any_stage_failed,
        }

    def record_device_failure(self, operation: str, entry: str, reason: str) -> None:
        parts = entry.split("|")
        name = parts[0] if parts[0] else (parts[1] if len(parts) > 1 else entry)
        cleaned = re.sub(r"[\t\r\n]", " ", reason or "") or "operation failed"
        with self._failure_lock:
            self.device_failures.append((name, operation, cleaned))

    def inventory_mac(self, hostname: str) -> str:
        target = hostname.casefold()
        for k, v in self.inventory_macs.items():
            if k.casefold() == target:
                return v
        return ""

    def inventory_sn(self, hostname: str) -> str:
        target = hostname.casefold()
        for k, v in self.inventory_sns.items():
            if k.casefold() == target:
                return v
        return ""

    # ── Domain 4b: Resilient SSH Preparation & Key Deployment ─────────────────
    def _cron_fd_ssh(
        self,
        target: str,
        ssh_options: Sequence[str],
        remote_command: str,
    ) -> subprocess.CompletedProcess[str]:
        tmp_base = os.environ.get("TMPDIR") or "/tmp"
        stage_dir = Path(tempfile.mkdtemp(prefix="monitor-fd.", dir=tmp_base))
        os.chmod(stage_dir, 0o700)
        fifo_path = stage_dir / "reply"
        helper_path = stage_dir / "helper"
        claimed_dir = stage_dir / "claimed"
        writer_thread: Optional[threading.Thread] = None
        try:
            os.mkfifo(fifo_path, 0o600)
            helper_path.write_text(
                "#!/bin/sh\n"
                "d=${0%/*}\n"
                'case "$1" in\n'
                '    "$CRON_ASK_TARGET\'s password:"*|"($CRON_ASK_TARGET) Password:"*) ;;\n'
                "    *) exit 1 ;;\n"
                "esac\n"
                'mkdir "$d/claimed" || exit 1\n'
                'exec cat "$d/reply"\n',
                encoding="utf-8",
            )
            os.chmod(helper_path, 0o700)
            payload = ((self.cred_fd_reply or "") + "\n").encode("utf-8")

            def _feed_fifo() -> None:
                try:
                    wfd = os.open(fifo_path, os.O_WRONLY)
                    try:
                        os.write(wfd, payload)
                    finally:
                        os.close(wfd)
                except OSError:
                    pass

            writer_thread = threading.Thread(target=_feed_fifo, daemon=True)
            writer_thread.start()

            child_env = dict(os.environ)
            child_env.update({
                "SSH_ASKPASS": str(helper_path),
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": os.environ.get("DISPLAY") or ":0",
                "CRON_ASK_TARGET": target,
            })
            return _run_cmd(
                ["ssh", "-n", *ssh_options, target, remote_command],
                env=child_env,
                stdin=subprocess.DEVNULL,
                merge_stderr=True,
            )
        finally:
            if writer_thread is not None and writer_thread.is_alive():
                try:
                    rfd = os.open(fifo_path, os.O_RDONLY | os.O_NONBLOCK)
                    try:
                        os.read(rfd, 65536)
                    except OSError:
                        pass
                    finally:
                        os.close(rfd)
                except OSError:
                    pass
                writer_thread.join(timeout=1.0)
            for p in (helper_path, fifo_path):
                p.unlink(missing_ok=True)
            for d in (claimed_dir, stage_dir):
                try:
                    d.rmdir()
                except OSError:
                    pass

    def prepare_ssh_host_resilient(
        self,
        entry: str,
        user: str,
        remote_dir: str,
        ssh_options: Sequence[str],
        *,
        fd_retry: bool = False,
        mac_scope: str = "eth0",
    ) -> tuple[int, str, str, str]:
        """Return `(rc, prepared_entry, failure_reason, console_text)`."""
        parts = entry.split("|")
        name = parts[0] if parts[0] else (parts[1] if len(parts) > 1 else "")
        host = parts[1] if (len(parts) > 1 and parts[1]) else name
        fallback = parts[2] if len(parts) > 2 else ""

        if not valid_host_entry(name, host):
            reason = "unsafe hostname/IP entry"
            return 11, "", reason, f"ERR:[KEY][UNREACHABLE] {name} ({host}): {reason}\n"
        if fallback and not valid_host_entry(name, fallback):
            reason = "unsafe fallback IP entry"
            return 11, "", reason, f"ERR:[KEY][UNREACHABLE] {name} ({fallback}): {reason}\n"

        identity_record = next(
            (
                "|".join(row.split("|")[1:3])
                for row in self.dynamic_identities
                if row.split("|", 1)[0].casefold() == name.casefold()
            ),
            "",
        )
        expected_mac = ""
        expected_sn = ""
        identity_source = ""
        if identity_record:
            id_parts = identity_record.split("|", 1)
            expected_mac = id_parts[0]
            identity_source = id_parts[1] if len(id_parts) > 1 else ""
            inv_sn = self.inventory_sn(name)
            if inv_sn == "invalid":
                reason = "sn not recognised"
                return 11, "", reason, f"ERR:[KEY][SN-INVALID] {name} ({host}): {reason}\n"
            if inv_sn:
                expected_sn = inv_sn
                identity_source = f"{identity_source}+sn" if identity_source else "dynamic+sn"
        else:
            expected_mac = self.inventory_mac(name)
            if expected_mac == "invalid":
                reason = "eth0_mac not recognised"
                return 11, "", reason, f"ERR:[KEY][ETH0-MAC-INVALID] {name} ({host}): {reason}\n"
            expected_sn = self.inventory_sn(name)
            if expected_sn == "invalid":
                reason = "sn not recognised"
                return 11, "", reason, f"ERR:[KEY][SN-INVALID] {name} ({host}): {reason}\n"
            if expected_mac and expected_sn:
                identity_source = "inventory eth0_mac+sn"
            elif expected_mac:
                identity_source = "inventory eth0_mac"
            elif expected_sn:
                identity_source = "inventory sn"

        expected_mac_plain = "".join(ch for ch in expected_mac.lower() if ch in "0123456789abcdef")
        if identity_record and not _HEX12_RE.fullmatch(expected_mac_plain):
            reason = "invalid authoritative runtime eth0 MAC"
            return 11, "", reason, f"ERR:[KEY][UNREACHABLE] {name} ({host}): {reason}\n"
        if not _HEX12_RE.fullmatch(expected_mac_plain):
            expected_mac_plain = ""

        if mac_scope == "any":
            mac_probe = (
                "remote_mac_raw=$(cat /sys/class/net/*/address 2>/dev/null | tr '\\n' ' ')\n"
                'remote_macs=" $(printf \'%s\' "$remote_mac_raw" | tr -d \':\' | tr \'[:upper:]\' \'[:lower:]\') "\n'
                f"case \"$remote_macs\" in *' {expected_mac_plain} '*) remote_mac='{expected_mac_plain}' ;; *) remote_mac='' ;; esac"
            )
        else:
            mac_probe = (
                "remote_mac_raw=$(cat /sys/class/net/eth0/address 2>/dev/null || true)\n"
                'remote_mac=$(printf \'%s\' "$remote_mac_raw" | tr -cd \'[:xdigit:]\' | tr \'[:upper:]\' \'[:lower:]\')'
            )

        if expected_sn:
            sn_probe = (
                "_norm_sn() {\n"
                "  local v\n"
                "  v=$(printf '%s' \"$1\" | tr -d '\\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')\n"
                "  case \"$(printf '%s' \"$v\" | tr '[:lower:]' '[:upper:]')\" in\n"
                "    \"\"|NA|N/A|NONE|NULL|TBD|UNKNOWN|DEFAULT|\"DEFAULT STRING\"|\"TO BE FILLED BY O.E.M.\"|\"NOT SPECIFIED\"|UNSPECIFIED|PLACEHOLDER|-|TODO|DUMMY|EXAMPLE|TEST) return 1 ;;\n"
                "  esac\n"
                "  v=$(printf '%s' \"$v\" | tr '[:lower:]' '[:upper:]')\n"
                "  [[ \"$v\" =~ ^[A-Z0-9_-]{4,32}$ ]] || return 1\n"
                "  [[ \"${v//[-_0]/}\" != \"\" ]] || return 1\n"
                "  printf '%s' \"$v\"\n"
                "}\n"
                "remote_sn=''\n"
                "if [[ -r \"${UFM_INFO_DMI_SERIAL:-/sys/class/dmi/id/product_serial}\" ]]; then\n"
                "  remote_sn=$(_norm_sn \"$(head -n 1 \"${UFM_INFO_DMI_SERIAL:-/sys/class/dmi/id/product_serial}\" 2>/dev/null)\" || true)\n"
                "fi\n"
                "if [[ -z \"$remote_sn\" ]] && command -v decode-syseeprom >/dev/null 2>&1; then\n"
                "  remote_sn=$(_norm_sn \"$(decode-syseeprom -s 2>/dev/null | head -n 1)\" || true)\n"
                "  if [[ -z \"$remote_sn\" ]]; then\n"
                "    remote_sn=$(_norm_sn \"$(decode-syseeprom 2>/dev/null | awk '/0x23/ {print $NF; exit} /^Serial Number/ {print $NF; exit}')\" || true)\n"
                "  fi\n"
                "fi\n"
                "if [[ -z \"$remote_sn\" ]] && command -v nv >/dev/null 2>&1; then\n"
                "  remote_sn=$(_norm_sn \"$(nv show platform hardware 2>/dev/null | awk 'tolower($1)==\"serial-number\" {print $NF; exit} /^Serial Number/ {print $NF; exit}')\" || true)\n"
                "  if [[ -z \"$remote_sn\" ]]; then\n"
                "    remote_sn=$(_norm_sn \"$(nv show platform 2>/dev/null | awk 'tolower($1)==\"serial-number\" {print $NF; exit} /^Serial Number/ {print $NF; exit}')\" || true)\n"
                "  fi\n"
                "fi\n"
                "if [[ -z \"$remote_sn\" ]] && command -v dmidecode >/dev/null 2>&1; then\n"
                "  remote_sn=$(_norm_sn \"$(dmidecode -s system-serial-number 2>/dev/null | head -n 1)\" || true)\n"
                "fi"
            )
        else:
            sn_probe = "remote_sn=''"

        candidates = [host]
        if fallback and fallback != host:
            candidates.append(fallback)

        auth_failed = False
        logs_buf: list[str] = []
        for candidate in candidates:
            remote_command = (
                "actual_raw=$(hostname -s 2>/dev/null || hostname)\n"
                "actual=$(printf '%s' \"$actual_raw\" | tr '[:upper:]' '[:lower:]')\n"
                f"expected=$(printf '%s' '{name}' | tr '[:upper:]' '[:lower:]')\n"
                f"expected_mac='{expected_mac_plain}'\n"
                f"expected_sn='{expected_sn}'\n"
                f"{mac_probe}\n"
                f"{sn_probe}\n"
                "if [[ -n \"$expected_mac\" && \"$remote_mac\" != \"$expected_mac\" ]]; then\n"
                f"  echo '[KEY][ETH0-MAC-MISMATCH][ERROR] {candidate}: expected={expected_mac_plain}, switch='\"$remote_mac_raw\"'; rejecting target' >&2\n"
                "  exit 43\n"
                "fi\n"
                "if [[ -n \"$expected_sn\" && \"$remote_sn\" != \"$expected_sn\" ]]; then\n"
                f"  echo '[KEY][SN-MISMATCH][ERROR] {candidate}: expected={expected_sn}, switch='\"$remote_sn\"'; rejecting target' >&2\n"
                "  exit 44\n"
                "fi\n"
                "if [[ \"${expected%%.*}\" != \"${actual%%.*}\" && -z \"$expected_mac\" && -z \"$expected_sn\" ]]; then\n"
                f"  echo '[KEY][HOSTNAME-MISMATCH][ERROR] {candidate}: CSV={name}, switch='\"$actual_raw\"'; rejecting target' >&2\n"
                "  exit 42\n"
                "fi\n"
                "if [[ \"${expected%%.*}\" != \"${actual%%.*}\" ]]; then\n"
                f"  echo '[KEY][MAC-VERIFIED-HOSTNAME-TRANSITION][WARN] {candidate}: inventory={name}, switch='\"$actual_raw\"', eth0_mac='\"$remote_mac_raw\"', sn='\"$remote_sn\"', source={identity_source}' >&2\n"
                "fi\n"
                "mkdir -p ~/.ssh && chmod 700 ~/.ssh\n"
                f"grep -qxF '{self.ssh_key}' ~/.ssh/authorized_keys 2>/dev/null || echo '{self.ssh_key}' >> ~/.ssh/authorized_keys\n"
                "chmod 600 ~/.ssh/authorized_keys\n"
                f"mkdir -p '{remote_dir}'"
            )
            if fd_retry and self.cred_fd_reply is not None:
                res = self._cron_fd_ssh(f"{user}@{candidate}", ssh_options, remote_command)
            else:
                res = _run_cmd(
                    ["ssh", "-n", *ssh_options, f"{user}@{candidate}", remote_command],
                    stdin=subprocess.DEVNULL,
                    merge_stderr=True,
                )
            output = res.stdout or ""
            rc = res.returncode
            if not fd_retry and output.strip():
                for out_line in output.rstrip("\n").splitlines():
                    logs_buf.append(f"OUT:{out_line}\n")
            if rc == 0:
                ok_line = (
                    f"[KEY][OK]   {name} ({candidate})"
                    if candidate == host
                    else f"[KEY][OK][FALLBACK] {name} ({host} -> {candidate})"
                )
                logs_buf.append(f"OUT:{ok_line}\n")
                return 0, f"{name}|{candidate}", "", "".join(logs_buf)
            if rc == 42 or "[HOSTNAME-MISMATCH][ERROR]" in output:
                reason = "hostname identity mismatch"
                logs_buf.append(f"ERR:[KEY][IDENTITY-MISMATCH] {name} ({candidate}): {reason}\n")
                return 11, "", reason, "".join(logs_buf)
            if rc == 43 or "[ETH0-MAC-MISMATCH][ERROR]" in output:
                reason = "management MAC identity mismatch"
                logs_buf.append(f"ERR:[KEY][IDENTITY-MISMATCH] {name} ({candidate}): {reason}\n")
                return 11, "", reason, "".join(logs_buf)
            if rc == 44 or "[SN-MISMATCH][ERROR]" in output:
                reason = "hardware serial number identity mismatch"
                logs_buf.append(f"ERR:[KEY][IDENTITY-MISMATCH] {name} ({candidate}): {reason}\n")
                return 11, "", reason, "".join(logs_buf)
            if (
                "Permission denied" in output
                or "Authentication failed" in output
                or "Too many authentication failures" in output
            ):
                auth_failed = True

        ep_desc = f"{host} / {fallback}" if fallback else host
        if auth_failed:
            reason = "authentication rejected"
            logs_buf.append(f"ERR:[KEY][AUTH-FAILED] {name} ({ep_desc}): {reason}\n")
            return 10, "", reason, "".join(logs_buf)
        reason = "SSH transport or remote preparation failed"
        logs_buf.append(f"ERR:[KEY][UNREACHABLE] {name} ({ep_desc}): {reason}\n")
        return 11, "", reason, "".join(logs_buf)

    @staticmethod
    def _emit_console_records(records_text: str) -> None:
        for line in records_text.splitlines():
            if line.startswith("ERR:"):
                print(line[4:], file=sys.stderr, flush=True)
            elif line.startswith("OUT:"):
                print(line[4:], flush=True)

    def prepare_ssh_batch_resilient(
        self,
        entries: Sequence[str],
        user: str,
        remote_dir: str,
        ssh_options: Sequence[str],
        *,
        fd_retry: bool = False,
        mac_scope: str = "eth0",
    ) -> tuple[list[str], list[str], list[tuple[str, str]]]:
        clean_entries = [e for e in entries if e.strip() and not e.lstrip().startswith("#")]
        ready: list[str] = []
        auth_failed: list[str] = []
        unavailable: list[tuple[str, str]] = []
        if not clean_entries:
            return ready, auth_failed, unavailable

        eff_parallel = _resolve_max_parallel(MAX_PARALLEL)
        with ThreadPoolExecutor(max_workers=min(eff_parallel, len(clean_entries))) as pool:
            futs = [
                (
                    entry,
                    pool.submit(
                        self.prepare_ssh_host_resilient,
                        entry,
                        user,
                        remote_dir,
                        ssh_options,
                        fd_retry=fd_retry,
                        mac_scope=mac_scope,
                    ),
                )
                for entry in clean_entries
            ]
            for entry, fut in futs:
                rc, prepared_entry, reason, console_text = fut.result()
                self._emit_console_records(console_text)
                if rc == 0:
                    ready.append(prepared_entry)
                elif rc == 10:
                    auth_failed.append(entry)
                else:
                    unavailable.append((entry, reason))
        return ready, auth_failed, unavailable

    @staticmethod
    def _read_hidden_tty_password(prompt: str) -> Optional[str]:
        tty_fd: Optional[int] = None
        close_tty = False
        if os.isatty(0):
            tty_fd = 0
            out_fd = 1 if os.isatty(1) else 2
        else:
            try:
                tty_fd = os.open("/dev/tty", os.O_RDWR | getattr(os, "O_NOCTTY", 0))
                out_fd = tty_fd
                close_tty = True
            except OSError:
                return None

        old_attrs = None
        try:
            try:
                old_attrs = termios.tcgetattr(tty_fd)
                new_attrs = list(old_attrs)
                new_attrs[3] = new_attrs[3] & ~termios.ECHO
                termios.tcsetattr(tty_fd, termios.TCSANOW, new_attrs)
            except termios.error:
                old_attrs = None
            os.write(out_fd, prompt.encode("utf-8"))
            buf = bytearray()
            while True:
                ch = os.read(tty_fd, 1)
                if not ch:
                    return None if not buf else buf.decode("utf-8", errors="replace")
                if ch == b"\n":
                    break
                if ch != b"\r":
                    buf.extend(ch)
            return buf.decode("utf-8", errors="replace")
        except OSError:
            return None
        finally:
            if old_attrs is not None and tty_fd is not None:
                try:
                    termios.tcsetattr(tty_fd, termios.TCSANOW, old_attrs)
                except termios.error:
                    pass
            if tty_fd is not None:
                try:
                    os.write(out_fd, b"\n")
                except OSError:
                    pass
            if close_tty and tty_fd is not None:
                try:
                    os.close(tty_fd)
                except OSError:
                    pass

    def deploy_ssh_keys(
        self,
        hosts_list: list[str],
        label: str,
        user: str,
        remote_dir: str,
        extra_opts: Sequence[str] = (),
        *,
        mac_scope: str = "eth0",
        failure_sink: str = "result",
    ) -> tuple[bool, list[str]]:
        self.log(f"[KEY] ── {label}: validating key login and deploying shared key ──")
        ready, auth_failed, unavailable = self.prepare_ssh_batch_resilient(
            hosts_list,
            user,
            remote_dir,
            [*self.ssh_opts, *extra_opts],
            mac_scope=mac_scope,
        )

        if auth_failed:
            self.log(f"[KEY] WARN: {len(auth_failed)} {label} host(s) rejected public-key authentication")
        elif unavailable:
            self.log("[KEY] WARN: no authentication failures; password prompt skipped")

        has_cred_fd = self.args.credentials_fd is not None
        if auth_failed and has_cred_fd:
            if label != "UFM":
                r2, next_auth, u2 = self.prepare_ssh_batch_resilient(
                    auth_failed,
                    user,
                    remote_dir,
                    [*SSH_PASSWORD_OPTS, *extra_opts],
                    fd_retry=True,
                    mac_scope=mac_scope,
                )
                ready.extend(r2)
                unavailable.extend(u2)
                auth_failed = next_auth
        elif auth_failed and not (os.isatty(0) or os.isatty(1) or os.isatty(2)):
            self.log("[KEY] WARN: no interactive terminal for password authentication; affected hosts marked unavailable")
            unavailable.extend((entry, "authentication rejected") for entry in auth_failed)
            auth_failed = []

        if not has_cred_fd and auth_failed:
            if not self.create_ssh_askpass_helper():
                return False, hosts_list

        for attempt in (1, 2, 3):
            if has_cred_fd or not auth_failed:
                break
            prompt = f"{key_device_kind(label)} {user} 密码 (attempt {attempt}/3): "
            pw = self._read_hidden_tty_password(prompt)
            if pw is None:
                self.log("[KEY] WARN: could not read the switch password; remaining hosts marked unavailable")
                break
            if not pw:
                self.log("[KEY] WARN: empty password was not used")
                continue
            os.environ["MONITOR_SSH_PASSWORD"] = pw
            try:
                r2, next_auth, u2 = self.prepare_ssh_batch_resilient(
                    auth_failed,
                    user,
                    remote_dir,
                    [*SSH_PASSWORD_OPTS, *extra_opts],
                    mac_scope=mac_scope,
                )
            finally:
                os.environ.pop("MONITOR_SSH_PASSWORD", None)
            ready.extend(r2)
            unavailable.extend(u2)
            auth_failed = next_auth
            if auth_failed:
                self.log(f"[KEY] WARN: password attempt {attempt} still rejected for {len(auth_failed)} host(s)")

        for env_key in ("MONITOR_SSH_PASSWORD", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"):
            os.environ.pop(env_key, None)
        if self.askpass_file is not None:
            self.askpass_file.unlink(missing_ok=True)
            self.askpass_file = None

        if auth_failed:
            unavailable.extend((entry, "authentication rejected") for entry in auth_failed)

        # Preserve original input order for surviving hosts.
        ready_by_name = {row.split("|", 1)[0]: row for row in ready}
        ordered_ready = [
            ready_by_name[row.split("|", 1)[0]]
            for row in hosts_list
            if row.split("|", 1)[0] in ready_by_name
        ]

        reasons_list: list[str] = []
        for entry, reason in unavailable:
            if not entry.strip() or entry.lstrip().startswith("#"):
                continue
            dev_name = entry.split("|", 1)[0]
            reasons_list.append(f"{dev_name}: {reason}")
            if failure_sink == "log":
                self.log(f"[KEY] ERROR: {label} {dev_name}: {reason}")
            else:
                self.record_device_failure("ssh_prepare", entry, reason)
        self.key_failure_reasons = "; ".join(reasons_list)

        if unavailable:
            self.log(
                f"[KEY] WARN: {len(unavailable)} {label} host(s) unavailable; "
                f"continuing with {len(ordered_ready)} reachable host(s)"
            )
        if not ordered_ready:
            self.log(f"[KEY] WARN: no reachable {label} hosts remain; other device families continue")
            return True, []
        self.log(f"[KEY] ── {label}: done; prepared={len(ordered_ready)}, unavailable={len(unavailable)} ──")
        return True, ordered_ready

    @staticmethod
    def retain_prepared_hosts(dependent: Sequence[str], prepared: Sequence[str]) -> list[str]:
        by_name = {row.split("|", 1)[0]: row for row in prepared if row.strip()}
        out: list[str] = []
        for entry in dependent:
            if not entry.strip() or entry.lstrip().startswith("#"):
                continue
            name = entry.split("|", 1)[0]
            if name in by_name:
                out.append(by_name[name])
        return out

    def exclude_vx_from_spx(self, entries: Sequence[str], user: str) -> tuple[bool, list[str]]:
        started = time.monotonic()
        targets: list[tuple[str, str]] = []
        failed = False
        for entry in entries:
            if not entry.strip() or entry.lstrip().startswith("#"):
                continue
            parts = entry.split("|")
            name = parts[0] if parts[0] else (parts[1] if len(parts) > 1 else "")
            host = parts[1] if (len(parts) > 1 and parts[1]) else name
            if not valid_host_entry(name, host):
                self.log(f"[SPX] ERROR: unsafe hostname/IP entry during platform check: {name}|{host}")
                failed = True
                continue
            targets.append((name, host))
        if failed:
            return False, list(entries)

        def query(target: tuple[str, str]) -> str:
            _, host = target
            res = _run_cmd(
                [
                    "ssh",
                    "-n",
                    *self.ssh_opts,
                    f"{user}@{host}",
                    "nv show platform 2>/dev/null | awk '/system-type/ { print $NF; exit }'",
                ],
                stdin=subprocess.DEVNULL,
            )
            return "".join((res.stdout or "").split()) if res.returncode == 0 else ""

        parallel = min(len(targets), _resolve_max_parallel(MAX_PARALLEL))
        types = []
        if parallel:
            with ThreadPoolExecutor(max_workers=parallel) as pool:
                types = list(pool.map(query, targets))
        filtered: list[str] = []
        skipped = 0
        for (name, host), sys_type in zip(targets, types):
            if sys_type.upper() == "VX":
                self.log(f"[SPX][SKIP] {name} ({host}): system-type=VX; sw-link.sh is not applicable")
                skipped += 1
                continue
            if not sys_type:
                self.log(
                    f"[SPX][WARN] {name} ({host}): could not read system-type; keeping device in the sw-link.sh list"
                )
            filtered.append(f"{name}|{host}")
        self.log(f"[SPX] platform filter complete: eligible={len(filtered)}, skipped VX={skipped}, "
                 f"parallel={parallel}, elapsed={time.monotonic() - started:.2f}s")
        return True, filtered

    # ── Domain 5 & 7: Parallel Trigger, `15s/10s` Retrieval & Archive ─────────
    def run_parallel_action(
        self,
        entries: Sequence[str],
        action_fn: Callable[[str, str], subprocess.CompletedProcess[str]],
        operation: str = "collection",
    ) -> tuple[bool, list[str]]:
        if operation != "collection":
            print(f"[PARALLEL][REJECT] unsupported failure operation: {operation}", file=sys.stderr)
            return False, list(entries)
        unsafe = False
        valid_entries: list[tuple[str, str, str]] = []
        for entry in entries:
            if not entry.strip() or entry.lstrip().startswith("#"):
                continue
            parts = entry.split("|")
            name = parts[0] if parts[0] else (parts[1] if len(parts) > 1 else "")
            host = parts[1] if (len(parts) > 1 and parts[1]) else name
            if not valid_host_entry(name, host):
                print(f"[PARALLEL][REJECT] unsafe hostname/IP entry: {name}|{host}", file=sys.stderr)
                unsafe = True
                continue
            valid_entries.append((entry, name, host))

        successful_set: set[str] = set()
        if valid_entries:
            eff_parallel = _resolve_max_parallel(MAX_PARALLEL)
            with ThreadPoolExecutor(max_workers=min(eff_parallel, len(valid_entries))) as pool:
                futs = [(entry, name, host, pool.submit(action_fn, name, host)) for entry, name, host in valid_entries]
                for entry, name, host, fut in futs:
                    res = fut.result()
                    if res.returncode == 0:
                        successful_set.add(entry)
                    else:
                        if res.stderr:
                            sys.stderr.write(res.stderr)
                        print(f"[PARALLEL][FAIL] {name} ({host}, exit={res.returncode})", file=sys.stderr)
                        self.record_device_failure(operation, entry, f"command exit={res.returncode}")

        if unsafe:
            return False, list(entries)
        surviving = [e for e, _n, _h in valid_entries if e in successful_set]
        return True, surviving

    def retrieve_when_ready(
        self,
        entries: Sequence[str],
        user: str,
        remote_dir: str,
        ext: str,
        dest: Path,
        limit: int,
        label: str,
    ) -> tuple[bool, list[str]]:
        started = time.monotonic()
        pending = [e for e in entries if e.strip() and not e.lstrip().startswith("#")]
        ready_set: set[str] = set()
        unsafe = False

        first = min(self.retrieve_first_wait, limit)
        max_checks = (limit - first) // max(self.retrieve_poll, 1) + 1
        self.log(
            f"{label} waiting {first}s, then checking every {self.retrieve_poll}s for *.{ext} (at most {limit}s)"
        )
        self.progress("wait")
        _sleep(first)

        checks = 0
        while pending:
            checks += 1
            valid_round: list[tuple[str, str, str]] = []
            for entry in pending:
                parts = entry.split("|")
                name = parts[0] if parts[0] else (parts[1] if len(parts) > 1 else "")
                host = parts[1] if (len(parts) > 1 and parts[1]) else name
                if not valid_host_entry(name, host):
                    print(f"[PARALLEL][REJECT] unsafe hostname/IP entry: {name}|{host}", file=sys.stderr)
                    unsafe = True
                    continue
                valid_round.append((entry, name, host))

            def _fetch_one(name: str, host: str) -> bool:
                stage = Path(tempfile.mkdtemp(prefix=".fetch.", dir=str(dest)))
                copy_path = stage / f"{name}.{ext}"
                try:
                    res = _run_cmd(
                        ["scp", *self.ssh_opts, f"{user}@{host}:{remote_dir}/*.{ext}", str(copy_path)],
                        stdin=subprocess.DEVNULL,
                    )
                    if res.returncode != 0 or not copy_path.is_file() or copy_path.stat().st_size <= 0:
                        return False
                    if ext == "info":
                        content = copy_path.read_text(encoding="utf-8", errors="replace")
                        if re.search(r"^# Collect complete$", content, re.MULTILINE) is None:
                            return False
                    os.replace(copy_path, dest / f"{name}.{ext}")
                    return True
                finally:
                    copy_path.unlink(missing_ok=True)
                    try:
                        stage.rmdir()
                    except OSError:
                        pass

            round_ready: set[str] = set()
            if valid_round:
                eff_parallel = _resolve_max_parallel(MAX_PARALLEL)
                with ThreadPoolExecutor(max_workers=min(eff_parallel, len(valid_round))) as pool:
                    futs = [(entry, pool.submit(_fetch_one, name, host)) for entry, name, host in valid_round]
                    for entry, fut in futs:
                        if fut.result():
                            round_ready.add(entry)

            ready_set.update(round_ready)
            for received in round_ready:
                device = received.partition("|")[0].casefold()
                self._received_devices.setdefault(device,set()).add(ext)
            self.progress("collect")
            pending = [e for e in pending if e not in round_ready and valid_host_entry(
                e.split("|")[0] or e.split("|")[1], e.split("|")[1] if len(e.split("|")) > 1 and e.split("|")[1] else e.split("|")[0]
            )]
            if not pending:
                break
            if checks >= max_checks or (time.monotonic() - started) >= limit:
                break
            _sleep(self.retrieve_poll)

        for entry in pending:
            parts = entry.split("|")
            name = parts[0] if parts[0] else (parts[1] if len(parts) > 1 else "")
            host = parts[1] if (len(parts) > 1 and parts[1]) else name
            print(f"[PARALLEL][FAIL] {name} ({host}): no complete *.{ext} within {limit}s", file=sys.stderr)
            self.record_device_failure("collection", entry, f"no complete {ext} file within {limit}s")

        surviving = [e for e in entries if e in ready_set]
        return (not unsafe), surviving

    def archive_collection_dir(self, directory: Path, label: str) -> bool:
        archive = Path(f"{directory}.tar.gz")
        part = Path(f"{archive}.part")
        env = dict(os.environ, COPYFILE_DISABLE="1")
        res = _run_cmd(
            ["tar", "-czf", str(part), "-C", str(directory.parent), directory.name],
            env=env,
            stdin=subprocess.DEVNULL,
        )
        if res.returncode != 0:
            part.unlink(missing_ok=True)
            self.log(f"{label} ERROR: failed to create archive {archive}")
            return False
        if not part.is_file() or part.stat().st_size <= 0:
            part.unlink(missing_ok=True)
            self.log(f"{label} ERROR: archive is missing, empty or already exists (not replaced): {archive}")
            return False
        try:
            os.link(part, archive)
        except OSError:
            part.unlink(missing_ok=True)
            self.log(f"{label} ERROR: archive is missing, empty or already exists (not replaced): {archive}")
            return False
        part.unlink(missing_ok=True)
        shutil.rmtree(directory, ignore_errors=False)
        return True

    def merge_link_files_to_csv(self, directory: Path) -> Optional[Path]:
        csv_target = Path(f"{directory}.csv")
        part = Path(f"{csv_target}.part")
        link_files = sorted(p for p in directory.glob("*.link") if p.is_file())
        header_line: Optional[str] = None
        out_lines: list[str] = []
        for lf in link_files:
            for raw in lf.read_text(encoding="utf-8", errors="replace").splitlines():
                if header_line is None:
                    header_line = raw
                    out_lines.append(raw)
                elif raw != header_line:
                    out_lines.append(raw)
        try:
            part.write_text("".join(line + "\n" for line in out_lines), encoding="utf-8")
            os.link(part, csv_target)
        except OSError:
            part.unlink(missing_ok=True)
            self.log(f"ERROR: {csv_target} already exists or could not be written (not replaced)")
            return None
        finally:
            part.unlink(missing_ok=True)
        return csv_target

    def _compute_eth_subset_flag(self, env_scope: str, planned: Sequence[str]) -> bool:
        full_scope_skeys: set[str] = set()
        inventory = self.inventory_csv
        if (self.base / "project-files").is_dir():
            inventory = str(self.base / "project-files/02-devices_config.csv")
        if inventory and os.path.isfile(inventory):
            allowed = {"air"} if env_scope == "air" else {"eth", "eth_spx"}
            if self.area == "spx":
                from tools.device_identity import SPX_TYPES
                allowed = SPX_TYPES
            try:
                with open(inventory, encoding="utf-8-sig", newline="") as fh:
                    reader = csv.DictReader(fh)
                    if reader.fieldnames:
                        fmap = {c.strip().casefold(): c for c in reader.fieldnames if c}
                        hcol, tcol = fmap.get("hostname"), fmap.get("type")
                        if hcol and tcol:
                            for row in reader:
                                hval = str(row.get(hcol) or "").strip()
                                tval = str(row.get(tcol) or "").strip().casefold()
                                if hval and not hval.startswith("#") and tval in allowed:
                                    full_scope_skeys.add(hval.split(".", 1)[0].casefold())
            except Exception:
                pass
        planned_skeys = {name.split(".", 1)[0].casefold() for name in planned if name.strip()}
        return bool(self.device_selector.strip()) or bool(
            full_scope_skeys and not full_scope_skeys.issubset(planned_skeys)
        )

    def write_eth_collection_json(self, target_json: Path, round_ts: str, count: int) -> bool:
        now_local = _now_local().replace(microsecond=0)
        collected_iso = now_local.isoformat()
        collected_epoch = now_local.astimezone(timezone.utc).timestamp()
        env_scope = self.collection_env or "prod"
        servers = {row.partition("|")[0] for row in self.server_hosts}
        planned = [name for name in self.planned_devices if name not in servers]
        collected = [
            row.split("|", 1)[0].strip()
            for row in self.eth_hosts
            if row.strip() and not row.lstrip().startswith("#")
        ]
        collected_keys = {name.casefold() for name in collected}
        planned_by_key = {name.casefold(): name for name in planned}

        failures_map: dict[str, dict[str, list[str]]] = {}
        for h, op, reason in self.device_failures:
            k = h.strip().casefold()
            if k not in planned_by_key:
                continue
            rec = failures_map.setdefault(k, {"operations": [], "reasons": []})
            if op not in rec["operations"]:
                rec["operations"].append(op)
            if reason not in rec["reasons"]:
                rec["reasons"].append(reason)

        for name in planned:
            k = name.casefold()
            if k not in collected_keys and k not in failures_map:
                failures_map[k] = {"operations": ["collection"], "reasons": ["no info file collected"]}

        failed_devices = [
            {
                "hostname": planned_by_key[k],
                "operation": ",".join(sorted(v["operations"])),
                "reason": "; ".join(v["reasons"])[:1024],
            }
            for k, v in sorted(failures_map.items())
        ]
        planned_count = len(planned)
        failed_count = max(len(failed_devices), max(0, planned_count - count))
        partial = bool(failed_count > 0 or count < planned_count)
        state = "partial" if partial else "success"
        subset = self._compute_eth_subset_flag(env_scope, planned)

        cycle_info: object = round_ts
        if self.context_data is not None and self.context_data.get("identity"):
            cycle_info = self.context_data["identity"]

        doc = {
            "schema_version": 1,
            "plan_schema_version": 1,
            "environment": env_scope,
            "scope": env_scope,
            "cycle": cycle_info,
            "round_id": f"{round_ts}-{secrets.token_hex(4)}",
            "collector": "cron.sh",
            "collected_at": collected_iso,
            "collected_epoch": collected_epoch,
            "subset": subset,
            "partial": partial,
            "state": state,
            "planned_devices": planned,
            "planned_count": planned_count,
            "collected_devices": collected,
            "device_count": count,
            "failed_count": failed_count,
            "failed_devices": failed_devices,
        }
        target_json.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        self.eth_archive_full_complete = bool(not subset and not partial and failed_count == 0 and count > 0)
        return True

    def persist_eth_plan_snapshot(self, stamp_label: str, archive_file: str = "") -> bool:
        status_link = self.data_path("spx-status" if self.area == "spx" else "eth-status")
        if not status_link.is_dir():
            return True
        servers = {row.partition("|")[0] for row in self.server_hosts}
        planned = [name for name in self.planned_devices if name not in servers]
        if not planned:
            return True
        status_dir = status_link.resolve()
        plans_dir = status_dir / "plans"
        plans_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(status_dir, 0o750)
        os.chmod(plans_dir, 0o750)

        now_local = _now_local().replace(microsecond=0)
        collected_iso = now_local.isoformat()
        collected_epoch = now_local.astimezone(timezone.utc).timestamp()
        env_scope = self.collection_env or "prod"

        if archive_file and os.path.isfile(archive_file):
            arch_path = Path(archive_file).resolve()
            arch_sha = file_sha256(arch_path)
            with tarfile.open(arch_path, "r:gz") as tf:
                coll_m = next(
                    (m for m in tf.getmembers() if m.isfile() and Path(m.name).name == "collection.json"),
                    None,
                )
                meta = json.loads(tf.extractfile(coll_m).read().decode("utf-8")) if coll_m else {}  # type: ignore[union-attr]
            record = {
                "schema": "eth-collection-plan-v1",
                "environment": env_scope,
                "scope": env_scope,
                "cycle": meta.get("cycle", stamp_label),
                "round_id": meta.get("round_id", stamp_label),
                "collected_at": meta.get("collected_at", collected_iso),
                "collected_epoch": meta.get("collected_epoch"),
                "archive_name": arch_path.name,
                "archive_sha256": arch_sha,
                "subset": bool(meta.get("subset", False)),
                "partial": bool(meta.get("partial", False)),
                "state": str(meta.get("state") or "success"),
                "planned_devices": meta.get("planned_devices", planned),
                "planned_count": int(meta.get("planned_count", len(planned))),
                "device_count": int(meta.get("device_count", 0)),
                "failed_count": int(meta.get("failed_count", 0)),
                "failed_devices": meta.get("failed_devices", []),
            }
        else:
            subset = self._compute_eth_subset_flag(env_scope, planned)
            cycle_info: object = stamp_label
            if self.context_data is not None and self.context_data.get("identity"):
                cycle_info = self.context_data["identity"]
            record = {
                "schema": "eth-collection-plan-v1",
                "environment": env_scope,
                "scope": env_scope,
                "cycle": cycle_info,
                "round_id": f"{stamp_label}-{secrets.token_hex(4)}",
                "collected_at": collected_iso,
                "collected_epoch": collected_epoch,
                "archive_name": None,
                "archive_sha256": None,
                "subset": subset,
                "partial": False,
                "state": "failed",
                "planned_devices": planned,
                "planned_count": len(planned),
                "device_count": 0,
                "failed_count": len(planned),
            }

        def _atomic_write(dest: Path, data: bytes) -> None:
            tmp = dest.parent / f".{dest.name}.{secrets.token_hex(8)}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fchmod(stream.fileno(), 0o640)
                    os.fsync(stream.fileno())
                os.replace(tmp, dest)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise

        json_target = plans_dir / f"{stamp_label}.plan.json"
        txt_target = plans_dir / f"{stamp_label}.planned"
        _atomic_write(
            json_target,
            (json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )
        _atomic_write(txt_target, "".join(f"{h}\n" for h in planned).encode("utf-8"))
        self.eth_plan_record_file = str(json_target)
        self.eth_durable_planned_file = str(txt_target)
        return True

    def _run_switch_phase(
        self,
        hosts_attr: str,
        *,
        subdir: str,
        ts: str,
        label: str,
        log_pad: str,
        script_path: Path,
        script_name: str,
        user: str,
        remote_dir: str,
        ext: str,
        wait_limit: int,
        script_args: str = "",
    ) -> tuple[bool, Optional[Path], int]:
        """Shared deploy -> trigger -> retrieve pipeline for one switch info/link phase."""
        directory = self.data_path(subdir) / ts
        directory.mkdir(parents=True, exist_ok=True)
        self.log(f"{log_pad} ── start ── {ts}")

        self.log(f"{log_pad} deploying {script_name}")
        ok, surviving = self.run_parallel_action(
            getattr(self, hosts_attr),
            lambda _n, host: _run_cmd(
                ["scp", *self.ssh_opts, str(script_path), f"{user}@{host}:{remote_dir}/"],
                stdin=subprocess.DEVNULL,
            ),
            "collection",
        )
        setattr(self, hosts_attr, surviving)
        if not ok:
            self.log(f"{log_pad} ERROR: one or more deploys failed; skipping this phase")
            return False, None, 0
        if not surviving:
            self.log(f"{label} WARN: no device survived script deployment")
            shutil.rmtree(directory, ignore_errors=True)
            return True, None, 0

        self.log(f"{log_pad} triggering remote collection")
        parent_remote = remote_dir.rsplit("/", 1)[0] or "/"
        arg_tail = f" {script_args.strip()}" if script_args.strip() else ""
        remote_trigger = (
            f"cd {parent_remote} || exit 1\n"
            f"rm -f monitor/*.{ext}\n"
            f"test -s monitor/{script_name} || exit 1\n"
            f"nohup bash monitor/{script_name}{arg_tail} </dev/null >/dev/null 2>&1 &"
        )
        ok, surviving = self.run_parallel_action(
            surviving,
            lambda _n, host: _run_cmd(
                ["ssh", *self.ssh_opts, f"{user}@{host}", remote_trigger],
                stdin=subprocess.DEVNULL,
            ),
            "collection",
        )
        setattr(self, hosts_attr, surviving)
        if not ok:
            self.log(f"{log_pad} ERROR: one or more triggers failed; skipping wait/retrieval")
            return False, None, 0
        if not surviving:
            self.log(f"{label} WARN: no device survived collection trigger")
            shutil.rmtree(directory, ignore_errors=True)
            return True, None, 0

        ok, surviving = self.retrieve_when_ready(surviving, user, remote_dir, ext, directory, wait_limit, label)
        setattr(self, hosts_attr, surviving)
        if not ok:
            self.log(f"{log_pad} ERROR: unsafe host entry while retrieving *.{ext} files")
            return False, None, 0
        if not surviving:
            article = "an" if ext == "info" else "a"
            self.log(f"{label} WARN: no device returned {article} {ext} file")
            shutil.rmtree(directory, ignore_errors=True)
            return True, None, 0

        count = sum(1 for p in directory.glob(f"*.{ext}") if p.is_file())
        expected = len(surviving)
        self.log(f"{log_pad} collected {count} {ext} file(s)")
        if count != expected:
            self.log(f"{log_pad} ERROR: expected {expected} unique {ext} files, got {count}")
            return False, None, 0
        return True, directory, count

    def collect_servers(self) -> bool:
        """Collect a Linux snapshot over a single, key-only connection per server."""
        kind = self.server_kind
        script = self.base / f"{kind}-info.sh"
        destination = self.data_path(f"{kind}-info")
        def unavailable(reason):
            self.log(f"[{kind}] ERROR: {reason}")
            for entry in self.server_hosts:
                self.record_device_failure("collection", entry, reason)
            return False

        if not script.is_file() or not destination.is_dir():
            return unavailable("missing collector or output directory")
        directory = destination / _now_utc().strftime("%Y%m%d-%H%M")
        try:
            if os.path.lexists(f"{directory}.tar.gz"):
                raise FileExistsError(f"{directory}.tar.gz")
            directory.mkdir(mode=0o750)
        except OSError as exc:
            return unavailable(f"cannot create fresh server batch: {exc}")
        paired = False
        if kind == "bcm":
            project_master = self.base / "project-files/02-devices_config.csv"
            if project_master.is_file():
                with project_master.open(encoding="utf-8-sig", newline="") as stream:
                    paired = sum((row.get("type") or "").strip().casefold() == "server_bcm"
                                 for row in csv.DictReader(stream)) == 2
            else:
                paired = self.bcm_pair
        pair_arg = " --pair" if paired else ""
        # Only read the freshly published file on success. No wildcard or stale-file fallback.
        command = (
            'set -eu; umask 077; mkdir -p monitor; d=$(mktemp -d monitor/.snapshot.XXXXXXXX); '
            f'file="$d/{script.name}"; trap \'rm -f "$file"; rmdir "$d"\' EXIT; '
            f'cat > "$file"; bash "$file"{pair_arg}; cat "monitor/$(hostname).info"'
        )

        def fetch(name, ip):
            args = ["ssh", *self.ssh_opts, *UFM_ALIVE_OPTS, f"root@{ip}", command]
            try:
                with script.open("rb") as source:
                    res = _run_cmd(args, stdin=source, timeout=self.ufm_wait)
                if res.returncode:
                    return res
                text = res.stdout
                # Keep managed node identities entirely outside the self-identity check.
                local = text.partition("# Execute Command: cmsh")[0]
                valid, reason = self._verify_ufm_candidate_identity(name, local)
                if (not valid or not re.search(rf"(?im)^Server Type:\s*{kind}\s*$", text)
                        or not re.search(r"(?m)^# Collect complete$", text)):
                    return subprocess.CompletedProcess(args, 1, "", f"invalid {kind} snapshot: {reason}\n")
                (directory / f"{name}.info").write_text(text, encoding="utf-8")
                return res
            except (OSError, subprocess.TimeoutExpired) as exc:
                return subprocess.CompletedProcess(args, 1, "", f"{kind}: {type(exc).__name__}\n")

        ok, successful = self.run_parallel_action(self.server_hosts, fetch)
        if not successful or not ok:
            if not successful:
                directory.rmdir()
            return ok
        facts = {}
        for row in successful:
            name = row.partition("|")[0]
            self._received_devices.setdefault(name.casefold(), set()).add("info")
            facts[name] = ufm_interface_facts((directory / f"{name}.info").read_text(encoding="utf-8"), "")
        if not self.archive_collection_dir(directory, f"[{kind}]"):
            return False
        self.server_archive = f"{directory}.tar.gz"
        if not self.info_archive:
            self.info_archive = self.server_archive
        pointer = self.base / "project-files"
        if pointer.is_dir():
            try:
                merge_ufm_interfaces(pointer.resolve(), facts, self.log, source=kind)
            except (OSError, ValueError, csv.Error) as exc:
                self.log(f"[{kind}] WARN: 04-host-interfaces.csv not updated: {exc}")
        return True

    def collect_eth_info(self) -> bool:
        ts = f"{_now_utc().strftime('%Y%m%d-%H%M')}-{self.collection_env or 'prod'}"
        info_cat = "device" if self.category == "device" else "all"
        label = "[SPX]" if self.area == "spx" else "[ETH]"
        ok, directory, count = self._run_switch_phase(
            "eth_hosts",
            subdir="spx-info" if self.area == "spx" else "eth-info",
            ts=ts,
            label=label,
            log_pad=label,
            script_path=self.base / "sw-info.sh",
            script_name="sw-info.sh",
            user=ETH_SSH_USER,
            remote_dir=ETH_REMOTE_DIR,
            ext="info",
            wait_limit=self.eth_wait,
            script_args=f"--category {info_cat} --json-fast",
        )
        if not ok or directory is None:
            return ok
        if not self.write_eth_collection_json(directory / "collection.json", ts, count):
            return False
        if not self.archive_collection_dir(directory, label):
            return False
        self.eth_archive = f"{directory}.tar.gz"
        self.info_archive = self.eth_archive
        if not self.persist_eth_plan_snapshot(ts, self.eth_archive):
            return False
        self.log(f"{label} done → {self.eth_archive}")
        return True

    def collect_spx_link(self) -> bool:
        ts = _now_utc().strftime("%Y%m%d-%H%M")
        link_cat = "link" if self.category == "link" else "all"
        label = "[SPX]" if self.area == "spx" else "[ETH_SPX]"
        ok, directory, _count = self._run_switch_phase(
            "spx_hosts",
            subdir="spx-link" if self.area == "spx" else "eth_spx-link",
            ts=ts,
            label=label,
            log_pad=label,
            script_path=self.base / "sw-link.sh",
            script_name="sw-link.sh",
            user=ETH_SSH_USER,
            remote_dir=ETH_REMOTE_DIR,
            ext="link",
            wait_limit=self.spx_wait,
            script_args=f"--category {link_cat}",
        )
        if not ok or directory is None:
            return ok
        csv_path = self.merge_link_files_to_csv(directory)
        if csv_path is None:
            return False
        if not self.archive_collection_dir(directory, label):
            return False
        self.link_archive = f"{directory}.tar.gz"
        self.link_csv = str(csv_path)
        self.log(f"{label} done → {self.link_archive}  |  CSV → {self.link_csv}")
        return True

    def collect_ib_info(self) -> bool:
        ts = _now_utc().strftime("%Y%m%d-%H%M")
        info_cat = "device" if self.category == "device" else "all"
        ok, directory, _count = self._run_switch_phase(
            "ib_hosts",
            subdir="ib-info",
            ts=ts,
            label="[IB]",
            log_pad="[IB] ",
            script_path=self.base / "sw-info.sh",
            script_name="sw-info.sh",
            user=IB_SSH_USER,
            remote_dir=IB_REMOTE_DIR,
            ext="info",
            wait_limit=self.ib_wait,
            script_args=f"--category {info_cat} --json-fast",
        )
        if not ok or directory is None:
            return ok
        if not self.archive_collection_dir(directory, "[IB]"):
            return False
        self.info_archive = f"{directory}.tar.gz"
        self.ib_info_archive = self.info_archive
        self.log(f"[IB]  done → {self.info_archive}")
        return True

    def collect_ib_link(self) -> bool:
        ts = _now_utc().strftime("%Y%m%d-%H%M")
        link_cat = "link" if self.category == "link" else "all"
        ok, directory, _count = self._run_switch_phase(
            "ib_hosts",
            subdir="ib-link",
            ts=ts,
            label="[IBL]",
            log_pad="[IBL]",
            script_path=self.base / "sw-link.sh",
            script_name="sw-link.sh",
            user=IB_SSH_USER,
            remote_dir=IB_REMOTE_DIR,
            ext="link",
            wait_limit=self.ibl_wait,
            script_args=f"--category {link_cat}",
        )
        if not ok or directory is None:
            return ok
        csv_path = self.merge_link_files_to_csv(directory)
        if csv_path is None:
            return False
        if not self.archive_collection_dir(directory, "[IBL]"):
            return False
        self.link_archive = f"{directory}.tar.gz"
        self.link_csv = str(csv_path)
        self.log(f"[IBL] done → {self.link_archive}  |  CSV → {self.link_csv}")
        return True

    def collect_nv_info(self) -> bool:
        ts = _now_utc().strftime("%Y%m%d-%H%M")
        info_cat = "device" if self.category == "device" else "all"
        ok, directory, _count = self._run_switch_phase(
            "nv_hosts",
            subdir="nvsw-info",
            ts=ts,
            label="[NV]",
            log_pad="[NV] ",
            script_path=self.base / "sw-info.sh",
            script_name="sw-info.sh",
            user=NV_SSH_USER,
            remote_dir=NV_REMOTE_DIR,
            ext="info",
            wait_limit=self.nv_wait,
            script_args=f"--category {info_cat} --json-fast",
        )
        if not ok or directory is None:
            return ok
        if not self.archive_collection_dir(directory, "[NV]"):
            return False
        self.info_archive = f"{directory}.tar.gz"
        self.nv_info_archive = self.info_archive
        self.log(f"[NV]  done → {self.info_archive}")
        return True

    def collect_nv_link(self) -> bool:
        ts = _now_utc().strftime("%Y%m%d-%H%M")
        link_cat = "link" if self.category == "link" else "all"
        ok, directory, _count = self._run_switch_phase(
            "nv_hosts",
            subdir="nvsw-link",
            ts=ts,
            label="[NVL]",
            log_pad="[NVL]",
            script_path=self.base / "sw-link.sh",
            script_name="sw-link.sh",
            user=NV_SSH_USER,
            remote_dir=NV_REMOTE_DIR,
            ext="link",
            wait_limit=self.nvl_wait,
            script_args=f"--category {link_cat}",
        )
        if not ok or directory is None:
            return ok
        csv_path = self.merge_link_files_to_csv(directory)
        if csv_path is None:
            return False
        if not self.archive_collection_dir(directory, "[NVL]"):
            return False
        self.link_archive = f"{directory}.tar.gz"
        self.link_csv = str(csv_path)
        self.nvl_link_csv = str(csv_path)
        self.log(f"[NVL] done → {self.link_archive}  |  CSV → {self.link_csv}")
        return True

    # ── Domain 6: Complete UFM State Machine ──────────────────────────────────
    def ufm_ssh(self, host: str, remote_cmd: str) -> subprocess.CompletedProcess[str]:
        return _run_cmd(
            ["ssh", *self.ssh_opts, *UFM_ALIVE_OPTS, f"{UFM_SSH_USER}@{host}", remote_cmd],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )

    @staticmethod
    def _ufm_vip_id_probe_cmd() -> str:
        return (
            "printf 'vip_hostname=%s\\n' \"$(hostname 2>/dev/null || true)\"\n"
            "printf 'vip_short_hostname=%s\\n' \"$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)\"\n"
            "_vip_sn=''\n"
            "if [ -r \"${UFM_INFO_DMI_SERIAL:-/sys/class/dmi/id/product_serial}\" ]; then\n"
            "  _vip_sn=$(head -n 1 \"${UFM_INFO_DMI_SERIAL:-/sys/class/dmi/id/product_serial}\" 2>/dev/null | tr -d '\\r' || true)\n"
            "fi\n"
            "if [ -z \"$_vip_sn\" ] && command -v dmidecode >/dev/null 2>&1; then\n"
            "  _vip_sn=$(dmidecode -s system-serial-number 2>/dev/null | head -n 1 | tr -d '\\r' || true)\n"
            "fi\n"
            "printf 'vip_serial=%s\\n' \"$_vip_sn\"\n"
            "ip -br link"
        )

    @classmethod
    def _extract_ufm_self_identity_evidence(cls, text: str) -> tuple[set[str], set[str], set[str]]:
        serials: set[str] = set()
        short_keys: set[str] = set()
        device_fqdns: set[str] = set()

        m_first_cmd = re.search(r"^# Execute Command:", text, re.MULTILINE)
        header_text = text[: m_first_cmd.start()] if m_first_cmd else text

        for pat_sn in (
            r"^Serial(?:\s+Number)?\s*:\s*(.*)$",
            r"^(?:vip_)?serial\s*=\s*(.*)$",
        ):
            for m_sn in re.finditer(pat_sn, header_text, re.IGNORECASE | re.MULTILINE):
                norm = _normalize_observed_sn(m_sn.group(1))
                if norm:
                    serials.add(norm)
        for m_dmi in re.finditer(
            r"^# Execute Command:\s*dmidecode -s system-serial-number\s*\n#+\s*\n([^\r\n]+)",
            text,
            re.MULTILINE,
        ):
            norm = _normalize_observed_sn(m_dmi.group(1))
            if norm:
                serials.add(norm)

        for m_dev in re.finditer(r"^Device:\s*(\S+)", header_text, re.IGNORECASE | re.MULTILINE):
            raw_dev = m_dev.group(1).strip().rstrip(".")
            if raw_dev and _HOSTNAME_ENTRY_RE.fullmatch(raw_dev):
                skey = _short_key_token(raw_dev)
                if skey:
                    short_keys.add(skey)
                if "." in raw_dev:
                    device_fqdns.add(raw_dev.casefold())

        for pat_host, capture_fqdn in (
            (r"^Short Host:\s*(\S+)", False),
            (r"^(?:vip_)?short_hostname\s*=\s*(\S+)", False),
            (r"^(?:vip_|exec_node_)?hostname\s*=\s*(\S+)", True),
        ):
            for m_host in re.finditer(pat_host, header_text, re.IGNORECASE | re.MULTILINE):
                raw_h = m_host.group(1).strip().rstrip(".")
                if raw_h and _HOSTNAME_ENTRY_RE.fullmatch(raw_h):
                    skey = _short_key_token(raw_h)
                    if skey:
                        short_keys.add(skey)
                    if capture_fqdn and "." in raw_h:
                        device_fqdns.add(raw_h.casefold())

        if not short_keys:
            for m_legacy in re.finditer(
                r"^# Execute Command:\s*hostname(?:\s+-s)?\s*\n#+\s*\n(\S+)",
                text,
                re.IGNORECASE | re.MULTILINE,
            ):
                raw_leg = m_legacy.group(1).strip().rstrip(".")
                if raw_leg and _HOSTNAME_ENTRY_RE.fullmatch(raw_leg):
                    skey = _short_key_token(raw_leg)
                    if skey:
                        short_keys.add(skey)
                    if "." in raw_leg:
                        device_fqdns.add(raw_leg.casefold())

        return serials, short_keys, device_fqdns

    @classmethod
    def _extract_ufm_remote_identities(cls, text: str) -> tuple[set[str], set[str]]:
        serials, short_keys, _fqdns = cls._extract_ufm_self_identity_evidence(text)
        return serials, short_keys

    def _verify_ufm_candidate_identity(self, name: str, text: str) -> tuple[bool, str]:
        mac = self.inventory_mac(name)
        sn = self.inventory_sn(name)
        if mac == "invalid":
            return False, "eth0_mac 格式无效"
        if sn == "invalid":
            return False, "sn 格式无效"
        has_mac = bool(_COLON_MAC_RE.fullmatch(mac))
        has_sn = bool(sn)
        serials, short_keys, device_fqdns = self._extract_ufm_self_identity_evidence(text)
        if len(short_keys) > 1:
            return False, f"本机 hostname 字段冲突 ({', '.join(sorted(short_keys))})"
        if len(serials) > 1:
            return False, f"本机 SN 字段冲突 ({', '.join(sorted(serials))})"
        if has_mac and mac.lower() not in text.lower():
            return False, f"MAC 不符 (expected={mac})"
        if has_sn and sn not in serials:
            got_sn = next(iter(sorted(serials)), "")
            return False, f"SN 不符 (expected={sn}, remote={got_sn or '<empty>'})"
        if not has_mac and not has_sn:
            want_short = _short_key_token(name)
            if not want_short or want_short not in short_keys:
                got_short = next(iter(sorted(short_keys)), "")
                return False, f"hostname 不符 (expected={want_short}, remote={got_short or '<empty>'})"
            norm_target = name.strip().rstrip(".").casefold()
            configured_ufms = {
                row.split("|", 1)[0].strip().rstrip(".").casefold()
                for row in (*self.ufm_candidates, *self.ufm_hosts, *self.server_hosts)
                if row.strip() and not row.lstrip().startswith("#") and row.split("|", 1)[0].strip()
            }
            other_ufm_fqdns = {u for u in configured_ufms if u != norm_target and "." in u}
            if device_fqdns and any(fq in other_ufm_fqdns for fq in device_fqdns):
                return False, f"hostname FQDN 归属其他 UFM (expected={name}, remote={next(iter(sorted(device_fqdns)))})"
            same_short_ufms = [u for u in configured_ufms if _short_key_token(u) == want_short]
            if len(same_short_ufms) > 1 and norm_target not in device_fqdns:
                got_fqdn = next(iter(sorted(device_fqdns)), next(iter(sorted(short_keys)), ""))
                return False, f"同短名跨网域 UFM FQDN 不符 (expected={name}, remote={got_fqdn or '<empty>'})"
        return True, "ok"

    def ufm_vip_holder(self, text: str) -> Optional[tuple[str, str]]:
        matches: list[tuple[str, str]] = []
        for row in self.ufm_candidates:
            if not row.strip():
                continue
            parts = row.split("|")
            name = parts[0]
            host = parts[1] if len(parts) > 1 else ""
            ok, _why = self._verify_ufm_candidate_identity(name, text)
            if ok:
                if not valid_host_entry(name, host):
                    return None
                matches.append((name, host))
        if len(matches) != 1:
            return None
        return matches[0]

    def ufm_discard(self, raw_path: Path | str) -> bool:
        path_str = str(raw_path or "")
        info_prefix = f"{self.base}/ufm-info/"
        ibdiag_prefix = f"{self.base}/ufm-ibdiagnet/"
        if not (
            (path_str.startswith(info_prefix) and len(path_str) > len(info_prefix))
            or (path_str.startswith(ibdiag_prefix) and len(path_str) > len(ibdiag_prefix))
        ):
            self.log(
                f"[UFM] WARN: refusing to remove {path_str or '<empty>'} outside the UFM data directories"
            )
            return False
        if ".." in path_str or not str(self.base):
            return False
        Path(path_str).unlink(missing_ok=True)
        return True

    def ufm_vip(self) -> tuple[int, str]:
        global_path = self.data_path("01-global.yaml")
        if not global_path.is_file():
            return 2, ""
        try:
            if str(self.base) not in sys.path:
                sys.path.insert(0, str(self.base))
            import yaml

            data = yaml.safe_load(global_path.read_text(encoding="utf-8")) or {}
            for item in data.get("servers") or []:
                ufm = item.get("ufm") if isinstance(item, dict) else None
                if isinstance(ufm, dict) and ufm.get("vip"):
                    vip = str(ipaddress.IPv4Address(str(ufm["vip"]).strip()))
                    return 0, vip
            return 0, ""
        except Exception:
            return 1, ""

    def ufm_ha_start(self) -> bool:
        self.ufm_ha_vip = ""
        self.ufm_ha_node = ""
        self.ufm_ha_host = ""
        if self.ufm_partial_selection:
            self.log("[UFM] SKIPPED: 名单只含 HA 两台中的一台，不采集 HA 状态，不登录 VIP")
            return True
        rc, vip = self.ufm_vip()
        if rc == 2:
            self.log(
                f"[UFM] ERROR: {self.base}/01-global.yaml 不存在：global 链接应由 setup 预先创建；不采集 HA 状态"
            )
            return False
        if rc != 0 or not vip:
            self.log("[UFM] SKIPPED: global 中没有 servers.ufm.vip，不采集 HA 状态")
            return True

        vip_id_probe = self._ufm_vip_id_probe_cmd()
        probe = self.ufm_ssh(vip, vip_id_probe)
        if probe.returncode != 0:
            out = probe.stdout or ""
            if re.search(r"timed out|no route|refused|unreachable", out, re.IGNORECASE):
                self.log(f"[UFM] SKIPPED: VIP {vip} 无应答（HA 未就绪），不采集 HA 状态")
                return True
            last = (out.strip().splitlines() or [""])[-1]
            self.log(f"[UFM] ERROR: 登录 VIP {vip} 失败: {last}")
            return False

        holder = self.ufm_vip_holder(probe.stdout or "")
        if holder is None:
            self.log(f"[UFM] ERROR: VIP {vip} 所在设备不是 ib.csv 中的 UFM（管理口 MAC 不符，或 SN/hostname 不符），HA 状态不收录")
            return False

        ufm_info_sh = self.base / "ufm-info.sh"
        parent_remote = UFM_REMOTE_DIR.rsplit("/", 1)[0] or "/"
        r1 = self.ufm_ssh(vip, f"mkdir -p {UFM_REMOTE_DIR}/ha && rm -f {UFM_REMOTE_DIR}/*.ha")
        if r1.returncode != 0:
            last = ((r1.stdout or "").strip().splitlines() or [""])[-1]
            self.log(f"[UFM] ERROR: 在 VIP {vip} 上部署或启动 ufm-info.sh --ha 失败: {last}")
            return False
        r2 = _run_cmd(
            ["scp", *self.ssh_opts, *UFM_ALIVE_OPTS, str(ufm_info_sh), f"{UFM_SSH_USER}@{vip}:{UFM_REMOTE_DIR}/ha/"],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )
        if r2.returncode != 0:
            last = ((r2.stdout or "").strip().splitlines() or [""])[-1]
            self.log(f"[UFM] ERROR: 在 VIP {vip} 上部署或启动 ufm-info.sh --ha 失败: {last}")
            return False
        r3 = self.ufm_ssh(
            vip,
            f"cd {parent_remote} || exit 1\n"
            "test -s monitor/ha/ufm-info.sh || exit 1\n"
            "nohup bash monitor/ha/ufm-info.sh --ha </dev/null >/dev/null 2>&1 &\n"
            f"{vip_id_probe}",
        )
        if r3.returncode != 0:
            last = ((r3.stdout or "").strip().splitlines() or [""])[-1]
            self.log(f"[UFM] ERROR: 在 VIP {vip} 上部署或启动 ufm-info.sh --ha 失败: {last}")
            return False

        launch_holder = self.ufm_vip_holder(r3.stdout or "")
        if launch_holder is None:
            self.log(f"[UFM] ERROR: VIP {vip} 所在设备不是 ib.csv 中的 UFM（管理口 MAC 不符，或 SN/hostname 不符），HA 状态不收录")
            return False
        holder = launch_holder
        self.ufm_ha_vip = vip
        self.ufm_ha_node, self.ufm_ha_host = holder
        self.log(
            f"[UFM] HA state: started on {self.ufm_ha_node} (VIP {vip})；"
            f"之后经 {self.ufm_ha_host} 取回，VIP 中途切换不影响"
        )
        return True

    def ufm_info_start(self) -> bool:
        self.ufm_triggered = []
        self.ufm_info_dir = None
        if not (self.data_path("ufm-info")).is_dir():
            self.log(
                f"[UFM] ERROR: {self.base}/ufm-info 不存在：UFM 数据目录链接应由 setup 预先创建；本次不采集 UFM"
            )
            return False
        ufm_info_sh = self.base / "ufm-info.sh"
        if not ufm_info_sh.is_file() or ufm_info_sh.stat().st_size <= 0:
            self.log(f"[UFM] ERROR: missing collector {ufm_info_sh}")
            return False

        ts = _now_utc().strftime("%Y%m%d-%H%M")
        info_dir = self.data_path("ufm-info") / ts
        try:
            info_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            return False
        self.ufm_info_dir = info_dir
        self.log(f"[UFM] ── info start ── {ts}")

        failed = False
        parent_remote = UFM_REMOTE_DIR.rsplit("/", 1)[0] or "/"
        for row in self.ufm_hosts:
            if not row.strip() or row.lstrip().startswith("#"):
                continue
            parts = row.split("|")
            name = parts[0]
            host = parts[1] if len(parts) > 1 else ""
            mac = self.inventory_mac(name)
            sn = self.inventory_sn(name)
            if not valid_host_entry(name, host):
                self.log(f"[UFM][REJECT] unsafe hostname/IP entry: {name}|{host}")
                failed = True
                continue
            if mac == "invalid":
                self.log(f"[UFM] ERROR: {name} ({host}): ib.csv 的 eth0_mac 格式无效，无法核对身份，跳过")
                failed = True
                continue
            if sn == "invalid":
                self.log(f"[UFM] ERROR: {name} ({host}): ib.csv 的 sn 格式无效，无法核对身份，跳过")
                failed = True
                continue
            r1 = self.ufm_ssh(
                host,
                f"mkdir -p {UFM_REMOTE_DIR} && rm -rf {UFM_REMOTE_DIR}/ufm-obs "
                f"&& rm -f {UFM_REMOTE_DIR}/*.info {UFM_REMOTE_DIR}/*.ufm-obs.tgz",
            )
            if r1.returncode != 0:
                last = ((r1.stdout or "").strip().splitlines() or [""])[-1]
                self.log(f"[UFM] ERROR: {name} ({host}): 部署或启动 ufm-info.sh 失败: {last}")
                failed = True
                continue
            r2 = _run_cmd(
                ["scp", *self.ssh_opts, *UFM_ALIVE_OPTS, str(ufm_info_sh), f"{UFM_SSH_USER}@{host}:{UFM_REMOTE_DIR}/"],
                stdin=subprocess.DEVNULL,
                merge_stderr=True,
            )
            if r2.returncode != 0:
                last = ((r2.stdout or "").strip().splitlines() or [""])[-1]
                self.log(f"[UFM] ERROR: {name} ({host}): 部署或启动 ufm-info.sh 失败: {last}")
                failed = True
                continue
            r3 = self.ufm_ssh(
                host,
                f"cd {parent_remote} || exit 1\n"
                "test -s monitor/ufm-info.sh || exit 1\n"
                "nohup bash monitor/ufm-info.sh </dev/null >/dev/null 2>&1 &",
            )
            if r3.returncode != 0:
                last = ((r3.stdout or "").strip().splitlines() or [""])[-1]
                self.log(f"[UFM] ERROR: {name} ({host}): 部署或启动 ufm-info.sh 失败: {last}")
                failed = True
                continue
            self.ufm_triggered.append((name, host, mac))

        if not self.ufm_ha_start():
            failed = True
        self.ufm_info_started = time.monotonic()
        return not failed

    def ufm_ha_fetch(self) -> bool:
        if not self.ufm_ha_vip or self.ufm_info_dir is None:
            return True
        node = self.ufm_ha_node
        host = self.ufm_ha_host
        part = self.ufm_info_dir / ".vip.ha.part"
        max_checks = max(1, (self.ufm_wait - self.retrieve_first_wait) // max(self.retrieve_poll, 1) + 1)
        checks = 0
        while True:
            chk = self.ufm_ssh(host, f"ls {UFM_REMOTE_DIR}/*.ha")
            if chk.returncode == 0:
                break
            checks += 1
            if checks >= max_checks or (time.monotonic() - self.ufm_info_started) >= self.ufm_wait:
                self.log(f"[UFM] ERROR: {self.ufm_wait}s 内 {node} ({host}) 上没有生成 HA 状态")
                return False
            _sleep(self.retrieve_poll)

        mac = self.inventory_mac(node)
        res = _run_cmd(
            ["scp", *self.ssh_opts, *UFM_ALIVE_OPTS, f"{UFM_SSH_USER}@{host}:{UFM_REMOTE_DIR}/*.ha", str(part)],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )
        if res.returncode != 0 or not part.is_file():
            last = ((res.stdout or "").strip().splitlines() or [""])[-1]
            self.log(f"[UFM] ERROR: 从 {node} ({host}) 取回 HA 状态失败或不完整: {last}")
            self.ufm_discard(part)
            return False
        content = part.read_text(encoding="utf-8", errors="replace")
        if re.search(r"^# Collect complete$", content, re.MULTILINE) is None:
            last = ((res.stdout or "").strip().splitlines() or [""])[-1]
            self.log(f"[UFM] ERROR: 从 {node} ({host}) 取回 HA 状态失败或不完整: {last}")
            self.ufm_discard(part)
            return False
        id_ok, id_reason = self._verify_ufm_candidate_identity(node, content)
        if _HOSTNAME_ENTRY_RE.fullmatch(node) is None or not id_ok:
            self.log(
                f"[UFM] ERROR: 从 {host} 取回的 HA 状态身份核验失败（{node} MAC/SN/hostname 不符：{id_reason}），不收录"
            )
            self.ufm_discard(part)
            return False
        try:
            os.replace(part, self.ufm_info_dir / f"{node}.ha")
        except OSError:
            self.ufm_discard(part)
            return False
        self.log(f"[UFM] HA state from {node} (VIP {self.ufm_ha_vip}) collected")
        return True

    def _fetch_ufm_obs_from_node(self, name: str, host: str) -> None:
        if self.ufm_info_dir is None or not self.ufm_info_dir.is_dir():
            return
        obs_chk = self.ufm_ssh(host, f"ls {UFM_REMOTE_DIR}/*.ufm-obs.tgz 2>/dev/null")
        if obs_chk.returncode != 0 or ".ufm-obs.tgz" not in (obs_chk.stdout or ""):
            return
        part_tgz = self.ufm_info_dir / f".{name}.ufm-obs.tgz.part"
        res = _run_cmd(
            [
                "scp",
                *self.ssh_opts,
                *UFM_ALIVE_OPTS,
                f"{UFM_SSH_USER}@{host}:{UFM_REMOTE_DIR}/*.ufm-obs.tgz",
                str(part_tgz),
            ],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )
        if res.returncode != 0 or not part_tgz.is_file() or part_tgz.stat().st_size <= 0:
            self.ufm_discard(part_tgz)
            self.log(f"[UFM] WARN: {name} ({host}): 取回 ufm-obs 原始包失败，跳过 OBS-1 附加快照")
            return
        stage_dir = (self.ufm_info_dir / ".ufm-obs-raw" / name).resolve()
        max_extract_bytes = UFM_OBS_MAX_EXTRACT_BYTES
        max_member_bytes = UFM_OBS_MAX_MEMBER_BYTES
        extracted_bytes = 0
        try:
            stage_dir.mkdir(parents=True, exist_ok=True)
            with tarfile.open(part_tgz, "r:gz") as tf:
                for member in tf.getmembers():
                    if not member.isfile() or member.issym() or member.islnk():
                        continue
                    rel_parts = [p for p in Path(member.name).parts if p not in ("", ".")]
                    if not rel_parts or any(p == ".." for p in rel_parts):
                        raise ValueError(f"unsafe tar member path: {member.name!r}")
                    declared_size = max(0, int(member.size))
                    if declared_size > max_member_bytes:
                        raise ValueError(f"ufm-obs member exceeds 256 MiB limit: {member.name!r}")
                    if extracted_bytes + declared_size > max_extract_bytes:
                        raise ValueError("ufm-obs raw bundle exceeds 1 GiB limit")
                    src_fh = tf.extractfile(member)
                    if src_fh is None:
                        continue
                    dst_path = (stage_dir / Path(*rel_parts)).resolve()
                    if stage_dir not in dst_path.parents:
                        raise ValueError(f"tar member escapes staging dir: {member.name!r}")
                    dst_path.parent.mkdir(parents=True, exist_ok=True)
                    member_written = 0
                    with dst_path.open("wb") as out_fh:
                        while True:
                            chunk = src_fh.read(1024 * 1024)
                            if not chunk:
                                break
                            member_written += len(chunk)
                            if member_written > max_member_bytes:
                                raise ValueError(f"ufm-obs member exceeds 256 MiB limit: {member.name!r}")
                            if extracted_bytes + member_written > max_extract_bytes:
                                raise ValueError("ufm-obs raw bundle exceeds 1 GiB limit")
                            out_fh.write(chunk)
                    extracted_bytes += max(declared_size, member_written)
        except Exception as exc:
            shutil.rmtree(stage_dir, ignore_errors=True)
            self.log(f"[UFM] WARN: {name} ({host}): 解包 ufm-obs 失败 ({exc})")
        finally:
            self.ufm_discard(part_tgz)

    def _normalize_ufm_obs_in_dir(self, info_dir: Path) -> None:
        raw_root = info_dir / ".ufm-obs-raw"
        target_obs = info_dir / "ufm-obs"
        raw_src: Optional[Path] = None
        temp_raw_copy: Optional[Path] = None
        try:
            if raw_root.is_dir():
                subdirs = sorted(p for p in raw_root.iterdir() if p.is_dir())
                chosen: Optional[Path] = None
                if self.ufm_ha_node and (raw_root / self.ufm_ha_node).is_dir():
                    chosen = raw_root / self.ufm_ha_node
                elif subdirs:
                    chosen = subdirs[0]
                if chosen is not None:
                    raw_src = (chosen / "ufm-obs") if (chosen / "ufm-obs").is_dir() else chosen
            elif target_obs.is_dir() and not (target_obs / "obs-manifest.json").is_file():
                temp_raw_copy = info_dir / ".ufm-obs-prestaged"
                shutil.move(str(target_obs), str(temp_raw_copy))
                raw_src = temp_raw_copy

            if raw_src is None:
                return

            tools_dir = str(self.http_root / "tools")
            if tools_dir not in sys.path:
                sys.path.insert(0, tools_dir)
            try:
                from tools import ufm_rest_snapshot as _ufm_snap  # type: ignore[import-not-found]
            except ImportError:
                import ufm_rest_snapshot as _ufm_snap  # type: ignore[import-not-found,no-redef]
            _ufm_snap.normalize_obs_dir(raw_src, target_obs)
            self.log(f"[UFM] ufm-obs normalized into {target_obs.name}/")
        except Exception as exc:
            self.log(f"[UFM] WARN: ufm-obs 归一化跳过 ({exc})")
        finally:
            shutil.rmtree(raw_root, ignore_errors=True)
            if temp_raw_copy is not None:
                shutil.rmtree(temp_raw_copy, ignore_errors=True)

    def ufm_info_fetch(self) -> bool:
        if self.ufm_info_dir is None or not self.ufm_info_dir.is_dir():
            return False
        pending = list(self.ufm_triggered)
        verified: dict[str, str] = {}
        output = self.ufm_info_dir.resolve().parent
        elapsed = time.monotonic() - self.ufm_info_started
        if elapsed < self.retrieve_first_wait:
            _sleep(max(0, int(self.retrieve_first_wait - int(elapsed))))
        max_checks = max(1, (self.ufm_wait - self.retrieve_first_wait) // max(self.retrieve_poll, 1) + 1)
        checks = 0
        failed = False
        while pending:
            checks += 1
            still: list[tuple[str, str, str]] = []
            for name, host, mac in pending:
                snapshot = self.ufm_info_dir / f"{name}.info"
                if self.ufm_ssh(host, f"ls {UFM_REMOTE_DIR}/*.info").returncode != 0:
                    still.append((name, host, mac))
                    continue
                res = _run_cmd(
                    [
                        "scp",
                        *self.ssh_opts,
                        *UFM_ALIVE_OPTS,
                        f"{UFM_SSH_USER}@{host}:{UFM_REMOTE_DIR}/*.info",
                        str(snapshot),
                    ],
                    stdin=subprocess.DEVNULL,
                    merge_stderr=True,
                )
                if res.returncode != 0 or not snapshot.is_file():
                    last = ((res.stdout or "").strip().splitlines() or [""])[-1]
                    self.log(f"[UFM] ERROR: {name} ({host}): 取回 ufm-info 快照失败: {last}")
                    self.ufm_discard(snapshot)
                    failed = True
                    continue
                text = snapshot.read_text(encoding="utf-8", errors="replace")
                id_ok, id_reason = self._verify_ufm_candidate_identity(name, text)
                if not id_ok or re.search(r"^# Collect complete$", text, re.MULTILINE) is None:
                    self.log(
                        f"[UFM] ERROR: {name} ({host}): 快照身份核验失败（MAC/SN/hostname 不符：{id_reason}）或不完整："
                        "连到的可能不是这台 UFM，不收录"
                    )
                    self.ufm_discard(snapshot)
                    failed = True
                    continue
                verified[name] = text
                self.log(f"[UFM] {name} ({host}): snapshot collected")
                self._fetch_ufm_obs_from_node(name, host)
            pending = still
            if not pending:
                break
            if checks >= max_checks or (time.monotonic() - self.ufm_info_started) >= self.ufm_wait:
                break
            _sleep(self.retrieve_poll)

        for name, host, _mac in pending:
            self.log(f"[UFM] ERROR: {name} ({host}): {self.ufm_wait}s 内没有生成 ufm-info 快照")
            failed = True

        if not self.ufm_ha_fetch():
            failed = True

        count = sum(1 for p in self.ufm_info_dir.glob("*.info") if p.is_file())
        if count == 0:
            for ha_file in self.ufm_info_dir.glob("*.ha"):
                self.ufm_discard(ha_file)
            shutil.rmtree(self.ufm_info_dir / ".ufm-obs-raw", ignore_errors=True)
            shutil.rmtree(self.ufm_info_dir / "ufm-obs", ignore_errors=True)
            try:
                self.ufm_info_dir.rmdir()
            except OSError:
                pass
            self.log("[UFM] ERROR: 没有取回任何 UFM 快照")
            return False

        self._normalize_ufm_obs_in_dir(self.ufm_info_dir)
        if not self.archive_collection_dir(self.ufm_info_dir, "[UFM]"):
            return False
        self.ufm_collected = True
        self.ufm_info_archive = f"{self.ufm_info_dir}.tar.gz"
        # Write only for live collection, after archival, in the project owning both setup links.
        try:
            project = output.parent.parent.parent
            if (output == project / "99-output-monitor/infiniband/ufm-info"
                    and self._ufm_project_inventory(project)):
                rc, vip = self.ufm_vip()
                if rc:
                    raise ValueError("cannot establish UFM VIP from 01-global.yaml")
                merge_ufm_interfaces(project, {n: ufm_interface_facts(t, vip) for n, t in verified.items()}, self.log)
        except (OSError, ValueError, csv.Error, ImportError) as exc:
            self.log(f"[UFM] WARN: 04-host-interfaces.csv not updated: {exc}")
        self.log(f"[UFM] done → {self.ufm_info_archive} ({count} UFM)")
        return not failed

    def ufm_ibdiag_error(self, message: str) -> None:
        self.ufm_run_status = "failed"
        self.ufm_run_reason = message
        self.log(f"[UFM-IBDIAG] ERROR: {message}")

    def ufm_ibdiag_skip(self, message: str) -> None:
        self.ufm_run_status = "skipped"
        self.ufm_run_reason = message
        self.log(f"[UFM-IBDIAG] SKIPPED: {message}")

    def ufm_ibdiag_state(self) -> dict[str, int]:
        try:
            lines = Path(self.ufm_ibdiag_state_path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return {}
        state = {}
        for line in lines:
            key, _, value = line.partition("=")
            if key == "scan_round" and re.fullmatch(r"[0-9]{1,20}", value):
                state[key] = int(value)
            if key in {"failures", "since_probe", "last_rc", "last_duration", "last_timeout",
                       "last_success_duration", "next_timeout", "success_seq"} and re.fullmatch(r"[0-9]{1,10}", value.strip()):
                state[key] = int(value)
        return state

    def configure_ibdiag_timing(self) -> None:
        state = self.ufm_ibdiag_state()
        self.ufm_success_seq = state.get("success_seq", 0)
        self.ufm_ibdiag_timeout = max(UFM_IBDIAG_MIN_TIMEOUT, min(UFM_IBDIAG_MAX_TIMEOUT,
                                                                  state.get("next_timeout", 0)))
        first = DEFAULT_UFM_IBDIAG_FIRST_WAIT
        if "last_success_duration" in state:
            first = min(first, max(60, math.ceil(state["last_success_duration"] * 0.8)))
        self.ufm_ibdiag_first_wait = _env_int("HTTP_COLLECTOR_UFM_IBDIAG_FIRST_WAIT",
                                             "UFM_IBDIAG_FIRST_WAIT", first)
        # Keep the same 120 seconds of transfer headroom. Explicit collector overrides still win.
        wait = DEFAULT_UFM_IBDIAG_WAIT + self.ufm_ibdiag_timeout - UFM_IBDIAG_MIN_TIMEOUT
        self.ufm_ibdiag_wait = _env_int("HTTP_COLLECTOR_UFM_IBDIAG_WAIT", "UFM_IBDIAG_WAIT", wait)
        self.ufm_ibdiag_first_wait = min(self.ufm_ibdiag_first_wait, self.ufm_ibdiag_wait)

    def ufm_ibdiag_record(self) -> None:
        if not self.ufm_ibdiag_state_path or self.ufm_ibdiag_outcome not in {"ok", "failed", "pending"}:
            return
        state = self.ufm_ibdiag_state()
        # A worker cycle can have multiple request IDs. An independent cron run
        # has only its own run ID. Never group consecutive scans by wall clock.
        identity = (self.context_data or {}).get("identity") or self.ufm_ibdiag_run_id
        if identity:
            raw = json.dumps(identity, sort_keys=True).encode("utf-8")
            scan_round = int.from_bytes(hashlib.sha256(raw).digest()[:8], "big")
            if state.get("scan_round") == scan_round:
                self.log(f"[UFM-IBDIAG] duplicate or late result ignored: {self.ufm_ibdiag_run_id}")
                return
            state["scan_round"] = scan_round
        if (self.ufm_ibdiag_kind == "ibdiagnet" and self.ufm_ibdiag_outcome == "pending"
                and not self.ufm_ibdiag_done_file and self.ufm_success_seq is not None
                and state.get("success_seq", 0) > self.ufm_success_seq):
            self.log("[UFM-IBDIAG] successful scan during wait; ignoring late timeout")
            return
        outcome = "failed" if self.ufm_ibdiag_outcome == "pending" else self.ufm_ibdiag_outcome
        self.ufm_ibdiag_outcome = outcome
        failures, since = state.get("failures", 0), state.get("since_probe", 0)
        if self.ufm_ibdiag_kind == "iblinkinfo":
            since += 1
        elif outcome == "ok":
            if failures >= UFM_IBDIAG_FAIL_LIMIT:
                self.log("[UFM-IBDIAG] ibdiagnet 恢复成功：失败计数清零，之后仍采集 ibdiagnet")
            failures = 0
            state["success_seq"] = state.get("success_seq", 0) + 1
            since = 0
        else:
            failures += 1
            since = 0
            if failures == UFM_IBDIAG_FAIL_LIMIT:
                self.log(
                    f"[UFM-IBDIAG] WARNING: ibdiagnet 已连续失败 {failures} 次："
                    f"之后改采 iblinkinfo，每 {UFM_IBDIAG_RETRY_EVERY} 轮再试一次 ibdiagnet"
                )
            else:
                self.log(
                    f"[UFM-IBDIAG] ibdiagnet 连续失败 {failures} 次"
                    f"（达到 {UFM_IBDIAG_FAIL_LIMIT} 次后改采 iblinkinfo）"
                )
        # A partial net_dump can be usable even though the fabric scan timed out.
        # Missing receipts, transport errors and iblinkinfo never train the ibdiagnet timer.
        state.update(failures=failures, since_probe=since)
        if self.ufm_ibdiag_kind == "ibdiagnet" and self.ufm_ibdiag_rc is not None:
            rc, duration = self.ufm_ibdiag_rc, self.ufm_ibdiag_duration
            timeout = self.ufm_ibdiag_timeout
            state.update(last_rc=rc, last_timeout=timeout)
            state.pop("last_duration", None)
            if duration is not None:
                state["last_duration"] = duration
            if rc in (124, 137):
                timeout += 300
            elif outcome == "ok" and rc == 0 and duration is not None:
                state["last_success_duration"] = duration
                timeout = math.ceil(1.5 * duration / 60) * 60
            state["next_timeout"] = max(UFM_IBDIAG_MIN_TIMEOUT, min(UFM_IBDIAG_MAX_TIMEOUT, timeout))
            self.log(f"[UFM-IBDIAG] rc={rc} duration={duration}s next_timeout={state['next_timeout']}s")
        state_target = Path(self.ufm_ibdiag_state_path)
        part = Path(f"{self.ufm_ibdiag_state_path}.part")
        updated = _now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            fields = "".join(f"{key}={value}\n" for key, value in state.items())
            part.write_text(f"{fields}updated={updated}\n", encoding="utf-8")
            os.replace(part, state_target)
        except OSError:
            part.unlink(missing_ok=True)

    def ufm_ibdiag_start(self) -> bool:
        self.ufm_ibdiag_run_id = ""
        self.ufm_ibdiag_node = ""
        self.ufm_ibdiag_host = ""
        self.ufm_ibdiag_kind = "ibdiagnet"
        self.ufm_ibdiag_outcome = "skipped"
        self.ufm_ibdiag_state_path = ""
        self.ufm_run_status = "skipped"
        self.ufm_run_reason = "本轮没有启动 ibdiagnet/iblinkinfo"
        self.ufm_ibdiag_done_file = ""
        self.ufm_ib_analysis = "not_run"

        if self.ufm_partial_selection:
            self.ufm_ibdiag_skip("名单只含 HA 两台中的一台")
            return True
        if not (self.data_path("ufm-ibdiagnet")).is_dir():
            self.ufm_ibdiag_error(f"{self.base}/ufm-ibdiagnet 不存在：数据目录链接应由 setup 预先创建")
            return False
        self.ufm_ibdiag_state_path = str(self.data_path("ufm-ibdiagnet") / ".ibdiagnet-state")
        ibdiag_sh = self.base / "ufm-ibdiagnet.sh"
        if not ibdiag_sh.is_file() or ibdiag_sh.stat().st_size <= 0:
            self.ufm_ibdiag_error(f"missing collector {ibdiag_sh}")
            return False

        rc, vip = self.ufm_vip()
        if rc == 2:
            self.ufm_ibdiag_error(f"{self.base}/01-global.yaml 不存在：global 链接应由 setup 预先创建")
            return False
        if rc != 0 or not vip:
            self.ufm_ibdiag_skip("global 中没有 servers.ufm.vip")
            return True

        vip_id_probe = self._ufm_vip_id_probe_cmd()
        probe = self.ufm_ssh(vip, vip_id_probe)
        if probe.returncode != 0:
            out = probe.stdout or ""
            if re.search(r"timed out|no route|refused|unreachable", out, re.IGNORECASE):
                self.ufm_ibdiag_skip(f"VIP {vip} 无应答（HA 未就绪）")
                return True
            last = (out.strip().splitlines() or [""])[-1]
            self.ufm_ibdiag_error(f"登录 VIP {vip} 失败: {last}")
            return False

        nonce = secrets.token_hex(8)
        run_id = f"{_now_utc().strftime('%Y%m%d-%H%M')}-{self.collection_env or 'prod'}-{nonce}"
        if _RUN_ID_RE.fullmatch(run_id) is None:
            self.ufm_ibdiag_error(f"invalid run-id {run_id}")
            return False
        self.ufm_ibdiag_run_id = run_id

        state = self.ufm_ibdiag_state()
        failures, since = state.get("failures", 0), state.get("since_probe", 0)
        kind_arg = ""
        if failures >= UFM_IBDIAG_FAIL_LIMIT and since < UFM_IBDIAG_RETRY_EVERY - 1:
            self.ufm_ibdiag_kind = "iblinkinfo"
            kind_arg = " --iblinkinfo"
            self.log(
                f"[UFM-IBDIAG] ibdiagnet 已连续失败 {failures} 次："
                f"本轮采集 iblinkinfo（第 {since + 1} 轮；第 {UFM_IBDIAG_RETRY_EVERY} 轮再试 ibdiagnet）"
            )
        elif failures >= UFM_IBDIAG_FAIL_LIMIT:
            self.log(f"[UFM-IBDIAG] ibdiagnet 已连续失败 {failures} 次：本轮再试一次 ibdiagnet")

        if self.ufm_ibdiag_kind == "ibdiagnet":
            self.configure_ibdiag_timing()
            kind_arg = f" --timeout={self.ufm_ibdiag_timeout}"
            self.log(f"[UFM-IBDIAG] timeout={self.ufm_ibdiag_timeout}s first_check={self.ufm_ibdiag_first_wait}s "
                     f"poll={self.ufm_ibdiag_poll}s wait={self.ufm_ibdiag_wait}s")

        self.ufm_ibdiag_outcome = "failed"
        holder = self.ufm_vip_holder(probe.stdout or "")
        if holder is None:
            self.ufm_ibdiag_error(f"VIP {vip} 所在设备不是 ib.csv 中的 UFM（管理口 MAC 不符，或 SN/hostname 不符），不收录")
            self.ufm_ibdiag_run_id = ""
            return False

        parent_remote = UFM_REMOTE_DIR.rsplit("/", 1)[0] or "/"
        r1 = self.ufm_ssh(vip, f"mkdir -p {UFM_REMOTE_DIR}")
        if r1.returncode != 0:
            last = ((r1.stdout or "").strip().splitlines() or [""])[-1]
            self.ufm_ibdiag_error(f"在 VIP {vip} 上部署或启动 ufm-ibdiagnet.sh 失败: {last}")
            self.ufm_ibdiag_run_id = ""
            return False
        r2 = _run_cmd(
            ["scp", *self.ssh_opts, *UFM_ALIVE_OPTS, str(ibdiag_sh), f"{UFM_SSH_USER}@{vip}:{UFM_REMOTE_DIR}/"],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )
        if r2.returncode != 0:
            last = ((r2.stdout or "").strip().splitlines() or [""])[-1]
            self.ufm_ibdiag_error(f"在 VIP {vip} 上部署或启动 ufm-ibdiagnet.sh 失败: {last}")
            self.ufm_ibdiag_run_id = ""
            return False
        r3 = self.ufm_ssh(
            vip,
            f"cd {parent_remote} || exit 1\n"
            "test -s monitor/ufm-ibdiagnet.sh || exit 1\n"
            f"nohup bash monitor/ufm-ibdiagnet.sh {run_id}{kind_arg} </dev/null >/dev/null 2>&1 &\n"
            f"{vip_id_probe}",
        )
        if r3.returncode != 0:
            last = ((r3.stdout or "").strip().splitlines() or [""])[-1]
            self.ufm_ibdiag_error(f"在 VIP {vip} 上部署或启动 ufm-ibdiagnet.sh 失败: {last}")
            self.ufm_ibdiag_run_id = ""
            return False

        launch_holder = self.ufm_vip_holder(r3.stdout or "")
        if launch_holder is None:
            self.ufm_ibdiag_error(f"VIP {vip} 所在设备不是 ib.csv 中的 UFM（管理口 MAC 不符，或 SN/hostname 不符），不收录")
            self.ufm_ibdiag_run_id = ""
            return False
        holder = launch_holder

        self.ufm_ibdiag_vip = vip
        self.ufm_ibdiag_node, self.ufm_ibdiag_host = holder
        self.ufm_ibdiag_started = time.monotonic()
        self.ufm_ibdiag_outcome = "pending"
        self.log(
            f"[UFM-IBDIAG] {self.ufm_ibdiag_kind} started on {self.ufm_ibdiag_node} (VIP {vip}): "
            f"run-id {run_id}；之后经 {self.ufm_ibdiag_host} 取回"
        )
        return True

    def ufm_ibdiag_fetch(self) -> bool:
        if not self.ufm_ibdiag_run_id:
            return True
        run_id_req = self.ufm_ibdiag_run_id
        host = self.ufm_ibdiag_host
        if self.ufm_ibdiag_kind == "iblinkinfo":
            prefix = "iblinkinfo"
            expected = f"iblinkinfo_{run_id_req}.log"
            suffix = "iblinkinfo.log"
            remote = f"{UFM_REMOTE_DIR}/iblinkinfo/iblinkinfo_{run_id_req}"
        else:
            prefix = "ibdiagnet"
            expected = f"ibdiagnet2_{run_id_req}.tgz"
            suffix = "ibdiagnet2.tgz"
            remote = f"{UFM_REMOTE_DIR}/ibdiagnet/ibdiagnet2_{run_id_req}"

        max_checks = max(
            1, (self.ufm_ibdiag_wait - self.ufm_ibdiag_first_wait) // max(self.ufm_ibdiag_poll, 1) + 1
        )
        elapsed = time.monotonic() - self.ufm_ibdiag_started
        if elapsed < self.ufm_ibdiag_first_wait:
            _sleep(max(0, int(self.ufm_ibdiag_first_wait - int(elapsed))))

        checks = 0
        done_text = ""
        while True:
            chk = self.ufm_ssh(host, f"cat {remote}.done")
            if chk.returncode == 0:
                done_text = chk.stdout or ""
                break
            checks += 1
            if checks >= max_checks or (time.monotonic() - self.ufm_ibdiag_started) >= self.ufm_ibdiag_wait:
                self.ufm_ibdiag_error(f"{self.ufm_ibdiag_wait}s 内 {self.ufm_ibdiag_kind} 没有完成（run-id {run_id_req}）")
                return False
            _sleep(self.ufm_ibdiag_poll)

        def _field(name: str) -> str:
            for line in done_text.splitlines():
                if line.startswith(f"{name}="):
                    return line[len(name) + 1 :]
            return ""

        res_val = _field("result")
        kind_val = _field("kind")
        rid_val = _field("run_id")
        artifact = _field("artifact")
        sum_val = _field("sha256")
        reason_val = _field("reason")
        rc_val = _field("rc")
        size_val = _field("size")
        node_short = self.ufm_ibdiag_node.split(".", 1)[0]
        suffix_stem = suffix.rsplit(".", 1)[0]

        if _UFM_SHORT_NODE_RE.fullmatch(node_short) and rid_val == run_id_req:
            done_target = self.data_path("ufm-ibdiagnet") / f"{run_id_req}_{node_short}_{suffix_stem}.done"
            done_part = Path(f"{done_target}.part")
            try:
                done_part.write_text(done_text.rstrip("\n") + "\n", encoding="utf-8")
                os.replace(done_part, done_target)
                self.ufm_ibdiag_done_file = str(done_target)
            except OSError:
                done_part.unlink(missing_ok=True)
                self.ufm_ibdiag_done_file = ""

        if (rid_val == run_id_req and kind_val == self.ufm_ibdiag_kind == "ibdiagnet"
                and res_val in {"ok", "failed"} and re.fullmatch(r"[0-9]{1,3}", rc_val)):
            self.ufm_ibdiag_rc = int(rc_val)
            duration = _field("duration_sec")
            if re.fullmatch(r"[0-9]{1,6}", duration):
                self.ufm_ibdiag_duration = int(duration)

        if (rid_val == run_id_req and kind_val == self.ufm_ibdiag_kind
                and res_val == "skipped" and reason_val == "scan_busy"):
            self.ufm_ibdiag_outcome = "skipped"
            self.ufm_ibdiag_skip(f"scan_busy (run-id {run_id_req})")
            return True

        if res_val != "ok":
            msg = reason_val or f"{self.ufm_ibdiag_kind} 采集失败（exit {rc_val or '?'}）"
            self.ufm_ibdiag_error(f"{msg}（run-id {run_id_req}）")
            return False

        if (
            kind_val != self.ufm_ibdiag_kind
            or rid_val != run_id_req
            or artifact != expected
            or _HEX64_RE.fullmatch(sum_val) is None
        ):
            self.ufm_ibdiag_error(f"完成标记内容无效（run-id {run_id_req}）")
            return False

        node_chk = self.ufm_ssh(host, f"cat {remote}.node")
        if node_chk.returncode != 0:
            self.ufm_ibdiag_error(f"读不到执行节点身份 {remote}.node")
            return False
        id_ok, id_reason = self._verify_ufm_candidate_identity(self.ufm_ibdiag_node, node_chk.stdout or "")
        if _UFM_SHORT_NODE_RE.fullmatch(node_short) is None or not id_ok:
            self.log(
                f"[UFM] ERROR: {host} 上的执行记录不是 {self.ufm_ibdiag_node} 的（MAC/SN/hostname 不符：{id_reason}），不收录"
            )
            self.ufm_ibdiag_error(
                f"{host} 上的执行记录不是 {self.ufm_ibdiag_node} 的（MAC/SN/hostname 不符：{id_reason}），不收录"
            )
            return False

        local_path = self.data_path("ufm-ibdiagnet") / f"{run_id_req}_{node_short}_{suffix}"
        part_path = Path(f"{local_path}.part")
        remote_parent = remote.rsplit("/", 1)[0]
        scp_res = _run_cmd(
            ["scp", *self.ssh_opts, *UFM_ALIVE_OPTS, f"{UFM_SSH_USER}@{host}:{remote_parent}/{artifact}", str(part_path)],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )
        if scp_res.returncode != 0 or not part_path.is_file():
            last = ((scp_res.stdout or "").strip().splitlines() or [""])[-1]
            self.ufm_ibdiag_error(f"取回 {artifact} 失败: {last}")
            self.ufm_discard(part_path)
            return False

        if file_sha256(part_path) != sum_val or str(part_path.stat().st_size) != size_val:
            self.ufm_ibdiag_error(f"{artifact} 的 sha256 或大小与完成标记不符")
            self.ufm_discard(part_path)
            return False

        if prefix == "ibdiagnet":
            has_net_dump = False
            try:
                with tarfile.open(part_path, "r:gz") as tf:
                    has_net_dump = any(m.name.endswith("/ibdiagnet2.net_dump") for m in tf.getmembers())
            except (OSError, tarfile.TarError, EOFError):
                has_net_dump = False
            if not has_net_dump:
                self.ufm_ibdiag_error(f"{artifact} 里没有 ibdiagnet2.net_dump")
                self.ufm_discard(part_path)
                return False

        try:
            os.link(part_path, local_path)
        except OSError:
            self.ufm_discard(part_path)
            self.ufm_ibdiag_error(f"{local_path.name} 已存在，不覆盖")
            return False
        part_path.unlink(missing_ok=True)
        self.ufm_collected = True
        self.ufm_ibdiag_archive = str(local_path)
        self.ufm_ibdiag_outcome = "ok"
        self.ufm_run_status = "ok"
        self.ufm_run_reason = reason_val
        self.log(f"[UFM-IBDIAG] done → {local_path}（{self.ufm_ibdiag_kind}，执行节点 {node_short}）")
        return True

    def ufm_run_record_write(self) -> bool:
        ibdiag_dir = self.data_path("ufm-ibdiagnet")
        if not ibdiag_dir.is_dir():
            return True
        record_id = self.ufm_ibdiag_run_id or (
            f"{_now_utc().strftime('%Y%m%d-%H%M')}-{self.collection_env or 'prod'}-{secrets.token_hex(8)}"
        )
        record_path = ibdiag_dir / f"{record_id}.ufm-run.json"
        part_path = Path(f"{record_path}.part")

        def _file_id(p_str: str) -> Optional[dict[str, object]]:
            if not p_str or not os.path.isfile(p_str):
                return None
            raw = Path(p_str).read_bytes()
            return {"name": os.path.basename(p_str), "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}

        cycle = self.context_data.get("identity") if self.context_data is not None else None
        node_short = self.ufm_ibdiag_node.split(".", 1)[0]
        analysis = self.ufm_ib_analysis
        report_id = None
        receipt_id = None
        if analysis == "ok" and self.ufm_ibdiag_run_id and node_short:
            stem = f"{self.ufm_ibdiag_run_id}_{node_short}-{self.ufm_ibdiag_kind}-topology-validation"
            reports_dir = self.data_path("99-output-p2p")
            report_id = _file_id(str(reports_dir / f"{stem}.xlsx"))
            receipt_id = _file_id(str(reports_dir / f"{stem}.receipt.json"))
            if report_id is None or receipt_id is None:
                analysis = "failed"

        failures_val = self.ufm_ibdiag_state().get("failures")

        status = self.ufm_run_status or "skipped"
        doc = {
            "schema": "ufm-ib-run-record-v1",
            "cycle": cycle,
            "recorded_at": _now_utc().isoformat(timespec="seconds"),
            "outcome": status,
            "reason": self.ufm_run_reason,
            "run_id": self.ufm_ibdiag_run_id or None,
            "node": node_short if self.ufm_ibdiag_run_id else None,
            "kind": self.ufm_ibdiag_kind if self.ufm_ibdiag_run_id else None,
            "done": _file_id(self.ufm_ibdiag_done_file),
            "input": _file_id(self.ufm_ibdiag_archive) if status == "ok" else None,
            "analysis": analysis if status == "ok" else "not_run",
            "report": report_id,
            "receipt": receipt_id,
            "ibdiagnet_failures_in_a_row": failures_val,
        }
        try:
            part_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(part_path, record_path)
        except OSError:
            part_path.unlink(missing_ok=True)
            self.log(f"[UFM-IBDIAG] ERROR: 写运行记录失败: {record_path}")
            return False
        self.ufm_run_record_file = str(record_path)
        self.log(f"[UFM-IBDIAG] 运行记录 → {record_path}（{self.ufm_run_status}）")
        return True

    # ── Domains 8, 9, 10, 11, 12: Locks, Retention, Status, Sync & Result ─────
    def rotate_log(self, link_path: Path) -> None:
        if not link_path.is_file():
            return
        try:
            size = link_path.stat().st_size
        except OSError:
            return
        if size < CRON_LOG_MAX_BYTES:
            return
        rot_script = self.http_root / "tools/log_rotation.py"
        res = _run_cmd(
            [
                _python_bin(),
                str(rot_script),
                "--max-bytes",
                str(CRON_LOG_MAX_BYTES),
                "--keep",
                str(CRON_LOG_KEEP),
                str(link_path),
            ],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )
        msg = (res.stdout or "").strip()
        if res.returncode == 0:
            if msg:
                self.log(f"[LOG] {msg}")
        else:
            self.log(f"[LOG] WARN: {msg or f'{link_path.name} 压缩失败，原文件保留'}")

    @staticmethod
    def report_lock_file(reports_dir: Path) -> Optional[Path]:
        try:
            real = Path(os.path.realpath(reports_dir))
        except OSError:
            return None
        if not real.is_dir():
            return None
        return real / ".report-writer.lock"

    def with_report_writer(
        self,
        reports_dir: Path,
        runner: Callable[[], int],
    ) -> int:
        lock_path = self.report_lock_file(reports_dir)
        if lock_path is None:
            return runner()
        try:
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o666)
        except OSError:
            return runner()
        os.set_inheritable(fd, False)
        deadline = time.monotonic() + REPORT_LOCK_WAIT
        acquired = False
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    acquired = True
                    break
                except OSError as exc:
                    if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}:
                        break
                    if time.monotonic() >= deadline:
                        self.log(
                            f"[CLN] ERROR: 99-output-p2p 的清理在 {REPORT_LOCK_WAIT}s 内没有结束，本轮不写报告"
                        )
                        return 1
                    time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
            return runner()
        finally:
            if acquired:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)

    def cleanup_data_dirs(self, *directories: Path) -> None:
        arch_script = self.http_root / "tools/collection_archive.py"
        res = _run_cmd(
            [_python_bin(), str(arch_script), "--retain-days", str(RETAIN_DAYS), *(str(d) for d in directories)],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )
        out = res.stdout or ""
        if res.returncode != 0:
            last = (out.strip().splitlines() or [""])[-1]
            self.log(f"[CLN] WARN: {arch_script.name} 失败，本轮未整理: {last}")
            return
        for line in out.splitlines():
            if line:
                self.log(line)

    def cleanup_shared_reports(self, reports_dir: Path) -> None:
        if not reports_dir.is_dir():
            return
        lock_path = self.report_lock_file(reports_dir)
        if lock_path is None:
            return
        try:
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o666)
        except OSError:
            return
        os.set_inheritable(fd, False)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                self.log("[CLN] 99-output-p2p 正在写报告（或另一个 lane 正在清理），本轮跳过清理")
                return
            try:
                self.cleanup_data_dirs(reports_dir)
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            os.close(fd)

    def run_root_step(self, label: str, program: Path, *step_args: str) -> int:
        real_tree = os.path.realpath(self.http_root)
        real_prog = os.path.realpath(program)
        proj_link = self.http_root / "DAY0-Prepare/activate-project"
        real_proj = os.path.realpath(proj_link)

        def _inside(p: str, top: str) -> bool:
            try:
                return os.path.commonpath([p, top]) == top
            except ValueError:
                return False

        if not os.path.isfile(real_prog):
            self.log(f"[ROOT-STEP] {label}：拒绝经 sudo 执行：{real_prog} 不存在；monitor.html 未刷新")
            return 3
        if not _inside(real_prog, real_tree) or _inside(real_prog, real_proj):
            self.log(
                f"[ROOT-STEP] {label}：拒绝经 sudo 执行：{real_prog} 不在代码树 {real_tree} 里，"
                f"或在项目目录 {real_proj} 里；monitor.html 未刷新"
            )
            return 3

        command = ["python3", "-B", real_prog, *step_args]
        shown = "sudo " + " ".join(shlex.quote(c) for c in command)
        self.log(f"[ROOT-STEP] {label}：普通账号运行，经 sudo 执行：{shown}")

        res = _run_cmd(["sudo", "-n", "--", *command], stdin=subprocess.DEVNULL)
        if res.stdout:
            sys.stdout.write(res.stdout)
        err = (res.stderr or "").rstrip("\n")
        if err:
            print(err, file=sys.stderr, flush=True)
        rc = res.returncode
        if rc == 1 and err.startswith("sudo:"):
            if not (os.isatty(0) or os.isatty(1) or os.isatty(2)):
                self.log(f"[ROOT-STEP] 需要 sudo 密码但没有终端：monitor.html 未刷新；请执行：{shown}")
                return 3
            val_res = _run_cmd(["sudo", "-v"], stdin=None, capture_output=False)
            if val_res.returncode != 0:
                self.log(f"[ROOT-STEP] {label}：monitor.html 未刷新（sudo 未通过）；请执行：{shown}")
                return 3
            res2 = _run_cmd(["sudo", "-n", "--", *command], stdin=subprocess.DEVNULL)
            if res2.stdout:
                sys.stdout.write(res2.stdout)
            err2 = (res2.stderr or "").rstrip("\n")
            if err2:
                print(err2, file=sys.stderr, flush=True)
            rc = res2.returncode
            if rc == 1 and err2.startswith("sudo:"):
                self.log(f"[ROOT-STEP] {label}：monitor.html 未刷新（sudo 未通过）；请执行：{shown}")
                return 3
        return 0 if rc == 0 else 1

    def _read_publish_every_cycles(self) -> tuple[int, Optional[Path]]:
        candidates: list[Path] = [self.data_path("01-global.yaml")]
        pointer = self.http_root / "DAY0-Prepare/activate-project"
        if os.path.lexists(pointer):
            candidates.append(pointer / "01-global.yaml")
        for gpath in candidates:
            if not gpath.is_file():
                continue
            try:
                import yaml

                doc = yaml.safe_load(gpath.read_text(encoding="utf-8")) or {}
                it_block = (((doc.get("common") or {}).get("mgmt") or {}).get("issue-tracker")) or {}
                if isinstance(it_block, dict):
                    raw_c = it_block.get("publish_every_cycles", 1)
                    if not isinstance(raw_c, bool) and isinstance(raw_c, int) and raw_c >= 1:
                        proj_dir = gpath.resolve().parent
                        return raw_c, proj_dir
            except Exception:
                pass
        return 1, None

    def _check_publish_every_cycles(self, domain: str, archive_path: str) -> bool:
        every, proj_dir = self._read_publish_every_cycles()
        if every <= 1 or not archive_path or not os.path.isfile(archive_path):
            return True
        arch_sha = file_sha256(archive_path)
        if proj_dir is not None and (proj_dir / "99-output-monitor").is_dir():
            state_dir = proj_dir / "99-output-monitor"
        else:
            state_dir = Path(archive_path).resolve().parent
        state_file = state_dir / ".publish-cycle-state.json"
        data: dict[str, object] = {}
        if state_file.is_file() and not state_file.is_symlink():
            try:
                loaded = json.loads(state_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except (OSError, ValueError):
                data = {}
        entry = data.get(domain)
        if not isinstance(entry, dict):
            entry = {}
        if entry.get("last_archive_sha256") != arch_sha:
            count = int(entry.get("count") or 0) + 1
            data[domain] = {"count": count, "last_archive_sha256": arch_sha}
            tmp = state_dir / f".publish-cycle-state.{secrets.token_hex(6)}.tmp"
            try:
                tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                os.replace(tmp, state_file)
            except OSError:
                tmp.unlink(missing_ok=True)
        else:
            count = max(1, int(entry.get("count") or 1))
        if count % every != 0:
            self.log(f"[ISSUE-TRACKER] {domain}: deferred by publish_every_cycles (cycle {count}/{every})")
            return False
        return True

    def sync_bcm_without_switches(self) -> None:
        """ETH's normal post-collector runs this once when it has a switch archive."""
        if self.area != "ethernet" or self.eth_archive or not self.server_hosts:
            return
        project = self.base / "project-files"
        post = self.base / "post-collect.py"
        if not project.is_dir() or not post.is_file():
            return
        try:
            runpy.run_path(str(post))["_maybe_sync_bcm_host_interfaces"](project.resolve())
        except Exception as exc:
            self.log(f"[BCM-SYNC] WARN: {exc}")

    def switch_status(self, kind: str, archive: str, planned_items_or_path: Sequence[str] | str) -> bool:
        sw_script = self.http_root / "monitor/issue-tracker/switch-status.py"
        if not sw_script.is_file():
            self.log(f"[SWITCH-STATUS] WARNING: missing {sw_script}")
            return False
        if isinstance(planned_items_or_path, (str, Path)) and str(planned_items_or_path):
            planned_path = Path(planned_items_or_path)
        else:
            planned_path = self._mktemp_file(f"planned-{kind}-")
            items = list(planned_items_or_path) if not isinstance(planned_items_or_path, (str, Path)) else []
            planned_path.write_text("".join(f"{row}\n" for row in items), encoding="utf-8")

        type_flag = "--device-type" if _script_mentions(sw_script, '"--device-type"') else "--type"
        source_args = ["--archive", archive] if archive else ["--no-archive"]
        res = _run_cmd(
            [_python_bin(), str(sw_script), type_flag, kind, *source_args, "--planned", str(planned_path)],
            stdin=subprocess.DEVNULL,
            merge_stderr=True,
        )
        for line in (res.stdout or "").splitlines():
            if line:
                self.log(line)
        if res.returncode != 0:
            self.log(f"[SWITCH-STATUS] WARNING: {kind} exited {res.returncode}")
        return res.returncode == 0

    def _reclaim_status_dirs_to_project_owner(self) -> None:
        """Hand root-created status files back to the non-root project owner under Native systemd."""
        if (
            os.environ.get("HTTP_ZTP_ASKPASS_TMPDIR")
            or os.environ.get("HTTP_ZTP_RUNTIME_BACKEND", "systemd") != "systemd"
        ):
            return
        eff_euid = self.cron_euid if self.cron_euid >= 0 else _query_euid()
        if eff_euid != 0:
            return
        pointer = self.http_root / "DAY0-Prepare/activate-project"
        if not os.path.lexists(pointer):
            return
        try:
            import operator_identity

            project = operator_identity.active_project(str(self.http_root))
            if project is None:
                return
            resolution = operator_identity.resolve_operator(project, euid=0)
            op = resolution.operator
            if op is None or op.uid == 0:
                return
        except Exception:
            return

        proj_path = Path(project)
        try:
            pst = proj_path.lstat()
            if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
                return
        except OSError:
            return

        use_dir_fd_chown = (
            os.chown in getattr(os, "supports_dir_fd", set())
            and os.chown in getattr(os, "supports_follow_symlinks", set())
        )

        def _chown_tree(target: Path) -> None:
            try:
                if not os.path.lexists(target):
                    return
                tst = target.lstat()
                if stat.S_ISLNK(tst.st_mode) or not stat.S_ISDIR(tst.st_mode):
                    return
            except OSError:
                return
            top_fd = -1
            try:
                top_fd = os.open(target, _DIR_FLAGS)

                def _walk(cur_p: Path, dfd: int) -> None:
                    try:
                        if os.fstat(dfd).st_uid == 0:
                            try:
                                os.fchown(dfd, op.uid, op.gid)
                            except OSError:
                                pass
                        entries = list(os.scandir(dfd))
                    except OSError:
                        return
                    for entry in entries:
                        cp = cur_p / entry.name
                        try:
                            est = cp.lstat()
                        except OSError:
                            continue
                        if stat.S_ISLNK(est.st_mode):
                            continue
                        if stat.S_ISDIR(est.st_mode):
                            cfd = -1
                            try:
                                cfd = os.open(entry.name, _DIR_FLAGS, dir_fd=dfd)
                                _walk(cp, cfd)
                            except OSError:
                                pass
                            finally:
                                if cfd >= 0:
                                    os.close(cfd)
                        elif stat.S_ISREG(est.st_mode) and est.st_uid == 0:
                            try:
                                if use_dir_fd_chown:
                                    os.chown(entry.name, op.uid, op.gid, dir_fd=dfd, follow_symlinks=False)
                                else:
                                    os.chown(cp, op.uid, op.gid, follow_symlinks=False)
                            except OSError:
                                pass

                _walk(target, top_fd)
            except OSError:
                pass
            finally:
                if top_fd >= 0:
                    os.close(top_fd)

        mon_out = proj_path / "99-output-monitor"
        candidates: list[Path] = []
        if os.path.lexists(mon_out):
            for rel in (
                "spectrumX/spx-status", "spectrumX/issue-tracker", "ethernet/eth-status", "ethernet/bcm-status", "spectrumX/minerva-status",
                "ethernet/issue-tracker",
                "infiniband/ib-status",
                "infiniband/ufm-status",
                "infiniband/issue-tracker",
                "nvlink/nvsw-status",
                "nvlink/nvl-status",
                "nvlink/issue-tracker",
            ):
                candidates.append(mon_out / rel)
        for status_name in ("eth-status", "spx-status", "ib-status", "ufm-status", "nvsw-status", "nvl-status", "bcm-status", "minerva-status"):
            link_cand = self.data_path(status_name)
            if os.path.lexists(link_cand):
                try:
                    resolved = link_cand.resolve(strict=True)
                    if os.path.commonpath([str(resolved), str(proj_path.resolve())]) == str(proj_path.resolve()):
                        candidates.append(resolved)
                except (OSError, ValueError):
                    pass
        seen_dirs: set[str] = set()
        for cand in candidates:
            key = str(cand)
            if key not in seen_dirs:
                seen_dirs.add(key)
                _chown_tree(cand)

    @staticmethod
    def _verify_interpreter_identity(
        interp_path: Path,
        *,
        trusted_uids: set[int],
        check_parents: Sequence[Path] = (),
    ) -> tuple[Path, os.stat_result, os.stat_result, os.stat_result]:
        """Fail-closed ownership, mode, symlink-parent, and stat/lstat verification (`Codex R24/R25`)."""
        if os.sep not in str(interp_path):
            raise InterpreterIdentityError(f"bare non-path interpreter is forbidden: {interp_path!r}")
        for dp in check_parents:
            if not str(dp):
                raise InterpreterIdentityError(f"empty parent component while checking {interp_path}")
            try:
                dst = dp.lstat()
            except OSError as exc:
                raise InterpreterIdentityError(
                    f"interpreter parent lstat() failed for {dp}: {exc}"
                ) from exc
            if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                raise InterpreterIdentityError(
                    f"interpreter parent {dp} is a symlink or not a directory"
                )
            if dst.st_uid not in trusted_uids:
                raise InterpreterIdentityError(
                    f"interpreter parent {dp} owned by untrusted uid {dst.st_uid} (trusted={sorted(trusted_uids)})"
                )
            if (dst.st_mode & 0o022) != 0:
                raise InterpreterIdentityError(
                    f"interpreter parent {dp} is group/other writable (mode={ oct(stat.S_IMODE(dst.st_mode)) })"
                )

        try:
            link_st = interp_path.lstat()
            parent_st = interp_path.parent.lstat()
            resolved = Path(os.path.realpath(interp_path))
            resolved_parent_st = resolved.parent.lstat()
            eng_st = resolved.lstat()
        except OSError as exc:
            raise InterpreterIdentityError(
                f"interpreter stat()/lstat() failed for {interp_path}: {exc}"
            ) from exc

        if stat.S_ISLNK(interp_path.parent.lstat().st_mode) or not stat.S_ISDIR(parent_st.st_mode):
            raise InterpreterIdentityError(f"interpreter parent {interp_path.parent} is not a real directory")
        if stat.S_ISLNK(resolved_parent_st.st_mode) or not stat.S_ISDIR(resolved_parent_st.st_mode):
            raise InterpreterIdentityError(f"resolved interpreter parent {resolved.parent} is not a real directory")
        if not stat.S_ISREG(eng_st.st_mode):
            raise InterpreterIdentityError(f"resolved interpreter {resolved} is not a regular file")
        for label_p, st_obj in (
            (interp_path, link_st),
            (interp_path.parent, parent_st),
            (resolved.parent, resolved_parent_st),
            (resolved, eng_st),
        ):
            if st_obj.st_uid not in trusted_uids:
                raise InterpreterIdentityError(
                    f"interpreter component {label_p} owned by untrusted uid {st_obj.st_uid} (trusted={sorted(trusted_uids)})"
                )
            if label_p != interp_path or not stat.S_ISLNK(st_obj.st_mode):
                if (st_obj.st_mode & 0o022) != 0:
                    raise InterpreterIdentityError(
                        f"interpreter component {label_p} is group/other writable (mode={ oct(stat.S_IMODE(st_obj.st_mode)) })"
                    )
        if not os.access(resolved, os.X_OK):
            raise InterpreterIdentityError(f"interpreter {resolved} is not executable")
        return resolved, eng_st, link_st, parent_st

    def select_engine_python(self, container_python: str = CONTAINER_ENGINE_PYTHON) -> str:
        uid = os.geteuid()
        trusted_uids: set[int] = {uid, 0}
        if container_python and os.path.lexists(container_python):
            cp = Path(container_python)
            self._verify_interpreter_identity(cp, trusted_uids=trusted_uids)
            return str(cp)

        cand_homes: list[str] = []
        proj_link = self.http_root / "DAY0-Prepare/activate-project"
        if os.path.lexists(proj_link):
            try:
                proj_dir = proj_link.resolve(strict=True)
                proj_uid = proj_dir.lstat().st_uid
            except OSError as exc:
                raise InterpreterIdentityError(
                    f"active project stat()/lstat() failed while resolving engine interpreter: {exc}"
                ) from exc
            trusted_uids.add(proj_uid)
            try:
                import pwd as _pwd
                op_home = _pwd.getpwuid(proj_uid).pw_dir
                if op_home and op_home not in cand_homes:
                    cand_homes.append(op_home)
            except (ImportError, KeyError):
                pass
        ssh_home = os.environ.get("HTTP_ZTP_OPERATOR_SSH_HOME")
        env_home = os.environ.get("HOME")
        for raw_h in (ssh_home, env_home):
            if raw_h and raw_h not in cand_homes:
                if uid == 0 and raw_h == env_home and raw_h != ssh_home:
                    try:
                        if Path(raw_h).lstat().st_uid not in trusted_uids:
                            continue
                    except OSError:
                        pass
                cand_homes.append(raw_h)

        for home in cand_homes:
            home_p = Path(home)
            venv_py = home_p / ".venvs/http/cabletracker/bin/python"
            venvs_dir = home_p / ".venvs"
            venv_http_dir = home_p / ".venvs/http"
            if os.path.lexists(venv_py):
                self._verify_interpreter_identity(
                    venv_py,
                    trusted_uids=trusted_uids,
                    check_parents=(
                        home_p,
                        venvs_dir,
                        venv_http_dir,
                        home_p / ".venvs/http/cabletracker",
                        home_p / ".venvs/http/cabletracker/bin",
                    ),
                )
                return str(venv_py)
            if os.path.lexists(venvs_dir):
                # Validate .venvs directory ownership/permissions/non-symlink even if cabletracker venv not installed yet
                self._verify_interpreter_identity(
                    Path(sys.executable),
                    trusted_uids=trusted_uids,
                    check_parents=(home_p, venvs_dir),
                )

        # No container venv or operator .venvs/http present: verify current absolute sys.executable fail-closed (never bare 'python3'!).
        resolved_self, *_ = self._verify_interpreter_identity(
            Path(sys.executable),
            trusted_uids=trusted_uids,
        )
        return str(resolved_self)

    def issue_tracker_sync(self, domain: str, container_python: str = CONTAINER_ENGINE_PYTHON) -> None:
        sync_script = self.http_root / "monitor/issue-tracker/issue-tracker-sync.py"
        if not sync_script.is_file():
            self.log(f"[ISSUE-TRACKER] WARNING: missing {sync_script}")
            return
        engine_py = self.select_engine_python(container_python=container_python)
        if os.sep not in engine_py:
            raise InterpreterIdentityError(
                f"refusing bare non-path engine interpreter: {engine_py!r}"
            )
        uid = os.geteuid()
        trusted_uids: set[int] = {uid, 0}
        proj_uid = 0
        proj_gid = 0
        proj_link = self.http_root / "DAY0-Prepare/activate-project"
        if os.path.lexists(proj_link):
            try:
                proj_dir = proj_link.resolve(strict=True)
                proj_st = proj_dir.lstat()
                proj_uid = proj_st.st_uid
                proj_gid = proj_st.st_gid
                trusted_uids.add(proj_uid)
            except OSError as exc:
                raise InterpreterIdentityError(
                    f"active project stat()/lstat() failed in issue_tracker_sync: {exc}"
                ) from exc

        eng_path = Path(engine_py)
        venv_parents: list[Path] = []
        parts = eng_path.parts
        if ".venvs" in parts:
            v_idx = parts.index(".venvs")
            if v_idx >= 1:
                base_home = Path(*parts[:v_idx])
                venv_parents.append(base_home)
                cur_p = base_home
                for sub_part in parts[v_idx:-1]:
                    cur_p = cur_p / sub_part
                    venv_parents.append(cur_p)

        _resolved_eng, eng_st, link_st, parent_st = self._verify_interpreter_identity(
            eng_path,
            trusted_uids=trusted_uids,
            check_parents=venv_parents,
        )

        drop_env: Optional[dict[str, str]] = None
        drop_preexec: Optional[Callable[[], None]] = None
        if uid == 0:
            owner_uids = {eng_st.st_uid, link_st.st_uid, parent_st.st_uid}
            target_uid = 0
            target_gid = 0
            if proj_uid > 0 and proj_uid in owner_uids:
                target_uid = proj_uid
                target_gid = proj_gid
            elif eng_st.st_uid > 0:
                target_uid = eng_st.st_uid
                target_gid = eng_st.st_gid
            elif link_st.st_uid > 0:
                target_uid = link_st.st_uid
                target_gid = link_st.st_gid
            if engine_py != container_python and target_uid == 0 and eng_st.st_uid != 0:
                raise InterpreterIdentityError(
                    f"unable to resolve non-root owner uid for user interpreter {engine_py}"
                )
            if target_uid > 0:
                op_name = ""
                op_home = ""
                op_gid = target_gid
                try:
                    import pwd as _pwd

                    pw = _pwd.getpwuid(target_uid)
                    op_name = pw.pw_name
                    op_gid = pw.pw_gid
                    op_home = pw.pw_dir
                except (ImportError, KeyError, OSError):
                    op_name = f"uid{target_uid}"
                    op_home = os.environ.get("HTTP_ZTP_OPERATOR_SSH_HOME") or os.environ.get("HOME", "")
                drop_env = dict(os.environ)
                if op_home:
                    drop_env["HOME"] = op_home
                if op_name:
                    drop_env["USER"] = op_name
                    drop_env["LOGNAME"] = op_name

                def _drop_to_engine_owner() -> None:
                    if hasattr(os, "initgroups") and op_name:
                        os.initgroups(op_name, op_gid)
                    elif hasattr(os, "setgroups"):
                        os.setgroups([op_gid])
                    os.setgid(op_gid)
                    os.setuid(target_uid)

                drop_preexec = _drop_to_engine_owner

        run_kwargs: dict[str, object] = {"stdin": subprocess.DEVNULL}
        if drop_env is not None:
            run_kwargs["env"] = drop_env
        if drop_preexec is not None:
            run_kwargs["preexec_fn"] = drop_preexec
        res = _run_cmd(
            [_python_bin(), str(sync_script), "--only", domain, "--engine-python", engine_py],
            **run_kwargs,  # type: ignore[arg-type]
        )
        if res.returncode == 0:
            self.log(f"[ISSUE-TRACKER] {domain}: done (see 99-output-monitor/issue-tracker-sync.log)")
        elif res.returncode == 75:
            self.log(f"[ISSUE-TRACKER] {domain}: another sync is running; skipped")
        else:
            self.log(
                f"[ISSUE-TRACKER] WARNING: {domain} sync exited {res.returncode} "
                "(see 99-output-monitor/issue-tracker-sync.log)"
            )

    def emit_failed_collection_result(
        self,
        base_payload: Optional[Mapping[str, object]] = None,
        publication_error: str = "v2 evidence publication failed",
    ) -> None:
        if base_payload is not None:
            clean_err = " ".join(str(publication_error or "").replace("\x00", " ").split())
            if not clean_err:
                clean_err = "v2 evidence publication failed"
            payload: dict[str, object] = {
                "schema_version": 1,
                "task": "switch_collection",
                "state": "failed",
                "planned": base_payload["planned"],
                "succeeded": base_payload["succeeded"],
                "failed_count": base_payload["failed_count"],
                "failed_devices": list(base_payload["failed_devices"]),  # type: ignore[arg-type]
                "publication_status": "failed",
                "publication_error": truncate_utf8(clean_err, 256),
            }
        else:
            planned = list(self.planned_devices)
            if len(planned) > 10000:
                raise ValueError("too many planned devices")
            payload = {
                "schema_version": 1,
                "task": "switch_collection",
                "state": "failed",
                "planned": len(planned),
                "succeeded": 0,
                "failed_count": len(planned),
                "failed_devices": [
                    {
                        "hostname": name,
                        "operation": "collection",
                        "reason": "collection or evidence publication failed",
                    }
                    for name in planned
                ],
            }
        print(
            TASK_RESULT_PREFIX + json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            flush=True,
        )

    def _emit_ufm_slow_completion_result(
        self,
        *,
        env_scope: str,
        collection_failed: bool,
        ufm_failed: bool,
        ufm_keys_rejected: bool,
    ) -> int:
        slot = f"{self.area}/{env_scope if env_scope in {'prod', 'air'} else 'prod'}"
        raw_roles = [
            {"role": r, "state": "not_applicable", "relative_path": None, "sha256": None, "size_bytes": None}
            for r in ("info_archive", "link_archive", "link_csv")
        ]
        try:
            from monitor.tools import auto_schedule_contract as _asc

            validated_roles = [
                dict(r)
                for r in _asc.validate_v2_category_roles(
                    raw_roles,
                    category="ufm_slow",
                    slot=slot,
                    has_link_targets=False,
                )
            ]
        except Exception:
            validated_roles = raw_roles

        slow_failed = bool(
            collection_failed
            or ufm_failed
            or ufm_keys_rejected
            or self.ufm_run_status == "failed"
            or self.postprocess_status == "failed"
            or self.publication_status == "failed"
        )
        eff_ufm_status = (
            "failed"
            if slow_failed
            else (self.ufm_run_status or ("not_applicable" if self.ufm_planned == 0 else "ok"))
        )
        planned_cnt = int(self.ufm_planned)
        succeeded_cnt = 0 if slow_failed else (planned_cnt if eff_ufm_status == "ok" else 0)
        failed_cnt = max(1, planned_cnt) if slow_failed else 0
        failed_devs = (
            [
                {
                    "hostname": (u.split("|", 1)[0].strip() or "ufm"),
                    "operation": "ufm_slow",
                    "reason": truncate_utf8(
                        self.ufm_run_reason
                        or "; ".join([*self.postprocess_errors, *self.publication_errors])
                        or "ufm_slow ibdiagnet or post-collection failed",
                        512,
                    ),
                }
                for u in (self.ufm_candidates or ["ufm"])
            ]
            if slow_failed
            else []
        )
        def _parse_env_seq(var_name: str) -> int | None:
            raw_val = os.environ.get(var_name)
            if raw_val is None:
                return None
            cleaned = str(raw_val).strip()
            if not cleaned or not re.fullmatch(r"[+-]?[0-9]+", cleaned):
                return None
            try:
                return int(cleaned, 10)
            except ValueError:
                return None

        bound_link_seq = _parse_env_seq("HTTP_UFM_SLOW_BOUND_LINK_SEQ")
        attempt_seq = _parse_env_seq("HTTP_UFM_SLOW_ATTEMPT_SEQ")

        payload: dict[str, object] = {
            "schema_version": 1,
            "task": "switch_collection",
            "category": "ufm_slow",
            "state": "failed" if slow_failed else "success",
            "bound_link_seq": bound_link_seq,
            "attempt_seq": attempt_seq,
            "planned": planned_cnt,
            "succeeded": succeeded_cnt,
            "failed_count": failed_cnt,
            "failed_devices": failed_devs,
            "ufm_run_status": eff_ufm_status,
            "ufm_ib_analysis": self.ufm_ib_analysis,
            "ufm_run_record": self.ufm_run_record_file or None,
            "roles": validated_roles,
        }
        if self.context_data is not None and isinstance(self.context_data.get("artifacts"), Mapping):
            arts = self.context_data["artifacts"]  # type: ignore[assignment]
            ev_path_raw = arts.get("evidence")
            env_path_raw = arts.get("envelope")
            receipt_doc = {
                "schema_version": 2,
                "task": "ufm_slow",
                "category": "ufm_slow",
                "source_slot": slot,
                "identity": self.context_data.get("identity"),
                "bound_link_seq": bound_link_seq,
                "attempt_seq": attempt_seq,
                "category_target_plan": self.category_target_plan,
                "roles": validated_roles,
                "ufm_run_status": eff_ufm_status,
                "ufm_ib_analysis": self.ufm_ib_analysis,
                "ufm_run_record": self.ufm_run_record_file or None,
                "state": payload["state"],
            }
            for target_raw in (ev_path_raw, env_path_raw):
                if isinstance(target_raw, str) and target_raw:
                    try:
                        tp = Path(target_raw)
                        tp.parent.mkdir(parents=True, exist_ok=True)
                        tmp_tp = tp.parent / f".{tp.name}.{secrets.token_hex(6)}.part"
                        tmp_tp.write_text(json.dumps(receipt_doc, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
                        os.replace(tmp_tp, tp)
                    except OSError:
                        pass

        if slow_failed:
            self.log("========== cron finish with errors and UFM warnings ==========")
        else:
            self.log("========== cron finish ==========")
        print(
            TASK_RESULT_PREFIX + json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            flush=True,
        )
        return 1 if slow_failed else 0

    def _refresh_lock_file_from_context_if_needed(self) -> None:
        if self.args.preheld_lock_fd is not None or self.args.worker_context_fd is None:
            self.lock_file = self._resolve_lock_file_for_category(self.category)
            return
        if not self.args.category_explicit:
            try:
                raw_peek = os.pread(self.args.worker_context_fd, 65536, 0)
                peek_doc = json.loads(raw_peek.decode("utf-8"))
                if isinstance(peek_doc, dict):
                    peek_cat = str(peek_doc.get("category") or "").strip().casefold()
                    if peek_cat in VALID_COLLECTION_CATEGORIES:
                        self.category = peek_cat
            except Exception:
                pass
        self.lock_file = self._resolve_lock_file_for_category(self.category)

    # ── Top-Level Execution Flow ──────────────────────────────────────────────
    def install_periodic_trace(self) -> None:
        """Lazily hook `exec_trace.install_entrypoint_trace` (`EVO-012` fail-open safe)."""
        try:
            tools_dir = str(self.http_root / "tools")
            if tools_dir not in sys.path:
                sys.path.insert(0, tools_dir)
            try:
                from tools import exec_trace as _exec_trace  # type: ignore[import-not-found]
            except ImportError:
                import exec_trace as _exec_trace  # type: ignore[import-not-found,no-redef]
            self._trace_session = _exec_trace.install_entrypoint_trace(
                __file__, [str(SCRIPT_PATH), *self.args.user_argv], periodic=True
            )
        except Exception:
            self._trace_session = None

    def _collect_ib_switches(self) -> bool:
        ok = True
        if self.category in {"all", "device"} and self.ib_hosts:
            ok = self.collect_ib_info()
        if self.category in {"all", "link"} and self.ib_hosts:
            if not self.collect_ib_link():
                ok = False
        return ok

    def _collect_ufm(self) -> bool:
        info = self.category in {"all", "link"}
        fabric = self.category in {"all", "ufm_slow"}
        ok = True
        if info and not self.ufm_info_start():
            ok = False
        if fabric and not self.ufm_ibdiag_start():
            ok = False
        if info and not self.ufm_info_fetch():
            ok = False
        if fabric:
            if not self.ufm_ibdiag_fetch():
                ok = False
            self.ufm_ibdiag_record()
        return ok

    def execute(self) -> int:
        self.run_started_epoch = time.time()
        self.read_and_close_credentials_fd()
        self.enforce_operator_identity()
        self.install_periodic_trace()
        self._refresh_lock_file_from_context_if_needed()
        self.acquire_collection_lock()
        self.read_worker_context_and_preflight()

        self.log("========== cron start ==========")
        if not self.prepare_static_inventory():
            self.log("[CSV] ERROR: committed static inventory selection failed, aborting")
            return 1
        if not self.detect_eth_environment():
            self.log("[ENV] ERROR: environment selection failed, aborting")
            return 1

        frozen_loaded = self.load_frozen_target_plan_if_present()
        if frozen_loaded is False:
            return 1
        if frozen_loaded is None:
            if not self.parse_csv_hosts():
                self.log("[CSV] ERROR: host parsing failed, aborting")
                return 1

        self.apply_device_selector()
        if self.apply_bringup_avoidance_if_standalone():
            self.apply_category_filter()
            self.record_planned_devices()
            payload, _rc = self.freeze_device_collection_counts()
            print(TASK_RESULT_PREFIX + json.dumps(payload, ensure_ascii=False, separators=(",", ":")), flush=True)
            self.log("========== cron finish ==========")
            return 0

        self.maybe_emit_target_plan_and_exit()
        self.apply_category_filter()
        self.record_planned_devices()
        if self.category == "link" and not self.planned_devices and not self.ufm_hosts:
            self.log(f"[LINK] category=link has 0 link-capable targets in {self.area}/{self.collection_env or 'prod'} (not_applicable)")
        if self.category == "ufm_slow" and not self.ufm_hosts:
            self.log(
                f"[UFM-IBDIAG] category=ufm_slow has 0 UFM targets in {self.area}/{self.collection_env or 'prod'} (not_applicable)"
            )

        ufm_failed = False
        ufm_active = False
        ufm_keys_rejected = False
        if self.ufm_hosts and self.category in {"all", "link", "ufm_slow"}:
            if self.category == "ufm_slow":
                if not (self.data_path("ufm-ibdiagnet")).is_dir():
                    self.log(
                        f"[UFM-IBDIAG] ERROR: {self.base}/ufm-ibdiagnet 不存在："
                        "数据目录链接应由 setup 预先创建；本次不连接任何 UFM"
                    )
                    ufm_failed = True
                else:
                    ufm_active = True
                    self.ufm_planned = len(self.ufm_hosts)
                    self.ufm_candidates = list(self.ufm_hosts)
            elif not (self.data_path("ufm-info")).is_dir() and not (self.data_path("ufm-ibdiagnet")).is_dir():
                self.log(
                    f"[UFM] ERROR: {self.base}/ufm-info 与 ufm-ibdiagnet 都不存在："
                    "数据目录链接应由 setup 预先创建；本次不连接任何 UFM"
                )
                ufm_failed = True
            else:
                ufm_active = True
                self.ufm_planned = len(self.ufm_hosts)
                self.ufm_candidates = list(self.ufm_hosts)

        key_prepare_failed = False
        switch_label = "SPX" if self.area == "spx" else "ETH"
        if self.eth_hosts:
            ok, self.eth_hosts = self.deploy_ssh_keys(self.eth_hosts, switch_label, ETH_SSH_USER, ETH_REMOTE_DIR)
            if not ok:
                key_prepare_failed = True
            self.spx_hosts = self.retain_prepared_hosts(self.spx_hosts, self.eth_hosts)
        elif self.spx_hosts and self.category == "link":
            ok, self.spx_hosts = self.deploy_ssh_keys(self.spx_hosts, switch_label, ETH_SSH_USER, ETH_REMOTE_DIR)
            if not ok:
                key_prepare_failed = True
        if self.ib_hosts:
            ok, self.ib_hosts = self.deploy_ssh_keys(self.ib_hosts, "IB", IB_SSH_USER, IB_REMOTE_DIR)
            if not ok:
                key_prepare_failed = True
        if self.nv_hosts:
            ok, self.nv_hosts = self.deploy_ssh_keys(self.nv_hosts, "NV", NV_SSH_USER, NV_REMOTE_DIR)
            if not ok:
                key_prepare_failed = True
        if key_prepare_failed:
            self.log("[KEY] ERROR: SSH preparation failed; aborting collection")
            return 1

        if ufm_active:
            ok, self.ufm_hosts = self.deploy_ssh_keys(
                self.ufm_hosts,
                "UFM",
                UFM_SSH_USER,
                UFM_REMOTE_DIR,
                UFM_ALIVE_OPTS,
                mac_scope="any",
                failure_sink="log",
            )
            if not ok or len(self.ufm_hosts) < self.ufm_planned:
                ufm_failed = True
            if not self.ufm_hosts:
                ufm_active = False
                ufm_keys_rejected = True
                self.ufm_run_status = "skipped"
                self.ufm_run_reason = f"公钥准备时全部 UFM 被拒：{self.key_failure_reasons}"

        if self.spx_hosts and self.category in {"all", "link"}:
            ok, self.spx_hosts = self.exclude_vx_from_spx(self.spx_hosts, ETH_SSH_USER)
            if not ok:
                self.log("[SPX] ERROR: platform filtering failed; aborting collection")
                return 1

        collection_failed = False
        if self.category in {"all", "device"} and self.eth_hosts and not self.collect_eth_info():
            collection_failed = True
        if self.category in {"all", "link"} and self.spx_hosts and not self.collect_spx_link():
            collection_failed = True
        if self.area in {"ethernet", "spx"} and self.category in {"all", "device"} and not self.eth_archive and self.planned_devices:
            fail_ts = f"{_now_utc().strftime('%Y%m%d-%H%M')}-{self.collection_env or 'prod'}-failed"
            try:
                self.persist_eth_plan_snapshot(fail_ts, "")
            except Exception:
                pass

        # SSH credentials and target lists are ready. Only the switch branch updates
        # device counts. Join both branches before post-collection work and publication.
        if ufm_active and self.ib_hosts:
            with ThreadPoolExecutor(max_workers=1, thread_name_prefix="ufm") as pool:
                ufm_task = pool.submit(self._collect_ufm)
                if not self._collect_ib_switches():
                    collection_failed = True
                if not ufm_task.result():
                    ufm_failed = True
        elif ufm_active:
            if not self._collect_ufm():
                ufm_failed = True
        elif self.ib_hosts and not self._collect_ib_switches():
            collection_failed = True

        if self.category in {"all", "device"} and self.nv_hosts and not self.collect_nv_info():
            collection_failed = True
        if self.category in {"all", "link"} and self.nv_hosts and not self.collect_nv_link():
            collection_failed = True

        if self.server_hosts and not self.collect_servers():
            collection_failed = True

        # Immediately freeze SSH device counts `(planned, succeeded, failed_count, failed_devices)` BEFORE any post-processing!
        frozen_payload, frozen_result_rc = self.freeze_device_collection_counts()
        self.progress("parse")
        self.postprocess_status = "ok"
        self.postprocess_errors = []
        self.publication_status = "ok"
        self.publication_errors = []

        # Post-collection analysis, switch-status & monitor.html refresh
        post_collect = self.base / "post-collect.py"
        html_generator = self.http_root / "monitor/generate-monitor-html.py"
        env_scope = self.collection_env or "prod"
        eth_publish_allowed = True

        # Domain 10: Switch status (runs BEFORE MONITOR-HTML so fresh statuses appear on first pass)
        if self.server_hosts:
            if not self.switch_status(self.server_kind, self.server_archive, self.server_hosts):
                self.postprocess_status = "failed"
                self.postprocess_errors.append(f"{self.server_kind} device status generation failed")
            self.sync_bcm_without_switches()
        if env_scope == "prod":
            if self.category in {"all", "device"}:
                if not self.eth_archive:
                    self.switch_status("spx" if self.area == "spx" else "eth", self.eth_archive, self.eth_durable_planned_file or self.planned_devices)
                self.switch_status("ib", self.ib_info_archive, self.planned_devices)
                self.switch_status("nvl", self.nv_info_archive, self.planned_devices)
            if self.ufm_candidates:
                if self.category == "all" or self.ufm_info_archive:
                    self.switch_status("ufm", self.ufm_info_archive, self.ufm_candidates)

        if self.eth_archive:
            network_label = "SPX" if self.area == "spx" else "ETH"
            self.progress("validate")
            eth_reports = self.data_path("99-output-p2p")
            if not eth_reports.is_dir():
                eth_reports = self.http_root / "tools/lldp-analyze-tool/99-output-p2p"
            post_env_flag = (
                "--scope"
                if (_script_mentions(post_collect, '"--scope"') and not _script_mentions(post_collect, '"--environment"'))
                else "--environment"
            )
            if self.cron_collect_only:
                post_rc = self.with_report_writer(
                    eth_reports,
                    lambda: self.run_root_step(
                        f"{network_label}-CLOSED-LOOP",
                        post_collect,
                        "--archive",
                        self.eth_archive,
                        post_env_flag,
                        env_scope,
                        "--no-p2p-convert",
                        *(["--network", "spx"] if self.area == "spx" else []),
                    ),
                )
                if post_rc == 1:
                    self.log(f"[{network_label}-CLOSED-LOOP] ERROR: validation report or monitor.html refresh failed")
                    self.postprocess_status = "failed"
                    self.postprocess_errors.append(f"{network_label} validation report or monitor.html refresh failed")
            elif not post_collect.is_file():
                self.log(f"[{network_label}-CLOSED-LOOP] ERROR: missing post-collection script: {post_collect}")
                self.postprocess_status = "failed"
                self.postprocess_errors.append(f"{network_label} validation report or monitor.html refresh failed")
            else:
                if self.area == "ethernet" and env_scope == "prod" and self.eth_archive_full_complete:
                    eth_publish_allowed = self._check_publish_every_cycles("eth", self.eth_archive)
                post_args = [_python_bin(), str(post_collect), "--archive", self.eth_archive, post_env_flag, env_scope]
                if self.area == "spx":
                    post_args.extend(["--network", "spx"])
                activity_context = bool(self.context_data is not None and "activity" in self.context_data)
                if activity_context:
                    post_args.extend(["--worker-context-fd", "0"])

                if (
                    self.area in {"ethernet", "spx"}
                    and not activity_context
                    and (self.data_path("spx-status" if self.area == "spx" else "eth-status")).is_dir()
                    and eth_publish_allowed
                ):
                    self.eth_post_dispatched_async = True
                    bg_env = dict(os.environ)
                    bg_env["HTTP_ZTP_ETH_HANDOFF"] = "background"
                    bg_env["HTTP_ZTP_ETH_PLAN_RECORD"] = self.eth_plan_record_file
                    res = _run_cmd(post_args, env=bg_env, stdin=subprocess.DEVNULL)
                    if res.stdout:
                        sys.stdout.write(res.stdout)
                    if res.stderr:
                        sys.stderr.write(res.stderr)
                    post_rc = res.returncode
                elif activity_context and self.args.worker_context_fd is not None:
                    def _run_act() -> int:
                        try:
                            os.lseek(self.args.worker_context_fd, 0, os.SEEK_SET)  # type: ignore[arg-type]
                        except OSError:
                            pass
                        r = _run_cmd(post_args, stdin=self.args.worker_context_fd)
                        if r.stdout:
                            sys.stdout.write(r.stdout)
                        if r.stderr:
                            sys.stderr.write(r.stderr)
                        return r.returncode

                    post_rc = self.with_report_writer(eth_reports, _run_act)
                else:
                    def _run_sync_eth() -> int:
                        r = _run_cmd(post_args, stdin=subprocess.DEVNULL)
                        if r.stdout:
                            sys.stdout.write(r.stdout)
                        if r.stderr:
                            sys.stderr.write(r.stderr)
                        return r.returncode

                    post_rc = self.with_report_writer(eth_reports, _run_sync_eth)
                if post_rc != 0:
                    self.log(f"[{network_label}-CLOSED-LOOP] ERROR: validation report or monitor.html refresh failed")
                    self.postprocess_status = "failed"
                    self.postprocess_errors.append(f"{network_label} validation report or monitor.html refresh failed")

        elif self.info_archive or self.link_archive or self.ufm_collected or self.server_hosts:
            if self.ufm_ibdiag_archive:
                self.ufm_ib_analysis = "failed"
                if not post_collect.is_file():
                    self.log(f"[IB-CLOSED-LOOP] ERROR: missing post-collection script: {post_collect}")
                    ufm_failed = True
                else:
                    def _run_ib_post() -> int:
                        r = _run_cmd(
                            [_python_bin(), str(post_collect), "--archive", self.ufm_ibdiag_archive],
                            stdin=subprocess.DEVNULL,
                        )
                        if r.stdout:
                            sys.stdout.write(r.stdout)
                        if r.stderr:
                            sys.stderr.write(r.stderr)
                        return r.returncode

                    if self.with_report_writer(self.data_path("99-output-p2p"), _run_ib_post) != 0:
                        self.log("[IB-CLOSED-LOOP] ERROR: IB validation report failed; monitor.html is refreshed without it")
                        ufm_failed = True
                    else:
                        self.ufm_ib_analysis = "ok"
            elif self.area == "nvlink" and self.nv_info_archive and post_collect.is_file():
                nvl_post_args = [
                    _python_bin(),
                    str(post_collect),
                    "--archive",
                    self.nv_info_archive,
                    "--no-p2p-convert",
                ]
                eff_nvl_link_csv = self.nvl_link_csv or self.link_csv
                if eff_nvl_link_csv:
                    nvl_post_args.extend(["--link-csv", str(eff_nvl_link_csv)])
                if self.planned_devices:
                    nvl_plan_file = self._mktemp_file("planned-nvl-post-")
                    nvl_plan_file.write_text(
                        "".join(f"{row}\n" for row in self.planned_devices),
                        encoding="utf-8",
                    )
                    nvl_post_args.extend(["--planned", str(nvl_plan_file)])
                nvl_post_env = dict(os.environ)
                nvl_post_env["HTTP_TOPOLOGY_REFRESH_DEFER_HTML"] = "1"
                r_nvl = _run_cmd(nvl_post_args, env=nvl_post_env, stdin=subprocess.DEVNULL)
                for line in (r_nvl.stdout or "").splitlines():
                    if line:
                        self.log(line)
                for line in (r_nvl.stderr or "").splitlines():
                    if line:
                        self.log(f"[NVL-CLOSED-LOOP][stderr] {line}")
                if r_nvl.returncode != 0:
                    self.log("[NVL-CLOSED-LOOP] ERROR: NVLink post-collection handoff failed")
                    self.postprocess_status = "failed"
                    self.postprocess_errors.append("NVLink post-collection handoff failed")

            self.progress("refresh")
            if os.environ.get("HTTP_TOPOLOGY_REFRESH_DEFER_HTML") == "1":
                self.log(f"[MONITOR-HTML] deferred scope={env_scope} (HTTP_TOPOLOGY_REFRESH_DEFER_HTML=1)")
            else:
                html_flag = "--scope" if _script_mentions(html_generator, '"--scope"') else "--type"
                if self.cron_collect_only:
                    page_rc = self.run_root_step("MONITOR-HTML", html_generator, html_flag, env_scope, "--no-p2p-convert")
                    if page_rc == 1:
                        self.log("[MONITOR-HTML] ERROR: monitor.html refresh failed")
                        self.publication_status = "failed"
                        self.publication_errors.append("monitor.html refresh failed")
                    elif page_rc == 0:
                        self.log(f"[MONITOR-HTML] refreshed scope={env_scope}")
                elif not html_generator.is_file():
                    self.log(f"[MONITOR-HTML] ERROR: missing generator: {html_generator}")
                    self.publication_status = "failed"
                    self.publication_errors.append("monitor.html refresh failed")
                else:
                    r_html = _run_cmd([_python_bin(), str(html_generator), html_flag, env_scope], stdin=subprocess.DEVNULL)
                    if r_html.stdout:
                        sys.stdout.write(r_html.stdout)
                    if r_html.stderr:
                        sys.stderr.write(r_html.stderr)
                    if r_html.returncode != 0:
                        self.log("[MONITOR-HTML] ERROR: monitor.html refresh failed")
                        self.publication_status = "failed"
                        self.publication_errors.append("monitor.html refresh failed")
                    else:
                        self.log(f"[MONITOR-HTML] refreshed scope={env_scope}")

        self._reclaim_status_dirs_to_project_owner()

        # Domain 11: Issue Tracker sync (NEVER on --devices subset, partial, or deferred cycle!)
        is_subset_run = bool(
            self.device_selector.strip()
            or self.bringup_filtered_subset
            or self.type_filter in {"server_ufm", "server_bcm", "server_minerva", "eth", "eth_spx", "spx"}
        )
        if self.area != "spx" and env_scope == "prod" and not is_subset_run:
            if (
                self.eth_archive
                and self.eth_archive_full_complete
                and not self.eth_post_dispatched_async
                and eth_publish_allowed
                and self.postprocess_status == "ok"
                and self.publication_status == "ok"
            ):
                self.issue_tracker_sync("eth")
            if (
                self.ufm_ibdiag_archive
                and self.ufm_ib_analysis == "ok"
                and not ufm_failed
                and not self.device_failures
            ):
                if self._check_publish_every_cycles("ib", self.ufm_ibdiag_archive):
                    self.issue_tracker_sync("ib")

        if (ufm_active or ufm_keys_rejected) and self.category in {"all", "ufm_slow"}:
            if not self.ufm_run_record_write():
                ufm_failed = True

        # Domain 8: Retention cleanup & log rotation
        self.cleanup_data_dirs(
            self.data_path("spx-info" if self.area == "spx" else "eth-info"),
            self.data_path("spx-link" if self.area == "spx" else "eth_spx-link"),
            self.data_path("ib-info"),
            self.data_path("ib-link"),
            self.data_path("nvsw-info"),
            self.data_path("nvsw-link"),
            self.data_path("ufm-info"),
            self.data_path("bcm-info"), self.data_path("minerva-info"),
            self.data_path("ufm-ibdiagnet"),
        )
        self.rotate_log(self.base / "cronjob.log")
        self.cleanup_shared_reports(self.http_root / "monitor/99-output-p2p")

        # Domain 12: Structured task result & v2 sidecar publication (strictly preserving frozen device counts!)
        ufm_note = " and UFM warnings" if ufm_failed else ""
        if self.category == "ufm_slow":
            return self._emit_ufm_slow_completion_result(
                env_scope=env_scope,
                collection_failed=collection_failed,
                ufm_failed=ufm_failed,
                ufm_keys_rejected=ufm_keys_rejected,
            )

        if collection_failed:
            self.emit_failed_collection_result()
            self.log(f"========== cron finish with errors{ufm_note} ==========")
            return 1

        payload = dict(frozen_payload)
        result_rc = frozen_result_rc
        result_line = TASK_RESULT_PREFIX + json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        if result_rc != 0:
            sys.stdout.write(result_line)
            sys.stdout.flush()
            self.log(f"========== cron finish: every selected device failed{ufm_note} ==========")
            return 1

        if self.postprocess_status == "failed" or self.publication_status == "failed":
            stage_doc = {
                "category": self.category,
                "postprocess_status": self.postprocess_status,
                "publication_status": self.publication_status,
                "planned": payload["planned"],
                "succeeded": payload["succeeded"],
                "failed_count": payload["failed_count"],
            }
            print(STAGE_STATUS_PREFIX + json.dumps(stage_doc, ensure_ascii=False, separators=(",", ":")), flush=True)
            combined_errors = [*self.postprocess_errors, *self.publication_errors]
            self.emit_failed_collection_result(
                base_payload=payload,
                publication_error="; ".join(combined_errors),
            )
            self.log(f"========== cron finish with errors{ufm_note} ==========")
            return 1

        if self.context_file is not None and self.context_data is not None:
            res_file = self._mktemp_file("legacy-res-")
            res_file.write_text(result_line, encoding="utf-8")
            plan_file = self._mktemp_file("planned-devs-")
            plan_file.write_text("".join(f"{p}\n" for p in self.planned_devices), encoding="utf-8")

            v2_emitter = self.http_root / "monitor/tools/collection_v2_emitter.py"
            em_args = [
                _python_bin(),
                str(v2_emitter),
                "--context-file",
                str(self.context_file),
                "--legacy-result-file",
                str(res_file),
                "--planned-file",
                str(plan_file),
                "--category",
                self.category,
            ]
            if self.info_archive:
                em_args.extend(["--info", self.info_archive])
            if self.link_archive:
                em_args.extend(["--link", self.link_archive])
            if self.link_csv:
                em_args.extend(["--csv", self.link_csv])
            if self.ufm_run_record_file:
                em_args.extend(["--ufm-run-record", self.ufm_run_record_file])
            if self.eth_archive and isinstance(self.context_data.get("activity"), dict):
                sidecar = self.context_data["activity"].get("sidecar_path")  # type: ignore[index]
                if isinstance(sidecar, str) and sidecar:
                    em_args.extend(["--activity", sidecar])

            closed_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "LANG": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            if sys.platform == "darwin" and os.environ.get("PYTHONEXECUTABLE"):
                closed_env["PYTHONEXECUTABLE"] = os.environ["PYTHONEXECUTABLE"]
            em_res = subprocess.run(
                em_args,
                env=closed_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            if em_res.stderr:
                sys.stderr.write(em_res.stderr)
            if em_res.returncode != 0:
                self.publication_status = "failed"
                err_tail = " ".join((em_res.stderr or "").strip().split())
                pub_msg = (
                    f"v2 evidence publication failed (exit {em_res.returncode}): {err_tail}"
                    if err_tail
                    else f"v2 evidence publication failed (exit {em_res.returncode})"
                )
                self.publication_errors.append(pub_msg)
                stage_doc = {
                    "category": self.category,
                    "postprocess_status": self.postprocess_status,
                    "publication_status": self.publication_status,
                    "planned": payload["planned"],
                    "succeeded": payload["succeeded"],
                    "failed_count": payload["failed_count"],
                }
                print(STAGE_STATUS_PREFIX + json.dumps(stage_doc, ensure_ascii=False, separators=(",", ":")), flush=True)
                self.emit_failed_collection_result(payload, publication_error=pub_msg)
                self.log("========== cron finish: v2 evidence publication failed ==========")
                return 1
            if em_res.stdout:
                sys.stdout.write(em_res.stdout)
                sys.stdout.flush()
        else:
            sys.stdout.write(result_line)
            sys.stdout.flush()

        if self.device_failures:
            self.log(f"========== cron finish with device warnings{ufm_note} ==========")
            return 0
        if ufm_failed:
            self.log("========== cron finish with UFM warnings ==========")
            return 0
        self.log("========== cron finish ==========")
        return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parsed = parse_collector_argv(sys.argv[1:] if argv is None else argv)
    runner = CollectorRun(parsed)
    exit_code = 0
    try:
        exit_code = runner.execute()
    except SystemExit as exc:
        code = exc.code
        exit_code = int(code) if isinstance(code, int) else (0 if code is None else 1)
    finally:
        if not runner.cleanup() and exit_code == 0:
            exit_code = 1
        if runner._trace_session is not None:
            try:
                runner._trace_session.close(rc=exit_code)  # type: ignore[attr-defined]
            except Exception:
                pass
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())






