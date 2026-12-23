#!/usr/bin/env python3
"""Prepare the infra setup/teardown entries and deploy them to CSV devices of type=server."""

from __future__ import annotations

import argparse
from concurrent.futures import as_completed, ThreadPoolExecutor
from contextlib import contextmanager
import csv
from datetime import datetime, timezone
import fcntl
import getpass
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Iterable
import urllib.error
import urllib.request

import yaml


SCRIPT_DIR = Path(__file__).resolve().parent
TOOLS_DIR = SCRIPT_DIR.parent / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
from infra_components import parse_load_components  # noqa: E402
from ntp_servers import parse_ntp_servers, server_hosts  # noqa: E402
from project_contract import (  # noqa: E402
    infra_log_pending_state_names,
    managed_infra_log_project,
    service_url,
    validate_local_service_endpoint,
    validate_service_endpoint,
)

DEFAULT_GLOBAL = SCRIPT_DIR / "01-global.yaml"
DEFAULT_DEVICES = SCRIPT_DIR / "02-devices_config.csv"
DEFAULT_SETUP = SCRIPT_DIR / "infra-setup.py"
# infra-setup.py imports the shared Ubuntu host module from its own directory.
HOST_MODULE_NAME = "ubuntu24_host.py"
REMOTE_PYTHON_SYNTAX_CHECK = (
    "import ast, sys\n"
    "for path in sys.argv[1:]:\n"
    "    with open(path, 'rb') as handle:\n"
    "        ast.parse(handle.read(), path)\n"
)
DEFAULT_TEARDOWN = SCRIPT_DIR / "infra-teardown.sh"
DEFAULT_NEUTRAL = SCRIPT_DIR / "infra-neutral.conf"
MANAGED_BEGIN = "# BEGIN managed by deploy_infra.py"
MANAGED_END = "# END managed by deploy_infra.py"
NA_VALUES = {"", "na", "n/a", "none", "null", "-"}
# Infra deploys management servers only: server_mgmt is the new spelling of
# server.  server_ufm (a UFM appliance, handled by
# infiniband/bringup/ufm-setup-upgrade) is never an infra target
# (owner 2026-10-19..22).
INFRA_SERVER_TYPES = frozenset({"server", "server_mgmt"})
REMOTE_SSH_TIMEOUT = 120


class DeployError(RuntimeError):
    pass


class NoActiveProjectError(DeployError):
    """R-016 Q7: unsetup removed DAY0-Prepare/activate-project; infra/logs has no project to write into."""


class TeeStream:
    def __init__(self, terminal: object, log_stream: object):
        self.terminal = terminal
        self.log_stream = log_stream

    def write(self, data: str) -> int:
        written = self.terminal.write(data)
        self.log_stream.write(data)
        return written

    def flush(self) -> None:
        self.terminal.flush()
        self.log_stream.flush()

    def isatty(self) -> bool:
        return bool(self.terminal.isatty())

    def fileno(self) -> int:
        return self.terminal.fileno()

    @property
    def encoding(self) -> str:
        return getattr(self.terminal, "encoding", "utf-8")


def _candidate_project_dir(file_path: Path) -> Path | None:
    cand = Path(os.path.abspath(os.path.expanduser(str(file_path)))).parent
    if not cand.is_dir():
        return None
    if (
        cand.parent.name == "DAY0-Prepare"
        and cand.name not in {"template", "activate-project", "tests"}
        and not cand.name.startswith(".")
    ):
        return cand
    if (cand / "99-output-infra").is_dir() or (cand / "99-output-ztp").is_dir():
        return cand
    if (cand / "01-global.yaml").is_file() and (cand / "02-devices_config.csv").is_file():
        return cand
    return None


def _resolve_explicit_project(args: argparse.Namespace) -> Path | None:
    if getattr(args, "global_file", DEFAULT_GLOBAL) != DEFAULT_GLOBAL:
        proj = _candidate_project_dir(Path(args.global_file))
        if proj is not None:
            return proj
    if getattr(args, "devices_file", DEFAULT_DEVICES) != DEFAULT_DEVICES:
        proj = _candidate_project_dir(Path(args.devices_file))
        if proj is not None:
            return proj
    return None


def _validate_default_log_root_for_dry_run() -> None:
    if infra_log_pending_state_names(SCRIPT_DIR.parent):
        raise DeployError("infra log migration state pending; refusing writer")
    log_link = SCRIPT_DIR / "logs"
    try:
        link_stat = log_link.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(link_stat.st_mode):
        project = managed_infra_log_project(log_link, SCRIPT_DIR.parent / "DAY0-Prepare")
        if project is None:
            raise DeployError(f"foreign or invalid infra log link: {log_link}")
        if project.name == "activate-project":
            raise NoActiveProjectError(
                f"no active project for infra logs (DAY0-Prepare/activate-project): {log_link}"
            )
    elif not stat.S_ISDIR(link_stat.st_mode):
        raise DeployError(f"invalid infra log root: {log_link}")


@contextmanager
def _bound_log_root(*, explicit_project: Path | None = None):
    """Pin a validated log owner while briefly holding the separate log lock.

    The workspace transaction lock is deliberately not acquired here.  No
    callback, network call, or installer runs while this lock is held.
    """
    lock_path = SCRIPT_DIR / ".logs.lock"
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    lock_fd = os.open(lock_path, flags, 0o600)
    try:
        lock_stat = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_nlink != 1:
            raise DeployError(f"invalid infra log lock: {lock_path}")
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        if explicit_project is not None:
            physical = explicit_project / "99-output-infra"
            physical.mkdir(mode=0o700, parents=True, exist_ok=True)
        else:
            if infra_log_pending_state_names(SCRIPT_DIR.parent):
                raise DeployError("infra log migration state pending; refusing writer")
            log_link = SCRIPT_DIR / "logs"
            try:
                link_stat = log_link.lstat()
            except FileNotFoundError:
                log_link.mkdir(mode=0o700)
                link_stat = log_link.lstat()
            if stat.S_ISLNK(link_stat.st_mode):
                project = managed_infra_log_project(
                    log_link, SCRIPT_DIR.parent / "DAY0-Prepare"
                )
                if project is None:
                    raise DeployError(f"foreign or invalid infra log link: {log_link}")
                if project.name == "activate-project":  # R-016 Q7: the managed link dangles after unsetup
                    raise NoActiveProjectError(
                        f"no active project for infra logs (DAY0-Prepare/activate-project): {log_link}")
                physical = project / "99-output-infra"
            elif stat.S_ISDIR(link_stat.st_mode):
                physical = log_link
            else:
                raise DeployError(f"invalid infra log root: {log_link}")
        dir_fd = os.open(physical, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            root_stat = os.fstat(dir_fd)
            if not stat.S_ISDIR(root_stat.st_mode) or not os.path.samestat(
                root_stat, physical.lstat()
            ):
                raise DeployError(f"infra log owner changed during binding: {physical}")
            yield physical, dir_fd
        finally:
            os.close(dir_fd)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def run_with_log(prefix: str, callback: object, *, explicit_project: Path | None = None) -> int:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_name = f"{prefix}-{timestamp}-{os.getpid()}.log"
    original_stdout, original_stderr = sys.stdout, sys.stderr
    with _bound_log_root(explicit_project=explicit_project) as (log_dir, dir_fd):
        log_fd = os.open(
            log_name, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW,
            0o600, dir_fd=dir_fd,
        )
        log_path = log_dir / log_name
        if log_dir != SCRIPT_DIR / "logs" and os.geteuid() == 0:
            # A project's 99-output-infra (the bound link): root's new log belongs to the operator, the owner of
            # that project (I-006 scheme item 4; O11 ②).  The tree-local infra/logs stays as it is.  Imported only
            # here, so a run that is not root keeps the v3.1.1 dependency set.
            import operator_identity
            resolution = operator_identity.resolve_operator(log_dir.parent)
            if resolution.action == "represent":
                os.fchown(log_fd, resolution.operator.uid, resolution.operator.gid)
    with os.fdopen(log_fd, "a", encoding="utf-8") as log_stream:
        sys.stdout = TeeStream(original_stdout, log_stream)
        sys.stderr = TeeStream(original_stderr, log_stream)
        try:
            print(f"[LOG] 执行日志：{log_path}")
            return callback()
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            sys.stdout, sys.stderr = original_stdout, original_stderr


def _clean(value: object) -> str:
    return "" if value is None else str(value).strip()


def _required_list(value: object, label: str) -> list[str]:
    if not isinstance(value, list):
        raise DeployError(f"{label} 必须是非空列表")
    if any(not isinstance(item, str) for item in value):
        raise DeployError(f"{label} 的单个值必须是字符串")
    result = [_clean(item) for item in value if _clean(item)]
    if not result:
        raise DeployError(f"{label} 不能为空")
    if any(any(ch.isspace() for ch in item) for item in result):
        raise DeployError(f"{label} 的单个值不能包含空白字符")
    return result


def load_neutral_defaults(
    neutral_file: Path = DEFAULT_NEUTRAL,
) -> tuple[list[str], list[str], str]:
    """The neutral DNS/NTP/timezone through ubuntu24_host's one strict reader (v3.1.2 WP-2, O2).

    The reader lives in infra-setup.py's sibling host module, imported here where it is used: --teardown and the
    checks that never read the neutral file keep their v3.1.1 dependencies.  As in infra-setup.py, root leaves no
    bytecode beside the sources.
    """
    sys.dont_write_bytecode = True
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    import ubuntu24_host

    try:
        raw = neutral_file.read_bytes()
    except FileNotFoundError as exc:
        raise DeployError(f"中性默认值权威文件不存在：{neutral_file}") from exc
    try:
        dns, ntp, zone = ubuntu24_host.parse_neutral_defaults(raw.decode("utf-8"))
    except (UnicodeDecodeError, ubuntu24_host.HostConfigError) as exc:
        raise DeployError(f"中性默认值权威文件无效：{neutral_file}：{exc}") from exc
    return [dns], [ntp], zone


def _load_common_with_http_port(
    global_file: Path, neutral_file: Path = DEFAULT_NEUTRAL,
) -> tuple[list[str], list[str], str, int]:
    neutral_dns, neutral_ntp, neutral_timezone = load_neutral_defaults(neutral_file)
    try:
        data = yaml.safe_load(global_file.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise DeployError(f"global 文件不存在：{global_file}") from exc
    except yaml.YAMLError as exc:
        raise DeployError(f"global YAML 格式错误：{exc}") from exc

    try:
        system = data["common"]["switch"]["system"]
        if not isinstance(system, dict):
            raise TypeError("system")
    except (KeyError, TypeError) as exc:
        raise DeployError(f"global 缺少 common.switch.system 映射：{exc}") from exc
    if "dns" in system:
        try:
            dns = _required_list(system["dns"]["server"], "common.switch.system.dns.server")
        except (KeyError, TypeError) as exc:
            raise DeployError("global 的 dns 键存在但缺少有效 server 列表") from exc
    else:
        dns = neutral_dns
    if "ntp" in system:
        try:
            entries = system["ntp"]["server"]
        except (KeyError, TypeError) as exc:
            raise DeployError("global 的 ntp 键存在但缺少有效 server 列表") from exc
        if not isinstance(entries, list) or not entries:
            raise DeployError("common.switch.system.ntp.server 必须是非空列表")
        try:
            ntp = server_hosts(parse_ntp_servers(entries))
        except ValueError as exc:
            raise DeployError(str(exc)) from exc
    else:
        ntp = neutral_ntp
    if "date-time" in system:
        try:
            timezone_value = system["date-time"]["timezone"]
            if not isinstance(timezone_value, str):
                raise TypeError("timezone")
            timezone = _clean(timezone_value)
        except (KeyError, TypeError) as exc:
            raise DeployError("global 的 date-time 键存在但缺少有效 timezone") from exc
    else:
        timezone = neutral_timezone
    if not timezone or any(ch.isspace() for ch in timezone):
        raise DeployError("common.switch.system.date-time.timezone 无效")
    # Read the APT endpoint authority from the same YAML snapshot as DNS/NTP.
    # Legacy infra-only globals without common.mgmt.http retain port 80.
    try:
        common = data["common"]
        mgmt = common.get("mgmt", {})
        if not isinstance(mgmt, dict):
            raise TypeError("common.mgmt")
        http = mgmt.get("http", {})
        if not isinstance(http, dict):
            raise TypeError("common.mgmt.http")
        http_port = validate_service_endpoint(
            "192.0.2.1", http.get("port", 80), field="common.mgmt.http.port"
        ).port
    except (KeyError, TypeError, ValueError) as exc:
        raise DeployError(f"common.mgmt.http.port 无效：{exc}") from exc
    return dns, ntp, timezone, http_port


def load_common(
    global_file: Path, neutral_file: Path = DEFAULT_NEUTRAL,
) -> tuple[list[str], list[str], str]:
    dns, ntp, timezone, _http_port = _load_common_with_http_port(
        global_file, neutral_file
    )
    return dns, ntp, timezone


def _interface_ipv4(interface: str) -> str | None:
    commands = [
        ["ip", "-4", "-o", "addr", "show", "dev", interface],
        ["ipconfig", "getifaddr", interface],
        ["ifconfig", interface],
    ]
    patterns = [
        re.compile(r"\binet\s+(\d+\.\d+\.\d+\.\d+)(?:/\d+)?"),
        re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s*$", re.MULTILINE),
    ]
    for command in commands:
        if not shutil.which(command[0]):
            continue
        result = subprocess.run(command, text=True, capture_output=True)
        if result.returncode != 0:
            continue
        for pattern in patterns:
            for match in pattern.finditer(result.stdout):
                try:
                    return validate_service_endpoint(
                        match.group(1), field=f"interface {interface} IPv4"
                    ).host
                except ValueError:
                    continue
    return None


def _local_ipv4_addresses() -> set[str]:
    """Enumerate usable IPv4 addresses assigned to this host."""
    addresses: set[str] = set()
    commands = (
        ["ip", "-4", "-o", "addr", "show"],
        ["ifconfig"],
    )
    for command in commands:
        if not shutil.which(command[0]):
            continue
        result = subprocess.run(command, text=True, capture_output=True)
        if result.returncode != 0:
            continue
        for raw in re.findall(r"\binet\s+(\d+\.\d+\.\d+\.\d+)(?:/\d+)?", result.stdout):
            try:
                addresses.add(
                    validate_service_endpoint(
                        raw, field="local HTTP service IPv4"
                    ).host
                )
            except ValueError:
                continue
        if addresses:
            break
    return addresses


def detect_route_source_ipv4(target: str) -> str:
    """Return the local IPv4 source selected by the route to target."""
    target = str(ipaddress.IPv4Address(target))
    if shutil.which("ip"):
        result = subprocess.run(
            ["ip", "-4", "route", "get", target], text=True, capture_output=True
        )
        if result.returncode == 0:
            match = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)\b", result.stdout)
            if match:
                return str(ipaddress.IPv4Address(match.group(1)))

    if shutil.which("route"):
        result = subprocess.run(["route", "-n", "get", target], text=True, capture_output=True)
        if result.returncode == 0:
            match = re.search(r"^\s*interface:\s*(\S+)\s*$", result.stdout, re.MULTILINE)
            if match:
                address = _interface_ipv4(match.group(1))
                if address:
                    return address

    raise DeployError(
        f"无法根据到设备 {target} 的路由确定本机源 IPv4；请检查路由，"
        "或使用 --http-server-ip 显式指定"
    )


def determine_http_source_ip(
    servers: list[dict[str, str]], explicit_ip: str | None = None
) -> str:
    if not explicit_ip:
        raise DeployError(
            "必须显式提供独立的 --http-server-ip；"
            "不得根据目标设备路由推导 HTTP 服务 IPv4"
        )
    try:
        return validate_local_service_endpoint(
            explicit_ip,
            field="--http-server-ip",
            local_addresses=_local_ipv4_addresses,
        ).host
    except ValueError as exc:
        raise DeployError(
            f"--http-server-ip 不是本机可用服务 IPv4：{explicit_ip}"
        ) from exc


def local_http_url(http_ip: str, *, port: int = 80) -> str:
    endpoint = validate_service_endpoint(
        http_ip, port, field="infrastructure APT service IPv4"
    )
    return service_url(endpoint, "/apps", channel="apt-repository")


SUPPORTED_UBUNTU_RELEASES = {
    "22.04": "jammy",
    "24.04": "noble",
    "26.04": "resolute",
}
SUPPORTED_APT_REPOSITORY_PATHS = (
    "ubuntu-22.04/amd64", "ubuntu-22.04/arm64",
    "ubuntu-24.04/amd64", "ubuntu-24.04/arm64",
    "ubuntu-26.04/amd64", "ubuntu-26.04/arm64",
)


def http_service_works(
    http_ip: str, timeout: float = 3.0, *, port: int = 80,
) -> bool:
    base = local_http_url(http_ip, port=port)
    for repository in SUPPORTED_APT_REPOSITORY_PATHS:
        request = urllib.request.Request(
            f"{base}/{repository}/Packages.gz", method="HEAD"
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if 200 <= response.status < 400:
                    return True
        except (OSError, urllib.error.URLError, urllib.error.HTTPError, ValueError):
            continue
    return False


def render_managed_block(
    http_ip: str, dns: Iterable[str], ntp: Iterable[str], timezone: str,
    local_http_enabled: bool = True, *, port: int = 80,
) -> str:
    # Preserve the future publication URL even before Packages.gz exists.  A
    # first --mgmt run needs this address to verify the repository it creates;
    # clients still obey local_http_enabled and will not use an unavailable URL.
    http_server = local_http_url(http_ip, port=port)
    dns_values = " ".join(shlex.quote(item) for item in dns)
    ntp_values = " ".join(shlex.quote(item) for item in ntp)
    return "\n".join(
        [
            MANAGED_BEGIN,
            f"http_server={shlex.quote(http_server)}",
            f"local_http_enabled={'true' if local_http_enabled else 'false'}",
            f"dns_servers=({dns_values})",
            f"ntp_servers=({ntp_values})",
            f"time_zone={shlex.quote(timezone)}",
            MANAGED_END,
        ]
    )


def update_runtime_config(runtime_config: Path, managed_block: str,
                          dry_run: bool = False) -> bool:
    updated = managed_block.rstrip() + "\n"
    original = runtime_config.read_text(encoding="utf-8") if runtime_config.is_file() else ""
    if updated == original:
        print(f"[OK] infra 主机运行参数已经是最新：{runtime_config}")
        return False
    if dry_run:
        print(f"[DRY] 将更新 infra 主机运行参数：{runtime_config}")
        print(managed_block)
        return True

    temp_name = ""
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=runtime_config.parent,
            prefix=".infra-runtime.", delete=False
        ) as temp_file:
            temp_file.write(updated)
            temp_name = temp_file.name
        os.chmod(temp_name, 0o600)
        syntax = subprocess.run(["bash", "-n", temp_name], text=True, capture_output=True)
        if syntax.returncode != 0:
            raise DeployError(f"infra-runtime.conf 语法检查失败：{syntax.stderr.strip()}")
        os.replace(temp_name, runtime_config)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)
    print(f"[OK] 已根据 global common 更新主机运行参数：{runtime_config}")
    return True


def validate_entry_syntax(script: Path) -> None:
    """Compile Python entries in memory (no bytecode written) and `bash -n` shell entries."""
    if script.suffix == ".py":
        try:
            source = script.read_bytes()
        except OSError as exc:
            raise DeployError(f"无法读取待上传脚本 {script}：{exc}") from exc
        try:
            compile(source, str(script), "exec", dont_inherit=True)
        except (SyntaxError, ValueError) as exc:
            raise DeployError(f"Python 语法检查失败 {script}：{exc}") from exc
        return
    syntax = subprocess.run(["bash", "-n", str(script)], text=True, capture_output=True)
    if syntax.returncode != 0:
        raise DeployError(f"shell 语法检查失败 {script}：{syntax.stderr.strip()}")


def load_servers(devices_file: Path, only_hosts: set[str] | None = None) -> list[dict[str, str]]:
    try:
        stream = devices_file.open(newline="", encoding="utf-8-sig")
    except FileNotFoundError as exc:
        raise DeployError(f"devices CSV 不存在：{devices_file}") from exc
    with stream:
        reader = csv.DictReader(stream)
        required = {"hostname", "type", "eth0_ip"}
        missing = required.difference(reader.fieldnames or [])
        if missing:
            raise DeployError(f"devices CSV 缺少字段：{', '.join(sorted(missing))}")
        servers: list[dict[str, str]] = []
        seen: set[str] = set()
        for line_no, row in enumerate(reader, 2):
            if _clean(row.get("type")).lower() not in INFRA_SERVER_TYPES:
                continue
            hostname = _clean(row.get("hostname"))
            raw_address = _clean(row.get("eth0_ip"))
            if raw_address.lower() in NA_VALUES:
                print(f"[WARN] 第 {line_no} 行 server {hostname or '<无hostname>'} 没有 eth0_ip，跳过")
                continue
            try:
                parsed_address = ipaddress.ip_interface(raw_address).ip
            except ValueError:
                try:
                    parsed_address = ipaddress.ip_address(raw_address)
                except ValueError:
                    print(f"[WARN] 第 {line_no} 行 server 的 eth0_ip 无效：{raw_address}，跳过")
                    continue
            if not isinstance(parsed_address, ipaddress.IPv4Address):
                print(f"[WARN] 第 {line_no} 行 server 目前只支持 IPv4 SSH 地址：{raw_address}，跳过")
                continue
            address = str(parsed_address)
            if only_hosts and address not in only_hosts and hostname not in only_hosts:
                continue
            if address in seen:
                print(f"[WARN] 重复 server 地址 {address}，只部署一次")
                continue
            seen.add(address)
            servers.append({"hostname": hostname or address, "address": address})
    return servers


def _validate_username(username: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", username):
        raise DeployError(f"SSH 用户名不安全或无效：{username!r}")
    return username


def _identity_args(identity: Path | None) -> list[str]:
    return ["-i", str(identity)] if identity else []


def _ssh_options(batch_mode: bool = False) -> list[str]:
    result = [
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
    ]
    if batch_mode:
        result += ["-o", "BatchMode=yes", "-o", "PasswordAuthentication=no"]
    return result


def key_login_works(host: str, username: str, identity: Path | None) -> bool:
    target = f"{_validate_username(username)}@{host}"
    command = ["ssh", *_identity_args(identity), *_ssh_options(True), target, "true"]
    try:
        return subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=REMOTE_SSH_TIMEOUT,
        ).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def find_public_key(identity: Path | None) -> tuple[Path | None, Path | None]:
    if identity:
        identity = identity.expanduser().resolve()
        if identity.suffix == ".pub":
            private = identity.with_suffix("")
            return identity, private if private.is_file() else None
        public = Path(str(identity) + ".pub")
        return (public if public.is_file() else None), identity
    for private in (Path.home() / ".ssh/id_ed25519", Path.home() / ".ssh/id_rsa"):
        public = Path(str(private) + ".pub")
        if private.is_file() and public.is_file():
            return public, private
    return None, None


def ensure_public_key(identity: Path | None) -> tuple[Path, Path | None]:
    public, private = find_public_key(identity)
    if public:
        return public, private
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        # I-006 scheme item 3 (owner 2026-10-27): never mint a key for root on the sudo user's behalf.
        raise DeployError(
            f"没有找到本地 SSH key；sudo 下不替 root 生成。请不加 sudo 运行本脚本（以 {os.environ['SUDO_USER']} "
            "身份生成并部署自己的 key），或用 --identity 指定"
        )
    if not sys.stdin.isatty():
        raise DeployError("没有可部署的本地 SSH 公钥；请先创建密钥或用 --identity 指定")
    default_private = Path.home() / ".ssh/id_ed25519"
    answer = input(f"没有找到本地 SSH key，是否创建 {default_private}？[Y/n] ").strip().lower()
    if answer in {"n", "no"}:
        raise DeployError("没有 SSH 公钥，无法部署免密登录")
    default_private.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-f", str(default_private), "-N", "", "-C", "http-infra-deploy"],
        check=True,
    )
    return Path(str(default_private) + ".pub"), default_private


def copy_public_key_with_password(
    host: str, username: str, public_key: Path, password: str
) -> bool:
    sshpass = shutil.which("sshpass")
    ssh_copy_id = shutil.which("ssh-copy-id")
    if not sshpass or not ssh_copy_id:
        missing = "sshpass" if not sshpass else "ssh-copy-id"
        raise DeployError(f"系统没有 {missing}，无法安全复用 SSH 密码部署公钥")

    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, (password + "\n").encode("utf-8"))
        os.close(write_fd)
        write_fd = -1
        command = [
            sshpass, "-d", str(read_fd), ssh_copy_id, "-i", str(public_key),
            "-o", "StrictHostKeyChecking=accept-new", f"{username}@{host}",
        ]
        try:
            return subprocess.run(
                command, pass_fds=(read_fd,), timeout=REMOTE_SSH_TIMEOUT,
            ).returncode == 0
        except subprocess.TimeoutExpired:
            return False
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def establish_key_login(
    host: str, username: str, identity: Path | None,
    shared_ssh_password: str | None = None,
    username_confirmed: bool = False,
) -> tuple[str, Path | None, str | None]:
    requested_identity = identity
    if identity and identity.suffix == ".pub":
        _public, private = find_public_key(identity)
        identity = private
    username = _validate_username(username)
    if key_login_works(host, username, identity):
        print(f"[OK] {username}@{host} 免密登录可用")
        return username, identity, shared_ssh_password

    if not sys.stdin.isatty():
        raise DeployError(f"{username}@{host} 免密登录失败，非交互终端无法输入登录信息")
    if not username_confirmed:
        entered = input(f"{host} 免密登录失败，请输入 SSH 用户名 [{username}]：").strip()
        if entered:
            username = _validate_username(entered)
            if key_login_works(host, username, identity):
                print(f"[OK] {username}@{host} 免密登录可用")
                return username, identity, shared_ssh_password

    public_key, private_key = ensure_public_key(requested_identity)
    if shared_ssh_password is None:
        shared_ssh_password = getpass.getpass(
            f"SSH 登录密码 for {username}（将复用于其他 client）："
        )
        if not shared_ssh_password:
            raise DeployError("SSH 登录密码不能为空")
    print(f"[ACTION] 正在为 {username}@{host} 部署公钥 {public_key}")
    if not copy_public_key_with_password(
        host, username, public_key, shared_ssh_password
    ):
        raise DeployError(f"{username}@{host} 密码登录或公钥部署失败")
    identity = private_key or identity
    if not key_login_works(host, username, identity):
        raise DeployError(f"公钥已尝试部署，但 {username}@{host} 免密验证仍失败")
    print(f"[OK] {username}@{host} 公钥部署并验证成功")
    return username, identity, shared_ssh_password


def prepare_server_access(
    server: dict[str, str], username: str, identity: Path | None,
    shared_ssh_password: str | None = None,
    username_confirmed: bool = False,
) -> tuple[str, Path | None, bool, str | None]:
    host = server["address"]
    username, identity, shared_ssh_password = establish_key_login(
        host, username, identity, shared_ssh_password, username_confirmed
    )
    needs_sudo_password = False
    if username != "root":
        target = f"{username}@{host}"
        command = [
            "ssh", *_identity_args(identity), *_ssh_options(True), target, "sudo -n true"
        ]
        check = subprocess.run(
            command, text=True, capture_output=True, timeout=REMOTE_SSH_TIMEOUT,
        )
        if check.returncode != 0:
            if not sys.stdin.isatty():
                raise DeployError(
                    f"{target} 没有免密 sudo，非交互终端无法安全输入 sudo 密码"
                )
            needs_sudo_password = True
            print(
                f"[INFO] {target} 需要 sudo 密码；验证共用密码后仍将加入并行队列"
            )
    mode = "共用密码 sudo" if needs_sudo_password else "免密 sudo/root"
    print(f"[OK] {server['hostname']} SSH 前置检查通过（{mode}）")
    return username, identity, needs_sudo_password, shared_ssh_password


def sudo_password_works(
    host: str, username: str, identity: Path | None, password: str
) -> bool:
    target = f"{_validate_username(username)}@{host}"
    command = [
        "ssh", *_identity_args(identity), *_ssh_options(True), target,
        "sudo -S -k -p '' -v && sudo -k",
    ]
    try:
        result = subprocess.run(
            command,
            input=password + "\n",
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=REMOTE_SSH_TIMEOUT,
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def confirm_teardown_targets(
    servers: list[dict[str, str]], timeout: int = 15
) -> bool:
    """Show the destructive target set and accept yes by default or timeout."""
    print("\n[WARN] 即将在以下 server 上执行 teardown（回滚配置并卸载本工具记录的软件包）：")
    for index, server in enumerate(servers, 1):
        print(f"    {index}. {server['hostname']} ({server['address']})")
    prompt = f"是否继续？[Y/n]（默认允许，{timeout} 秒后自动执行）："
    if not sys.stdin.isatty():
        print(prompt)
        print("[INFO] 非交互终端，按默认选项继续执行 teardown。")
        return True

    print(prompt, end="", flush=True)
    ready, _writable, _exceptional = select.select([sys.stdin], [], [], timeout)
    if not ready:
        print()
        print(f"[INFO] {timeout} 秒内未收到输入，按默认选项继续执行 teardown。")
        return True
    answer = sys.stdin.readline().strip().lower()
    if answer in {"", "y", "yes"}:
        return True
    if answer in {"n", "no"}:
        return False
    print(f"[WARN] 无法识别输入 {answer!r}，按默认选项继续执行 teardown。")
    return True


def deploy_server(
    server: dict[str, str], username: str, identity: Path | None,
    setup_script: Path, teardown_script: Path, runtime_config: Path,
    neutral_config: Path, client_log: Path,
    sudo_password: str | None = None,
    action: str = "setup",
) -> None:
    host = server["address"]
    label = server["hostname"]
    target = f"{username}@{host}"
    ssh_base = ["ssh", *_identity_args(identity), *_ssh_options(True)]
    scp_base = ["scp", *_identity_args(identity), *_ssh_options(True)]
    client_log.parent.mkdir(parents=True, exist_ok=True)
    with client_log.open("a", encoding="utf-8") as log_stream:
        def logged_run(
            command: list[str],
            input_text: str | None = None,
            *,
            timeout: int = REMOTE_SSH_TIMEOUT,
        ) -> None:
            subprocess.run(
                command, check=True, text=True, stdout=log_stream,
                stderr=subprocess.STDOUT, input=input_text, timeout=timeout,
            )

        log_stream.write(
            f"[{datetime.now(timezone.utc).isoformat()}] deploy started: {label} ({host})\n"
        )
        home_result = subprocess.run(
            [*ssh_base, target, "printf '%s' \"$HOME\""],
            check=True, text=True, capture_output=True, timeout=REMOTE_SSH_TIMEOUT,
        )
        if home_result.stderr:
            log_stream.write(home_result.stderr)
        remote_home = home_result.stdout.strip()
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", remote_home):
            raise DeployError(f"无法确定 {target} 的安全家目录：{remote_home!r}")
        remote_dir = f"{remote_home}/http-infra"
        release_name = f"{int(time.time())}-{os.getpid()}"
        release_dir = f"{remote_dir}/releases/{release_name}"
        setup_stage = f"{release_dir}/infra-setup.py"
        host_module_stage = f"{release_dir}/{HOST_MODULE_NAME}"
        teardown_stage = f"{release_dir}/infra-teardown.sh"
        runtime_stage = f"{release_dir}/infra-runtime.conf"
        neutral_stage = f"{release_dir}/infra-neutral.conf"
        if action == "setup":
            host_module = setup_script.with_name(HOST_MODULE_NAME)
            setup_hash = hashlib.sha256(setup_script.read_bytes()).hexdigest()
            host_module_hash = hashlib.sha256(host_module.read_bytes()).hexdigest()
            teardown_hash = hashlib.sha256(teardown_script.read_bytes()).hexdigest()
            runtime_hash = hashlib.sha256(runtime_config.read_bytes()).hexdigest()
            neutral_hash = hashlib.sha256(neutral_config.read_bytes()).hexdigest()
            logged_run([*ssh_base, target, f"install -d -m 0755 -- {shlex.quote(release_dir)}"])
            logged_run([*scp_base, str(setup_script), f"{target}:{setup_stage}"])
            logged_run([*scp_base, str(host_module), f"{target}:{host_module_stage}"])
            logged_run([*scp_base, str(teardown_script), f"{target}:{teardown_stage}"])
            logged_run([*scp_base, str(runtime_config), f"{target}:{runtime_stage}"])
            logged_run([*scp_base, str(neutral_config), f"{target}:{neutral_stage}"])
            current_stage = f"{remote_dir}/.current-{os.getpid()}"
            current_link = f"{remote_dir}/current"
            setup_link = f"{remote_dir}/infra-setup.py"
            legacy_setup_link = f"{remote_dir}/infra-setup.sh"
            teardown_link = f"{remote_dir}/infra-teardown.sh"
            neutral_link = f"{remote_dir}/infra-neutral.conf"
            setup_check = shlex.quote(f"{setup_hash}  {setup_stage}")
            host_module_check = shlex.quote(f"{host_module_hash}  {host_module_stage}")
            teardown_check = shlex.quote(f"{teardown_hash}  {teardown_stage}")
            runtime_check = shlex.quote(f"{runtime_hash}  {runtime_stage}")
            neutral_check = shlex.quote(f"{neutral_hash}  {neutral_stage}")
            activate_command = (
                f"python3 -B -c {shlex.quote(REMOTE_PYTHON_SYNTAX_CHECK)} "
                f"{shlex.quote(setup_stage)} {shlex.quote(host_module_stage)} && "
                f"bash -n {shlex.quote(teardown_stage)} && "
                f"bash -n {shlex.quote(runtime_stage)} && "
                f"printf '%s\\n' {setup_check} {host_module_check} {teardown_check} {runtime_check} "
                f"{neutral_check} | sha256sum -c - && "
                f"chmod 0755 -- {shlex.quote(setup_stage)} {shlex.quote(teardown_stage)} && "
                f"chmod 0644 -- {shlex.quote(host_module_stage)} && "
                f"chmod 0600 -- {shlex.quote(runtime_stage)} && "
                f"chmod 0644 -- {shlex.quote(neutral_stage)} && "
                f"ln -sfn -- current/infra-setup.py {shlex.quote(setup_link)} && "
                f"{{ [ ! -L {shlex.quote(legacy_setup_link)} ] || rm -f -- {shlex.quote(legacy_setup_link)}; }} && "
                f"ln -sfn -- current/infra-teardown.sh {shlex.quote(teardown_link)} && "
                f"ln -sfn -- current/infra-neutral.conf {shlex.quote(neutral_link)} && "
                f"ln -sfn -- {shlex.quote('releases/' + release_name)} {shlex.quote(current_stage)} && "
                f"mv -Tf -- {shlex.quote(current_stage)} {shlex.quote(current_link)}"
            )
            logged_run([*ssh_base, target, activate_command])
            interpreter = "python3 -B"
            action_script = "./current/infra-setup.py"
            # A real deploy is the authorized apply step; dry-run and --prepare-only never get here.
            action_args = " --client --non-interactive --enable-bluefield-nic --apply --yes"
            action_log_pattern = "infra-setup-*.log"
        elif action == "teardown":
            teardown_hash = hashlib.sha256(teardown_script.read_bytes()).hexdigest()
            logged_run([*ssh_base, target, f"install -d -m 0755 -- {shlex.quote(release_dir)}"])
            logged_run([*scp_base, str(teardown_script), f"{target}:{teardown_stage}"])
            teardown_check = shlex.quote(f"{teardown_hash}  {teardown_stage}")
            teardown_link = f"{remote_dir}/infra-teardown.sh"
            teardown_link_stage = f"{remote_dir}/.infra-teardown-{os.getpid()}"
            activate_command = (
                f"bash -n {shlex.quote(teardown_stage)} && "
                f"printf '%s\\n' {teardown_check} | sha256sum -c - && "
                f"chmod 0755 -- {shlex.quote(teardown_stage)} && "
                f"ln -sfn -- {shlex.quote('releases/' + release_name + '/infra-teardown.sh')} "
                f"{shlex.quote(teardown_link_stage)} && "
                f"mv -Tf -- {shlex.quote(teardown_link_stage)} {shlex.quote(teardown_link)}"
            )
            logged_run([*ssh_base, target, activate_command])
            interpreter = "bash"
            action_script = "./infra-teardown.sh"
            action_args = " --non-interactive --yes"
            action_log_pattern = "infra-teardown-*.log"
        else:
            raise DeployError(f"未知部署动作：{action}")
        if username == "root":
            action_command = f"{interpreter} {action_script}{action_args}"
        elif sudo_password is not None:
            action_command = f"sudo -S -k -p '' {interpreter} {action_script}{action_args}"
        else:
            action_command = f"sudo -n {interpreter} {action_script}{action_args}"
        remote_command = (
            f"cd {shlex.quote(remote_dir)} || exit 1; "
            f"{action_command}; rc=$?; "
            "if [ \"$rc\" -ne 0 ]; then "
            f"echo '--- latest remote infra-{action} log (last 80 lines) ---'; "
            f"latest=$(ls -1t logs/{action_log_pattern} 2>/dev/null | head -1); "
            "if [ -n \"$latest\" ]; then tail -n 80 -- \"$latest\"; "
            f"else echo 'remote infra-{action} log not found'; fi; "
            "fi; exit \"$rc\""
        )
        logged_run(
            [*ssh_base, target, remote_command],
            sudo_password + "\n" if sudo_password is not None else None,
        )
        log_stream.write(
            f"[{datetime.now(timezone.utc).isoformat()}] {action} completed: {label} ({host})\n"
        )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    tools_dir = SCRIPT_DIR.parent / "tools"
    if str(tools_dir) not in sys.path:
        sys.path.insert(0, str(tools_dir))
    import cli_args

    parser = cli_args.create_parser(description=__doc__)
    cli_args.reject_retired_flag(parser, "--bond0-ip", replacement="--http-server-ip")
    cli_args.reject_retired_flag(parser, "--max-workers", replacement="--jobs")
    parser.add_argument(
        "--global-file", type=Path, default=DEFAULT_GLOBAL,
        help="指定项目全局配置 01-global.yaml 路径。取值格式：可读 YAML 文件路径。默认读取当前目录链接。约束：用于提取 DNS/NTP/时区。",
    )
    parser.add_argument(
        "--devices-file", type=Path, default=DEFAULT_DEVICES,
        help="指定目标基础设施服务器清单 CSV 路径。取值格式：可读 CSV 文件路径。默认读取当前目录链接。约束：仅筛选 server/server_mgmt。",
    )
    parser.add_argument(
        "--setup-script", type=Path, default=DEFAULT_SETUP,
        help="指定要上传的 setup 入口路径（infra-setup.py，同目录须有 ubuntu24_host.py）。取值格式：脚本路径。默认 ./infra-setup.py。约束：不单独决定执行动作。",
    )
    parser.add_argument(
        "--teardown-script", type=Path, default=DEFAULT_TEARDOWN,
        help="指定要上传的 teardown 脚本路径。取值格式：脚本路径。默认 ./infra-teardown.sh。约束：需同时指定 --teardown 才会执行回滚。",
    )
    parser.add_argument(
        "--teardown", action="store_true",
        help="在选定 client 节点上执行回滚卸载动作。取值格式：布尔开关。默认执行安装配置（setup）。约束：执行前需确认。",
    )
    parser.add_argument(
        "--http-server-ip", dest="http_server_ip",
        help="显式指定管理端 HTTP Server IPv4 地址。取值格式：合法 IPv4 地址字符串。setup 模式必传或从全局配置解析。约束：已取代历史别名 --bond0-ip。",
    )
    parser.add_argument(
        "--user", default=getpass.getuser(),
        help="指定首次尝试免密登录的 SSH 用户名。取值格式：系统用户名。默认取当前运行用户。约束：失败时交互可改输。",
    )
    parser.add_argument(
        "--identity", type=Path,
        help="指定 SSH 私钥或公钥路径。取值格式：文件路径。默认使用当前用户密钥。约束：只读使用。",
    )
    parser.add_argument(
        "--host", action="append", dest="hosts",
        help="仅部署指定 hostname 或 IPv4 地址的节点（可重复指定）。取值格式：主机名或 IPv4。默认部署全部已登记节点。约束：须匹配 CSV。",
    )
    execution_mode = parser.add_mutually_exclusive_group()
    execution_mode.add_argument(
        "--prepare-only", action="store_true",
        help="只更新并检查本地基础设施配置与脚本，不连接远端节点。取值格式：布尔开关。默认关闭。约束：与 --dry-run 互斥。",
    )
    execution_mode.add_argument(
        "--dry-run", action="store_true",
        help="只打印更新与部署计划，不修改文件也不连接远端节点。取值格式：布尔开关。默认关闭。约束：与 --prepare-only 互斥。",
    )
    cli_args.add_jobs_arg(parser, default=8, dest="max_workers")
    # Internal LOAD data (DAY0-Prepare/11-load.py prepare_infra): validated
    # only; it never selects packages here and never reaches remote clients.
    parser.add_argument(
        "--load-components-v1", action="append",
        help=argparse.SUPPRESS,
    )
    return parser.parse_args(argv)


def _activate_infra_exec_trace() -> None:
    try:
        import exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            sys.argv[1:],
            http_root=SCRIPT_DIR.parent,
        )
    except Exception:
        pass


def main(parsed_args: argparse.Namespace | None = None) -> int:
    args = parsed_args if parsed_args is not None else parse_args()
    _activate_infra_exec_trace()
    try:
        if args.load_components_v1 is not None:
            if len(args.load_components_v1) != 1:
                raise DeployError("invalid LOAD component packet")
            try:
                parse_load_components(args.load_components_v1[0])
            except ValueError:
                raise DeployError("invalid LOAD component packet") from None
            if not args.prepare_only or args.teardown:
                raise DeployError("LOAD components require setup --prepare-only")
        action = "teardown" if args.teardown else "setup"
        if args.prepare_only and args.teardown:
            raise DeployError("--prepare-only 仅用于准备 setup，不能与 --teardown 同时使用")
        teardown_path_explicit = any(
            item == "--teardown-script" or item.startswith("--teardown-script=")
            for item in sys.argv[1:]
        )
        if teardown_path_explicit and not args.teardown:
            print(
                "[WARN] --teardown-script 只指定上传文件，不执行 teardown；"
                "本次动作仍为 setup。要执行回滚请同时指定 --teardown。",
                file=sys.stderr,
            )
        if args.max_workers < 1:
            raise DeployError("--max-workers 必须大于 0")
        servers = load_servers(args.devices_file.resolve(), set(args.hosts) if args.hosts else None)
        if args.hosts:
            matched = {item for server in servers for item in (server["hostname"], server["address"])}
            unmatched = sorted(set(args.hosts).difference(matched))
            if unmatched:
                raise DeployError(f"--host 未匹配到有效的 type=server/server_mgmt：{', '.join(unmatched)}")
        if not servers and not args.prepare_only:
            raise DeployError("devices CSV 中没有可部署的 type=server/server_mgmt 设备")
        local_http_enabled = False
        http_ip: str | None = None
        if action == "setup":
            if not servers and not args.http_server_ip:
                raise DeployError("零目标 --prepare-only 必须显式指定 --http-server-ip")
            neutral_config = args.setup_script.resolve().with_name("infra-neutral.conf")
            dns, ntp, timezone_name, http_port = _load_common_with_http_port(
                args.global_file.resolve(), neutral_config,
            )
            http_ip = determine_http_source_ip(servers, args.http_server_ip)
            local_http_enabled = http_service_works(http_ip, port=http_port)
            if local_http_enabled:
                print(
                    f"[OK] 本机存在兼容的版本化 APT 仓库："
                    f"{local_http_url(http_ip, port=http_port)}/ubuntu-<version>/<arch>/Packages.gz"
                )
            else:
                print(
                    f"[WARN] 本机 {local_http_url(http_ip, port=http_port)} 不可用，"
                    "生成的 setup 将跳过本地下载并直接使用 Internet"
                )
            managed_block = render_managed_block(
                http_ip, dns, ntp, timezone_name,
                local_http_enabled=local_http_enabled, port=http_port,
            )
            update_runtime_config(
                args.setup_script.resolve().with_name("infra-runtime.conf"),
                managed_block, args.dry_run,
            )
            scripts_to_validate = (
                args.setup_script.resolve(),
                args.setup_script.resolve().with_name(HOST_MODULE_NAME),
                args.teardown_script.resolve(),
            )
        else:
            scripts_to_validate = (args.teardown_script.resolve(),)

        for script in scripts_to_validate:
            validate_entry_syntax(script)
        if action == "teardown":
            print(f"[OK] teardown 脚本验证通过：{args.teardown_script.resolve()}")
        if args.prepare_only:
            print("[OK] prepare-only 完成，未连接任何设备")
            return 0

        if action == "setup" and local_http_enabled and http_ip is not None:
            print(f"[INFO] HTTP Server: {local_http_url(http_ip, port=http_port)}")
        elif action == "setup":
            print("[INFO] HTTP Server: disabled; package downloads use Internet directly")
        print(f"[INFO] 待部署 server：{len(servers)} 台")
        print(f"[INFO] 执行动作：{action}")

        if args.dry_run:
            for server in servers:
                mode = "root" if args.user == "root" else "sudo（免密或统一收集共用密码）"
                print(
                    f"[DRY] {server['hostname']} ({server['address']}): "
                    f"检查 SSH/{mode}，上传脚本并执行 "
                    + (
                        "infra-teardown.sh --non-interactive --yes"
                        if action == "teardown" else
                        "infra-setup.py --client --non-interactive --enable-bluefield-nic --apply --yes"
                    )
                )
            print(f"[DRY] 最大并行数：{min(args.max_workers, len(servers))}")
            return 0

        if action == "teardown" and not confirm_teardown_targets(servers, timeout=15):
            print("[INFO] 用户取消 teardown，未连接或修改任何 server。")
            return 0

        failures: list[str] = []
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
        with _bound_log_root(explicit_project=_resolve_explicit_project(args)) as (log_root, dir_fd):
            try:
                os.mkdir("clients", mode=0o700, dir_fd=dir_fd)
            except FileExistsError:
                pass
            clients_fd = os.open(
                "clients", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=dir_fd,
            )
            try:
                os.mkdir(run_id, mode=0o700, dir_fd=clients_fd)
            finally:
                os.close(clients_fd)
            client_log_dir = log_root / "clients" / run_id
        print(f"[INFO] client 独立日志目录：{client_log_dir}")

        accesses: list[tuple[dict[str, str], str, Path | None, Path, bool]] = []
        preferred_username = args.user
        preferred_identity = args.identity
        preferred_username_confirmed = False
        shared_ssh_password: str | None = None
        for server in servers:
            safe_name = re.sub(
                r"[^A-Za-z0-9_.-]+", "_", f"{server['hostname']}-{server['address']}"
            )
            client_log = client_log_dir / f"{safe_name}.log"
            try:
                username, identity, needs_sudo_password, shared_ssh_password = prepare_server_access(
                    server, preferred_username, preferred_identity, shared_ssh_password,
                    preferred_username_confirmed,
                )
                preferred_username = username
                preferred_identity = identity
                preferred_username_confirmed = True
                accesses.append((server, username, identity, client_log, needs_sudo_password))
            except (DeployError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
                message = f"{server['hostname']} ({server['address']}): {exc}"
                client_log.write_text(f"AUTH/PREFLIGHT ERROR: {message}\n", encoding="utf-8")
                failures.append(message)
                print(f"[ERROR] {failures[-1]}", file=sys.stderr)

        password_accesses = [item for item in accesses if item[4]]
        sudo_password: str | None = None
        if password_accesses:
            password_valid = False
            if shared_ssh_password is not None:
                invalid = [
                    f"{server['hostname']} ({server['address']})"
                    for server, username, identity, _client_log, _needs_password in password_accesses
                    if not sudo_password_works(
                        server["address"], username, identity, shared_ssh_password
                    )
                ]
                if not invalid:
                    sudo_password = shared_ssh_password
                    password_valid = True
                    print(
                        f"[OK] SSH 共用密码同时通过 {len(password_accesses)} 台 client 的 sudo 验证；"
                        "无需再次输入"
                    )
                else:
                    print(
                        f"[INFO] SSH 共用密码不能用于全部 client 的 sudo：{', '.join(invalid)}",
                        file=sys.stderr,
                    )

            if not password_valid:
                for attempt in range(1, 4):
                    candidate = getpass.getpass(
                        f"{len(password_accesses)} 台 client 需要另一个 sudo 共用密码；"
                        f"请输入密码（第 {attempt}/3 次）："
                    )
                    if not candidate:
                        print("[WARN] sudo 密码不能为空", file=sys.stderr)
                        continue
                    invalid = []
                    for server, username, identity, _client_log, _needs_password in password_accesses:
                        if not sudo_password_works(
                            server["address"], username, identity, candidate
                        ):
                            invalid.append(f"{server['hostname']} ({server['address']})")
                    if not invalid:
                        sudo_password = candidate
                        password_valid = True
                        print(
                            f"[OK] 共用 sudo 密码已在 {len(password_accesses)} 台 client 上验证通过"
                        )
                        break
                    print(
                        f"[WARN] sudo 密码验证失败：{', '.join(invalid)}",
                        file=sys.stderr,
                    )
            if not password_valid:
                for server, _username, _identity, client_log, _needs_password in password_accesses:
                    message = (
                        f"{server['hostname']} ({server['address']}): "
                        "共用 sudo 密码连续 3 次未在所有目标上验证通过"
                    )
                    client_log.write_text(f"AUTH/PREFLIGHT ERROR: {message}\n", encoding="utf-8")
                    failures.append(message)
                accesses = [item for item in accesses if not item[4]]
                sudo_password = None
        shared_ssh_password = None

        workers = min(args.max_workers, len(accesses)) if accesses else 0
        if workers:
            print(f"[INFO] 开始并行部署：{len(accesses)} 台，最大并行数 {workers}")
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="infra-deploy") as executor:
                future_map = {}
                for server, username, identity, client_log, needs_password in accesses:
                    print(
                        f"[START] {server['hostname']} ({server['address']}) → {client_log}"
                    )
                    future = executor.submit(
                        deploy_server, server, username, identity, args.setup_script.resolve(),
                        args.teardown_script.resolve(),
                        args.setup_script.resolve().with_name("infra-runtime.conf"),
                        args.setup_script.resolve().with_name("infra-neutral.conf"), client_log,
                        sudo_password if needs_password else None,
                        action,
                    )
                    future_map[future] = (server, client_log)
                for future in as_completed(future_map):
                    server, client_log = future_map[future]
                    try:
                        future.result()
                        print(
                            f"[OK] {server['hostname']} ({server['address']}) "
                            f"{action} 执行完成；"
                            f"日志：{client_log}"
                        )
                    except (DeployError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
                        message = f"{server['hostname']} ({server['address']}): {exc}"
                        with client_log.open("a", encoding="utf-8") as log_stream:
                            log_stream.write(
                                f"[{datetime.now(timezone.utc).isoformat()}] FINAL ERROR: {message}\n"
                            )
                            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                                log_stream.write(str(exc.stderr))
                                if not str(exc.stderr).endswith("\n"):
                                    log_stream.write("\n")
                        failures.append(message)
                        print(f"[ERROR] {message}；详情：{client_log}", file=sys.stderr)
                        try:
                            detail_lines = client_log.read_text(
                                encoding="utf-8", errors="replace"
                            ).splitlines()[-24:]
                        except OSError:
                            detail_lines = []
                        if detail_lines:
                            print("[DETAIL] client 日志末尾：", file=sys.stderr)
                            for line in detail_lines:
                                print(f"    {line}", file=sys.stderr)
        sudo_password = None
        if failures:
            print("\n部署失败清单：", file=sys.stderr)
            for failure in failures:
                print(f"  - {failure}", file=sys.stderr)
            return 1
        return 0
    except (DeployError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # Validate CLI arguments (and handle -h/--help, -v/--verbose, retired flags) BEFORE creating any log!
    _pre_args = parse_args()
    _activate_infra_exec_trace()
    _explicit_proj = _resolve_explicit_project(_pre_args)
    try:
        if _pre_args.dry_run:
            if _explicit_proj is not None:
                raise SystemExit(main(_pre_args))
            if not _pre_args.teardown or _pre_args.devices_file == DEFAULT_DEVICES:
                _validate_default_log_root_for_dry_run()
                raise SystemExit(main(_pre_args))
        raise SystemExit(
            run_with_log("deploy_infra", lambda: main(_pre_args), explicit_project=_explicit_proj)
        )
    except NoActiveProjectError:
        print("[ERROR] 没有激活的项目（DAY0-Prepare/activate-project 不存在），infra 日志无处可写："
              "请先运行 01-a-setup.py <项目> 激活项目再执行，或在 unsetup 之前回滚客户端", file=sys.stderr)
        raise SystemExit(1)
    except DeployError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise SystemExit(1)
