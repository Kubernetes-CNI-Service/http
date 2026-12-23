#!/usr/bin/env python3
"""Collect infra execution logs and health status from CSV server devices."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys

from deploy_infra import (
    DEFAULT_DEVICES,
    DEFAULT_NEUTRAL,
    REMOTE_SSH_TIMEOUT,
    DeployError,
    NoActiveProjectError,
    _identity_args,
    _ssh_options,
    _validate_username,
    find_public_key,
    key_login_works,
    load_neutral_defaults,
    load_servers,
    run_with_log,
    sudo_password_works,
)
from project_contract import infra_log_pending_state_names, managed_infra_log_project


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT = SCRIPT_DIR / "collected"
SUPPORTED_UBUNTU_RELEASES = {
    "22.04": "jammy",
    "24.04": "noble",
    "26.04": "resolute",
}
SUPPORTED_UBUNTU_VERSIONS = {"22.04", "24.04", "26.04"}
SUPPORTED_UBUNTU_CODENAMES = {
    "jammy": "22.04",
    "noble": "24.04",
    "resolute": "26.04",
}
LOG_NAME = re.compile(r"(?:logs/)?infra-(?:setup|teardown)-\d{8}_\d{6}(?:-\d+)?\.log")
SAFE_SERVER_LABEL = re.compile(r"[A-Za-z0-9_-]{1,64}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    tools_dir = SCRIPT_DIR.parent / "tools"
    if str(tools_dir) not in sys.path:
        sys.path.insert(0, str(tools_dir))
    import cli_args

    parser = cli_args.create_parser(description=__doc__)
    parser.add_argument(
        "--devices-file", type=Path, default=DEFAULT_DEVICES,
        help="指定用于筛选基础设施服务器的设备清单（devices CSV）路径。取值格式：可读 CSV 文件路径。默认读取激活项目 02-devices_config.csv。约束：仅筛选 server/server_mgmt。",
    )
    parser.add_argument(
        "--user", default=getpass.getuser(),
        help="指定 SSH 登录用户名。取值格式：系统用户名字符串。默认取当前运行用户。约束：免密失败时交互终端可重试。",
    )
    parser.add_argument(
        "--identity", type=Path,
        help="指定 SSH 私钥或对应公钥文件路径。取值格式：文件路径。默认使用当前用户默认密钥。约束：只读使用。",
    )
    parser.add_argument(
        "--host", action="append", dest="hosts",
        help="仅检查指定 hostname 或 IPv4 地址的基础设施节点（可重复指定）。取值格式：主机名或 IPv4。默认检查全部已登记节点。约束：须存在于 CSV 中。",
    )
    parser.add_argument(
        "--output-dir", type=Path, default=DEFAULT_OUTPUT,
        help=f"指定本地检查汇总与远端日志采集结果（local results）输出目录路径。取值格式：目录路径。默认值：{DEFAULT_OUTPUT}。约束：目录须为非软链接实体目录。",
    )
    parser.add_argument(
        "--clients-only", action="store_true",
        help="只检查 CSV 中的远端 client 节点，跳过运行本脚本的 mgmt 本机。取值格式：布尔开关。默认同时检查本机。约束：只读检查。",
    )
    cli_args.add_json_arg(parser)
    return parser.parse_args(argv)


def normalize_identity(identity: Path | None) -> Path | None:
    if not identity:
        return None
    if identity.suffix == ".pub":
        _public, private = find_public_key(identity)
        if not private:
            raise DeployError(f"SSH 公钥没有对应私钥：{identity}")
        return private
    return identity.expanduser().resolve()


def safe_server_output_dir(output_dir: Path, label: str, address: str) -> Path:
    """Create one non-symlink result directory directly below output_dir."""
    try:
        canonical_address = str(ipaddress.IPv4Address(address))
    except ipaddress.AddressValueError as exc:
        raise DeployError(f"无效的 client IPv4 地址：{address!r}") from exc

    if SAFE_SERVER_LABEL.fullmatch(label):
        safe_label = label
    else:
        stem = re.sub(r"[^A-Za-z0-9_-]+", "_", label).strip("_")[:48]
        digest = hashlib.sha256(label.encode("utf-8")).hexdigest()[:12]
        safe_label = f"{stem or 'server'}-{digest}"
    component = f"server-{safe_label}-{canonical_address.replace('.', '-')}"
    if not re.fullmatch(r"[A-Za-z0-9_-]+", component):
        raise DeployError(f"无法生成安全的 client 结果目录：{label!r}")

    root = output_dir.resolve()
    if not root.is_dir() or root.is_symlink():
        raise DeployError(f"结果根目录不是安全的实体目录：{output_dir}")
    destination = root / component
    if destination.is_symlink() or destination.exists():
        raise DeployError(f"client 结果目录已存在或不是实体目录：{destination}")
    if destination.parent.resolve() != root:
        raise DeployError(f"client 结果目录逃逸结果根目录：{destination}")
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    if destination.is_symlink() or destination.resolve().parent != root:
        raise DeployError(f"client 结果目录创建后未保持约束：{destination}")
    return destination


def prepare_check_access(
    server: dict[str, str], username: str, identity: Path | None
) -> tuple[str, bool]:
    host = server["address"]
    username = _validate_username(username)
    if not key_login_works(host, username, identity):
        if not sys.stdin.isatty():
            raise DeployError(
                f"{username}@{host} SSH 免密登录失败，非交互终端无法询问其他用户名"
            )
        for attempt in range(1, 4):
            entered = input(
                f"{host} 使用 {username} 免密登录失败，请输入已配置公钥的 SSH 用户名"
                f"（第 {attempt}/3 次）："
            ).strip()
            if not entered:
                print("[WARN] SSH 用户名不能为空", file=sys.stderr)
                continue
            try:
                username = _validate_username(entered)
            except DeployError as exc:
                print(f"[WARN] {exc}", file=sys.stderr)
                continue
            if key_login_works(host, username, identity):
                break
            print(f"[WARN] {username}@{host} 免密登录失败", file=sys.stderr)
        else:
            raise DeployError(
                f"{host} 连续 3 次 SSH 用户名验证失败；检查脚本不会修改远端 key"
            )

    target = f"{username}@{host}"
    sudo_check = subprocess.run(
        ["ssh", *_identity_args(identity), *_ssh_options(True), target, "sudo -n true"],
        text=True, capture_output=True, timeout=REMOTE_SSH_TIMEOUT,
    )
    needs_sudo_password = username != "root" and sudo_check.returncode != 0
    mode = "共用密码 sudo" if needs_sudo_password else "免密 sudo/root"
    print(f"[OK] {server['hostname']} 使用 {target}（{mode}）")
    return username, needs_sudo_password


def parse_key_values(output: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if re.fullmatch(r"[A-Za-z0-9_.-]+", key):
            result[key] = value.strip()
    return result


def remote_probe_script() -> str:
    return r'''set -u
base="${INFRA_BASE:-$HOME/http-infra}"
for pending in "$base"/.logs-migration.*; do
  if [ -e "$pending" ] || [ -L "$pending" ]; then
    echo 'ERROR: infra log migration state is pending' >&2
    exit 1
  fi
done
# R-016 §5.2: read DAY0-Prepare/activate-project once, check it names one plain
# project, and print that name.
active_project_name() {
  [ -L "$1/activate-project" ] || return 1
  name=$(readlink -- "$1/activate-project") || return 1
  case "$name" in
    ''|.*|*/*|*[!A-Za-z0-9._-]*|template|activate-project|tests|test_cases|dumps) return 1 ;;
  esac
  [ -d "$1/$name" ] && [ ! -L "$1/$name" ] || return 1
  printf '%s\n' "$name"
}
# The lexical shape is part of ownership: merely resolving to a directory
# would also accept an unrelated symlink outside the selected DAY0 project.
if [ -L "$base/logs" ]; then
  target=$(readlink -- "$base/logs") || exit 1
  if [ "$target" != "../DAY0-Prepare/activate-project/99-output-infra" ]; then
    echo 'ERROR: infra/logs is not a managed project link' >&2
    exit 1
  fi
  if ! project=$(active_project_name "$base/../DAY0-Prepare"); then
    echo 'ERROR: invalid infra log project component: DAY0-Prepare/activate-project selects no project' >&2
    exit 1
  fi
  project_root="$base/../DAY0-Prepare/$project"
  output_root="$project_root/99-output-infra"
  if [ -L "$base" ] || [ -L "$base/../DAY0-Prepare" ] ||
     [ -L "$project_root" ] || [ -L "$output_root" ] ||
     [ ! -d "$project_root" ] || [ ! -d "$output_root" ]; then
    echo 'ERROR: infra/logs owner changed or is not a real project output' >&2
    exit 1
  fi
  linked_root=$(cd -P -- "$base/logs" && pwd -P) || exit 1
  expected_root=$(cd -P -- "$output_root" && pwd -P) || exit 1
  if [ "$linked_root" != "$expected_root" ]; then
    echo 'ERROR: infra/logs owner changed during probe' >&2
    exit 1
  fi
  printf 'log.owner.kind=project\nlog.owner.project=%s\n' "$project"
elif [ -e "$base/logs" ] && [ ! -d "$base/logs" ]; then
  echo 'ERROR: infra/logs is not a real directory' >&2
  exit 1
elif [ -d "$base/logs" ]; then
  printf 'log.owner.kind=unassigned\n'
else
  printf 'log.owner.kind=absent\n'
fi
if [ -r "$base/infra-status" ]; then
  while IFS= read -r line; do printf 'public.%s\n' "$line"; done < "$base/infra-status"
  status_http_server=$(awk -F= '$1 == "http_server" { print substr($0, index($0,"=")+1); exit }' "$base/infra-status")
else
  printf 'public.status=not_run\n'
  status_http_server=""
fi
status_host=${status_http_server#*://}
status_host=${status_host%%/*}
case "$status_host" in
  \[*) status_host=${status_host#\[}; status_host=${status_host%%]*} ;;
  *) status_host=${status_host%%:*} ;;
esac
# Connectivity is probed by IP/IPv6 literal only, never by host name.
if [ -n "$status_http_server" ] && ! printf '%s\n' "$status_host" |
    grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*$'; then
  reachable=not_ip_literal
elif [ -n "$status_http_server" ]; then
  if command -v wget >/dev/null 2>&1; then
    if wget -q --spider "${status_http_server}/Packages.gz" 2>/dev/null; then reachable=true; else reachable=false; fi
  elif command -v curl >/dev/null 2>&1; then
    if curl -fsSIL --max-time 5 "${status_http_server}/Packages.gz" >/dev/null 2>&1; then reachable=true; else reachable=false; fi
  else
    reachable=unknown
  fi
else
  reachable=not_configured
fi
printf 'repository.reachable=%s\n' "$reachable"
. /etc/os-release
printf 'system.os_id=%s\n' "${ID:-unknown}"
printf 'system.os_version=%s\n' "${VERSION_ID:-unknown}"
printf 'system.os_codename=%s\n' "${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}"
printf 'system.hostname=%s\n' "$(hostname -f 2>/dev/null || hostname)"
for service in systemd-resolved systemd-timesyncd lldpd apache2 isc-dhcp-server; do
  if systemctl is-active --quiet "$service" 2>/dev/null; then value=active; else value=inactive; fi
  printf 'service.%s=%s\n' "$service" "$value"
done
if sudo -n true 2>/dev/null; then
  printf 'privileged.available=true\n'
  effective_dns=$(sudo -n awk -F= '/^[[:space:]]*DNS[[:space:]]*=/{value=$0; sub(/^[^=]*=/,"",value); gsub(/^[[:space:]]+|[[:space:]]+$/,"",value); print value; exit}' /etc/systemd/resolved.conf 2>/dev/null || true)
  effective_ntp=$(sudo -n awk -F= '/^[[:space:]]*NTP[[:space:]]*=/{value=$0; sub(/^[^=]*=/,"",value); gsub(/^[[:space:]]+|[[:space:]]+$/,"",value); print value; exit}' /etc/systemd/timesyncd.conf 2>/dev/null || true)
  effective_timezone=$(timedatectl show -p Timezone --value 2>/dev/null || true)
  if [ -z "$effective_timezone" ]; then
    effective_timezone=$(sudo -n awk 'NF { print; exit }' /etc/timezone 2>/dev/null || true)
  fi
  printf 'effective.dns=%s\n' "$effective_dns"
  printf 'effective.ntp=%s\n' "$effective_ntp"
  printf 'effective.timezone=%s\n' "$effective_timezone"
  if sudo -n test -r /var/lib/http-infra/run-info; then
    sudo -n awk -F= '{ printf "run_info.%s=%s\n", $1, substr($0, index($0,"=")+1) }' /var/lib/http-infra/run-info
  fi
  if sudo -n test -r /var/lib/http-infra/installed-packages; then
    recorded=$(sudo -n awk -F '\t' 'NF && !seen[$1]++ { count++ } END { print count+0 }' /var/lib/http-infra/installed-packages)
    package_names=$(sudo -n awk -F '\t' 'NF && !seen[$1]++ { if (names != "") names=names ", "; names=names $1 } END { print names }' /var/lib/http-infra/installed-packages)
    missing=$(sudo -n awk -F '\t' 'NF { print $1 }' /var/lib/http-infra/installed-packages | while IFS= read -r pkg; do dpkg -s "$pkg" >/dev/null 2>&1 || printf '%s ' "$pkg"; done)
    printf 'packages.recorded=%s\n' "$recorded"
    printf 'packages.names=%s\n' "$package_names"
    printf 'packages.missing=%s\n' "$missing"
  else
    printf 'packages.recorded=0\n'
    printf 'packages.names=\n'
    printf 'packages.missing=\n'
  fi
else
  printf 'privileged.available=false\n'
fi
for log_root in "$base" "$base/logs"; do
  find -H "$log_root" -maxdepth 1 -type f \( -name 'infra-setup-*.log' -o -name 'infra-teardown-*.log' \) -print 2>/dev/null \
    | while IFS= read -r path; do
        case "$path" in
          "$base/logs/"*) printf 'log.file=logs/%s\n' "$(basename "$path")" ;;
          *) printf 'log.file=%s\n' "$(basename "$path")" ;;
        esac
      done
done
'''


def classify(values: dict[str, str]) -> tuple[str, list[str]]:
    issues: list[str] = []
    severity = "OK"
    status = values.get("public.status", "not_run")
    action = values.get("public.last_action", "unknown")
    exit_code = values.get("public.exit_code", "")

    if status == "failed" or (exit_code and exit_code != "0"):
        severity = "ERROR"
        issues.append(f"{action} 执行失败，exit_code={exit_code or 'unknown'}")
    elif status in {"started", "not_run"}:
        severity = "WARN"
        issues.append("没有完成状态，脚本可能未运行或曾被中断")
    elif status == "aborted":
        severity = "WARN"
        issues.append("最后一次 teardown 被用户取消")
    elif status != "completed":
        severity = "WARN"
        issues.append(f"未知状态：{status}")

    raw_version = values.get("system.os_version", "").strip()
    raw_codename = values.get("system.os_codename", "").strip().lower()
    effective_version = (
        SUPPORTED_UBUNTU_CODENAMES[raw_codename]
        if raw_version in {"", "unknown"} and raw_codename in SUPPORTED_UBUNTU_CODENAMES
        else raw_version
    )
    expected_codename = SUPPORTED_UBUNTU_RELEASES.get(effective_version, "")
    if (
        values.get("system.os_id") != "ubuntu"
        or effective_version not in SUPPORTED_UBUNTU_VERSIONS
        or (raw_codename and expected_codename and raw_codename != expected_codename)
    ):
        severity = "ERROR"
        issues.append(
            f"系统不是受支持的 Ubuntu 22.04/24.04/26.04：{values.get('system.os_id', '?')} "
            f"{values.get('system.os_version', '?')}"
        )
    if action == "setup" and values.get("run_info.status") not in {None, "completed"}:
        severity = "ERROR"
        issues.append(f"root run-info 状态异常：{values.get('run_info.status')}")
    missing = values.get("packages.missing", "").strip()
    if action == "setup" and missing:
        severity = "ERROR"
        issues.append(f"清单中的包未安装：{missing}")
    if action == "setup" and values.get("privileged.available") == "true":
        neutral_dns, neutral_ntp, neutral_timezone = load_neutral_defaults(DEFAULT_NEUTRAL)
        expected_values = {
            "DNS": values.get("run_info.expected_dns", " ".join(neutral_dns)),
            "NTP": values.get("run_info.expected_ntp", " ".join(neutral_ntp)),
            "timezone": values.get("run_info.expected_timezone", neutral_timezone),
        }
        for label, key in (
            ("DNS", "effective.dns"),
            ("NTP", "effective.ntp"),
            ("timezone", "effective.timezone"),
        ):
            if values.get(key, "") != expected_values[label]:
                severity = "ERROR"
                issues.append(
                    f"{label} 生效值不匹配：{values.get(key, '<missing>')} "
                    f"!= {expected_values[label]}"
                )
    if values.get("privileged.available") == "false":
        if severity == "OK":
            severity = "WARN"
        issues.append("无免密 sudo，仅完成普通用户范围检查")
    if action == "teardown" and values.get("public.recorded_packages") not in {None, "0"}:
        severity = "ERROR"
        issues.append("teardown 后仍有软件包状态记录")
    return severity, issues


def format_recorded_packages(values: dict[str, str]) -> str:
    recorded = values.get("packages.recorded", "unknown").strip() or "unknown"
    names = values.get("packages.names", "").strip()
    if names:
        return f"{recorded} ({names})"
    if recorded == "0":
        return "0 (none)"
    if recorded != "unknown":
        return f"{recorded} (names unavailable)"
    return "unknown"


def print_result_details(
    severity: str, issues: list[str], values: dict[str, str], log_count: int
) -> None:
    """Print the useful collected status instead of hiding it in report files."""
    fields = [
        ("Hostname", values.get("system.hostname", "unknown")),
        (
            "OS",
            " ".join(
                part for part in (
                    values.get("system.os_id", "unknown"),
                    values.get("system.os_version", "unknown"),
                ) if part
            ),
        ),
        ("Last action", values.get("public.last_action", "unknown")),
        ("Script status", values.get("public.status", "not_run")),
        ("Exit code", values.get("public.exit_code", "unknown")),
        ("HTTP server", values.get("public.http_server", values.get("run_info.http_server", "unknown"))),
        (
            "Local APT",
            values.get("public.local_http_enabled", values.get("run_info.local_http_enabled", "unknown")),
        ),
        ("APT reachable now", values.get("repository.reachable", "unknown")),
        ("Effective DNS", values.get("effective.dns", "unknown")),
        ("Effective NTP", values.get("effective.ntp", "unknown")),
        ("Effective timezone", values.get("effective.timezone", "unknown")),
        ("Privileged check", values.get("privileged.available", "unknown")),
        ("Recorded packages", format_recorded_packages(values)),
        ("Missing packages", values.get("packages.missing", "").strip() or "none"),
        ("Collected logs", str(log_count)),
    ]
    for label, value in fields:
        print(f"    {label:<18}: {value}")

    services = sorted(
        (key.removeprefix("service."), value)
        for key, value in values.items() if key.startswith("service.")
    )
    if services:
        print("    Services           : " + ", ".join(f"{name}={state}" for name, state in services))
    if issues:
        print("    Issues:")
        for issue in issues:
            print(f"      - {issue}")
    print(f"[{severity}] {'; '.join(issues) if issues else '检查通过'}；已收集日志 {log_count} 个")


def collect_server(
    server: dict[str, str], username: str, identity: Path | None, output_dir: Path,
    sudo_password: str | None = None,
) -> dict[str, object]:
    host, label = server["address"], server["hostname"]
    result: dict[str, object] = {"hostname": label, "address": host, "logs": [], "issues": []}
    print(f"\n── 检查 {label} ({host}) ─────────────────────────────────")
    if not key_login_works(host, username, identity):
        result.update(severity="ERROR", issues=["SSH 免密登录失败"], values={})
        print("[ERROR] SSH 免密登录失败；检查脚本不会提示密码或修改远端 key")
        return result

    target = f"{username}@{host}"
    ssh_base = ["ssh", *_identity_args(identity), *_ssh_options(True)]
    scp_base = ["scp", "-q", *_identity_args(identity), *_ssh_options(True)]
    home = subprocess.run(
        [*ssh_base, target, "printf '%s' \"$HOME\""],
        check=True, text=True, capture_output=True, timeout=REMOTE_SSH_TIMEOUT,
    ).stdout.strip()
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", home):
        raise DeployError(f"无法确定 {target} 的安全家目录：{home!r}")

    probe_script = remote_probe_script()
    if sudo_password is None:
        probe_command = [*ssh_base, target, "bash -s"]
        probe_input = probe_script
    else:
        # Run the complete read-only probe as root.  A sudo timestamp created
        # by a separate non-TTY SSH command is not reliably reusable, even
        # though password validation succeeded during preflight.
        remote_base = f"{home}/http-infra"
        privileged_probe = (
            f"sudo -S -k -p '' INFRA_BASE={shlex.quote(remote_base)} "
            f"bash -c {shlex.quote(probe_script)}; rc=$?; "
            "sudo -k >/dev/null 2>&1 || true; exit \"$rc\""
        )
        probe_command = [
            *ssh_base, target, f"bash -c {shlex.quote(privileged_probe)}"
        ]
        # stdin contains only the password.  The probe itself is a quoted
        # command argument, so sudo cannot consume any probe bytes as password.
        probe_input = sudo_password + "\n"
    probe = subprocess.run(
        probe_command, input=probe_input, check=True, text=True,
        capture_output=True, timeout=REMOTE_SSH_TIMEOUT,
    )
    values = parse_key_values(probe.stdout)
    severity, issues = classify(values)
    host_dir = safe_server_output_dir(output_dir, label, host)
    (host_dir / "status.txt").write_text(probe.stdout, encoding="utf-8")

    log_names = [line.split("=", 1)[1] for line in probe.stdout.splitlines() if line.startswith("log.file=")]
    owner_kind = values.get("log.owner.kind", "unassigned")
    if owner_kind == "project":
        project_name = values.get("log.owner.project", "")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", project_name) or project_name in {".", ".."}:
            raise DeployError(f"invalid probed infra log owner: {project_name!r}")
        remote_log_root = f"{home}/DAY0-Prepare/{project_name}/99-output-infra"
    elif owner_kind == "unassigned":
        remote_log_root = f"{home}/http-infra/logs"
    elif owner_kind == "absent":
        if any(name.startswith("logs/") for name in log_names):
            raise DeployError("probe reported logs without an infra log owner")
        remote_log_root = ""
    else:
        raise DeployError(f"invalid probed infra log owner kind: {owner_kind!r}")
    copied: list[str] = []
    for name in sorted(set(log_names)):
        if not LOG_NAME.fullmatch(name):
            issues.append(f"跳过不安全的日志文件名：{name}")
            severity = "ERROR"
            continue
        remote_path = (
            f"{remote_log_root}/{name[5:]}" if name.startswith("logs/")
            else f"{home}/http-infra/{name}"
        )
        destination = host_dir / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [*scp_base, f"{target}:{remote_path}", str(destination)],
            check=True, timeout=REMOTE_SSH_TIMEOUT,
        )
        copied.append(name)

    result.update(severity=severity, issues=issues, values=values, logs=copied)
    print_result_details(severity, issues, values, len(copied))
    return result


def collect_local(output_dir: Path) -> dict[str, object]:
    print("\n── 检查 mgmt 本机 ─────────────────────────────────────")
    if infra_log_pending_state_names(SCRIPT_DIR.parent):
        raise DeployError("infra log migration state pending; refusing collection")
    runtime_log_dir = SCRIPT_DIR / "logs"
    try:
        root_mode = runtime_log_dir.lstat().st_mode
    except FileNotFoundError:
        owner = {"kind": "absent", "project": None, "target": None}
        physical_log_dir = None
    else:
        if stat.S_ISLNK(root_mode):
            project = managed_infra_log_project(
                runtime_log_dir, SCRIPT_DIR.parent / "DAY0-Prepare"
            )
            if project is None:
                raise DeployError(f"foreign infra log link: {runtime_log_dir}")
            if project.name == "activate-project":  # R-016 Q7: the managed link dangles after unsetup
                raise DeployError(f"no active project for infra logs (DAY0-Prepare/activate-project): "
                                  f"{runtime_log_dir}")
            physical_log_dir = project / "99-output-infra"
            owner = {
                "kind": "project", "project": str(project.resolve()),
                "target": str(physical_log_dir.resolve()),
            }
        elif stat.S_ISDIR(root_mode):
            physical_log_dir = runtime_log_dir
            owner = {
                "kind": "unassigned", "project": None,
                "target": str(runtime_log_dir.resolve()),
            }
        else:
            raise DeployError(f"invalid infra log root: {runtime_log_dir}")
    log_root_stat = physical_log_dir.lstat() if physical_log_dir is not None else None
    environment = os.environ.copy()
    environment["INFRA_BASE"] = str(SCRIPT_DIR)
    probe = subprocess.run(
        ["bash", "-s"], input=remote_probe_script(), cwd=SCRIPT_DIR,
        env=environment, check=True, text=True, capture_output=True,
        timeout=REMOTE_SSH_TIMEOUT,
    )
    values = parse_key_values(probe.stdout)
    severity, issues = classify(values)
    hostname = values.get("system.hostname", "mgmt-local")
    host_dir = output_dir / re.sub(r"[^A-Za-z0-9_.-]+", "_", f"mgmt-{hostname}")
    host_dir.mkdir(parents=True, exist_ok=True)
    (host_dir / "status.txt").write_text(probe.stdout, encoding="utf-8")

    copied: list[str] = []
    # Backward compatibility: releases before 2026-08-11 wrote Shell logs beside the scripts.
    for source in sorted(SCRIPT_DIR.glob("infra-setup-*.log")):
        shutil.copy2(source, host_dir / source.name)
        copied.append(source.name)
    for source in sorted(SCRIPT_DIR.glob("infra-teardown-*.log")):
        shutil.copy2(source, host_dir / source.name)
        copied.append(source.name)
    if physical_log_dir is not None:
        log_root_fd = os.open(
            physical_log_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            if not os.path.samestat(log_root_stat, os.fstat(log_root_fd)) or \
                    not os.path.samestat(log_root_stat, physical_log_dir.lstat()):
                raise DeployError("infra log owner changed after probe")

            def copy_tree(directory_fd: int, parts: tuple[str, ...] = ()) -> None:
                with os.scandir(directory_fd) as entries:
                    names = sorted(entry.name for entry in entries)
                for name in names:
                    item = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    if stat.S_ISLNK(item.st_mode):
                        raise DeployError(f"infra log tree contains a symlink: {name}")
                    if stat.S_ISDIR(item.st_mode):
                        nested_fd = os.open(
                            name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory_fd,
                        )
                        try:
                            if not os.path.samestat(item, os.fstat(nested_fd)):
                                raise DeployError(f"infra log directory changed: {name}")
                            copy_tree(nested_fd, (*parts, name))
                        finally:
                            os.close(nested_fd)
                    elif stat.S_ISREG(item.st_mode) and name.endswith(".log"):
                        source_fd = os.open(
                            name, os.O_RDONLY | os.O_NOFOLLOW,
                            dir_fd=directory_fd,
                        )
                        try:
                            if not os.path.samestat(item, os.fstat(source_fd)):
                                raise DeployError(f"infra log file changed: {name}")
                            relative = Path(*parts, name)
                            destination = host_dir / "logs" / relative
                            destination.parent.mkdir(parents=True, exist_ok=True)
                            with os.fdopen(source_fd, "rb", closefd=False) as source, \
                                    destination.open("xb") as sink:
                                shutil.copyfileobj(source, sink)
                            copied.append(str(Path("logs") / relative))
                        finally:
                            os.close(source_fd)

            copy_tree(log_root_fd)
        finally:
            os.close(log_root_fd)

    print_result_details(severity, issues, values, len(copied))
    return {
        "hostname": f"mgmt:{hostname}", "address": "local", "severity": severity,
        "issues": issues, "values": values, "logs": copied,
        "infra_log_ownership": owner,
    }


def write_reports(output_dir: Path, results: list[dict[str, object]]) -> None:
    counts = {level: sum(item.get("severity") == level for item in results) for level in ("OK", "WARN", "ERROR")}
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": counts,
        "devices": results,
    }
    (output_dir / "summary.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# Infra 检查汇总", "", f"生成时间：{payload['generated_at']}", "",
        f"OK: {counts['OK']} / WARN: {counts['WARN']} / ERROR: {counts['ERROR']}", "",
        "| 设备 | 地址 | 状态 | 最后动作 | 脚本状态 | Recorded packages | 问题 | 日志数 |",
        "|---|---|---|---|---|---|---|---:|",
    ]
    for item in results:
        values = item.get("values", {})
        assert isinstance(values, dict)
        issues = item.get("issues", [])
        assert isinstance(issues, list)
        lines.append(
            f"| {item['hostname']} | {item['address']} | {item['severity']} | "
            f"{values.get('public.last_action', '-')} | {values.get('public.status', '-')} | "
            f"{format_recorded_packages(values)} | "
            f"{'；'.join(str(issue) for issue in issues) or '-'} | {len(item.get('logs', []))} |"
        )
    (output_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n── 检查汇总 ────────────────────────────────────────────")
    print(
        f"    Total: {len(results)}  OK: {counts['OK']}  "
        f"WARN: {counts['WARN']}  ERROR: {counts['ERROR']}"
    )
    for item in results:
        issues = item.get("issues", [])
        issue_text = "; ".join(str(issue) for issue in issues) if issues else "检查通过"
        print(
            f"    [{item.get('severity', 'ERROR')}] {item.get('hostname', 'unknown')} "
            f"({item.get('address', 'unknown')}): {issue_text}"
        )


def _activate_check_infra_exec_trace() -> None:
    try:
        tools_dir = SCRIPT_DIR.parent / "tools"
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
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
    _activate_check_infra_exec_trace()
    json_mode = bool(getattr(args, "json", False))
    info_stream = sys.stderr if json_mode else sys.stdout
    try:
        username = _validate_username(args.user)
        identity = normalize_identity(args.identity)
        servers = load_servers(args.devices_file.resolve(), set(args.hosts) if args.hosts else None)
        if args.hosts:
            matched = {item for server in servers for item in (server["hostname"], server["address"])}
            unmatched = sorted(set(args.hosts).difference(matched))
            if unmatched:
                raise DeployError(f"--host 未匹配到有效的 type=server/server_mgmt：{', '.join(unmatched)}")
        if not servers and args.clients_only:
            if json_mode:
                print(json.dumps({
                    "total": 0,
                    "counts": {"OK": 0, "WARN": 0, "ERROR": 0},
                    "output_dir": None,
                    "results": [],
                }, ensure_ascii=False))
            else:
                print("[WARN] devices CSV 中没有可检查的 type=server/server_mgmt 设备")
            return 0

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        output_dir = args.output_dir.resolve() / timestamp
        output_dir.mkdir(parents=True, exist_ok=False)
        results: list[dict[str, object]] = []
        if not args.clients_only:
            try:
                results.append(collect_local(output_dir))
            except (DeployError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                print(f"[ERROR] mgmt 本机：{exc}", file=sys.stderr)
                results.append({
                    "hostname": "mgmt:local", "address": "local", "severity": "ERROR",
                    "issues": [str(exc)], "values": {}, "logs": [],
                })
        accesses: list[tuple[dict[str, str], str, bool]] = []
        preferred_username = username
        for server in servers:
            print(
                f"\n── SSH 前置检查 {server['hostname']} ({server['address']}) "
                "────────────────────────",
                file=info_stream,
            )
            try:
                server_username, needs_sudo_password = prepare_check_access(
                    server, preferred_username, identity
                )
                preferred_username = server_username
                accesses.append((server, server_username, needs_sudo_password))
            except (DeployError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                print(f"[ERROR] {server['hostname']}：{exc}", file=sys.stderr)
                results.append({
                    "hostname": server["hostname"], "address": server["address"],
                    "severity": "ERROR", "issues": [str(exc)], "values": {}, "logs": [],
                })

        password_accesses = [item for item in accesses if item[2]]
        sudo_password: str | None = None
        if password_accesses and sys.stdin.isatty():
            for attempt in range(1, 4):
                candidate = getpass.getpass(
                    f"{len(password_accesses)} 台 client 需要 sudo 密码；"
                    f"请输入共用密码（第 {attempt}/3 次）："
                )
                if not candidate:
                    print("[WARN] sudo 密码不能为空", file=sys.stderr)
                    continue
                invalid = [
                    f"{server['hostname']} ({server['address']})"
                    for server, server_username, _needs_password in password_accesses
                    if not sudo_password_works(
                        server["address"], server_username, identity, candidate
                    )
                ]
                if not invalid:
                    sudo_password = candidate
                    print(
                        f"[OK] 共用 sudo 密码已在 {len(password_accesses)} 台 client 上验证通过",
                        file=info_stream,
                    )
                    break
                print(
                    f"[WARN] sudo 密码验证失败：{', '.join(invalid)}",
                    file=sys.stderr,
                )
            if sudo_password is None:
                print(
                    "[WARN] 未获得所有 client 通用的有效 sudo 密码；"
                    "这些设备只执行普通用户范围检查",
                    file=sys.stderr,
                )
        elif password_accesses:
            print(
                "[WARN] 非交互终端无法读取 sudo 密码；需要密码的设备只执行普通用户范围检查",
                file=sys.stderr,
            )

        for server, server_username, needs_sudo_password in accesses:
            try:
                results.append(
                    collect_server(
                        server, server_username, identity, output_dir,
                        sudo_password if needs_sudo_password else None,
                    )
                )
            except (DeployError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                print(f"[ERROR] {server['hostname']}：{exc}", file=sys.stderr)
                results.append({
                    "hostname": server["hostname"], "address": server["address"],
                    "severity": "ERROR", "issues": [str(exc)], "values": {}, "logs": [],
                })
        sudo_password = None
        if json_mode:
            from contextlib import redirect_stdout
            with redirect_stdout(sys.stderr):
                write_reports(output_dir, results)
            counts = {"OK": 0, "WARN": 0, "ERROR": 0}
            for item in results:
                sev = str(item.get("severity") or "ERROR")
                counts[sev] = counts.get(sev, 0) + 1
            print(json.dumps({
                "total": len(results),
                "counts": counts,
                "output_dir": str(output_dir),
                "summary_json": str(output_dir / "summary.json"),
                "report_md": str(output_dir / "report.md"),
                "results": results,
            }, ensure_ascii=False))
        else:
            write_reports(output_dir, results)
            print(f"\n[INFO] 汇总报告：{output_dir / 'report.md'}")
            print(f"[INFO] 结构化结果：{output_dir / 'summary.json'}")
        return 1 if any(item.get("severity") == "ERROR" for item in results) else 0
    except (DeployError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # Validate CLI arguments (and handle -h/--help, -v/--verbose, invalid flags) BEFORE creating any log!
    _pre_args = parse_args()
    _activate_check_infra_exec_trace()
    try:
        raise SystemExit(run_with_log("check_infra", lambda: main(_pre_args)))
    except NoActiveProjectError:
        print("[ERROR] 没有激活的项目（DAY0-Prepare/activate-project 不存在），infra 日志无处可写："
              "请先运行 01-a-setup.py <项目> 激活项目；只读检查本机时可在激活后再跑", file=sys.stderr)
        raise SystemExit(1)
