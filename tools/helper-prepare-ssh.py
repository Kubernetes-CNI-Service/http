#!/usr/bin/env python3
"""Prepare and verify SSH public-key access to selected switches."""
import csv
from concurrent.futures import ThreadPoolExecutor
from getpass import getpass
import ipaddress
import os
from pathlib import Path
import shlex
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from tools import cli_args, hostname_ranges, device_identity

USERS = dict(eth="cumulus", eth_spx="cumulus", spx="cumulus", spx_leaf="cumulus", spx_spine="cumulus", eth_jump="cumulus",
             ib="admin", nvl="admin")
OPTIONS = ["-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new",
           "-o", "NumberOfPasswordPrompts=1"]


def targets(path, kind, devices, *, groups=None):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = [r for r in csv.DictReader(stream) if r["type"].strip() in USERS]
    if groups is not None:
        groups.update({r["hostname"].strip(): device_identity.monitoring_network(r["type"]) for r in rows})
    names = [r["hostname"].strip() for r in rows]
    if devices:
        names = hostname_ranges.select(hostname_ranges.parse_selector(devices), names)
    return [(r["hostname"].strip(), USERS[r["type"].strip()], str(ipaddress.ip_address(r["eth0_ip"].strip())))
            for r in rows if r["hostname"].strip() in names and (not kind or r["type"].strip() == kind)]


def check(node):
    _, user, host = node
    try:
        return subprocess.run(["ssh", *OPTIONS, "-o", "BatchMode=yes", f"{user}@{host}", "true"],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def install(node, key, password):
    _, user, host = node
    if not password:
        return False
    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(write_fd, "wb") as writer:
            writer.write(password.encode() + b"\n")
        command = ("set -e; umask 077; mkdir -p .ssh; touch .ssh/authorized_keys; "
                   "chmod 700 .ssh; chmod 600 .ssh/authorized_keys; "
                   "grep -Fq -- " + shlex.quote(key.split()[1]) + " .ssh/authorized_keys || "
                   "printf '\\n%s\\n' " + shlex.quote(key) + " >>.ssh/authorized_keys")
        result = subprocess.run(["sshpass", "-d", str(read_fd), "ssh", *OPTIONS, f"{user}@{host}", command],
                                stdin=subprocess.DEVNULL, capture_output=True, pass_fds=(read_fd,), timeout=30)
        return result.returncode == 0 and check(node)
    except (OSError, subprocess.TimeoutExpired):
        return False
    finally:
        os.close(read_fd)


def main():
    parser = cli_args.create_parser(description=__doc__)
    parser.add_argument("--devices-file", type=Path, help="总表路径，默认当前目录或活动项目")
    parser.add_argument("--device-type", choices=sorted(USERS), help="只准备指定类型的交换机")
    parser.add_argument("--devices", help="主机名、通配符或编号范围，逗号分隔")
    parser.add_argument("--jobs", type=int, default=8, help="正整数，并发上限，默认 8")
    parser.add_argument("--per-device", action="store_true", help="每台分别提示密码，默认按网络和登录账号分组")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    project = HERE / "project-files"
    local = Path.cwd() / "02-devices_config.csv"
    try:
        groups = {}
        nodes = targets(args.devices_file or (local if local.exists() else project / local.name),
                        args.device_type, args.devices, groups=groups)
        if not nodes:
            parser.error("无匹配交换机")
        key = (project / "mgmt-server.pub").read_text().strip()
        if len(key.split()) < 2 or "\n" in key or not key.startswith(("ssh-", "ecdsa-", "sk-")):
            parser.error("invalid mgmt-server.pub")
    except (ValueError, OSError, KeyError, csv.Error) as exc:
        parser.error(str(exc))
    failed = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        needed = []
        for node, ok in zip(nodes, pool.map(check, nodes)):
            if ok:
                print("[OK]", node[0], "already verified")
            else:
                needed.append(node)
        passwords, tasks = {}, []
        for node in needed:
            group = node[0] if args.per_device else f"{groups[node[0]]} ({node[1]})"
            if group not in passwords:
                passwords[group] = getpass(f"{group} SSH password: ")
            tasks.append((node, pool.submit(install, node, key, passwords[group])))
        for node, task in tasks:
            if task.result():
                print("[OK]", node[0], "installed and verified")
            else:
                failed.append(node[0])
                print("[ERROR]", node[0], "SSH installation or key verification failed (check reachability, credentials and sshpass)")
    print(f"targets={len(nodes)} verified={len(nodes)-len(failed)} failed={len(failed)}", ", ".join(failed))
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
