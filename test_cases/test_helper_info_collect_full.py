#!/usr/bin/env python3
"""HIC-FULL (v3.1.10 WP-20; 04 Q-149, Q-150, Q-151): tools/helper-info-collect.py --full.

The helper runs as a subprocess through its entry link in a temporary repository tree, against a
stand-in ssh that records every call and runs the script it receives with the local bash, PATH
starting with stub device commands.  macOS has no GNU timeout, so the stand-in supplies one with the
same contract (own process group, TERM then KILL after -k, exit 124); on a device the real
coreutils timeout and util-linux setsid are checked by TC-REAL-HIC-FULL-001.

Expected values come from the owner's words in 04 Q-149/Q-150/Q-151, the WP-20 text of the
approved v3.1.10 guide (guide-v3.1.10-approved-r1089, lines 1133-1231), and the device-samples
report (sha256 caafbf7c71ee1e35541121967f8e929e768aab721d94f4439b5c888cb4975ea6) sections 3.2-3.5;
the info-* expectations were taken from the helper before this change (7c0c1ca).
"""

from __future__ import annotations

import ast
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "tools" / "helper-info-collect.py"
ITEMS = ROOT / "tools" / "helper-info-collect.sh"
LIBRARIES = ("tools/hostname_ranges.py", "tools/device_identity.py")
ENTRIES = ("ethernet/monitor", "infiniband/monitor", "nvlink/monitor")
NVOS_VERSION = ROOT / "test_cases" / "fixtures" / "nvos-25.02.8008-system-version.txt"

# One row per CSV type (DAY0-Prepare/11-load.py VALID_TYPES); documentation addresses only.
INVENTORY = [
    ("eth-a", "eth", "192.0.2.11", "02:00:00:00:00:11"),
    ("espx-a", "eth_spx", "192.0.2.12", "02:00:00:00:00:12"),
    ("spx-a", "spx", "192.0.2.13", "02:00:00:00:00:13"),
    ("air-a", "air", "192.0.2.14", "02:00:00:00:00:14"),
    ("ib-a", "ib", "192.0.2.21", "02:00:00:00:00:21"),
    ("nvl-a", "nvl", "192.0.2.31", "02:00:00:00:00:31"),
    ("ufm-a", "server_ufm", "192.0.2.41", "02:00:00:00:00:41"),
    ("srv-a", "server", "192.0.2.51", "02:00:00:00:00:51"),
    ("mgmt-a", "server_mgmt", "192.0.2.52", "02:00:00:00:00:52"),
    ("jump-a", "eth_jump", "192.0.2.61", "02:00:00:00:00:61"),
]
# What the stand-in ssh accepts at the askpass prompt, and a wrong answer (test values only).
RIGHT_ANSWER, WRONG_ANSWER = "right-horse", "wrong-horse"
TYPE_OF = {host: kind for host, kind, _, _ in INVENTORY}
IP_OF = {host: ip for host, _, ip, _ in INVENTORY}
# Default login users before this change (helper @7c0c1ca: FAMILIES users, OTHER_USER root), with the one
# approved change: eth_jump root -> cumulus (owner 04 Q-150「eth_jump 登录用户：选 (a)」).
DEFAULT_USER = {"eth": "cumulus", "eth_spx": "cumulus", "spx": "cumulus", "air": "cumulus", "ib": "admin",
                "nvl": "admin", "server_ufm": "root", "server": "root", "server_mgmt": "root",
                "eth_jump": "cumulus"}
# Which full-* group each CSV type runs (guide WP-20 step 8, test 6).
FULL_GROUP = {"eth": "full-eth", "eth_spx": "full-eth", "spx": "full-eth", "air": "full-eth", "ib": "full-ib",
              "nvl": "full-nvl", "server_ufm": "full-ufm", "server": "full-server", "server_mgmt": "full-server",
              "eth_jump": "full-eth_jump"}

STUB_NAMES = ("nv", "hostname", "top", "timedatectl", "free", "uptime", "df", "clagctl", "journalctl", "ztp", "ip",
              "bridge", "ifquery", "dmidecode", "ipmitool", "docker", "lsblk", "ibstat", "mst", "mget_temp",
              "systemctl", "ufm_ha_cluster", "ufm_enterprise_sanity.sh", "drbdadm", "dig", "getent", "ssh-keygen",
              "uname", "curl")
# The only real programs a run may reach: read-only or harmless tools the stand-in and the items use.
SAFE_TOOLS = ("bash", "cat", "ls", "grep", "awk", "sed", "head", "tail", "tr", "stat", "sleep", "pgrep", "touch",
              "cut", "wc", "id", "basename", "base64", "sort", "true", "false")
STUB = r"""#!/bin/bash
# stand-in device command: replays $HIC_STATE/replay[/<target>]/<name args> when present
name=${0##*/}
key="$name $*"
key=${key//\//_}
for f in "$HIC_STATE/replay/$HIC_TARGET/$key" "$HIC_STATE/replay/$key"; do
    if [ -f "$f" ]; then cat "$f"; exit 0; fi
done
case "$name" in
    hostname) echo "host-$HIC_TARGET" ;;
    *) echo "$name $*" ;;
esac
"""
SUDO = r"""#!/bin/bash
while [ $# -gt 0 ]; do case "$1" in -n|--) shift ;; *) break ;; esac; done
exec "$@"
"""
DATE = r"""#!/bin/bash
if [ "$1" = "+%s.%N" ]; then echo 1700000000.123456789; else exec /bin/date "$@"; fi
"""
# GNU coreutils timeout contract (without --foreground): it leads its own process group, signals the whole
# group when the limit passes, KILLs it after -k, and exits 124.  Perl starts fast enough for one per item.
TIMEOUT = r"""#!/usr/bin/perl
# GNU coreutils timeout stand-in: leads its own process group, TERMs the group when the limit passes,
# KILLs it after -k, exits 124 (128+signal when the command died of a signal).
use strict;
use POSIX ();
use Time::HiRes qw(time sleep);
my $kill_after = 0;
while (@ARGV && $ARGV[0] =~ /^-/) {
    my $option = shift @ARGV;
    $kill_after = shift @ARGV if $option eq '-k';
}
my $seconds = shift @ARGV;
setpgrp(0, 0);
my $pid = fork();
if ($pid == 0) { exec { $ARGV[0] } @ARGV or exit 127; }
my $deadline = time + $seconds;
while (1) {
    if (waitpid($pid, POSIX::WNOHANG()) == $pid) {
        my $status = $?;
        exit(($status & 127) ? 128 + ($status & 127) : $status >> 8);
    }
    last if time >= $deadline;
    sleep 0.02;
}
$SIG{TERM} = 'IGNORE';
kill 'TERM', -$$;
my $end = time + $kill_after;
while (time < $end) {
    exit 124 if waitpid($pid, POSIX::WNOHANG()) == $pid;
    sleep 0.02;
}
kill 'KILL', -$$;
exit 124;
"""
SSH = r"""#!/bin/bash
# stand-in ssh: records the call, refuses keys or passwords as told, saves the script; it runs the script with the
# local bash only when the test asked for it (Tree.allow_exec), with PATH limited to stubs and a few harmless tools
state="$HIC_STATE"
dest=; mode=key
for a in "$@"; do
    case "$a" in
        *@*) dest="$a" ;;
        BatchMode=no) mode=password ;;
    esac
done
target=${dest#*@}
printf '%s %s %s\n' "$dest" "$mode" "$*" >> "$state/ssh-calls"
if [ "$mode" = password ]; then
    printf '%s\n' "$SSH_ASKPASS" >> "$state/askpass-paths"
    if [ "$("$SSH_ASKPASS")" != "$(cat "$state/password" 2>/dev/null)" ]; then
        echo "Permission denied (keyboard-interactive,password)." >&2; exit 255
    fi
elif grep -qxF "$target" "$state/refuse-key" 2>/dev/null; then
    # break-ssh: the password retry then cannot start this program (subprocess.run raises, not a timeout)
    if [ -f "$state/break-ssh" ]; then chmod a-x "$0"; fi
    echo "Permission denied (publickey,password)." >&2; exit 255
fi
if grep -qxF "$target" "$state/hang" 2>/dev/null; then exec sleep 120; fi
script="$state/script-$target-$$"
cat > "$script"
# Record only, unless the test allowed execution: a forbidden command can never run by accident.
if [ ! -f "$state/exec-ok" ]; then exit 0; fi
printf '%s\n' "$target" >> "$state/executed"
export HIC_TARGET="$target"
if [ -f "$state/no-timeout" ]; then PATH="$state/bin:$state/safe"; else PATH="$state/gnu:$state/bin:$state/safe"; fi
export PATH
cd "$HOME" || exit 1
# Through a pipe, as sshd gives it: bash then reads the script byte by byte, exactly as on a device.
if grep -qxF "$target" "$state/cut" 2>/dev/null; then
    cat "$script" | /bin/bash -s | sed '/^CUTHERE$/q'
    exit 0
fi
cat "$script" | /bin/bash -s
"""

INFO_ITEMS = """#!/bin/bash
#@group identity  设备身份
#@item  hostname  主机名
#@compare hostname text
hostname

#@item  platform  型号
#@pick  ^\\s*system-type\\s+(\\S+)
nv show platform

#@group version  版本
#@item  os  系统版本
#@family ib,nvl
#@pick  ^\\s*image\\s+(\\S+)
nv show system version

#@item  cumulus  Cumulus 版本
#@family eth
nv show system

#@group eth  以太网专有
#@item  clag  MLAG 状态
#@family eth
clagctl
"""


def write(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


class Tree:
    """A temporary repository tree with the helper, its libraries, entry links and stand-ins."""

    def __init__(self, items_text=None, helper_text=None, inventory=INVENTORY):
        self.base = Path(tempfile.mkdtemp(prefix="hic-full-")).resolve()
        self.repo, self.state, self.home = self.base / "repo", self.base / "state", self.base / "home"
        write(self.repo / "tools/helper-info-collect.py",
              helper_text if helper_text is not None else HELPER.read_text(encoding="utf-8"), 0o755)
        write(self.repo / "tools/helper-info-collect.sh",
              items_text if items_text is not None else ITEMS.read_text(encoding="utf-8"))
        for library in LIBRARIES:
            write(self.repo / library, (ROOT / library).read_text(encoding="utf-8"))
        for entry in ENTRIES:
            (self.repo / entry).mkdir(parents=True)
            (self.repo / entry / "helper-info-collect.py").symlink_to("../../tools/helper-info-collect.py")
        (self.repo / "DAY0-Prepare/activate-project").mkdir(parents=True)
        self.home.mkdir()
        for name in STUB_NAMES:
            write(self.state / "bin" / name, STUB, 0o755)
        write(self.state / "bin/sudo", SUDO, 0o755)
        write(self.state / "bin/date", DATE, 0o755)
        write(self.state / "gnu/timeout", TIMEOUT, 0o755)
        write(self.state / "ssh", SSH, 0o755)
        (self.state / "safe").mkdir()
        for name in SAFE_TOOLS:
            found = shutil.which(name, path="/bin:/usr/bin")
            if found:
                (self.state / "safe" / name).symlink_to(found)
        rows = ["hostname,type,eth0_ip,eth0_mac"] + [",".join(row) for row in inventory]
        for entry, name in zip(ENTRIES, ("eth.csv", "ib.csv", "nvsw.csv")):
            write(self.repo / entry / name, "\n".join(rows) + "\n")
        self.out = self.repo / "DAY0-Prepare/activate-project/99-output-info"

    def cleanup(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def allow_exec(self):
        """Let the stand-in run received scripts with the local bash (only stubs and SAFE_TOOLS on PATH)."""
        write(self.state / "exec-ok", "")
        return self

    def executed(self):
        return (self.state / "executed").exists()

    def warm(self):
        """Run every new executable once before a test that times items (a first exec can be slow on macOS)."""
        environment = {"PATH": "/usr/bin:/bin", "HIC_STATE": str(self.state), "HIC_TARGET": "warm"}
        for path in sorted((self.state / "bin").iterdir()) + [self.state / "gnu/timeout"]:
            arguments = ["5", "/usr/bin/true"] if path.name == "timeout" else ["+%s.%N"] if path.name == "date" \
                else ["/usr/bin/true"] if path.name == "sudo" else []
            subprocess.run([str(path), *arguments], env=environment, capture_output=True, timeout=60,
                           stdin=subprocess.DEVNULL)

    def replay(self, command, text, target=None):
        key = command.replace("/", "_")
        write(self.state / "replay" / (target or "") / key, text)

    def run(self, *args, entry="ethernet/monitor", answer=None, timeout=120, ssh=True):
        environment = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(self.home), "LANG": "en_US.UTF-8",
                       "HIC_STATE": str(self.state), "TMPDIR": str(self.base)}
        command = [sys.executable, "-I", "-B", str(self.repo / entry / "helper-info-collect.py"), *args]
        if ssh:
            command += ["--ssh", str(self.state / "ssh")]
        # A new session has no terminal, so getpass reads the password from stdin; on a timeout the whole session
        # (helper, stand-in, its bash) is killed, so nothing keeps running after the test.
        process = subprocess.Popen(command, cwd=self.repo / entry, env=environment, text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True)
        try:
            stdout, stderr = process.communicate((answer + "\n") if answer is not None else "", timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)

    def calls(self):
        path = self.state / "ssh-calls"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def logins(self):
        """{target: [user, ...]} in call order."""
        found = {}
        for line in self.calls():
            user, _, target = line.split()[0].partition("@")
            found.setdefault(target, []).append(user)
        return found

    def scripts(self, target):
        return [p.read_text(encoding="utf-8") for p in sorted(self.state.glob(f"script-{target}-*"))]

    def runs(self, prefix):
        return sorted(p for p in self.out.iterdir() if p.is_dir() and p.name.startswith(prefix)) \
            if self.out.exists() else []

    def meta(self, run_dir):
        return json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))


def items_text(*blocks, header="#!/bin/bash\n"):
    return header + "\n".join(blocks) + "\n"


def full_group(group, *items):
    """A full-* group of (name, annotations, body) items."""
    lines = [f"#@group {group}  测试"]
    for name, annotations, body in items:
        lines += [f"#@item  {name}  {name}", *annotations, body, ""]
    return "\n".join(lines)


def item_keys_of(text):
    """{group: [item, ...]} from an items text, read independently of the helper."""
    groups, group = {}, None
    for line in text.splitlines():
        match = re.match(r"#@(group|item)\s+(\S+)", line)
        if match and match.group(1) == "group":
            group = match.group(2)
            groups[group] = []
        elif match:
            groups[group].append(match.group(2))
    return groups


def sections_of(out_text):
    """{key: (rc, text)} of a .out written by the helper: the lines of each section, without the blank
    separator line before the next header (a final newline of the output is not kept)."""
    found, key, lines, rc = {}, None, [], None

    def close():
        if key:
            found[key] = (rc, "\n".join(lines[:-1] if lines and lines[-1] == "" else lines))
    for line in out_text.split("\n"):
        header = re.fullmatch(r"===== (\S+)  \[.*\]  rc=(\S+) =====", line)
        if header:
            close()
            key, rc, lines = header.group(1), header.group(2), []
        elif key is not None:
            lines.append(line)
    close()
    return found


class FullRunTests(unittest.TestCase):
    """One --all --full run over a device of every CSV type, read by several tests."""

    @classmethod
    def setUpClass(cls):
        cls.tree = Tree().allow_exec()
        cls.tree.replay("nv show system version", NVOS_VERSION.read_text(encoding="utf-8"))
        cls.result = cls.tree.run("--all", "--full", "--quiet", timeout=300)
        cls.runs = cls.tree.runs("full-")

    @classmethod
    def tearDownClass(cls):
        cls.tree.cleanup()

    def run_dir(self):
        self.assertNotEqual(2, self.result.returncode, self.result.stderr[-2000:])
        self.assertEqual(1, len(self.runs), [p.name for p in self.runs])
        return self.runs[0]

    def test_02_every_repository_full_item_passes_the_readonly_check(self):
        # 报告 3.5 第 2 条：仓库里全部 full 条目通过只读检查。
        run_dir = self.run_dir()
        meta = self.tree.meta(run_dir)
        groups = item_keys_of(ITEMS.read_text(encoding="utf-8"))
        full_items = sum(len(v) for k, v in groups.items() if k.startswith("full-"))
        self.assertEqual({"rules_version": meta["readonly_check"]["rules_version"], "checked_items": full_items,
                          "passed": True}, meta["readonly_check"])
        self.assertTrue(meta["readonly_check"]["rules_version"])

    def test_06_each_type_runs_only_its_full_group(self):
        # 指导 WP-20 测试 6：eth 只跑 full-eth、server_ufm 只跑 full-ufm、eth_jump 只跑 full-eth_jump、
        # server_mgmt 只跑 full-server；#@type eth_spx,spx 的条目不在 air 上跑；不适用条目不进 .out、在 meta 计数。
        run_dir = self.run_dir()
        groups = item_keys_of(ITEMS.read_text(encoding="utf-8"))
        total = sum(len(v) for k, v in groups.items() if k.startswith("full-"))
        meta = {d["hostname"]: d for d in self.tree.meta(run_dir)["devices"]}
        self.assertEqual(set(TYPE_OF), set(meta))
        for host, kind in TYPE_OF.items():
            sections = sections_of((run_dir / f"{host}.out").read_text(encoding="utf-8"))
            self.assertTrue(sections, host)
            self.assertEqual({FULL_GROUP[kind]}, {key.split(".")[0] for key in sections}, host)
            self.assertEqual(total - len(sections), meta[host]["items_not_applicable"], host)
            # Not sent at all: the script the device received names no item of another group.
            scripts = self.tree.scripts(IP_OF[host])
            self.assertEqual(1, len(scripts), host)
            named = set(re.findall(r" (?:BEGIN|SKIP|END) (full-[\w-]+)\.", scripts[0]))
            self.assertEqual({FULL_GROUP[kind]}, named, host)
        air = sections_of((run_dir / "air-a.out").read_text(encoding="utf-8"))
        spx = sections_of((run_dir / "spx-a.out").read_text(encoding="utf-8"))
        self.assertNotIn("full-eth.link-ports", air)
        self.assertIn("full-eth.link-ports", spx)
        self.assertIn("full-eth.link-ports", sections_of((run_dir / "espx-a.out").read_text(encoding="utf-8")))

    def test_08_layout_one_out_per_device_and_one_meta(self):
        # 指导 WP-20 第 9 步与测试 8：99-output-info/full-<时间>-<范围>/<设备>.out 加一份 meta.json。
        run_dir = self.run_dir()
        self.assertRegex(run_dir.name, r"^full-\d{8}-\d{6}-all$")
        self.assertEqual(sorted([f"{h}.out" for h in TYPE_OF] + ["meta.json"]),
                         sorted(p.name for p in run_dir.iterdir()))
        self.assertTrue((self.tree.out / f"{run_dir.name}.csv").is_file())
        self.assertTrue((self.tree.out / f"{run_dir.name}.log").is_file())

    def test_08_scripts_sent_to_devices_write_nothing(self):
        # 报告 3.5 第 8 条：发给设备的脚本里没有写文件的重定向。
        for host in TYPE_OF:
            for script in self.tree.scripts(IP_OF[host]):
                for match in re.finditer(r"(?<![<>&])[0-9]*(>>|>\||>)\s*(&[0-9-]+|[^\s;&|)'\"]*)", script):
                    self.assertTrue(match.group(2) == "/dev/null" or match.group(2).startswith("&"),
                                    f"{host}: {match.group(0)!r}")

    def test_09_meta_contract(self):
        # 指导 WP-20 第 9 步与报告 3.3 节的三层字段；段 sha256 与行区间与 .out 一致。
        run_dir = self.run_dir()
        meta = self.tree.meta(run_dir)
        for field in ("schema", "run", "started_at_utc", "finished_at_utc", "local_utc_offset", "collector_host",
                      "operator", "entry_family", "argv", "selection", "inventory", "tool", "readonly_check",
                      "ssh", "counts", "devices"):
            self.assertIn(field, meta)
        self.assertEqual("http.helper-info-collect.full/v1", meta["schema"])
        self.assertEqual(run_dir.name, meta["run"])
        self.assertEqual({"uid", "user"}, set(meta["operator"]))
        self.assertEqual("eth", meta["entry_family"])
        self.assertEqual(["--all", "--full", "--quiet"], meta["argv"][:3])
        self.assertTrue({"full", "type", "devices", "all", "items"} <= set(meta["selection"]))
        self.assertEqual(len(INVENTORY), meta["inventory"]["selected_rows"])
        csv_path = self.tree.repo / "ethernet/monitor/eth.csv"
        self.assertEqual(hashlib.sha256(csv_path.read_bytes()).hexdigest(), meta["inventory"]["sha256"])
        self.assertEqual(hashlib.sha256((self.tree.repo / "tools/helper-info-collect.py").read_bytes()).hexdigest(),
                         meta["tool"]["helper_py_sha256"])
        self.assertEqual(hashlib.sha256((self.tree.repo / "tools/helper-info-collect.sh").read_bytes()).hexdigest(),
                         meta["tool"]["helper_sh_sha256"])
        for field in ("helper_py_realpath", "python_version", "repo_revision"):
            self.assertIn(field, meta["tool"])
        self.assertEqual({"jobs", "timeout", "auth_retry_types"}, set(meta["ssh"]) & {"jobs", "timeout",
                                                                                     "auth_retry_types"})
        for field in ("devices", "ok", "failed", "cut", "items_run", "items_not_applicable"):
            self.assertIsInstance(meta["counts"][field], int, field)
        self.assertEqual(len(INVENTORY), meta["counts"]["devices"])
        for device in meta["devices"]:
            for field in ("hostname", "csv_type", "family", "target", "user", "login", "ssh_rc", "error",
                          "started_at_utc", "elapsed_s", "out_file", "out_bytes", "out_sha256", "observed",
                          "csv_columns", "items"):
                self.assertIn(field, device)
            out = (run_dir / device["out_file"]).read_bytes()
            self.assertEqual(hashlib.sha256(out).hexdigest(), device["out_sha256"])
            self.assertEqual(len(out), device["out_bytes"])
            self.assertEqual({"model", "os_version"}, set(device["observed"]))
            self.assertEqual(IP_OF[device["hostname"]], device["csv_columns"]["eth0_ip"])
            lines = out.decode("utf-8").split("\n")
            for item in device["items"]:
                for field in ("key", "desc", "origin", "command", "rc", "device_time_begin", "device_time_end",
                              "bytes", "lines", "sha256", "out_line_start", "out_line_end"):
                    self.assertIn(field, item)
                self.assertIsInstance(item["origin"], list)
                self.assertTrue(item["origin"], item["key"])
                self.assertIsInstance(item["rc"], int, item["key"])
                self.assertEqual(f"===== {item['key']}  [{item['desc']}]  rc={item['rc']} =====",
                                 lines[item["out_line_start"] - 2])
                body = lines[item["out_line_start"] - 1:item["out_line_end"]]
                self.assertEqual(item["lines"], len(body))
                text = "\n".join(body) + ("\n" if len("\n".join(body).encode()) + 1 == item["bytes"] else "")
                self.assertEqual(item["bytes"], len(text.encode("utf-8")), item["key"])
                self.assertEqual(item["sha256"], hashlib.sha256(text.encode("utf-8")).hexdigest(), item["key"])
                # The stand-in date answers +%s.%N with this value (device clock in the markers).
                self.assertEqual(1700000000.123456789, item["device_time_begin"])
                self.assertEqual(1700000000.123456789, item["device_time_end"])

    def test_10_meta_values_of_the_nvos_fixture(self):
        # 指导 WP-20 第 8 步与测试 10：NVOS 版本夹具取到 25.02.8008，不是 build-id。
        meta = {d["hostname"]: d for d in self.tree.meta(self.run_dir())["devices"]}
        self.assertEqual({"value": "25.02.8008", "source_item": "full-ib.version"}, meta["ib-a"]["observed"]["os_version"])
        self.assertEqual({"value": "25.02.8008", "source_item": "full-nvl.version"},
                         meta["nvl-a"]["observed"]["os_version"])

    def test_14_full_run_logs_in_with_the_default_users(self):
        # 04 Q-150 (a) 与原则 8：eth_jump 由 root 改为 cumulus，其余类型默认用户不变。
        self.run_dir()
        logins = self.tree.logins()
        for host, kind in TYPE_OF.items():
            self.assertEqual([DEFAULT_USER[kind]], logins.get(IP_OF[host]), host)


class ReadonlyCheckTests(unittest.TestCase):
    """报告 3.4 节禁用模式表：每一行至少一个拒收样本，另有允许样本（指导 WP-20 第 7 步，测试 3、4）；规则 v2 补的表外
    写操作各一例（独审 S4）。拒收样本即使被执行也无害：外部命令都写成不存在的路径 /hic-none/<名字>（检查器按命令名
    判断），内建命令只碰临时家目录；替身默认也只记录不执行。"""

    X = "/hic-none/"
    REJECT = {
        "nvue": [X + "nv set system hostname x", X + "nv unset interface swp1", X + "nv action reboot system",
                 X + "nv config apply -y", X + "nv config save", X + "nv config replace x.yaml",
                 X + "nv config patch x", X + "nv config detach"],
        "ztp": [X + "ztp -d", X + "ztp -e"],
        "power": [X + "reboot", X + "shutdown -h now", X + "poweroff", X + "halt", X + "init 6",
                  X + "onie-install -a", X + "kexec -e"],
        "systemd": [X + "systemctl restart nvued", X + "systemctl stop ufm-enterprise", X + "systemctl daemon-reload",
                    X + "systemd-run sleep 1"],
        "time": [X + "date -s 2026-01-01", X + "hwclock -w", X + "timedatectl set-ntp true",
                 X + "hostnamectl set-hostname x", X + "http-sync-management-time", X + "hostname newname"],
        "network": [X + "ip addr add 192.0.2.1/24 dev eth0", X + "ip neigh flush all", X + "ip link set eth0 down",
                    X + "bridge fdb add 02:00:00:00:00:01 dev swp1", X + "ifreload -a", X + "ifdown swp1",
                    X + "netplan apply", X + "arping -c 1 192.0.2.1", X + "ping -c 1 192.0.2.1",
                    X + "sysctl -w net.ipv4.ip_forward=1", X + "modprobe -r x", X + "rmmod x",
                    X + "ethtool -s eth0 speed 100", X + "iptables -F", X + "ip6tables -A INPUT -j DROP",
                    X + "nft flush ruleset", X + "vtysh -c 'configure terminal'",
                    # rules v3
                    X + "vtysh -b", X + "vtysh -f hic-x.cfg", X + "iptables-restore hic-x", X + "ip6tables-restore hic-x",
                    X + "ethtool --set-eee eth0 eee off", X + "ifconfig eth0 down",
                    X + "route add default gw 192.0.2.1", X + "route del default"],
        "ufm": [X + "ufm_ha_cluster failover", X + "pcs resource restart x", X + "drbdadm primary all",
                X + "mst start", X + "ibdiagnet", X + "mlxconfig -d x set A=1", X + "flint -d x burn", X + "opensm"],
        "docker": [X + "docker restart ufm", X + "docker exec ufm cat /etc/hostname", X + "docker rm ufm"],
        "ipmi": [X + "ipmitool raw 0x06 0x01", X + "ipmitool chassis power off", X + "ipmitool chassis bootdev pxe",
                 X + "ipmitool lan set 1 ipsrc static", X + "ipmitool user enable 2",
                 X + "ipmitool -I lanplus -H 192.0.2.9 sdr", X + "ipmitool mc reset cold", X + "ipmitool sel clear"],
        "write": ['echo x > "$HOME/hic-x"', 'echo x >> "$HOME/hic-x"', X + 'date &> "$HOME/hic-x"',
                  X + 'tee "$HOME/hic-x"', X + "rm -f hic-x", X + "mv a b", X + "cp a b",
                  X + "dd if=/dev/zero of=hic-x count=1", X + "mkdir hic-x", X + "touch hic-x", X + "chmod 600 hic-x",
                  X + "ln -s a b", X + "truncate -s 0 hic-x", X + "mktemp", X + "tar -cf hic-x.tar a",
                  X + "sed -i s/a/b/ hic-x", X + "sed -n 'w hic-x' a", X + "perl -i -pe s/a/b/ hic-x",
                  X + "awk '{print > \"hic-x\"}' a", X + "awk 'BEGIN{system(\"id\")}'", X + "find . -delete",
                  X + "find . -name x -exec id {} +", "cat <<EOF\nx\nEOF", X + "mount -o remount,rw /",
                  X + "umount /mnt", X + "chattr +i hic-x", X + "busybox rm hic-x"],
        "package": [X + "apt-get install x", X + "dpkg -i x.deb", X + "pip install x", X + "useradd x",
                    X + "passwd x", X + "crontab -l"],
        "process": ["kill -0 $$", X + "pkill -0 -f hic-no-such-proc", X + "killall -s hic-no-such-proc",
                    X + "nohup sleep 1", X + "setsid sleep 1", "sleep 1 &"],
        "transfer": [X + "scp a 192.0.2.9:", X + "rsync a b", X + "ssh 192.0.2.9 id", X + "nc 192.0.2.9 22",
                     X + "wget http://192.0.2.9/x", X + "curl http://192.0.2.9/x",
                     X + "curl -I -o hic-x http://192.0.2.9/x"],
        "interpreter": ["eval true", "exec true", 'source "$HOME/hic-none"', '. "$HOME/hic-none"', X + "bash -c id",
                        X + "sh -c id", X + "python3 -c 1", X + "perl -e 1", X + "sudo -S id", X + "sudo -i",
                        X + "sudo -u nobody id", X + "sudo -n " + X + "systemctl restart x", X + "su -c id",
                        X + "bash " + X + "x.sh", X + "sh " + X + "x.sh", X + "python3 " + X + "x.py", "./hic-none-x",
                        X + "python3 -m hic_none", X + "python3.11 -m hic_none", X + "python -m hic_none"],
        "keys": [X + "ssh-keygen -R 192.0.2.9", X + "ssh-keygen -t ed25519 -f hic-k", X + "ssh-copy-id x@192.0.2.9",
                 X + "ssh-keyscan 192.0.2.9"],
        "nested": ['echo "$(' + X + 'rm -f hic-x)"', "echo `" + X + "rm -f hic-x`", "ls | " + X + "xargs " + X + "rm",
                   X + "timeout 5 " + X + "rm -f hic-x", 'cat /etc/hostname | ' + X + 'tee "$HOME/hic-x"',
                   "true && " + X + "reboot", "false || " + X + "nv set x"],
    }
    ALLOW = ["nv config diff 2>&1", "ls >/dev/null", "nv config show -o commands",
             "sudo -n journalctl -u nvued --no-pager -n 5", "docker exec ufm /opt/ufm/opensm/sbin/iblinkinfo",
             "ipmitool sdr type Fan", ". /etc/os-release", "sed -n 's/a/b/p' /etc/hostname",
             "curl -fsSIL --max-time 5 http://192.0.2.9/x >/dev/null 2>&1", "systemctl is-active ufm-enterprise",
             "ip -br addr show", "timedatectl show -p Timezone --value", "ztp -s", "dpkg -l",
             "ssh-keygen -l -f /etc/ssh/ssh_host_rsa_key.pub", "awk '$3==\"up\"{print $1}' /etc/hostname",
             "echo x 1>&2", "hostname -f", "hostname", "iptables -L -n", "nft list ruleset", "sysctl net.ipv4.ip_forward",
             "vtysh -c 'show ip route'", "ethtool eth0", "mount", "vtysh -c 'show running-config'", "route -n",
             "ifconfig", "ethtool --show-eee eth0"]

    def setUp(self):
        self.trees = []

    def tearDown(self):
        for tree in self.trees:
            tree.cleanup()

    def tree(self, text):
        tree = Tree(items_text=text, inventory=[INVENTORY[0]])
        self.trees.append(tree)
        return tree

    def test_03_every_forbidden_row_is_refused_before_any_login(self):
        samples = [(f"{category}-{n}", command) for category, commands in self.REJECT.items()
                   for n, command in enumerate(commands, 1)]
        self.assertGreaterEqual(len(samples), 60)
        text = items_text(full_group("full-eth", *[(name, ["#@family eth", "#@origin none 测试"], command)
                                                   for name, command in samples]))
        tree = self.tree(text)
        result = tree.run("--full", "--quiet")
        self.assertEqual(2, result.returncode, result.stderr[-3000:])
        refused = set(re.findall(r"full item full-eth\.(\S+) is not read-only", result.stderr))
        self.assertEqual({name for name, _ in samples}, refused)
        self.assertEqual([], tree.calls())
        self.assertFalse(tree.executed())
        self.assertEqual([], tree.runs("full-"))
        self.assertIn("hic-full-readonly/3", result.stderr)

    def test_03_allowed_samples_pass(self):
        samples = [(f"allow-{n}", command) for n, command in enumerate(self.ALLOW, 1)]
        tree = self.tree(items_text(full_group("full-eth", *[(name, ["#@family eth", "#@origin none 测试"], command)
                                                            for name, command in samples]))).allow_exec()
        result = tree.run("--full", "--quiet")
        self.assertNotEqual(2, result.returncode, result.stderr[-3000:])
        self.assertNotIn("not read-only", result.stderr)
        self.assertEqual(1, len(tree.runs("full-")))
        self.assertEqual("hic-full-readonly/3", tree.meta(tree.runs("full-")[0])["readonly_check"]["rules_version"])

    def test_04_one_violation_in_the_repository_items_stops_everything(self):
        # 指导 WP-20 测试 4：临时 .sh 加一条违规 full 条目，退出 2，替身 ssh 0 次，不建 full 目录。
        text = ITEMS.read_text(encoding="utf-8") + "\n" + full_group(
            "full-extra", ("bad", ["#@type server_ufm", "#@origin none 测试"],
                           "timeout 60 " + self.X + "systemctl restart x"))
        tree = self.tree(text)
        result = tree.run("--full", "--all")
        self.assertEqual(2, result.returncode, result.stderr[-2000:])
        self.assertIn("full-extra.bad", result.stderr)
        self.assertEqual([], tree.calls())
        self.assertFalse(tree.executed())
        self.assertFalse(tree.out.exists() and any(p.name.startswith("full-") for p in tree.out.iterdir()))

    def test_05_non_full_items_and_commands_are_not_checked(self):
        # 报告 3.5 第 5 条：非 full 条目与 --commands 不受检查影响（是否只读仍由操作员负责）。
        text = items_text("#@group plain  测试\n#@item  touch  写家目录\ntouch \"$HOME/plain-touched\"\n",
                          full_group("full-eth", ("bad", ["#@family eth", "#@origin none 测试"], "touch \"$HOME/full-ran\"")))
        tree = self.tree(text).allow_exec()
        result = tree.run("plain", "--commands", "touch \"$HOME/command-touched\"", "--quiet")
        self.assertEqual(0, result.returncode, result.stderr[-2000:])
        self.assertTrue((tree.home / "plain-touched").exists())
        self.assertTrue((tree.home / "command-touched").exists())
        self.assertFalse((tree.home / "full-ran").exists())


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.tree = Tree()

    def tearDown(self):
        self.tree.cleanup()

    def test_01_list_shows_type_and_family(self):
        # 指导 WP-20 第 1 步与测试 13：--list 每条多显示 [type] 一栏，原 [family] 栏保留。
        result = self.tree.run("--list", ssh=False)
        self.assertEqual(0, result.returncode, result.stderr)
        lines = result.stdout.splitlines()
        # The line layout before HIC-FULL (helper @7c0c1ca: key padded to 24, [family] padded to 6) plus [type].
        self.assertIn(f"  {'identity.eth0-mac':24} [all   ] [-] eth0 MAC（身份核对用，与清单 eth0_mac 比对）", lines)
        self.assertIn(f"  {'version.os':24} [ib,nvl] [-] 当前运行的系统版本", lines)
        self.assertTrue(any(re.fullmatch(r"  full-eth\.link-ports\s+\[all   \] \[eth_spx,spx\] .+", l) for l in lines))
        self.assertTrue(any(re.fullmatch(r"  full-ufm\.hostname\s+\[all   \] \[server_ufm\] .+", l) for l in lines))
        self.assertFalse(self.tree.out.exists())
        self.assertFalse((self.tree.repo / "ethernet/monitor/99-output-info").exists())

    def test_01_annotation_errors(self):
        # 指导 WP-20 第 5 步：full 条目两种归属注解都没有、类型值不合法、meta 键不合法，载入时报错。
        cases = {
            "needs #@family or #@type": full_group("full-x", ("a", ["#@origin none 测试"], "true")),
            "#@type takes CSV types": full_group("full-x", ("a", ["#@type eth,switch"], "true")),
            "#@meta <model|os_version> <regex>": full_group("full-x", ("a", ["#@type eth", "#@meta vendor (.*)"], "true")),
            "#@timeout <seconds>": full_group("full-x", ("a", ["#@type eth", "#@timeout soon"], "true")),
        }
        for message, block in cases.items():
            tree = Tree(items_text=items_text(block))
            try:
                result = tree.run("--list", ssh=False)
            finally:
                tree.cleanup()
            self.assertEqual(1, result.returncode, message)
            self.assertRegex(result.stderr, r"ERROR: \S+helper-info-collect\.sh:\d+: ")
            self.assertIn(message, result.stderr)

    def test_01_valid_types_copy_matches_11_load(self):
        # 指导 WP-20 第 5、12 步：helper 内置类型集与 11-load 的 VALID_TYPES 读文本对拍，不 import。
        def literal_set(path, name):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                    return {n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant)
                            and isinstance(n.value, str)}
            return None
        expected = literal_set(ROOT / "DAY0-Prepare/11-load.py", "VALID_TYPES")
        self.assertEqual({"eth", "eth_spx", "spx", "ib", "nvl", "server", "air", "eth_jump", "server_mgmt",
                          "server_ufm"}, expected)
        self.assertEqual(expected, literal_set(HELPER, "VALID_TYPES"))

    def test_05_type_and_all_choose_the_same_devices_as_before(self):
        # 原则 8：--type 缺省为本族类型、--type 与 --all 的选择与改动前一致（helper @7c0c1ca choose_devices）。
        cases = [(("identity.hostname",), "ethernet/monitor", {"eth-a", "espx-a", "spx-a", "air-a"}),
                 (("identity.hostname",), "infiniband/monitor", {"ib-a"}),
                 (("identity.hostname",), "nvlink/monitor", {"nvl-a"}),
                 (("identity.hostname", "--type", "server_ufm"), "ethernet/monitor", {"ufm-a"}),
                 (("identity.hostname", "--all"), "ethernet/monitor", set(TYPE_OF))]
        for args, entry, hosts in cases:
            tree = Tree().allow_exec()
            try:
                result = tree.run(*args, "--quiet", entry=entry)
                targets = set(tree.logins())
            finally:
                tree.cleanup()
            self.assertEqual(0, result.returncode, result.stderr[-2000:])
            self.assertEqual({IP_OF[h] for h in hosts}, targets, (args, entry))

    def test_07_full_cannot_mix_with_other_items_or_commands(self):
        # 指导 WP-20 第 1 步与测试 7：full 与非 full 条目混选、full 与 --commands 同用都是用法错误，退出 2。
        for args in (("full-eth,identity",), ("full-eth.platform,version.os",), ("full-eth", "--commands", "id"),
                     ("--full", "--commands", "id"), ("--full", "identity")):
            result = self.tree.run(*args, "--all")
            self.assertEqual(2, result.returncode, (args, result.stderr))
        self.assertEqual([], self.tree.calls())
        self.assertFalse(self.tree.out.exists())

    def test_08_scope_names_and_same_second_suffix(self):
        # 指导 WP-20 第 9 步：范围取 all、--type 的值（逗号换成 +）、没给 --type 时本族默认，--devices 加 -dev；
        # 同秒重名沿用 -2。
        write(self.tree.repo / "tools/helper-info-collect.sh", items_text(
            full_group("full-eth", ("p", ["#@family eth", "#@origin none 测试"], "echo eth")),
            full_group("full-ib", ("p", ["#@family ib", "#@origin none 测试"], "echo ib")),
            full_group("full-ufm", ("p", ["#@type server_ufm", "#@origin none 测试"], "echo ufm"))))
        cases = [(("--full", "--all"), "ethernet/monitor", "all"),
                 (("--full", "--type", "eth,spx"), "ethernet/monitor", "eth+spx"),
                 (("--full",), "ethernet/monitor", "eth+eth_spx+spx+air"),
                 (("--full",), "infiniband/monitor", "ib"),
                 (("--full", "--devices", "eth-a"), "ethernet/monitor", "eth+eth_spx+spx+air-dev"),
                 (("full-ufm", "--type", "server_ufm"), "ethernet/monitor", "server_ufm")]
        for args, entry, scope in cases:
            before = set(p.name for p in self.tree.runs("full-"))
            result = self.tree.run(*args, "--quiet", entry=entry)
            self.assertNotEqual(2, result.returncode, (args, result.stderr[-1500:]))
            new = [p for p in self.tree.runs("full-") if p.name not in before]
            self.assertEqual(1, len(new), args)
            self.assertRegex(new[0].name, rf"^full-\d{{8}}-\d{{6}}-{re.escape(scope)}$")
        # The same scope again within one second: the names of the next seconds already exist.
        self.tree.out.mkdir(exist_ok=True)
        now = time.time()
        for delta in range(0, 8):
            stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now + delta))
            (self.tree.out / f"full-{stamp}-ib").mkdir(exist_ok=True)
        result = self.tree.run("--full", "--quiet", entry="infiniband/monitor")
        self.assertNotEqual(2, result.returncode)
        self.assertTrue(any(re.fullmatch(r"full-\d{8}-\d{6}-ib-2", p.name) and (p / "meta.json").exists()
                            for p in self.tree.runs("full-")))

    def test_08_nothing_written_outside_99_output_info(self):
        def snapshot():
            return {str(p.relative_to(self.tree.base)) for p in self.tree.base.rglob("*")
                    if "state" not in p.relative_to(self.tree.base).parts}
        before = snapshot()
        result = self.tree.run("--full", "--all", "--quiet")
        self.assertNotEqual(2, result.returncode)
        added = snapshot() - before
        allowed = ("repo/ethernet/monitor/99-output-info", "repo/DAY0-Prepare/activate-project/99-output-info")
        self.assertEqual([], sorted(p for p in added if not p.startswith(allowed)))

    def test_13_help_is_safe(self):
        result = self.tree.run("--help", ssh=False)
        self.assertEqual(0, result.returncode)
        self.assertIn("usage:", result.stdout)
        self.assertIn("--full", result.stdout)
        self.assertFalse((self.tree.repo / "ethernet/monitor/99-output-info").exists())


    def test_13_helper_is_executable(self):
        # 独审 M1：入口链接直接执行（./helper-info-collect.py）要求可执行位，7c0c1ca 上为 100755。
        self.assertTrue(os.access(HELPER, os.X_OK))
        self.assertEqual(0o755, HELPER.stat().st_mode & 0o777)

    def items_with_limits(self):
        found, group, current = [], None, None
        for line in ITEMS.read_text(encoding="utf-8").splitlines():
            match = re.match(r"#@(group|item|timeout)\s+(\S+)", line)
            if match and match.group(1) == "group":
                group, current = match.group(2), None
            elif match and match.group(1) == "item":
                current = [group, match.group(2), None, [], 60]
                if group.startswith("full-"):
                    found.append(current)
            elif match and current:
                current[4] = int(match.group(2))
            elif current is not None and not line.startswith("#@"):
                current[3].append(line)
        return found

    def test_22_loop_items_allow_ten_rounds(self):
        # 第 3 轮建议：hca-temp（每块 HCA 一轮）与 dns-ntp（每个 DNS 服务器一轮）的 #@timeout 按至多 10 轮估：
        # 不小于「循环外 timeout 之和 + 单轮之和 × 10 + 10」（推断的上限，钉住以免被改小）。
        limits = {(g, i): (body, limit) for g, i, _, body, limit in self.items_with_limits()}
        for key in (("full-ufm", "hca-temp"), ("full-ufm", "dns-ntp")):
            body, limit = limits[key]
            outside = loop = 0
            inside = False
            for line in body:
                seconds = sum(int(t) for t in re.findall(r"\btimeout (\d+)", line))
                if re.match(r"for .*; do$", line.strip()):
                    inside = True
                    continue
                if line.strip() == "done":
                    inside = False
                    continue
                if inside:
                    loop += seconds
                else:
                    outside += seconds
            self.assertGreater(loop, 0, key)
            self.assertGreaterEqual(limit, outside + loop * 10 + 10, key)

    def test_22_item_limits_cover_the_timeouts_inside_them(self):
        # 独审 S5：#@timeout（没写为 60）不小于条内 timeout 之和加 10 秒（if/else 取较大一支，循环按一轮计）。
        problems = []
        for group, item, _, body, limit in self.items_with_limits():
            total, branch = 0, None
            for line in body:
                stripped = line.strip()
                seconds = sum(int(t) for t in re.findall(r"\btimeout (\d+)", stripped))
                if stripped == "else" and branch is not None:
                    branch = (branch[0], 0, True)
                    continue
                if stripped == "fi" and branch is not None:
                    total += max(branch[0], branch[1])
                    branch = None
                    continue
                if branch is None:
                    total += seconds
                    if re.match(r"if .*; then$", stripped):
                        branch = (0, 0, False)
                elif branch[2]:
                    branch = (branch[0], branch[1] + seconds, True)
                else:
                    branch = (branch[0] + seconds, 0, False)
            if total and limit < total + 10:
                problems.append(f"{group}.{item}: #@timeout {limit} < {total} + 10")
        self.assertEqual([], problems)


class MetaTests(unittest.TestCase):
    def setUp(self):
        self.trees = []

    def tearDown(self):
        for tree in self.trees:
            tree.cleanup()

    def tree(self, *args, **kwargs):
        tree = Tree(*args, **kwargs).allow_exec()
        self.trees.append(tree)
        return tree

    def repository_meta_lines(self):
        """{(group, item): [#@meta lines]} of the repository items file."""
        found, key = {}, None
        group = None
        for line in ITEMS.read_text(encoding="utf-8").splitlines():
            match = re.match(r"#@(group|item)\s+(\S+)", line)
            if match and match.group(1) == "group":
                group = match.group(2)
            elif match:
                key = (group, match.group(2))
            elif line.startswith("#@meta") and key:
                found.setdefault(key, []).append(line)
        return found

    def test_10_meta_regexes_of_the_repository(self):
        # 指导 WP-20 第 8 步与测试 10：NVOS/Cumulus 取 product-release 与 system-type，UFM 取 product-name 与
        # UFM_APPLIANCE，server 取 os-release 的 VERSION_ID 与 product-name；抽出的值不是 build-id。
        lines = self.repository_meta_lines()
        fixtures = {
            ("full-ib", "version"): (NVOS_VERSION.read_text(encoding="utf-8"), "os_version", "25.02.8008"),
            ("full-eth", "version"): ("                operational\n--------------  ----------------------\n"
                                      "build-date      Tue Jan 1 00:00:00 UTC 2026\nbuild-id        5.11.1.0012\n"
                                      "image           5.11.1\nproduct-name    Cumulus Linux\n"
                                      "product-release 5.11.1\n", "os_version", "5.11.1"),
            ("full-eth", "platform"): ("                   operational\n-----------------  ---------\n"
                                       "system-type        SN5600\n", "model", "SN5600"),
            ("full-ufm", "release"): ("UFM_APPLIANCE=6.19.3-1\nUFM_VERSION=6.19.3\n", "os_version", "6.19.3-1"),
            ("full-ufm", "product"): ("UFM-APPLIANCE-EXAMPLE 4\n", "model", "UFM-APPLIANCE-EXAMPLE 4"),
            ("full-server", "os"): ('NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n', "os_version", "24.04"),
            ("full-server", "product"): ("Example Server 1U\n", "model", "Example Server 1U"),
        }
        for (group, item), (text, meta_key, expected) in fixtures.items():
            self.assertIn((group, item), lines)
            tree = self.tree(inventory=[INVENTORY[4]])
            tree.replay("nv show fixture", text)
            block = full_group("full-t", ("probe", ["#@type ib", "#@origin none 测试", *lines[(group, item)]],
                                          "nv show fixture"))
            write(tree.repo / "tools/helper-info-collect.sh", items_text(block))
            result = tree.run("--full", "--quiet", entry="infiniband/monitor")
            self.assertEqual(0, result.returncode, result.stderr[-1500:])
            observed = tree.meta(tree.runs("full-")[0])["devices"][0]["observed"][meta_key]
            self.assertEqual({"value": expected, "source_item": "full-t.probe"}, observed, (group, item))
            self.assertNotIn("build", observed["value"])

    def test_09_rc_cut_failed_mapping_and_password_not_in_meta(self):
        # 报告 3.5 第 9 条：rc、CUT、FAILED 映射正确；argv 不含口令。
        # Real product regex accepts a nonempty diagnostic too. Only a completed
        # successful command can supply an observed value; keep failed facts.
        product = self.repository_meta_lines()[("full-server", "product")]
        tags = ["#@type ib", "#@origin none 测试"]
        text = items_text(full_group("full-t", ("a", [*tags, *product], "echo a; exit 3"),
                                     ("b", [*tags, "#@meta os_version ^(CUTHERE)$"], "echo CUTHERE; sleep 1; echo more"),
                                     ("c", [*tags, *product], "echo c")))
        tree = self.tree(items_text=text, inventory=[INVENTORY[4], ("ib-b", "ib", "192.0.2.22", ""),
                                                     ("ib-c", "ib", "192.0.2.23", "")])
        write(tree.state / "cut", "192.0.2.22\n")
        write(tree.state / "refuse-key", "192.0.2.23\n")
        write(tree.state / "password", RIGHT_ANSWER + "\n")
        result = tree.run("--full", "--quiet", entry="infiniband/monitor", answer=WRONG_ANSWER)
        self.assertEqual(1, result.returncode, result.stderr[-1500:])
        run_dir = tree.runs("full-")[0]
        meta = tree.meta(run_dir)
        rc = {d["hostname"]: [i["rc"] for i in d["items"]] for d in meta["devices"]}
        self.assertEqual({"ib-a": [3, 0, 0], "ib-b": [3, "CUT", "FAILED"], "ib-c": ["FAILED", "FAILED", "FAILED"]}, rc)
        devices = {d["hostname"]: d for d in meta["devices"]}
        missing = {"value": None, "source_item": None}
        self.assertEqual(missing, devices["ib-b"]["observed"]["model"])
        self.assertEqual(missing, devices["ib-b"]["observed"]["os_version"])
        self.assertEqual(missing, devices["ib-c"]["observed"]["model"])
        self.assertEqual({"value": "c", "source_item": "full-t.c"}, devices["ib-a"]["observed"]["model"])
        self.assertEqual({"value": "CUTHERE", "source_item": "full-t.b"}, devices["ib-a"]["observed"]["os_version"])
        self.assertEqual("RC_NONZERO", devices["ib-a"]["items"][0]["status"])
        self.assertEqual("CUT", devices["ib-b"]["items"][1]["status"])
        self.assertEqual(["ib"], meta["ssh"]["auth_retry_types"])
        raw = (run_dir / "meta.json").read_text(encoding="utf-8")
        self.assertNotIn(WRONG_ANSWER, raw)
        self.assertNotIn(RIGHT_ANSWER, raw)
        self.assertEqual(1, meta["counts"]["cut"])
        self.assertEqual(1, meta["counts"]["failed"])


class EthJumpUserTests(unittest.TestCase):
    """04 Q-150：owner 原话「eth_jump 登录用户：选 (a)」——eth_jump 默认 cumulus，--user 照旧覆盖（指导测试 14）。"""

    def run_logins(self, *args, items=INFO_ITEMS + "\n" + full_group(
            "full-eth", ("p", ["#@family eth", "#@origin none 测试"], "echo eth-only")) + "\n" + full_group(
            "full-eth_jump", ("p", ["#@type eth_jump", "#@origin none 测试"], "echo jump-only"))):
        tree = Tree(items_text=items).allow_exec()
        try:
            result = tree.run(*args, "--quiet")
            self.assertNotEqual(2, result.returncode, result.stderr[-1500:])
            out = {}
            for run_dir in tree.runs(""):
                for path in run_dir.glob("*.out"):
                    out[path.stem] = path.read_text(encoding="utf-8")
            return tree.logins(), out
        finally:
            tree.cleanup()

    def test_14_eth_jump_defaults_to_cumulus_in_both_modes(self):
        for mode in (("identity",), ("--full",)):
            logins, _ = self.run_logins(*mode, "--type", "eth_jump")
            self.assertEqual({IP_OF["jump-a"]: ["cumulus"]}, logins, mode)
            logins, _ = self.run_logins(*mode, "--all")
            self.assertEqual({IP_OF[h]: [DEFAULT_USER[k]] for h, k in TYPE_OF.items()}, logins, mode)
            self.assertEqual(["root"], logins[IP_OF["ufm-a"]])
            self.assertEqual(["admin"], logins[IP_OF["ib-a"]])

    def test_14_user_still_overrides(self):
        for mode in (("identity",), ("--full",)):
            logins, _ = self.run_logins(*mode, "--all", "--user", "operator")
            self.assertEqual({IP_OF[h]: ["operator"] for h in TYPE_OF}, logins, mode)

    def test_14_eth_jump_does_not_run_eth_family_items(self):
        _, out = self.run_logins("eth", "--type", "eth_jump")
        self.assertIn("===== eth.clag  [MLAG 状态]  rc=SKIP =====", out["jump-a"])
        _, out = self.run_logins("--full", "--type", "eth_jump")
        self.assertIn("jump-only", out["jump-a"])
        self.assertNotIn("eth-only", out["jump-a"])


class PortabilityTests(unittest.TestCase):
    """指导 WP-20 第 12 步与测试 15：只用标准库和 tools.hostname_ranges（及其 tools.device_identity）。"""

    ALLOWED = {"__future__", "argparse", "concurrent.futures", "csv", "dataclasses", "datetime", "getpass", "os",
               "pathlib", "re", "secrets", "stat", "subprocess", "sys", "tempfile", "time", "typing",
               # new in HIC-FULL: meta.json, hashes, quoting the item bodies, the collector's host name
               "json", "hashlib", "shlex", "socket",
               "tools.hostname_ranges", "tools.device_identity"}

    def test_15_imports_are_on_the_allow_list(self):
        for relative in ("tools/helper-info-collect.py", *LIBRARIES):
            tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
            modules = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules |= {alias.name for alias in node.names}
                elif isinstance(node, ast.ImportFrom):
                    modules.add(node.module)
                elif isinstance(node, ast.Name) and node.id == "__import__":
                    modules.add("__import__")
            self.assertEqual(set(), modules - self.ALLOWED, relative)
            self.assertNotIn("importlib", modules)

    def test_15_help_runs_in_a_tree_of_four_files(self):
        base = Path(tempfile.mkdtemp(prefix="hic-help-")).resolve()
        try:
            for relative in ("tools/helper-info-collect.py", "tools/helper-info-collect.sh", *LIBRARIES):
                write(base / relative, (ROOT / relative).read_text(encoding="utf-8"))
            before = sorted(str(p) for p in base.rglob("*"))
            result = subprocess.run([sys.executable, "-I", "-B", str(base / "tools/helper-info-collect.py"), "--help"],
                                    cwd=base, env={"PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}, text=True,
                                    capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("usage:", result.stdout)
            self.assertEqual(before, sorted(str(p) for p in base.rglob("*")))
        finally:
            shutil.rmtree(base, ignore_errors=True)


class PasswordTests(unittest.TestCase):
    def test_12_full_mode_asks_once_per_type_and_removes_askpass(self):
        # 报告 3.5 第 12 条：full 模式下同类设备只问一次口令，askpass 用完即删。
        tree = Tree(inventory=[INVENTORY[4], ("ib-b", "ib", "192.0.2.22", "")])
        try:
            write(tree.state / "refuse-key", "192.0.2.21\n192.0.2.22\n")
            write(tree.state / "password", RIGHT_ANSWER + "\n")
            result = tree.run("--full", "--quiet", entry="infiniband/monitor", answer=RIGHT_ANSWER)
            self.assertNotEqual(2, result.returncode, result.stderr[-1500:])
            self.assertEqual(1, result.stderr.count("Password for type ib (2 device(s) refused the key)"))
            modes = sorted(line.split()[1] for line in tree.calls())
            self.assertEqual(["key", "key", "password", "password"], modes)
            paths = (tree.state / "askpass-paths").read_text(encoding="utf-8").split()
            self.assertEqual(2, len(paths))
            for path in paths:
                self.assertFalse(Path(path).exists())
                self.assertFalse(Path(path).parent.exists())
            meta = tree.meta(tree.runs("full-")[0])
            self.assertEqual({"password"}, {d["login"] for d in meta["devices"]})
        finally:
            tree.cleanup()


    def test_12_askpass_is_removed_when_ssh_cannot_even_start(self):
        # 第 3 轮 R1：subprocess.run 抛出非超时异常（ssh 起不来）时，askpass 目录也要删掉，不留口令脚本。
        tree = Tree(inventory=[INVENTORY[4]])
        try:
            write(tree.state / "refuse-key", "192.0.2.21\n")
            write(tree.state / "break-ssh", "")
            write(tree.state / "password", RIGHT_ANSWER + "\n")
            result = tree.run("identity", "--quiet", entry="infiniband/monitor", answer=RIGHT_ANSWER)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("PermissionError", result.stderr)
            self.assertEqual([], sorted(p.name for p in tree.base.glob("info-collect-*")))
            self.assertFalse(tree.executed())
        finally:
            tree.cleanup()


class FullDestinationTests(unittest.TestCase):
    """WP-20 §8.4: raw full samples belong only in the active project's 99-output-info."""

    def setUp(self):
        self.tree = Tree(full_group("full-eth", ("public", ("#@family eth", "#@origin none public fixture"), "echo public")))
        self.addCleanup(self.tree.cleanup)
        self.entry = self.tree.repo / "ethernet/monitor"
        self.alias = self.entry / "99-output-info"
        self.destination = self.tree.out
        self.other = self.tree.base / "other"
        self.other.mkdir()

    def before_dispatch(self):
        # Invoke the real entry in an isolated interpreter; stop immediately before the first worker.
        # No ssh (not even a stand-in), commands, samples or log files are permitted here.
        driver = """import concurrent.futures, runpy, sys
def forbid(event, args):
    if event in ('subprocess.Popen', 'os.system', 'os.posix_spawn', 'socket.connect'):
        raise SystemExit(85)
sys.addaudithook(forbid)
def stop(*args, **kwargs):
    raise SystemExit(84)
concurrent.futures.ThreadPoolExecutor = stop
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
"""
        p = subprocess.run([sys.executable, "-I", "-B", "-c", driver, str(self.entry / "helper-info-collect.py"),
                            "--full", "--type", "eth"], cwd=self.entry, timeout=20,
                           env={"PATH": "", "HOME": str(self.tree.home), "TMPDIR": str(self.tree.base)},
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if p.returncode == 84:
            return "dispatch"
        if p.returncode == 1 and b"full output" in p.stderr:
            return "refused"
        return "unexpected"

    def test_current_project_created_then_reused(self):
        for _ in range(2):
            self.assertEqual("dispatch", self.before_dispatch())
            self.assertEqual(self.destination.resolve(), self.alias.resolve(strict=True))
        self.assertEqual(2, len(list(self.destination.glob("full-*"))))

    def test_full_refuses_inventory_hostname_that_is_not_an_output_leaf(self):
        # A supplied inventory must not turn a device name into a path for raw samples.
        write(self.entry / "eth.csv", "hostname,type,eth0_ip,eth0_mac\n"
              "leaf-01,eth,192.0.2.1,\n../sibling,eth,192.0.2.2,\n")
        self.assertEqual("refused", self.before_dispatch())
        self.assertFalse(os.path.lexists(self.alias))
        self.assertFalse(self.destination.exists())
        self.assertEqual([], self.tree.calls())
        self.assertEqual([], list(self.other.iterdir()))

    def test_stale_link_and_shadow_directory_are_refused_before_dispatch(self):
        self.alias.symlink_to(self.other)
        self.assertEqual("refused", self.before_dispatch())
        self.assertEqual([], list(self.other.iterdir()))
        self.alias.unlink()
        self.alias.mkdir()
        self.assertEqual("refused", self.before_dispatch())
        self.assertEqual([], list(self.alias.iterdir()))

    def test_redirect_from_active_project_is_refused_before_dispatch(self):
        self.destination.symlink_to(self.other)
        self.assertEqual("refused", self.before_dispatch())
        self.assertEqual([], list(self.other.iterdir()))
        self.assertFalse(self.alias.is_symlink())


    def local_full_resolver(self, effective_uid):
        # Exercise just the real output resolvers against the owned test tree.
        functions = [node for node in ast.parse(HELPER.read_bytes()).body
                     if isinstance(node, ast.FunctionDef)
                     and node.name in {"full_output_root", "output_root"}]
        self.assertEqual({"full_output_root", "output_root"}, {node.name for node in functions})
        scope = {
            "__builtins__": {"FileNotFoundError": FileNotFoundError, "SystemExit": SystemExit},
            "__file__": str(self.tree.repo / "tools/helper-info-collect.py"),
            "Path": Path, "OUTPUT_LINK": "99-output-info",
            "OUTPUT_TARGET": Path("DAY0-Prepare/activate-project/99-output-info"),
            "os": SimpleNamespace(geteuid=lambda: effective_uid, path=os.path),
        }
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(HELPER), "exec"), scope)
        return scope["full_output_root"]

    def test_full_creation_uses_project_resolved_before_pointer_switch(self):
        day0 = self.tree.repo / "DAY0-Prepare"
        active = day0 / "activate-project"
        active.rmdir()  # the empty directory made by this synthetic fixture
        first, second = day0 / "selected-first", day0 / "selected-second"
        first.mkdir()
        second.mkdir()
        active.symlink_to(first.name)
        next_pointer = day0 / ".activate-project-test-next"
        next_pointer.symlink_to(second.name)
        switched = []
        resolve = Path.resolve

        def resolve_and_switch(path, *args, **kwargs):
            resolved = resolve(path, *args, **kwargs)
            if path == active and not switched:
                self.assertEqual(first, resolved)
                next_pointer.replace(active)  # same atomic pointer switch as setup
                switched.append(True)
            return resolved

        with mock.patch.object(Path, "resolve", resolve_and_switch):
            actual = self.local_full_resolver(os.geteuid())(self.entry)

        self.assertEqual([True], switched)
        self.assertEqual(second, active.resolve(strict=True))
        self.assertEqual(first / "99-output-info", actual)
        self.assertTrue(actual.is_dir())
        self.assertFalse((second / "99-output-info").exists())
        self.assertEqual("../../DAY0-Prepare/activate-project/99-output-info", os.readlink(self.alias))

    def test_full_refuses_nonowner_before_creating_link_or_directory(self):
        wrong_uid = self.destination.parent.stat().st_uid + 1
        with self.assertRaisesRegex(SystemExit, "run as the owner"):
            self.local_full_resolver(wrong_uid)(self.entry)
        self.assertFalse(os.path.lexists(self.alias))
        self.assertFalse(os.path.lexists(self.destination))


class AskpassPreparationCleanupTests(unittest.TestCase):
    """WP-20 test 12: cleanup also owns the directory if askpass preparation fails."""

    def check_preparation_failure(self, stage):
        failure = OSError(f"injected askpass {stage} failure")
        trip = AssertionError("command, network, or logging escaped the synthetic prepare seam")
        with tempfile.TemporaryDirectory(prefix="hic-askpass-prepare-test-") as directory:
            root = Path(directory).resolve(strict=True)
            created, injections = [], []
            self.assertEqual(os.geteuid(), root.stat().st_uid)
            self.assertEqual(0o700, root.stat().st_mode & 0o777)

            def make_directory(*, prefix):
                self.assertEqual("info-collect-", prefix)
                self.assertEqual([], created)
                target = Path(tempfile.mkdtemp(prefix=prefix, dir=root))
                self.assertEqual(root, target.parent)
                self.assertFalse(target.is_symlink())
                self.assertEqual(os.geteuid(), target.stat().st_uid)
                created.append(target)
                return str(target)

            def write_helper(path, _text, **_options):
                self.assertEqual(created[0] / "askpass", path)
                self.assertFalse(path.exists() or path.is_symlink())
                if stage == "write":
                    injections.append(stage)
                    raise failure
                # Do not materialize shell content or store any password in the test fixture.
                return path.write_bytes(b"inert synthetic placeholder\n")

            def chmod_owned(path, mode):
                path = Path(path)
                self.assertFalse(path.is_symlink())
                self.assertEqual(0o700, mode)
                if path == created[0] / "askpass":
                    self.assertEqual("chmod", stage)
                    self.assertTrue(path.is_file())
                    injections.append(stage)
                    raise failure
                self.assertEqual(created[0], path)
                self.assertEqual(os.geteuid(), path.stat().st_uid)
                os.chmod(path, mode)

            def remove_owned_dir(path):
                self.assertEqual(created[0], Path(path))
                self.assertEqual(root, Path(path).parent)
                os.rmdir(path)

            def no_log(_message):
                raise trip

            self.assertFalse(HELPER.is_symlink())
            with mock.patch.object(sys, "path", list(sys.path)), \
                    mock.patch.object(os, "system", side_effect=trip), \
                    mock.patch.object(subprocess, "Popen", side_effect=trip), \
                    mock.patch.object(socket, "socket", side_effect=trip), \
                    mock.patch.object(socket, "create_connection", side_effect=trip), \
                    mock.patch.object(subprocess, "run", side_effect=trip) as child:
                collect = runpy.run_path(str(HELPER), run_name="_hic_askpass_prepare_test")["run_device"]
                setup_io = {
                    "tempfile": SimpleNamespace(mkdtemp=make_directory),
                    "os": SimpleNamespace(chmod=chmod_owned, rmdir=remove_owned_dir, environ={}),
                }
                with mock.patch.dict(collect.__globals__, setup_io), \
                        mock.patch.object(Path, "write_text", write_helper):
                    with self.assertRaises(OSError) as raised:
                        collect(
                            {"type": "ib", "hostname": "owned-synthetic", "eth0_ip": "192.0.2.1"},
                            [], SimpleNamespace(ssh="never-executed", user=None, timeout=None),
                            "not-a-secret", no_log, full=True,
                        )
                child.assert_not_called()

            self.assertIs(failure, raised.exception)
            self.assertEqual([stage], injections)
            self.assertEqual(1, len(created))
            self.assertEqual([], list(root.iterdir()), "askpass preparation left its temporary directory")

    def test_write_failure_removes_owned_askpass_directory(self):
        self.check_preparation_failure("write")

    def test_chmod_failure_removes_owned_askpass_directory_and_file(self):
        self.check_preparation_failure("chmod")


class CrossCheckTests(unittest.TestCase):
    """指导 WP-20 测试 11：#@origin 对拍生产原文（正向）与关键条目抽样（不把生产新增命令自动变为人工采集需求）。正向对拍到函数级：比对语料只取
    #@origin 写的那个函数、常量或数组段（.py 用 ast 取源码段及其中的字符串与参数列表，.sh 取函数体、数组或变量段、
    `== "名字"` 分支段），函数不存在即为错（独审 M2、S2）。"""

    MAC = "$(tr -d : </sys/class/net/eth0/address)"
    ZTP_MAC = {
        f'failed=$(ls -1t "$HOME"/ztp-failed-configs/{MAC}_*.yaml 2>/dev/null | head -n 1)':
            ("__MAC_PLAIN__", "__MAC_PLAIN__ 换成本机 eth0 MAC 去冒号（12-ztp-monitor collect_switch 用 normalize_mac，"
                              "报告 3.2 推断）"),
        f'if [ -z "$failed" ]; then failed="/tmp/ztp/{MAC}.yaml"; fi': ("__MAC_PLAIN__", "同上")}
    IFQUERY = {"for i in $(ls /sys/class/net | grep '^swp' | head -n 4); do": ("ifquery", "生产只查一个口，样本取前 4 个 swp"),
               'ifquery "$i"': ("ifquery", "生产以参数列表发出 ifquery <口>")}
    # Lines that deliberately differ from their origin: line -> (production token that must appear in the origin's
    # function, reason).  Report 3.2: the 4+4 port sample is the one intended deviation, the rest are its inferences.
    ADAPTED = {
        ("full-eth", "ztp-readback"): ZTP_MAC, ("full-ib", "ztp-readback"): ZTP_MAC,
        ("full-nvl", "ztp-readback"): ZTP_MAC,
        ("full-eth", "ifquery"): IFQUERY, ("full-eth_jump", "ifquery"): IFQUERY,
        ("full-eth", "startup-yaml"): {"sudo -n cat /etc/nvue.d/startup.yaml":
                                       ("sudo -n cat", "yaml-collect 以 f-string 拼 sudo -n cat <路径>")},
        ("full-ib", "startup-yaml"): {"sudo -n cat /etc/sonic/nvue.d/startup.yaml": ("sudo -n cat", "同上")},
        ("full-nvl", "startup-yaml"): {"sudo -n cat /etc/sonic/nvue.d/startup.yaml": ("sudo -n cat", "同上")},
        ("full-eth_jump", "known-hosts"): {'ssh-keygen -l -f "$HOME/.ssh/known_hosts"':
                                           ("ssh-keygen", "生产按地址 -F 查一条（initial-setup :7134），样本列整个文件")},
        ("full-ib", "upgrade-runs"): {'runs "$HOME"': ("runs", "生产传升级目录，样本取家目录（报告 3.2 推断）")},
        ("full-ib", "host-keys"): {"cat /etc/ssh/ssh_host_rsa_key.pub /etc/ssh/ssh_host_ecdsa_key.pub "
                                   "/etc/ssh/ssh_host_ed25519_key.pub": ("ssh_host_ed25519_key.pub", "生产逐个读三把公钥")},
        ("full-ufm", "iblinkinfo"): {
            "if [ -n \"$(timeout 60 docker ps -a --filter 'name=^/ufm$' --format '{{.Names}}')\" ]; then":
                ("docker ps -a --filter 'name=^/ufm$'", "ufm-ibdiagnet 先判容器再定路径，样本合成一句"),
            "timeout 300 docker exec ufm /opt/ufm/opensm/sbin/iblinkinfo | head -c 67108864":
                ("/opt/ufm/opensm/sbin/iblinkinfo", "生产经 TIMEOUT_WRAPPER 与变量执行，样本只走固定路径（报告 3.2 推断）")},
        ("full-ufm", "identity"): {"timeout 60 ip -4 -o addr show dev eth0":
                                   ("ip -4 -o addr show dev", "接口名 eth0 是推断，生产从 global 取")},
        ("full-ufm", "net-facts"): {"for d in eth0 eth1; do": ("for d in", "network_facts_script([\"eth0\",\"eth1\"]) 的渲染结果")},
        ("full-ufm", "ipmi-lan"): {"timeout 60 ipmitool lan print 1": ("ipmitool lan print", "通道 1 是推断，生产从 global 取"),
                                   "timeout 60 ipmitool channel info 1": ("ipmitool channel info", "同上"),
                                   "timeout 60 ipmitool user list 1": ("ipmitool user list", "同上")},
        ("full-ufm", "dns-ntp"): {
            "timeout 60 cat /etc/systemd/resolved.conf": ("/etc/systemd/resolved.conf", "生产以 awk 读这份配置，样本取原文件"),
            "timeout 60 cat /etc/systemd/timesyncd.conf": ("/etc/systemd/timesyncd.conf", "同上"),
            "for s in $(awk -F= '/^[[:space:]]*DNS[[:space:]]*=/{print $2}' /etc/systemd/resolved.conf); do":
                ("DNS[[:space:]]*=", "DNS 服务器从本机配置取（生产从 global 取），报告 3.2 推断"),
            'timeout 3 dig @"$s" . +time=2 +tries=1 +short': ("+time=2 +tries=1", "查询名用 .（生产用 global 的名字），报告 3.2 推断")},
        ("full-server", "infra-status"): {'cat "$base/infra-status"': ("$base/infra-status", "生产逐行加 public. 前缀读出，样本取原文件")},
        ("full-server", "os"): {"cat /etc/os-release": (". /etc/os-release", "生产以 . /etc/os-release 取值，样本取原文件")},
        ("full-server", "services"): {"printf '%s=' \"$service\"": ("systemctl is-active", "生产用 --quiet，样本打印状态字（报告 3.2 推断）"),
                                      'systemctl is-active "$service"': ("systemctl is-active", "同上")},
        ("full-server", "dns-ntp-tz"): {"sudo -n cat /etc/systemd/resolved.conf": ("/etc/systemd/resolved.conf", "生产以 sudo -n awk 读，样本取原文件"),
                                        "sudo -n cat /etc/systemd/timesyncd.conf": ("/etc/systemd/timesyncd.conf", "同上"),
                                        "cat /etc/timezone": ("/etc/timezone", "生产以 sudo -n awk 取首行")},
        ("full-server", "run-info"): {"sudo -n cat /var/lib/http-infra/run-info": ("/var/lib/http-infra/run-info", "生产以 sudo -n awk 逐行读"),
                                      "sudo -n cat /var/lib/http-infra/installed-packages":
                                          ("/var/lib/http-infra/installed-packages", "同上")},
        ("full-server", "infra-logs"): {'ls -l "$base" "$base/logs"': ("$base/logs", "生产逐项判断目录与链接，样本列出")},
    }
    # Production collection deliberately left out of full (report 3.2), each named in the .sh header.
    EXCLUDED = {"mst start": "会加载驱动", "staged": "要升级时给出的镜像文件名",
                "ibdiagnet": "全网扫描 6～15 分钟、写 /var/tmp", "ha_check_script": "含 ip neigh flush 与 arping",
                "ipmitool user test": "需要口令", "lanplus": "需要口令", "wget --spider": "访问外部",
                "gv.cfg": "可能含密钥", "opensm.conf": "可能含密钥"}

    @classmethod
    def setUpClass(cls):
        cls.items = cls.parse(ITEMS.read_text(encoding="utf-8"))

    @staticmethod
    def parse(text):
        """[(group, item, origins, body lines)] of the full-* items, read independently of the helper."""
        found, group, current = [], None, None
        for line in text.splitlines():
            match = re.match(r"#@(\w+)\s*(.*)$", line)
            if match and match.group(1) == "group":
                group, current = match.group(2).split()[0], None
            elif match and match.group(1) == "item":
                current = (group, match.group(2).split()[0], [], [])
                if group.startswith("full-"):
                    found.append(current)
            elif match and current and match.group(1) == "origin":
                current[2].append(match.group(2).strip())
            elif current and not line.startswith("#@"):
                current[3].append(line)
        return found

    @staticmethod
    def corpus(relative, symbol):
        """The text of `symbol` in `relative` and the strings inside it; [] when the symbol is not there."""
        text = (ROOT / relative).read_text(encoding="utf-8")
        found = []
        if relative.endswith(".py"):
            for node in ast.walk(ast.parse(text)):
                named = (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == symbol) \
                    or (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == symbol
                                                              for t in node.targets))
                if not named:
                    continue
                found.append(ast.get_source_segment(text, node))
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        found.append(sub.value)
                    elif isinstance(sub, (ast.Tuple, ast.List)) and sub.elts and all(
                            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in sub.elts):
                        found.append(" ".join(e.value for e in sub.elts))
            return found
        lines = text.splitlines()
        for n, line in enumerate(lines):
            if re.match(rf"\s*(function\s+)?{re.escape(symbol)}\s*\(\)", line):       # a function: to its closing brace
                end = n if line.rstrip().endswith("}") else \
                    next((k for k in range(n + 1, len(lines)) if lines[k].startswith("}")), len(lines) - 1)
                found.append("\n".join(lines[n:end + 1]))
            elif re.search(rf'==\s*"{re.escape(symbol)}"', line):                       # a branch: to elif/else/fi
                end = next((k for k in range(n + 1, len(lines)) if re.match(r"(elif|else|fi)\b", lines[k])),
                           len(lines))
                found.append("\n".join(lines[n:end]))
        for n, line in enumerate(lines):                       # a variable or array: the paragraph of each assignment
            if re.match(rf"\s*{re.escape(symbol)}\+?=", line):
                first, last = n, n
                while first > 0 and lines[first - 1].strip():
                    first -= 1
                while last + 1 < len(lines) and lines[last + 1].strip():
                    last += 1
                found.append("\n".join(lines[first:last + 1]))
        return found

    @staticmethod
    def first_segment(line):
        text = line.strip()
        text = re.sub(r"^(for \w+ in \$\(|if |while |then |do |else )", "", text)
        text = re.sub(r"^timeout \d+ ", "", text)
        for separator in (" | ", " || ", " && ", "; "):
            text = text.split(separator, 1)[0]
        return re.sub(r"\s+(2>&1|2>/dev/null|>/dev/null)$", "", text).strip()

    def test_11_origins_exist_and_commands_appear_verbatim(self):
        self.assertTrue(self.items)
        problems = []
        for group, item, origins, body in self.items:
            if not origins:
                problems.append(f"{group}.{item}: no #@origin")
                continue
            if origins[0].startswith("none"):
                self.assertTrue(origins[0][4:].strip(), f"{group}.{item}: #@origin none needs a reason")
                continue
            corpus = []
            for origin in origins:
                relative, _, symbol = origin.partition(":")
                found = self.corpus(relative, symbol) if (ROOT / relative).is_file() and symbol else []
                if not found:
                    problems.append(f"{group}.{item}: origin {origin}: no such function or name in that file")
                corpus += found
            adapted = self.ADAPTED.get((group, item), {})
            for line in body:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped in adapted:
                    token, reason = adapted[stripped]
                    self.assertTrue(reason)
                    if not any(token in text for text in corpus):
                        problems.append(f"{group}.{item}: adapted line's production {token!r} not in {origins}")
                    continue
                if re.fullmatch(r"(done|fi|esac|else|;;)", stripped) or stripped.startswith('echo "### '):
                    continue
                segment = self.first_segment(stripped)
                if not any(segment in text for text in corpus):
                    problems.append(f"{group}.{item}: {segment!r} not in {origins}")
        self.assertEqual([], problems)
        listed = {(g, i, line) for (g, i), lines in self.ADAPTED.items() for line in lines}
        present = {(g, i, l.strip()) for g, i, _, body in self.items for l in body}
        self.assertEqual(set(), listed - present, "adapted lines that are no longer in the items file")

    def test_11_a_wrong_function_is_caught(self):
        # 独审 M2 的反例：known-hosts 的命令在 ib_host_key_reader 里没有，函数级对拍必须报出来。
        self.assertTrue(self.corpus("infiniband/bringup/xdr-initial-setup/initial-setup.py", "ib_host_key_reader"))
        self.assertFalse(any("ssh-keygen" in text for text in
                             self.corpus("infiniband/bringup/xdr-initial-setup/initial-setup.py", "ib_host_key_reader")))
        self.assertTrue(any("ssh-keygen" in text for text in self.corpus(
            "infiniband/bringup/xdr-initial-setup/initial-setup.py", "remove_jump_known_hosts_entries")))
        self.assertEqual([], self.corpus("infiniband/bringup/xdr-initial-setup/initial-setup.py", "no_such_function"))

    def test_11_production_collection_is_covered(self):
        # Q-178: preserve representative collection paths, not the full upstream command lists.
        required = {
            ("full-eth", "platform"): ("ethernet/monitor/sw-info.sh:COMMON_CMDS", 'nv show platform'),
            ("full-eth", "link-ports"): ("ethernet/monitor/sw-link.sh:SPX", 'nv show interface "$i" link phy health'),
            ("full-ib", "link-ports"): ("ethernet/monitor/sw-link.sh:IB", 'nv show interface "$i" link phy health'),
            ("full-nvl", "link-ports"): ("ethernet/monitor/sw-link.sh:NVLINK", 'nv show interface "$i" link phy-detail'),
            ("full-ib", "upgrade-facts"): ("infiniband/bringup/xdr-upgrade/ibsw-check.sh:identity", 'identity'),
            ("full-ufm", "hostname"): ("infiniband/monitor/ufm-info.sh:CMD_LIST", 'hostname'),
        }
        entries = {(group, item): (origins, body) for group, item, origins, body in self.items}
        for key, (source, action) in required.items():
            with self.subTest(entry=key):
                self.assertIn(key, entries)
                origins, body = entries[key]
                self.assertIn(source, origins)
                commands = [line.strip() for line in body if line.strip() and not line.lstrip().startswith("#")]
                self.assertTrue(commands)
                # The identity definition alone is not a call; the collector labels it inline.
                if action == "identity":
                    self.assertTrue(any(re.fullmatch(r'(?:echo "### identity";\s*)?identity', cmd)
                                        for cmd in commands))
                else:
                    self.assertIn(action, [self.first_segment(cmd) for cmd in commands])

    def test_11_exclusions_are_explained_in_the_items_file(self):
        header = ITEMS.read_text(encoding="utf-8")
        for name in self.EXCLUDED:
            self.assertIn(name, header)


class IsolationTests(unittest.TestCase):
    """owner 04 Q-151「对了，任何类型设备的信息采集和任何命令的采集都不能互相影响，这个要确认」（指导测试 16～24）。
    The stand-in runs the received script with the local bash; full, info and --commands alike."""

    def setUp(self):
        self.trees = []

    def tearDown(self):
        for tree in self.trees:
            tree.cleanup()

    def tree(self, text, inventory=(INVENTORY[4],)):
        tree = Tree(items_text=text, inventory=list(inventory)).allow_exec()
        self.trees.append(tree)
        return tree

    def blocks(self, group, *items):
        """The same items as a full group and as a plain group."""
        full = full_group(f"full-{group}", *[(n, ["#@type ib", "#@origin none 测试", *a], b) for n, a, b in items])
        plain = full_group(group, *[(n, list(a), b) for n, a, b in items])
        return items_text(full, plain)

    def outputs(self, tree, run_prefix, host="ib-a"):
        runs = tree.runs(run_prefix)
        self.assertTrue(runs, f"no {run_prefix}* result directory")
        run_dir = runs[-1]
        return sections_of((run_dir / f"{host}.out").read_text(encoding="utf-8")), run_dir

    def modes(self, tree, group, commands):
        """{mode: (result, sections)} for the full, info and --commands runs of the same items."""
        found = {}
        result = tree.run(f"full-{group}", "--quiet", entry="infiniband/monitor")
        found["full"] = (result, self.outputs(tree, "full-")[0])
        result = tree.run(group, "--quiet", entry="infiniband/monitor")
        found["info"] = (result, self.outputs(tree, f"info-")[0])
        args = [a for c in commands for a in ("--commands", c)]
        previous = set(tree.runs("info-"))
        result = tree.run(*args, "--quiet", entry="infiniband/monitor")
        created = set(tree.runs("info-")) - previous
        self.assertEqual(1, len(created), (commands, result.stderr[-1500:]))
        current = sections_of((created.pop() / "ib-a.out").read_text(encoding="utf-8"))
        found["commands"] = (result, {k.replace("cmd.", "x"): v for k, v in current.items()
                                      if k.startswith("cmd.")})
        return found

    def test_16_21_reading_stdin_does_not_eat_the_next_items(self):
        items = [("a", [], "cat"), ("b", [], 'read x; echo "read=[$x]"'), ("c", [], "echo after")]
        tree = self.tree(self.blocks("s", *items))
        for mode, (result, sections) in self.modes(tree, "s", [b for _, _, b in items]).items():
            self.assertEqual(0, result.returncode, (mode, result.stderr[-1500:]))
            values = list(sections.values())
            self.assertEqual(3, len(values), (mode, sections))
            self.assertEqual(("0", ""), (values[0][0], values[0][1].strip()), mode)
            self.assertEqual("read=[]", values[1][1].strip(), mode)
            self.assertEqual(("0", "after"), (values[2][0], values[2][1].strip()), mode)

    def test_17_22_an_item_over_its_limit_is_stopped_and_the_next_runs(self):
        text = self.blocks("t", ("slow", ["#@timeout 1"], "sleep 12; echo late"), ("next", [], "echo next"))
        tree = self.tree(text)
        tree.warm()
        started = time.monotonic()
        result = tree.run("full-t", "--quiet", entry="infiniband/monitor")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, run_dir = self.outputs(tree, "full-")
        self.assertEqual("124", sections["full-t.slow"][0])
        self.assertEqual(("0", "next"), (sections["full-t.next"][0], sections["full-t.next"][1].strip()))
        device = tree.meta(run_dir)["devices"][0]
        self.assertEqual(0, device["ssh_rc"])
        self.assertEqual("TIMEOUT", device["items"][0]["status"])
        self.assertEqual(124, device["items"][0]["rc"])
        self.assertEqual("available", device["item_timeout"])
        self.assertEqual("timeout", device["process_group"])
        self.assertNotIn("background process cleanup unavailable", result.stdout)
        result = tree.run("t", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode)
        rows = list(csv.DictReader((tree.out / f"{tree.runs('info-')[-1].name}.csv").open(encoding="utf-8")))
        self.assertEqual(("124", "RC_NONZERO", "timeout 1s"), (rows[0]["rc"], rows[0]["status"], rows[0]["detail"]))
        self.assertEqual("OK", rows[1]["status"])

    def test_21_commands_continue_after_timeout_and_unterminated_output(self):
        # WP-20 tests 17, 18 and 21: custom commands have the same per-item boundaries.
        tree = self.tree(self.blocks("sample", ("a", [], "echo unused")))
        tree.warm()
        result = tree.run("--timeout", "1", "--commands", "sleep 12; echo late",
                          "--commands", "printf abc", "--commands", "echo next",
                          "--quiet", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, run_dir = self.outputs(tree, "info-")
        self.assertEqual(["cmd.1", "cmd.2", "cmd.3"], list(sections))
        self.assertEqual("124", sections["cmd.1"][0])
        self.assertNotIn("late", sections["cmd.1"][1])
        self.assertEqual(("0", "abc"), sections["cmd.2"])
        self.assertEqual(("0", "next"), sections["cmd.3"])
        with (tree.out / f"{run_dir.name}.csv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(["RC_NONZERO", "OK", "OK"], [row["status"] for row in rows])
        self.assertEqual(("124", "timeout 1s"), (rows[0]["rc"], rows[0]["detail"]))

    def test_17_without_timeout_on_the_device_items_run_unlimited_and_it_is_noted(self):
        tree = self.tree(self.blocks("t", ("one", [], "sleep 1; echo done"), ("two", [], "echo two")))
        write(tree.state / "no-timeout", "")
        result = tree.run("full-t", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, run_dir = self.outputs(tree, "full-")
        self.assertEqual(("0", "done"), (sections["full-t.one"][0], sections["full-t.one"][1].strip()))
        device = tree.meta(run_dir)["devices"][0]
        self.assertEqual("unavailable", device["item_timeout"])
        self.assertIn("no usable timeout on ib-a", result.stdout)
        self.assertIn("no usable timeout on the device", (tree.out / f"{run_dir.name}.log").read_text(encoding="utf-8"))
        # WP-20 §8.4: no-timeout also leaves setsid off the stand-in's restricted PATH.
        self.assertEqual("unavailable", device["process_group"])
        with self.subTest(grouping="unavailable"):
            self.assertIn("background process cleanup unavailable on ib-a", result.stdout)

        # Probe setsid separately on the same restricted PATH; no real device.
        grouped = self.tree(self.blocks("t", ("one", [], "echo grouped")))
        write(grouped.state / "no-timeout", "")
        write(grouped.state / "bin/setsid",
              "#!/usr/bin/perl\nuse POSIX (); shift eq '-w' or exit 2;\n"
              "defined(POSIX::setsid()) or exit 3; exec @ARGV; exit 4;\n", 0o755)
        result = grouped.run("full-t", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, run_dir = self.outputs(grouped, "full-")
        self.assertEqual(("0", "grouped"), (sections["full-t.one"][0], sections["full-t.one"][1].strip()))
        device = grouped.meta(run_dir)["devices"][0]
        self.assertEqual("unavailable", device["item_timeout"])
        self.assertEqual("setsid", device["process_group"])
        self.assertIn("no usable timeout on ib-a", result.stdout)
        self.assertNotIn("background process cleanup unavailable", result.stdout)

    def test_22_default_limits_and_the_device_limit(self):
        tree = self.tree(self.blocks("d", ("a", [], "echo a"), ("b", ["#@timeout 7"], "echo b")))
        tree.run("full-d", "--quiet", entry="infiniband/monitor")
        tree.run("d", "--commands", "echo c", "--quiet", entry="infiniband/monitor")
        scripts = tree.scripts(IP_OF["ib-a"])
        self.assertEqual(2, len(scripts))
        full, info = scripts
        self.assertEqual(["60", "7"], re.findall(r"^__hic_item (\d+) ", full, re.M))
        self.assertEqual(["120", "7", "120"], re.findall(r"^__hic_item (\d+) ", info, re.M))
        # --timeout 6: an item of 3 s is not cut, the next one is complete (guide test 22, scaled down from 600/300).
        tree2 = self.tree(self.blocks("e", ("long", [], "sleep 3; echo long-done"), ("next", [], "echo next")))
        tree2.warm()
        result = tree2.run("e", "--timeout", "6", "--quiet", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, _ = self.outputs(tree2, "info-")
        self.assertEqual(("0", "long-done"), sections["e.long"])
        self.assertEqual(("0", "next"), sections["e.next"])
        self.assertIn("timeout=6", "timeout=" + re.findall(r"^__hic_item (\d+) ", tree2.scripts(IP_OF["ib-a"])[0],
                                                           re.M)[0])

    def test_22_the_device_limit_is_the_sum_of_item_limits_plus_30(self):
        # 指导 WP-20 测试 22「整台上限 = 逐条之和加 30 秒」与独审 M3：两条各 3 秒、--timeout 5，整台上限 5+5+30，
        # 两条都完整；旧的「每台 --timeout 秒」（args.timeout or 120）会在 5 秒时截断第二条。
        tree = self.tree(self.blocks("s", ("a", [], "sleep 3; echo a-done"), ("b", [], "sleep 3; echo b-done")))
        tree.warm()
        result = tree.run("s", "--timeout", "5", "--quiet", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, _ = self.outputs(tree, "info-")
        self.assertEqual({"s.a": ("0", "a-done"), "s.b": ("0", "b-done")}, sections)
        result = tree.run("full-s", "--timeout", "5", "--quiet", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, run_dir = self.outputs(tree, "full-")
        self.assertEqual({"full-s.a": ("0", "a-done"), "full-s.b": ("0", "b-done")}, sections)
        device = tree.meta(run_dir)["devices"][0]
        self.assertEqual(0, device["ssh_rc"])
        self.assertEqual([5, 5], [i["timeout_s"] for i in device["items"]])
        self.assertEqual(5 + 5 + 30, device["device_timeout_s"])

    def test_explicit_item_timeout_preserves_operator_device_budget(self):
        # WP-20: respect both the per-item annotation and the operator's minimum device budget.
        helper = runpy.run_path(str(HELPER), run_name="_hic_device_budget_test")
        groups, items = helper["load_items"](ITEMS)
        selected = helper["select_items"](groups, items, "full-eth.transceiver")
        device = {"type": "eth", "hostname": "fixture-leaf"}
        for supplied, expected in ((600, 600), (60, 330), (None, 330)):
            with self.subTest(timeout=supplied):
                args = SimpleNamespace(ssh="fixture-ssh", user=None, timeout=supplied)
                reply = subprocess.CompletedProcess(["fixture-ssh"], 0, b"", b"")
                with mock.patch.object(subprocess, "run", return_value=reply) as transport:
                    result = helper["run_device"](device, selected, args, None, lambda _: None, full=True)
                transport.assert_called_once()
                self.assertEqual("fixture-ssh", transport.call_args.args[0][0])
                self.assertEqual(expected, transport.call_args.kwargs["timeout"])
                self.assertEqual(expected, result["limit"])
                self.assertEqual({"full-eth.transceiver": 300}, result["limits"])

    def test_18_bytes_that_are_not_utf8_do_not_stop_the_run_and_are_marked(self):
        # 04 Q-151：一条的非 UTF-8 输出不影响别的条目；字节已被替换，meta 记 decoded_lossy（独审 S7）。
        tree = self.tree(self.blocks("u", ("a", [], "printf 'a\\377b\\n'"), ("b", [], "echo b")))
        result = tree.run("full-u", "--quiet", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, run_dir = self.outputs(tree, "full-")
        self.assertEqual({"full-u.a": ("0", "a\ufffdb"), "full-u.b": ("0", "b")}, sections)
        self.assertTrue(tree.meta(run_dir)["devices"][0]["decoded_lossy"])
        result = tree.run("u", "--quiet", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        self.assertEqual({"u.a": ("0", "a\ufffdb"), "u.b": ("0", "b")}, self.outputs(tree, "info-")[0])

    def test_18_output_without_a_final_newline(self):
        tree = self.tree(self.blocks("n", ("a", [], "printf abc"), ("b", [], "printf 'x\\ny\\n'")))
        result = tree.run("full-n", "--quiet", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode, result.stderr[-1500:])
        sections, run_dir = self.outputs(tree, "full-")
        self.assertEqual({"full-n.a": ("0", "abc"), "full-n.b": ("0", "x\ny")}, sections)
        items = tree.meta(run_dir)["devices"][0]["items"]
        self.assertEqual((3, 1, hashlib.sha256(b"abc").hexdigest()),
                         (items[0]["bytes"], items[0]["lines"], items[0]["sha256"]))
        self.assertEqual((4, 2, hashlib.sha256(b"x\ny\n").hexdigest()),
                         (items[1]["bytes"], items[1]["lines"], items[1]["sha256"]))
        self.assertFalse(tree.meta(run_dir)["devices"][0]["decoded_lossy"])
        lines = (run_dir / "ib-a.out").read_text(encoding="utf-8").split("\n")
        self.assertEqual(["abc"], lines[items[0]["out_line_start"] - 1:items[0]["out_line_end"]])
        self.assertEqual(["x", "y"], lines[items[1]["out_line_start"] - 1:items[1]["out_line_end"]])
        result = tree.run("n", "--quiet", entry="infiniband/monitor")
        self.assertEqual(0, result.returncode)
        # The info .out as before (helper @7c0c1ca: each section is the output's lines and a newline).
        self.assertEqual("# ib-a (192.0.2.21) login=key rc=0\n\n===== n.a  [a]  rc=0 =====\nabc\n"
                         "\n===== n.b  [b]  rc=0 =====\nx\ny\n",
                         (tree.runs("info-")[-1] / "ib-a.out").read_text(encoding="utf-8"))

    def test_19_exit_cd_export_and_set_e_stay_inside_their_item(self):
        items = [("a", [], "exit 3"), ("b", [], "cd /; export HIC_LEAK=1; set -e; false; echo not-here"),
                 ("c", [], 'echo "$(pwd) ${HIC_LEAK:-unset}"; false; echo still-here')]
        tree = self.tree(self.blocks("x", *items))
        for mode, (result, sections) in self.modes(tree, "x", [b for _, _, b in items]).items():
            values = list(sections.values())
            self.assertEqual(3, len(values), (mode, sections))
            self.assertEqual("3", values[0][0], mode)
            self.assertEqual(("1", ""), (values[1][0], values[1][1].strip()), mode)
            self.assertEqual("0", values[2][0], mode)
            self.assertEqual([f"{tree.home} unset", "still-here"], values[2][1].strip().splitlines(), mode)

    def test_20_a_hung_device_and_a_refused_type_do_not_touch_the_others(self):
        tree = self.tree(items_text(INFO_ITEMS), inventory=INVENTORY)
        write(tree.state / "hang", IP_OF["spx-a"] + "\n")
        write(tree.state / "refuse-key", IP_OF["ib-a"] + "\n")
        write(tree.state / "password", RIGHT_ANSWER + "\n")
        tree.warm()
        result = tree.run("identity", "--all", "--timeout", "3", entry="ethernet/monitor", answer=WRONG_ANSWER,
                          timeout=120)
        self.assertEqual(1, result.returncode)
        rows = list(csv.DictReader((tree.out / f"{tree.runs('info-')[-1].name}.csv").open(encoding="utf-8")))
        status = {}
        for row in rows:
            status.setdefault(row["hostname"], set()).add(row["status"])
        self.assertEqual({"FAILED"}, status["spx-a"])
        self.assertEqual({"FAILED"}, status["ib-a"])
        for host in set(TYPE_OF) - {"spx-a", "ib-a"}:
            self.assertEqual({"OK"}, status[host], host)

    def test_23_a_background_process_is_cleaned_and_does_not_hold_the_session(self):
        # The sleeper must outlive the 20 s call and 5 s reap window if cleanup regresses.
        # Record the live child from this invocation only, never search or kill by command line.
        def background(label):
            return ('sleep 60 & p=$!; kill -0 "$p" && '
                    f'echo "$p" > "$HIC_STATE/bg-{label}.pid" && echo started')

        items = [("bg", [], background("info")), ("next", [], "echo next")]
        tree = self.tree(self.blocks("g", *items))
        tree.warm()
        for label, args in (("info", ("g", "--timeout", "5")),
                            ("commands", ("--commands", background("commands"), "--commands", "echo next", "--timeout", "5"))):
            previous_runs = set(tree.runs("info-"))
            with self.subTest(mode=label, check="output"):
                started = time.monotonic()
                result = tree.run(*args, "--quiet", entry="infiniband/monitor")
                self.assertLess(time.monotonic() - started, 20, args)
                self.assertEqual(0, result.returncode, (args, result.stderr[-1500:]))
                new_runs = set(tree.runs("info-")) - previous_runs
                self.assertEqual(1, len(new_runs), args)
                sections = list(sections_of((new_runs.pop() / "ib-a.out").read_text(encoding="utf-8")).values())
                self.assertEqual([("0", "started"), ("0", "next")], sections, args)
            with self.subTest(mode=label, check="cleanup"):
                raw = (tree.state / f"bg-{label}.pid").read_text(encoding="ascii")
                self.assertRegex(raw, r"\A[1-9][0-9]*\n\Z")
                pid = int(raw)
                self.assertGreater(pid, 1)
                for _ in range(20):
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.25)
                else:
                    # A regression has already failed the 5 s deadline. Drain only
                    # this known finite sleeper; never turn a late exit into a pass.
                    for _ in range(244):
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            break
                        time.sleep(0.25)
                    self.fail(f"{label}: background sleeper was not reaped")

    def test_24_ssh_keepalive_options_and_unchanged_options(self):
        tree = self.tree(self.blocks("k", ("a", [], "echo a")))
        tree.run("k", "--quiet", entry="infiniband/monitor")
        arguments = tree.calls()[0].split(" ", 2)[2]
        self.assertEqual("-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "
                         "-o ConnectTimeout=10 -o ConnectionAttempts=2 -o ServerAliveInterval=15 "
                         "-o ServerAliveCountMax=4 -o BatchMode=yes -o PasswordAuthentication=no "
                         "-o KbdInteractiveAuthentication=no admin@192.0.2.21 bash -s", arguments)


class InfoOutputRegressionTests(unittest.TestCase):
    """原则 8：非 full 的 info-* .out、.csv、.log 格式不变（期望值取自改动前的 helper，7c0c1ca）。"""

    EXPECTED_OUT = {
        'eth-a.out': (
            '# eth-a (192.0.2.11) login=key rc=0\n'
            '\n'
            '===== identity.hostname  [主机名]  rc=0 =====\n'
            'host-192.0.2.11\n'
            '\n'
            '===== identity.platform  [型号]  rc=0 =====\n'
            'nv show platform\n'
            '\n'
            '===== version.os  [系统版本]  rc=SKIP =====\n'
            '\n'
            '\n'
            '===== version.cumulus  [Cumulus 版本]  rc=0 =====\n'
            'nv show system\n'
            '\n'
            '===== eth.clag  [MLAG 状态]  rc=0 =====\n'
            'clagctl \n'
            '\n'
            '===== cmd.1  [echo hi]  rc=0 =====\n'
            'hi\n'),
        'ib-a.out': (
            '# ib-a (192.0.2.21) login=key rc=0\n'
            '\n'
            '===== identity.hostname  [主机名]  rc=0 =====\n'
            'host-192.0.2.21\n'
            '\n'
            '===== identity.platform  [型号]  rc=0 =====\n'
            'nv show platform\n'
            '\n'
            '===== version.os  [系统版本]  rc=0 =====\n'
            '                 operational\n'
            '---------------  -----------------------------------\n'
            'onie             2025.05-5.3.0017-115200\n'
            'kernel           6.1.0-22-2-amd64\n'
            'base-os          NVOS Debian GNU/Linux 12 (bookworm)\n'
            'product-release  25.02.8008\n'
            'image\n'
            '  build-id       nvos-25.02.8008\n'
            '  build-date     Sun May 31 14:10:17 UTC 2026\n'
            '\n'
            '===== version.cumulus  [Cumulus 版本]  rc=SKIP =====\n'
            '\n'
            '\n'
            '===== eth.clag  [MLAG 状态]  rc=SKIP =====\n'
            '\n'
            '\n'
            '===== cmd.1  [echo hi]  rc=0 =====\n'
            'hi\n'),
    }
    EXPECTED_CSV = (
        'hostname,type,target,item,rc,status,value,expected,compare,detail\n'
        'eth-a,eth,192.0.2.11,identity.hostname,0,OK,host-192.0.2.11,eth-a,MISMATCH,\n'
        'eth-a,eth,192.0.2.11,identity.platform,0,OK,,,,\n'
        'eth-a,eth,192.0.2.11,version.os,,SKIPPED,,,,not for type eth\n'
        'eth-a,eth,192.0.2.11,version.cumulus,0,OK,nv show system,,,\n'
        'eth-a,eth,192.0.2.11,eth.clag,0,OK,clagctl,,,\n'
        'eth-a,eth,192.0.2.11,cmd.1,0,OK,hi,,,\n'
        'ib-a,ib,192.0.2.21,identity.hostname,0,OK,host-192.0.2.21,ib-a,MISMATCH,\n'
        'ib-a,ib,192.0.2.21,identity.platform,0,OK,,,,\n'
        'ib-a,ib,192.0.2.21,version.os,0,OK,build-id,,,\n'
        'ib-a,ib,192.0.2.21,version.cumulus,,SKIPPED,,,,not for type ib\n'
        'ib-a,ib,192.0.2.21,eth.clag,,SKIPPED,,,,not for type ib\n'
        'ib-a,ib,192.0.2.21,cmd.1,0,OK,hi,,,\n')
    EXPECTED_LOG = (
        'T [eth-a] cumulus@192.0.2.11 key rc=0 Ns\n'
        'T [ib-a] admin@192.0.2.21 key rc=0 Ns\n'
        'T item cmd.1: echo hi\n'
        'T item eth.clag: clagctl\n'
        'T item identity.hostname: hostname\n'
        'T item identity.platform: nv show platform\n'
        'T item version.cumulus: nv show system\n'
        'T item version.os: nv show system version\n'
        'T items file <BASE>/repo/tools/helper-info-collect.sh; selection identity,version,eth,cmd; csv <BASE>/repo/ethernet/monitor/eth.csv; 2 device(s)\n')

    def test_05_21_info_files_are_unchanged(self):
        tree = Tree(items_text=INFO_ITEMS, inventory=[INVENTORY[0], INVENTORY[4]]).allow_exec()
        try:
            tree.replay("nv show system version", NVOS_VERSION.read_text(encoding="utf-8"))
            result = tree.run("identity,version,eth", "--commands", "echo hi", "--type", "eth,ib",
                              entry="ethernet/monitor")
            self.assertEqual(0, result.returncode, result.stderr[-1500:])
            run_dir = tree.runs("info-")[0]
            out = {p.name: p.read_text(encoding="utf-8") for p in sorted(run_dir.iterdir())}
            self.assertEqual(self.EXPECTED_OUT, out)
            self.assertEqual(self.EXPECTED_CSV, (tree.out / f"{run_dir.name}.csv").read_text(encoding="utf-8"))
            log = (tree.out / f"{run_dir.name}.log").read_text(encoding="utf-8")
            log = re.sub(r"^\d\d:\d\d:\d\d ", "T ", log, flags=re.M).replace(str(tree.base), "<BASE>")
            log = re.sub(r" \d+\.\ds$", " Ns", log, flags=re.M)
            self.assertEqual(self.EXPECTED_LOG, "".join(sorted(log.splitlines(keepends=True))))
        finally:
            tree.cleanup()


if __name__ == "__main__":
    unittest.main()
