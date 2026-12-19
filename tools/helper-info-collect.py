#!/usr/bin/env python3
"""Collect read-only information from switches and servers with the items in the .sh file of the same name.

Install in tools/ next to its .sh file of the same name and link the .py (same name)
wherever operators run it.  Run through a link, it uses that directory:

  - the inventory CSV in the current directory (ib.csv / eth.csv / nvsw.csv by the family of
    the link directory, else 02-devices_config.csv);
  - results under <link dir>/99-output-info, a link to
    DAY0-Prepare/activate-project/99-output-info that is created on first use.

Selection: items are `group` or `group.item` (see --list); --commands "CMD" (repeatable) runs a
command line of your own on every selected device as an extra item (cmd.1, cmd.2, ...), with or
without items.  Devices default to the family's types; --device-type, --devices (hostname glob) or --all
choose others; --devices takes the same patterns as the other scripts (comma list of names,
`*`, digit ranges such as leaf[001-039], letter ranges such as pod[a-d]).

Full samples (04 Q-149): --full runs every full-* group (all read-only commands for each device
type), or name full-* groups or items as the selection.  Full items cannot be mixed with other
items or --commands.  An item runs on a device when its #@type names the device's CSV type or its
#@family the device's family; full items that do not apply are not sent at all.  Before any login
every full-* item passes a read-only check (a guard against mistakes, not a sandbox): a violation
stops the run with exit 2.

Login: keys first (BatchMode).  For every device type that had key failures the password is
asked once and those devices are retried; devices of one type share the password.  Default users:
cumulus for the eth types and eth_jump, admin for ib/nvl, root for other types; --user overrides.

Items never affect each other (04 Q-151): each item reads stdin from /dev/null, runs in its own
process group (setsid or GNU timeout on the device) under its own limit (#@timeout, else
--timeout, else 60 s for full items and 120 s for others; exit 124 when the limit stops it), and
its leftover background processes are killed. A device gets the sum of its item limits plus 30 s,
or the explicit --timeout if that is longer.

Each run writes, under 99-output-info/:
  info-<time>-<selection>/<host>.out   every selected item's output for that switch
  info-<time>-<selection>.csv          one row per switch and item (also printed at the end)
  info-<time>-<selection>.log          commands, timings and ssh errors
  full-<time>-<scope>/<host>.out       a full run: the exact output of the items sent
  full-<time>-<scope>/meta.json        tool, selection, devices and every item's facts
  (scope: all, the --device-type value with + for commas, else the family's types; -dev with --devices)
Raw full samples hold password hashes and keys: they stay in the project's 99-output-info.

A helper script (owner 2026-11-11 rule, condition 1 narrowed 2026-11-21): nothing in the
repository calls or imports it, it imports only stdlib-only library modules under tools/,
--help/--list touch nothing, and nothing it writes is read by another script.
"""

from __future__ import annotations

import argparse
import csv
import getpass
import hashlib
import json
import os
import re
import secrets
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

# --devices uses the selector every other script uses (M4, R-003), imported rather than copied: one
# implementation, covered by its own tests.  Helpers may import stdlib-only library modules under
# tools/ (owner 2026-11-21, R-020 condition 1 narrowed); nothing in the repository imports this helper.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.hostname_ranges import SelectorError, parse_selector, select  # noqa: E402

FAMILIES = {
    "eth": {"dir": "ethernet", "csv": "eth.csv", "types": ("eth", "eth_spx", "spx", "air"),
            "user": "cumulus"},
    "ib": {"dir": "infiniband", "csv": "ib.csv", "types": ("ib",), "user": "admin"},
    "nvl": {"dir": "nvlink", "csv": "nvsw.csv", "types": ("nvl",), "user": "admin"},
}
TYPE_FAMILY = {t: f for f, spec in FAMILIES.items() for t in spec["types"]}
# 04 Q-150 (a): eth_jump rows are Cumulus jump hosts, which production logs in to as cumulus.  Only the
# default user: eth_jump stays outside the eth family, so #@family eth items do not run on it.
TYPE_USER = {"eth_jump": "cumulus"}
OTHER_USER = "root"                              # other non-switch rows (server_ufm), as cron.sh logs in to UFM
# A copy of DAY0-Prepare/11-load.py VALID_TYPES (this helper imports no repository module but
# tools.hostname_ranges, R-020); test_helper_info_collect_full compares the two texts.
VALID_TYPES = frozenset({"eth", "eth_spx", "spx", "ib", "nvl", "server", "air", "eth_jump",
                         "server_mgmt", "server_ufm"})
FULL_PREFIX = "full-"
ITEM_TIMEOUT = {"full": 60, "info": 120}        # per item without #@timeout and --timeout (04 Q-151)
DEVICE_MARGIN = 30                               # a device's limit: the sum of its items' limits + this
META_KEYS = ("model", "os_version")
META_SCHEMA = "http.helper-info-collect.full/v1"
OUTPUT_LINK = "99-output-info"
OUTPUT_TARGET = Path("DAY0-Prepare/activate-project/99-output-info")
COMMON_OPTIONS = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                  "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=2",
                  # a half-dead device is dropped after about 60 s instead of holding a slot (04 Q-151)
                  "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4"]
KEY_OPTIONS = ["-o", "BatchMode=yes", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no"]
PASSWORD_OPTIONS = ["-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1",
                    "-o", "PreferredAuthentications=keyboard-interactive,password"]
AUTH_FAILURE = re.compile(r"permission denied|authentication failed|too many authentication", re.I)
NAME = re.compile(r"[A-Za-z0-9_-]+")
MAC_NA = frozenset({"", "na", "n/a", "none", "null", "tbd", "-"})
ANNOTATION = re.compile(r"#@(group|item|family|type|pick|compare|origin|meta|timeout)\b\s*(.*)$")


# ------------------------------------------------------------------ items file
def load_items(path):
    """[(group, group_desc, item, item_desc, meta, body)] from the .sh in file order."""
    groups, items, current, group = {}, [], None, None
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.rstrip()
        head = ANNOTATION.match(line)
        if head:
            kind, rest = head.groups()
            if kind in ("group", "item"):
                name, _, desc = rest.partition(" ")
                if not NAME.fullmatch(name):
                    raise SystemExit(f"ERROR: {path}:{number}: bad {kind} name {name!r}")
                if kind == "group":
                    group, current = name, None
                    groups[name] = desc.strip()
                else:
                    if group is None:
                        raise SystemExit(f"ERROR: {path}:{number}: #@item before any #@group")
                    if any(i["group"] == group and i["item"] == name for i in items):
                        raise SystemExit(f"ERROR: {path}:{number}: duplicate item {group}.{name}")
                    current = {"group": group, "item": name, "desc": desc.strip(), "family": None,
                               "pick": None, "compare": None, "body": [], "types": None, "origin": [],
                               "meta": {}, "timeout": None, "line": number}
                    items.append(current)
                continue
            if current is None:
                raise SystemExit(f"ERROR: {path}:{number}: #@{kind} outside an item")
            if kind == "family":
                current["family"] = {f.strip() for f in rest.split(",") if f.strip()}
            elif kind == "type":
                types = {t.strip() for t in rest.split(",") if t.strip()}
                if not types or types - VALID_TYPES:
                    raise SystemExit(f"ERROR: {path}:{number}: #@type takes CSV types "
                                     f"({','.join(sorted(VALID_TYPES))}), not {rest.strip()!r}")
                current["types"] = types
            elif kind == "origin":
                if not rest.strip():
                    raise SystemExit(f"ERROR: {path}:{number}: #@origin <file:function> or #@origin none <reason>")
                current["origin"].append(rest.strip())
            elif kind == "meta":
                key, _, pattern = rest.strip().partition(" ")
                if key not in META_KEYS or not pattern.strip():
                    raise SystemExit(f"ERROR: {path}:{number}: #@meta <{'|'.join(META_KEYS)}> <regex>")
                current["meta"][key] = re.compile(pattern.strip(), re.M)
            elif kind == "timeout":
                if not re.fullmatch(r"[1-9][0-9]*", rest.strip()):
                    raise SystemExit(f"ERROR: {path}:{number}: #@timeout <seconds>")
                current["timeout"] = int(rest.strip())
            elif kind == "pick":
                current["pick"] = re.compile(rest.strip(), re.M)
            else:
                words = rest.split()
                if len(words) != 2 or words[1] not in ("mac", "text"):
                    raise SystemExit(f"ERROR: {path}:{number}: #@compare <column> <mac|text>")
                current["compare"] = (words[0].lower(), words[1])
            continue
        if current is not None:
            current["body"].append(raw)
    for item in items:
        while item["body"] and not item["body"][-1].strip():
            item["body"].pop()
        if not any(line.strip() and not line.lstrip().startswith("#") for line in item["body"]):
            raise SystemExit(f"ERROR: {path}: item {item['group']}.{item['item']} has no commands")
        if item["group"].startswith(FULL_PREFIX) and not (item["family"] or item["types"]):
            raise SystemExit(f"ERROR: {path}:{item['line']}: full item {item['group']}.{item['item']} "
                             "needs #@family or #@type")
    return groups, items


def select_items(groups, items, selection):
    chosen = []
    for token in (t.strip() for t in selection.split(",") if t.strip()):
        group, _, name = token.partition(".")
        picked = [i for i in items if i["group"] == group and (not name or i["item"] == name)]
        if not picked:
            raise SystemExit(f"ERROR: unknown item {token!r}; see --list")
        chosen += [i for i in picked if i not in chosen]
    return chosen


def applies(item, csv_type, family):
    """An item runs where its #@type names the CSV type or its #@family the family; without both, everywhere."""
    if not item["family"] and not item["types"]:
        return True
    return bool(item["types"] and csv_type in item["types"]) or bool(item["family"] and family in item["family"])


# ------------------------------------------------------------------ read-only check of full items
# The forbidden/allowed table of the HIC-FULL design (device-samples report section 3.4, sha256
# caafbf7c71ee1e35541121967f8e929e768aab721d94f4439b5c888cb4975ea6), one block per category.  It is a
# guard against a mistaken write in a full-* item, not a sandbox; other items and --commands stay the
# operator's responsibility.  RULES_VERSION goes into meta.json; change it with the table.  Version 2 adds the
# common writes outside the report's table (independent review S4, 2026-12-01): setting the host name, sysctl -w,
# kernel modules, ethtool settings, firewall changes, vtysh configure/write/clear, mount/umount, and running a
# script file (bash x.sh, sh x.sh, python3 x.py, ./x).  Version 3 (incremental review, 2026-12-02): vtysh -b/-f,
# iptables-restore, every ethtool --set-* option, python -m, ifconfig with arguments, route add/del, chattr and
# busybox (any applet: it bundles rm, reboot and the like, and a full item has no need of it); mount without
# arguments only lists, so it is allowed.
RULES_VERSION = "hic-full-readonly/3"
POWER_COMMANDS = frozenset({"reboot", "shutdown", "poweroff", "halt", "init", "telinit", "onie-install",
                            "onie-select", "kexec"})
SYSTEMCTL_WRITES = frozenset({"start", "stop", "restart", "reload", "try-restart", "reload-or-restart",
                              "try-reload-or-restart", "enable", "disable", "reenable", "mask", "unmask",
                              "kill", "isolate", "daemon-reload", "daemon-reexec", "set-property", "edit",
                              "set-default", "reset-failed", "preset", "revert", "link", "reboot", "poweroff",
                              "halt", "kexec", "suspend", "hibernate", "rescue", "emergency", "default"})
IP_WRITES = frozenset({"add", "del", "delete", "set", "change", "replace", "flush", "append", "exec"})
BRIDGE_WRITES = frozenset({"add", "del", "replace"})
NETWORK_COMMANDS = frozenset({"ifup", "ifdown", "ifreload", "arping", "ping"})
UFM_COMMANDS = frozenset({"ibdiagnet", "opensm", "ibportstate", "mlxconfig", "mstconfig", "mlxfwmanager",
                          "flint", "mlxburn"})
DOCKER_EXEC_TOOLS = frozenset({"iblinkinfo", "ibswitches", "ufmlicense"})
IPMI_READS = (("sdr",), ("sensor", "list"), ("sensor", "get"), ("lan", "print"), ("channel", "info"),
              ("channel", "getaccess"), ("user", "list"), ("fru", "print"), ("mc", "info"),
              ("chassis", "status"), ("chassis", "power", "status"), ("sel", "list"), ("sel", "elist"),
              ("sel", "info"))
WRITE_COMMANDS = frozenset({"tee", "rm", "mv", "cp", "dd", "mkdir", "rmdir", "touch", "chmod", "chown",
                            "chgrp", "ln", "truncate", "install", "mktemp", "tar"})
FIND_WRITES = frozenset({"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls"})
PACKAGE_COMMANDS = frozenset({"apt", "apt-get", "snap", "useradd", "usermod", "userdel", "passwd",
                              "chpasswd", "visudo", "crontab", "at"})
DPKG_READS = frozenset({"-s", "-l", "-L", "-S", "-p", "--status", "--list", "--listfiles", "--search",
                        "--print-avail", "--get-selections"})
PROCESS_COMMANDS = frozenset({"kill", "pkill", "killall", "nohup", "setsid", "disown"})
TRANSFER_COMMANDS = frozenset({"scp", "sftp", "rsync", "ssh", "nc", "socat", "wget"})
CURL_WRITE_OPTIONS = frozenset({"--output", "--remote-name", "--remote-name-all", "--upload-file", "--data",
                                "--data-raw", "--data-binary", "--data-urlencode", "--form", "--request"})
INTERPRETER_COMMANDS = frozenset({"eval", "exec", "source", "su", "runuser", "doas", "pkexec"})
SHELLS = frozenset({"bash", "sh", "dash", "zsh", "ksh"})
SUDO_READS = frozenset({"cat", "head", "tail", "grep", "awk", "sed", "cut", "tr", "wc", "stat", "ls", "base64",
                        "sha256sum", "journalctl", "ztp", "dmidecode", "true"})
SUDO_PATHS = frozenset({"/usr/local/sbin/http-manual-ztp-applied-config"})
KEY_COMMANDS = frozenset({"ssh-copy-id", "ssh-keyscan"})
MODULE_COMMANDS = frozenset({"modprobe", "rmmod", "insmod"})
ETHTOOL_SETS = frozenset({"-s", "--change", "-K", "--features", "--offload", "-A", "--pause", "-C", "--coalesce",
                          "-G", "--set-ring", "-L", "--set-channels", "-E", "--change-eeprom", "-f", "--flash",
                          "-p", "--identify", "-r", "--negotiate", "--reset", "--set-priv-flags"})
FIREWALL_LISTS = frozenset({"-L", "--list", "-S", "--list-rules", "-n", "--numeric", "-v", "--verbose", "-x",
                            "--exact", "--line-numbers", "-t", "--table"})
# Words that start a shell construct rather than run a program, and builtins that cannot write.
SHELL_KEYWORDS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time", "fi",
                            "done", "esac"})
HARMLESS_BUILTINS = frozenset({"for", "case", "select", "function", "local", "export", "declare", "typeset",
                               "readonly", "return", "exit", "break", "continue", "shift", "set", "unset",
                               "wait", "true", "false", ":", "test", "[", "[[", "echo", "printf", "read",
                               "cd", "pwd", "let", "type", "hash"})
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=.*", re.S)
REDIRECTION = re.compile(r"(?<![<>&])[0-9]*(&>>|&>|>>|>\||>&|<>|>|<&|<)")
SED_WRITE = re.compile(r"s([^\\\n])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gpiImMe0-9]*w\s"
                       r"|(?:^|[;{}\n])\s*(?:[0-9$]+(?:,[0-9$]+)?|/(?:\\.|[^/])*/)?\s*!?\s*[wW]\s")
AWK_WRITE = re.compile(r"\bprintf?\b[^;{}\n]*?(?:>|\|)|\bsystem\s*\(|\|\s*getline")


def shell_commands(text):
    """[(raw, masked, flag)] for every simple command of a shell text.  masked is raw with quoted characters
    replaced by 'q' (same length); flag is '&' for a background job and '<<' for a here-document."""
    done = []

    def context(kind):
        return {"kind": kind, "raw": [], "mask": [], "dq": False, "depth": 0}

    def flush(ctx, flag=""):
        raw = "".join(ctx["raw"])
        if raw.strip() or flag:
            done.append((raw, "".join(ctx["mask"]), flag))
        ctx["raw"], ctx["mask"] = [], []

    def add(ctx, raw, mask):
        ctx["raw"].append(raw)
        ctx["mask"].append(mask)

    stack, i, n = [context("")], 0, len(text)
    while i < n:
        ctx, c, two = stack[-1], text[i], text[i:i + 2]
        if c == "\\":
            if two == "\\\n":                                      # line continuation
                i += 2
                continue
            add(ctx, two, "q" * len(two))
            i += 2
            continue
        if ctx["dq"]:
            if c == '"':
                ctx["dq"] = False
                add(ctx, c, c)
            elif two == "$(" and text[i:i + 3] != "$((":
                add(ctx, "S", "S")
                stack.append(context("$("))
                i += 1
            elif c == "`":
                add(ctx, "S", "S")
                stack.append(context("`"))
            else:
                add(ctx, c, "q")
            i += 1
            continue
        if c == "'":
            end = text.find("'", i + 1)
            part = text[i:] if end < 0 else text[i:end + 1]
            add(ctx, part, "'" + "q" * max(len(part) - 2, 0) + ("'" if end >= 0 and len(part) > 1 else "q"))
            i += len(part)
            continue
        if c == '"':
            ctx["dq"] = True
            add(ctx, c, c)
            i += 1
            continue
        if c == "#" and (not ctx["raw"] or ctx["raw"][-1][-1:].isspace()):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if text.startswith("$((", i):
            end = text.find("))", i + 3)
            part = text[i:] if end < 0 else text[i:end + 2]
            add(ctx, part, "q" * len(part))
            i += len(part)
            continue
        if two == "$(":
            add(ctx, "S", "S")
            stack.append(context("$("))
            i += 2
            continue
        if c == "`":
            if ctx["kind"] == "`":
                flush(stack.pop())
            else:
                add(ctx, "S", "S")
                stack.append(context("`"))
            i += 1
            continue
        if c == "(":
            ctx["depth"] += 1
            flush(ctx)
        elif c == ")":
            if ctx["depth"]:
                ctx["depth"] -= 1
                flush(ctx)
            elif ctx["kind"] == "$(" and len(stack) > 1:
                flush(stack.pop())
            else:
                flush(ctx)                                         # the end of a case pattern
        elif two == "<<":
            flush(ctx, "<<")
            i += 3 if text.startswith("<<<", i) else 2
            continue
        elif c == "&":
            previous = ctx["raw"][-1][-1:] if ctx["raw"] else ""
            if previous == ">" or text[i + 1:i + 2] == ">":         # >&2, 2>&1, &>file
                add(ctx, c, c)
            elif two == "&&":
                flush(ctx)
                i += 1
            else:
                flush(ctx, "&")
        elif c == "|":
            flush(ctx)
            if two in ("||", "|&"):
                i += 1
        elif c in ";\n":
            flush(ctx)
        else:
            add(ctx, c, c)
        i += 1
    while stack:
        flush(stack.pop())
    return done


def command_problem(raw, mask, flag):
    """The read-only rule one simple command breaks, as 'category: what', or None."""
    if flag == "&":
        return "process: background job (&)"
    if flag == "<<":
        return "write: here-document (its body cannot be checked)"
    spans = []
    for match in REDIRECTION.finditer(mask):
        follow = re.match(r"\s*([^\s;&|()<>]*)", raw[match.end():])
        target, operator = follow.group(1), match.group(1)
        spans.append((match.start(), match.end() + follow.end()))
        if operator in ("<", "<&") or raw.split()[:1] == ["[["]:
            continue
        if target == "/dev/null" or (operator == ">&" and re.fullmatch(r"[0-9]+-?|-", target)):
            continue
        return f"write: redirection {operator}{target}"
    cleaned, last = [], 0
    for start, end in spans:
        cleaned.append(raw[last:start])
        last = end
    cleaned.append(raw[last:])
    text = " ".join(cleaned)
    try:
        words = shlex.split(text)
    except ValueError:
        words = text.split()
    while words and words[0] in SHELL_KEYWORDS:
        words = words[1:]
    if not words or words[0] in HARMLESS_BUILTINS:
        return None
    while words and ASSIGNMENT.fullmatch(words[0]):
        words = words[1:]
    return words_problem(words)


def short_flags(args):
    """The letters of the short option clusters (-abc) among args."""
    return "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z0-9]+", a))


def words_problem(words):
    if not words or words[0] in HARMLESS_BUILTINS:
        return None
    path, args = words[0], words[1:]
    name = path.rsplit("/", 1)[-1]
    options = [a for a in args if a.startswith("-")]
    # wrappers: the command they run is checked in turn
    if name == "sudo":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            option = rest.pop(0)
            if option == "--":
                break
            if option not in ("-n", "--non-interactive"):
                return f"interpreter: sudo {option}"
        if rest and rest[0] not in SUDO_PATHS and rest[0].rsplit("/", 1)[-1] not in SUDO_READS:
            return f"interpreter: sudo {rest[0]}"
        return words_problem(rest)
    if name == "timeout":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            if rest.pop(0) in ("-k", "-s", "--kill-after", "--signal") and rest:
                rest.pop(0)
        return words_problem(rest[1:])
    if name in ("nice", "ionice", "stdbuf", "env", "xargs", "command"):
        if name == "command" and args[:1] in (["-v"], ["-V"]):
            return None
        rest = list(args)
        while rest and (rest[0].startswith("-") or (name == "env" and ASSIGNMENT.fullmatch(rest[0]))):
            if rest.pop(0) in ("-n", "-c", "-u", "-I", "-P", "-L", "-s", "-d", "-E", "-a") and rest:
                rest.pop(0)
        return words_problem(rest)
    # report 3.4, table order
    if name == "nv":
        sub = [a for a in args if not a.startswith("-")]
        if sub[:1] == ["show"] or (sub[:1] == ["config"] and sub[1:2] in (["show"], ["diff"], ["history"])):
            return None
        return "nvue: nv " + " ".join(sub[:2])
    if name == "ztp" and args != ["-s"]:
        return "ztp: ztp " + " ".join(args)
    if name in POWER_COMMANDS:
        return f"power: {name}"
    if name == "systemd-run" or (name == "systemctl" and set(args) & SYSTEMCTL_WRITES):
        return f"systemd: {name} " + " ".join(sorted(set(args) & SYSTEMCTL_WRITES))
    if name == "date" and any(a == "-s" or a.startswith("--set") or (re.fullmatch(r"-[A-Za-z]+", a)
                                                                    and not a.startswith("-I") and "s" in a)
                              for a in args):
        return "time: date --set"
    if name == "hwclock" and set(args) & {"-w", "--systohc", "--set", "-s", "--hctosys", "-a", "--adjust"}:
        return "time: hwclock writes a clock"
    if name in ("timedatectl", "hostnamectl") and any(a.startswith("set-") for a in args):
        return f"time: {name} set-*"
    if name == "http-sync-management-time":
        return "time: http-sync-management-time"
    if (name == "ip" and set(args) & IP_WRITES) or (name == "bridge" and set(args) & BRIDGE_WRITES):
        return f"network: {name} " + " ".join(sorted(set(args) & (IP_WRITES | BRIDGE_WRITES)))
    if name in NETWORK_COMMANDS or (name == "netplan" and args[:1] and args[0] in ("apply", "generate", "try", "set")):
        return f"network: {name}"
    if (name in ("ufm_ha_cluster", "pcs", "drbdadm") and args[:1] != ["status"]) \
            or (name == "mst" and set(args) & {"start", "stop", "restart"}) or name in UFM_COMMANDS:
        return f"ufm: {name} " + " ".join(args[:1])
    if name == "docker":
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub in ("ps", "inspect"):
            return None
        if sub == "exec":
            rest = args[args.index("exec") + 1:]
            while rest and rest[0].startswith("-"):
                if rest.pop(0) in ("-u", "--user", "-e", "--env", "-w", "--workdir") and rest:
                    rest.pop(0)
            if len(rest) > 1 and rest[1].rsplit("/", 1)[-1] in DOCKER_EXEC_TOOLS:
                return words_problem(rest[1:])
            return "docker: docker exec " + " ".join(rest[1:2])
        return f"docker: docker {sub}"
    if name == "ipmitool":
        rest = list(args)
        while rest and rest[0].startswith("-"):
            option = rest.pop(0)
            if option not in ("-c", "-v"):
                return f"ipmi: ipmitool {option}"
        if any(tuple(rest[:len(allowed)]) == allowed for allowed in IPMI_READS):
            return None
        return "ipmi: ipmitool " + " ".join(rest[:3])
    if name in WRITE_COMMANDS:
        return f"write: {name}"
    if name == "sed":
        if any(a.startswith("--in-place") for a in args) or "i" in short_flags(args):
            return "write: sed -i"
        scripts = [args[k + 1] for k, a in enumerate(args[:-1]) if a in ("-e", "--expression")] \
            or [a for a in args if not a.startswith("-")][:1]
        if any(SED_WRITE.search(s) for s in scripts):
            return "write: sed w command"
    if name == "perl" and set(short_flags(args)) & {"i", "e", "E"}:
        return "write: perl -i / interpreter: perl -e"
    if name in ("awk", "gawk", "mawk", "nawk"):
        rest, program = list(args), ""
        while rest:
            word = rest.pop(0)
            if word in ("-F", "-v", "-f") and rest:
                rest.pop(0)
            elif not word.startswith("-"):
                program = word
                break
        if AWK_WRITE.search(program):
            return "write: awk output redirection or command"
    if name == "find" and any(a in FIND_WRITES or a.startswith("-fprint") for a in args):
        return "write: find " + next(a for a in args if a in FIND_WRITES or a.startswith("-fprint"))
    if name in PACKAGE_COMMANDS or re.fullmatch(r"pip[0-9.]*", name) \
            or (name == "dpkg" and any(o not in DPKG_READS for o in options)):
        return f"package: {name}"
    if name in PROCESS_COMMANDS:
        return f"process: {name}"
    if name in TRANSFER_COMMANDS:
        return f"transfer: {name}"
    if name == "curl":
        flags, long_options = short_flags(args), {a.split("=", 1)[0] for a in args if a.startswith("--")}
        if set(flags) & set("oOTdFX") or long_options & CURL_WRITE_OPTIONS:
            return "transfer: curl writes or sends"
        if "I" not in flags and "--head" not in long_options:
            return "transfer: curl without -I/--head"
        return None
    if name in INTERPRETER_COMMANDS or (path == "." and args != ["/etc/os-release"]):
        return f"interpreter: {path}"
    if name in SHELLS or re.fullmatch(r"python[0-9.]*", name):
        leading, rest = [], list(args)
        while rest and rest[0].startswith("-"):
            leading.append(rest.pop(0))
        if "c" in short_flags(leading):
            return f"interpreter: {name} -c"
        if re.fullmatch(r"python[0-9.]*", name) and "m" in short_flags(leading):
            return f"interpreter: {name} -m"
        if rest:
            return f"interpreter: {name} runs the file {rest[0]}"
    if path.startswith(("./", "../")):
        return f"interpreter: runs the file {path}"
    if name == "hostname" and any(not a.startswith("-") for a in args):
        return "time: hostname sets the host name"
    if name == "sysctl" and ("-w" in args or "--write" in args or "-p" in args or any("=" in a for a in args)):
        return "network: sysctl writes"
    if name in MODULE_COMMANDS:
        return f"network: {name}"
    if name == "ethtool" and (set(args) & ETHTOOL_SETS or any(a.startswith("--set-") for a in args)):
        return "network: ethtool changes the interface"
    if name in ("iptables", "ip6tables") and any(a.startswith("-") and a not in FIREWALL_LISTS for a in args):
        return f"network: {name} changes rules"
    if name in ("iptables-restore", "ip6tables-restore", "chattr", "busybox"):
        return f"write: {name}"
    if name == "ifconfig" and args:
        return "network: ifconfig with arguments"
    if name == "route" and set(args) & {"add", "del", "delete", "change", "flush", "replace"}:
        return "network: route changes"
    if name == "nft" and next((a for a in args if not a.startswith("-")), "") != "list":
        return "network: nft changes rules"
    if name == "vtysh":
        rest = list(args)
        while rest:
            option = rest.pop(0)
            if option in ("-b", "--boot", "-f", "--inputfile"):
                return f"network: vtysh {option}"
            if option in ("-c", "--command") and rest and \
                    re.search(r"\b(conf(igure)?|write|wr|clear|copy)\b", rest.pop(0)):
                return "network: vtysh configure/write/clear"
    if (name == "mount" and args) or name == "umount":
        return f"write: {name}"
    if name == "ssh-keygen" and set(short_flags(args)) & set("RtpcA"):
        return "keys: ssh-keygen changes keys"
    if name in KEY_COMMANDS:
        return f"keys: {name}"
    return None


def readonly_problems(items):
    """[(item, '<category>: <what> in: <command>')] for every full item that breaks a read-only rule."""
    problems = []
    for item in items:
        for raw, mask, flag in shell_commands("\n".join(item["body"])):
            problem = command_problem(raw, mask, flag)
            if problem:
                problems.append((item, f"{problem} in: {raw.strip()}"))
                break
    return problems


# ------------------------------------------------------------------ inventory
def entry_context():
    """(family or None, directory of the link that was run)."""
    entry = Path(os.path.abspath(sys.argv[0]))
    parts = entry.parent.parts
    for family, spec in FAMILIES.items():
        if spec["dir"] in parts:
            return family, entry.parent
    return None, entry.parent


def read_inventory(path):
    with open(path, newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.reader(handle))
    if not rows:
        raise SystemExit(f"ERROR: {path} is empty")
    column = {}
    for index, name in enumerate(c.strip().lower() for c in rows[0]):
        column.setdefault(name, index)
    for required in ("hostname", "type"):
        if required not in column:
            raise SystemExit(f"ERROR: {path} has no '{required}' column")
    devices, seen = [], set()
    for row in rows[1:]:
        record = {name: (row[i].strip() if i < len(row) else "") for name, i in column.items()}
        host = record["hostname"]
        if not host or host.startswith("#") or host.casefold() in seen:
            continue
        seen.add(host.casefold())
        record["type"] = record["type"].lower()
        devices.append(record)
    return devices


def choose_devices(devices, args, family, selector):
    if args.all:
        chosen = devices
    else:
        types = ({t.strip().lower() for t in args.type.split(",") if t.strip()} if args.type
                 else set(FAMILIES[family]["types"]) if family else None)
        chosen = [d for d in devices if types is None or d["type"] in types]
    if selector is not None:
        picked = set(select(selector, [d["hostname"] for d in chosen]))
        chosen = [d for d in chosen if d["hostname"] in picked]
    return chosen


# ------------------------------------------------------------------ output place
def output_root(entry_dir):
    """<entry>/99-output-info, created on first use as a link to the active project's directory."""
    link = entry_dir / OUTPUT_LINK
    http_root = Path(__file__).resolve().parent.parent              # tools/ -> repository root
    target = http_root / OUTPUT_TARGET
    if not target.parent.exists():
        raise SystemExit(f"ERROR: {target.parent} does not exist (no active project?)")
    # Results live in the project: whoever owns it must create them, or a sudo run leaves root-owned
    # directories that the owner's later runs cannot write (and root has other SSH keys anyway).
    owner = target.parent.resolve().stat().st_uid
    if os.geteuid() != owner:
        raise SystemExit(f"ERROR: run as the owner of {target.parent} (uid {owner}), not uid {os.geteuid()}; "
                         "do not use sudo")
    if not link.exists() and not link.is_symlink():
        link.symlink_to(os.path.relpath(target, entry_dir))
    if link.is_symlink() and not link.exists():                     # new project: its directory is missing
        target.mkdir()
    if not link.is_dir():
        raise SystemExit(f"ERROR: {link} is not a usable directory")
    return link


def full_output_root(entry_dir):
    """Validate the active project's full-sample destination before creating either leaf."""
    link = entry_dir / OUTPUT_LINK
    target = Path(__file__).resolve().parent.parent / OUTPUT_TARGET
    # The lexical target is only for the existing relative monitor link. Never
    # follow the active-project pointer again to check ownership or make the output directory.
    try:
        project = target.parent.resolve(strict=True)
    except FileNotFoundError:
        raise SystemExit(f"ERROR: {target.parent} does not exist (no active project?)") from None
    if not project.is_dir():
        raise SystemExit(f"ERROR: {project} is not an active project directory")
    owner = project.stat().st_uid
    uid = os.geteuid()
    if uid != owner:
        raise SystemExit(f"ERROR: run as the owner of {project} (uid {owner}), not uid {uid}; do not use sudo")
    expected = project / target.name
    if expected.is_symlink() or (expected.exists() and not expected.is_dir()):
        raise SystemExit("ERROR: full output must be a directory inside the active project")
    existing_link = os.path.lexists(link)
    if existing_link and (not link.is_symlink() or link.resolve() != expected):
        raise SystemExit("ERROR: full output link does not point to the active project")
    if not existing_link:
        link.symlink_to(os.path.relpath(target, entry_dir))
    if not expected.exists():
        expected.mkdir()
    return expected


# ------------------------------------------------------------------ remote run
# Every item runs apart (04 Q-151): stdin from /dev/null, so a command that reads stdin cannot eat the rest
# of this script; its own limit and process group (setsid -w, or GNU timeout, which leads its own group),
# killed as a whole afterwards so no background process holds the output or the session; `exit`, `cd`,
# `export` and `set -e` stay inside its bash -c; a newline before END keeps the marker on its own line.
ITEM_RUNNER = r"""__hic_t=; timeout -k 5 5 true </dev/null >/dev/null 2>&1 && __hic_t=1
__hic_s=; setsid -w true </dev/null >/dev/null 2>&1 && __hic_s=1
echo "{token} PROBE timeout=${{__hic_t:-0}} setsid=${{__hic_s:-0}}"
__hic_item() {{
    if [ -n "$__hic_t" ]; then
        ${{__hic_s:+setsid}} ${{__hic_s:+-w}} timeout -k 5 "$1" bash -c "$2" </dev/null &
    else
        ${{__hic_s:+setsid}} ${{__hic_s:+-w}} bash -c "$2" </dev/null &
    fi
    __hic_p=$!
    wait "$__hic_p"
    __hic_rc=$?
    [ -z "$__hic_t$__hic_s" ] || kill -KILL -- "-$__hic_p" 2>/dev/null
    printf '\n'
    return "$__hic_rc"
}}"""


def item_seconds(item, args, full):
    """#@timeout, else --timeout, else 60 s for full items and 120 s for the others (04 Q-151)."""
    return item["timeout"] or args.timeout or ITEM_TIMEOUT["full" if full else "info"]


def build_script(items, csv_type, family, token, args, full):
    """One bash script: each applicable item between markers carrying its exit status."""
    parts = ["exec 2>&1", "export LC_ALL=C",                  # same locale as sw-info.sh
             ITEM_RUNNER.format(token=token)]
    clock = " $(date +%s.%N)" if full else ""                  # the device clock, in a full run's markers
    for item in items:
        key = f"{item['group']}.{item['item']}"
        if not applies(item, csv_type, family):
            if not full:                                       # a full run does not send what does not apply
                parts.append(f"echo '{token} SKIP {key}'")
            continue
        parts += [f'echo "{token} BEGIN {key}{clock}"',
                  f"__hic_item {item_seconds(item, args, full)} {shlex.quote(chr(10).join(item['body']))}",
                  f'echo "{token} END {key} $?{clock}"']
    return "\n".join(parts) + "\n"


def split_output(text, token):
    """({key: (rc, exact output, device time at BEGIN, at END)}, {probe word: value})."""
    sections, probe, current, chunks, begin = {}, {}, None, [], None
    for line in text.splitlines(keepends=True):
        if line.startswith(token + " "):
            word = line.split()
            if word[1] == "PROBE":
                probe = dict(w.split("=", 1) for w in word[2:] if "=" in w)
            elif word[1] == "SKIP":
                sections[word[2]] = ("SKIP", "", None, None)
            elif word[1] == "BEGIN":
                current, chunks, begin = word[2], [], (word[3] if len(word) > 3 else None)
            elif word[1] == "END" and current == word[2]:
                raw = "".join(chunks)
                sections[current] = (word[3] if len(word) > 3 else "?",
                                     raw[:-1] if raw.endswith("\n") else raw,    # the newline put before END
                                     begin, word[4] if len(word) > 4 else None)
                current = None
            continue
        if current is not None:
            chunks.append(line)
    if current is not None:                      # cut off mid-item (timeout / disconnect)
        sections[current] = ("CUT", "".join(chunks), begin, None)
    return sections, probe


def run_device(device, items, args, password, log, full=False):
    family = TYPE_FAMILY.get(device["type"])     # None for non-switch rows such as server_ufm
    raw_ip = (device.get("eth0_ip") or "").strip()
    target = raw_ip if raw_ip.casefold() not in MAC_NA else device["hostname"]
    user = args.user or TYPE_USER.get(device["type"]) or (FAMILIES[family]["user"] if family else OTHER_USER)
    token = "@@INFO-" + secrets.token_hex(6)
    script = build_script(items, device["type"], family, token, args, full)
    sent = [i for i in items if applies(i, device["type"], family)]
    limits = {f"{i['group']}.{i['item']}": item_seconds(i, args, full) for i in sent}
    limit = max(sum(limits.values()) + DEVICE_MARGIN, args.timeout or 0)
    command = [args.ssh, *COMMON_OPTIONS, *(PASSWORD_OPTIONS if password else KEY_OPTIONS),
               f"{user}@{target}", "bash -s"]
    environment, askpass_dir = None, None
    try:
        if password:
            askpass_dir = tempfile.mkdtemp(prefix="info-collect-")
            os.chmod(askpass_dir, stat.S_IRWXU)
            helper = Path(askpass_dir) / "askpass"
            helper.write_text('#!/bin/sh\nprintf "%s\\n" "$INFO_COLLECT_PASSWORD"\n', encoding="utf-8")
            os.chmod(helper, stat.S_IRWXU)
            environment = dict(os.environ, SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE="force",
                               DISPLAY=os.environ.get("DISPLAY", ":0"), INFO_COLLECT_PASSWORD=password)
        started_utc = datetime.now(timezone.utc)
        started = time.monotonic()
        try:
            done = subprocess.run(command, input=script.encode("utf-8"), capture_output=True, timeout=limit,
                                  env=environment)
            rc, raw, stderr = done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as exc:
            raw = exc.stdout or b""
            rc, stderr = "timeout", f"timeout after {limit}s"
    finally:
        if askpass_dir:
            (Path(askpass_dir) / "askpass").unlink(missing_ok=True)
            os.rmdir(askpass_dir)
    # Bytes that are not UTF-8 cannot stop the run (04 Q-151); they become U+FFFD and the device is marked, since
    # its sections are then no longer the device's exact bytes.
    try:
        stdout, lossy = raw.decode("utf-8"), False
    except UnicodeDecodeError:
        stdout, lossy = raw.decode("utf-8", "replace"), True
    elapsed = time.monotonic() - started
    log(f"[{device['hostname']}] {user}@{target} {'password' if password else 'key'} rc={rc} {elapsed:.1f}s")
    for line in (stderr or "").strip().splitlines():
        log(f"[{device['hostname']}]   ssh: {line}")
    sections, probe = split_output(stdout or "", token)
    if probe.get("timeout") == "0":
        log(f"[{device['hostname']}]   no usable timeout on the device: its items ran without their own "
            f"limit, only the device limit of {limit}s")
    auth_failed = rc == 255 and not sections and bool(AUTH_FAILURE.search(stderr or ""))
    return {"device": device, "target": target, "rc": rc, "sections": sections,
            "error": ((stderr or "").strip().splitlines() or [f"rc {rc}"])[-1] if not sections else "",
            "auth_failed": auth_failed, "password": bool(password), "user": user, "family": family,
            "probe": probe, "limits": limits, "limit": limit, "elapsed": elapsed, "decoded_lossy": lossy,
            "started_at_utc": started_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}


# ------------------------------------------------------------------ summary
def normalize_mac(value):
    text = (value or "").strip()
    if text.casefold() in MAC_NA:
        return ""
    digits = re.sub(r"[.:-]", "", text)
    if not re.fullmatch(r"[0-9A-Fa-f]{12}", digits):
        return None
    digits = digits.lower()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def pick_value(item, text):
    if item["pick"]:
        match = item["pick"].search(text)
        if not match:
            return ""
        return (match.group(1) if match.groups() else match.group(0)).strip()
    return next((line.strip() for line in text.splitlines() if line.strip()), "")


def section(result, key):
    """(rc, text as info files show it: the output's lines joined by newlines)."""
    rc, text = result["sections"][key][:2]
    return rc, "\n".join(text.splitlines())


def summary_rows(result, items):
    device = result["device"]
    rows = []
    for item in items:
        key = f"{item['group']}.{item['item']}"
        row = {"hostname": device["hostname"], "type": device["type"], "target": result["target"],
               "item": key, "rc": "", "status": "", "value": "", "expected": "", "compare": "", "detail": ""}
        if key not in result["sections"]:
            row.update(status="FAILED", detail=result["error"] or "no output for this item")
        else:
            rc, text = section(result, key)
            if rc == "SKIP":
                row.update(status="SKIPPED", detail=f"not for type {device['type']}")
            else:
                row.update(rc=rc, status="OK" if rc == "0" else ("CUT" if rc == "CUT" else "RC_NONZERO"),
                           value=pick_value(item, text))
                if rc == "124" and result["probe"].get("timeout") == "1":
                    row["detail"] = f"timeout {result['limits'][key]}s"
                if item["compare"]:
                    column, how = item["compare"]
                    expected = device.get(column, "")
                    row["expected"] = expected
                    if how == "mac":
                        want, got = normalize_mac(expected), normalize_mac(row["value"])
                        row["compare"] = ("CSV_EMPTY" if want == "" else "CSV_INVALID" if want is None
                                          else "MATCH" if want == got else "MISMATCH")
                    else:
                        row["compare"] = ("CSV_EMPTY" if not expected else
                                          "MATCH" if expected.strip() == row["value"] else "MISMATCH")
        rows.append(row)
    return rows


def write_host_file(path, result, items):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(f"# {result['device']['hostname']} ({result['target']}) "
                     f"login={'password' if result['password'] else 'key'} rc={result['rc']}\n")
        for item in items:
            key = f"{item['group']}.{item['item']}"
            rc, text = section(result, key) if key in result["sections"] else ("FAILED", result["error"])
            handle.write(f"\n===== {key}  [{item['desc']}]  rc={rc} =====\n{text}\n")


def write_atomically(path, data):
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def device_time(value):
    """A marker's device clock (date +%s.%N) as a number, else the text as sent (None when absent)."""
    if value is None:
        return None
    return float(value) if re.fullmatch(r"[0-9]+(\.[0-9]+)?", value) else value


def write_full_host_file(path, result, items):
    """The .out of a full run: the items sent, each section the exact output; returns the per-item meta."""
    parts = [f"# {result['device']['hostname']} ({result['target']}) "
             f"login={'password' if result['password'] else 'key'} rc={result['rc']}\n"]
    line, facts = 1, []
    for item in items:
        key = f"{item['group']}.{item['item']}"
        rc, text, begin, end = result["sections"].get(key, ("FAILED", result["error"], None, None))
        parts.append(f"\n===== {key}  [{item['desc']}]  rc={rc} =====\n")
        line += 2
        count = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
        data = text.encode("utf-8")
        facts.append({"key": key, "desc": item["desc"], "origin": item["origin"],
                      "command": "\n".join(item["body"]), "timeout_s": result["limits"][key],
                      "rc": int(rc) if rc.isdigit() else rc,
                      "status": ("TIMEOUT" if rc == "124" and result["probe"].get("timeout") == "1"
                                 else "OK" if rc == "0" else rc if rc in ("CUT", "FAILED") else "RC_NONZERO"),
                      "device_time_begin": device_time(begin), "device_time_end": device_time(end),
                      "bytes": len(data), "lines": count, "sha256": hashlib.sha256(data).hexdigest(),
                      "out_line_start": line + 1, "out_line_end": line + count})
        parts += [text, "" if not text or text.endswith("\n") else "\n"]
        line += count
    data = "".join(parts).encode("utf-8")
    write_atomically(path, data)
    return facts, data


def observed(result, items):
    """{model, os_version}: the first #@meta match from a successful item, with its key."""
    found = {}
    for meta_key in META_KEYS:
        found[meta_key] = {"value": None, "source_item": None}
        for item in items:
            key = f"{item['group']}.{item['item']}"
            if meta_key not in item["meta"] or key not in result["sections"]:
                continue
            rc, text = result["sections"][key][:2]
            if rc != "0":  # Errors and interrupted output are evidence, not device identity.
                continue
            match = item["meta"][meta_key].search(text)
            if match:
                value = (match.group(1) if match.groups() else match.group(0)).strip()
                found[meta_key] = {"value": value, "source_item": key}
                break
    return found


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ------------------------------------------------------------------ main
def _reject_retired_verbose(argv):
    head = []
    for tok in argv:
        if tok == "--":
            break
        head.append(tok)
    if "-h" in head or "--help" in head:
        return
    for tok in head:
        opt = tok.split("=", 1)[0] if tok.startswith("--") and "=" in tok else tok
        if opt in ("-v", "--verbose"):
            sys.stderr.write(
                f"{Path(sys.argv[0]).name}: error: 冗余详细日志开关 -v/--verbose 已在 v3.1.22 统一移除；默认输出标准清晰日志（收到 {opt}）\n"
            )
            raise SystemExit(2)


def main():
    _reject_retired_verbose(sys.argv[1:])
    started_at = datetime.now(timezone.utc)
    family, entry_dir = entry_context()
    items_file = Path(__file__).resolve().with_suffix(".sh")
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog=__doc__.split("\n\n", 1)[1],
                                     allow_abbrev=False)
    parser.add_argument("selection", nargs="?", help="comma-separated group or group.item (see --list)")
    parser.add_argument("--list", action="store_true", help="list groups and items, then exit")
    parser.add_argument("--full", action="store_true",
                        help="every full-* group: all read-only sample commands for each device's type")
    parser.add_argument("--commands", action="append", metavar="CMD",
                        help="run this command line on each device as item cmd.N (repeatable)")
    parser.add_argument("--devices-file", dest="devices_file", metavar="PATH",
                        help="inventory CSV file path (default: the family CSV in the current directory, "
                             "else 02-devices_config.csv)")
    parser.add_argument("--csv", dest="legacy_csv", help=argparse.SUPPRESS)
    parser.add_argument("--device-type", dest="device_type", metavar="TYPE[,TYPE...]",
                        help="comma-separated CSV device types (default: the family's types)")
    parser.add_argument("--type", dest="legacy_type", help=argparse.SUPPRESS)
    parser.add_argument("--devices", metavar="EXPR",
                        help="devices by name, * and [start-end] ranges, as in the other scripts")
    parser.add_argument("--all", action="store_true", help="every device in the CSV")
    parser.add_argument("--user", help="SSH user (default: cumulus for eth and eth_jump, admin for ib/nvl, "
                                       "root for other types)")
    parser.add_argument("--jobs", type=int, default=16, help="parallel logins (default: 16)")
    parser.add_argument("--timeout", type=int,
                        help="default seconds per item (command) without #@timeout (default: 60 for full "
                             "items, 120 for others); the device limit is the sum of its item limits "
                             "plus 30 seconds, or the explicit --timeout if longer")
    parser.add_argument("--quiet", action="store_true", help="do not print the summary table")
    parser.add_argument("--items", default=str(items_file), help=argparse.SUPPRESS)
    parser.add_argument("--ssh", default="ssh", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.devices_file is not None and args.legacy_csv is not None:
        parser.error("--devices-file cannot be combined with --csv")
    if args.device_type is not None and args.legacy_type is not None:
        parser.error("--device-type cannot be combined with --type")
    args.csv = args.devices_file if args.devices_file is not None else args.legacy_csv
    args.type = args.device_type if args.device_type is not None else args.legacy_type
    args.device_type = args.type
    if args.jobs < 1:
        parser.error("--jobs needs a positive integer")

    try:
        selector = parse_selector(args.devices) if args.devices is not None else None  # '' is an error, as in M4
    except SelectorError as exc:
        parser.error(str(exc))
    if args.timeout is not None and args.timeout < 1:
        parser.error("--timeout needs a positive number of seconds")
    groups, items = load_items(Path(args.items))
    if args.list:
        for group, desc in groups.items():
            print(f"{group:12} {desc}")
            for item in (i for i in items if i["group"] == group):
                fam = ",".join(sorted(item["family"])) if item["family"] else "all"
                types = ",".join(sorted(item["types"])) if item["types"] else "-"
                print(f"  {group + '.' + item['item']:24} [{fam:6}] [{types}] {item['desc']}")
        return 0
    if args.full and (args.selection or args.commands):
        parser.error("--full already selects every full-* group; give no selection or --commands with it")
    if not args.selection and not args.commands and not args.full:
        parser.error("give a selection such as identity or version.ssd (see --list), or --commands")
    full_items = [i for i in items if i["group"].startswith(FULL_PREFIX)]
    chosen = full_items if args.full else select_items(groups, items, args.selection) if args.selection else []
    full = any(i["group"].startswith(FULL_PREFIX) for i in chosen)
    if full and any(not i["group"].startswith(FULL_PREFIX) for i in chosen):
        parser.error("full-* items cannot be mixed with other items")
    if full and args.commands:
        parser.error("full-* items cannot be combined with --commands")
    if full:
        problems = readonly_problems(full_items)
        for item, problem in problems:
            print(f"ERROR: {args.items}:{item['line']}: full item {item['group']}.{item['item']} is not "
                  f"read-only: {problem}", file=sys.stderr)
        if problems:
            print(f"ERROR: {len(problems)} full item(s) failed the read-only check (rules {RULES_VERSION}); "
                  "nothing was run", file=sys.stderr)
            return 2
    for number, command in enumerate(args.commands or [], 1):
        if not command.strip():
            parser.error("--commands needs a non-empty command")
        chosen.append({"group": "cmd", "item": str(number), "desc": command, "family": None,
                       "pick": None, "compare": None, "body": [command], "types": None, "origin": [],
                       "meta": {}, "timeout": None})
    selection = ",".join(filter(None, [args.selection, "cmd" if args.commands else ""])) or "full"

    csv_path = Path(args.csv) if args.csv else Path.cwd() / (FAMILIES[family]["csv"] if family else "02-devices_config.csv")
    if not csv_path.is_file() and not args.csv:
        csv_path = Path.cwd() / "02-devices_config.csv"
    if not csv_path.is_file():
        raise SystemExit(f"ERROR: inventory not found: {csv_path} (use --devices-file)")
    try:
        devices = choose_devices(read_inventory(csv_path), args, family, selector)
    except SelectorError as exc:
        parser.error(str(exc))
    if full:
        for device in devices:
            leaf = device["hostname"] + ".out"
            if "\x00" in leaf or Path(leaf).name != leaf:
                raise SystemExit("ERROR: full output requires one filename per selected hostname")
    if not devices:
        raise SystemExit(f"ERROR: no devices selected from {csv_path}")

    root = full_output_root(entry_dir) if full else output_root(entry_dir)
    if full:
        types = [t.strip().lower() for t in (args.type or "").split(",") if t.strip()]
        scope = ("all" if args.all or not (types or family) else
                 "+".join(types) if types else "+".join(FAMILIES[family]["types"]))
        label = re.sub(r"[^A-Za-z0-9_.+-]", "_", scope + ("-dev" if args.devices is not None else ""))[:60]
    else:
        label = re.sub(r"[^A-Za-z0-9_.+-]", "_", selection.replace(",", "+"))[:60]
    stem = base = f"{'full' if full else 'info'}-{datetime.now():%Y%m%d-%H%M%S}-{label}"
    number = 1
    while (root / stem).exists():                 # the same selection twice within one second
        number += 1
        stem = f"{base}-{number}"
    host_dir = root / stem
    host_dir.mkdir()
    log_lines = []

    def log(message):
        log_lines.append(f"{datetime.now():%H:%M:%S} {message}")

    log(f"items file {Path(args.items).resolve()}; selection {selection}; csv {csv_path}; "
        f"{len(devices)} device(s)")
    for item in chosen:
        log(f"item {item['group']}.{item['item']}: " + " | ".join(l for l in item["body"] if l.strip()))
    print(f"{len(devices)} device(s), {len(chosen)} item(s): {selection} → {host_dir}", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        results = list(pool.map(lambda d: run_device(d, chosen, args, None, log, full), devices))
    failed_types = sorted({r["device"]["type"] for r in results if r["auth_failed"]})
    for device_type in failed_types:
        retry = [i for i, r in enumerate(results) if r["auth_failed"] and r["device"]["type"] == device_type]
        password = getpass.getpass(f"Password for type {device_type} ({len(retry)} device(s) refused the key): ")
        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            again = list(pool.map(lambda i: run_device(results[i]["device"], chosen, args, password, log, full),
                                  retry))
        for index, result in zip(retry, again):
            results[index] = result

    rows, meta_devices = [], []
    for result in results:
        device = result["device"]
        if not full:
            write_host_file(host_dir / f"{device['hostname']}.out", result, chosen)
            rows += summary_rows(result, chosen)
            continue
        sent = [i for i in chosen if applies(i, device["type"], result["family"])]
        facts, data = write_full_host_file(host_dir / f"{device['hostname']}.out", result, sent)
        rows += summary_rows(result, sent)
        meta_devices.append({
            "hostname": device["hostname"], "csv_type": device["type"], "family": result["family"],
            "target": result["target"], "user": result["user"], "login": "password" if result["password"] else "key",
            "ssh_rc": result["rc"], "error": result["error"], "started_at_utc": result["started_at_utc"],
            "elapsed_s": round(result["elapsed"], 3), "device_timeout_s": result["limit"],
            "decoded_lossy": result["decoded_lossy"],
            "item_timeout": {"1": "available", "0": "unavailable"}.get(result["probe"].get("timeout"), None),
            "process_group": ("setsid" if result["probe"].get("setsid") == "1" else "timeout"
                              if result["probe"].get("timeout") == "1" else
                              "unavailable" if result["probe"] else None),
            "out_file": f"{device['hostname']}.out", "out_bytes": len(data),
            "out_sha256": hashlib.sha256(data).hexdigest(), "observed": observed(result, sent),
            "csv_columns": {k: v for k, v in device.items()
                            if k in ("hostname", "type", "eth0_ip", "eth0_mac") or "version" in k},
            "items_not_applicable": len(chosen) - len(sent), "items": facts})
    fields = ["hostname", "type", "target", "item", "rc", "status", "value", "expected", "compare", "detail"]
    with open(root / f"{stem}.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    (root / f"{stem}.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    if full:
        meta = {
            "schema": META_SCHEMA, "run": stem,
            "started_at_utc": started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "finished_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "local_utc_offset": datetime.now().astimezone().strftime("%z"),
            "collector_host": socket.gethostname(),
            "operator": {"uid": os.getuid(), "user": getpass.getuser()},
            "entry_family": family, "argv": sys.argv[1:],
            "selection": {"full": args.full, "type": args.type, "device_type": args.device_type,
                          "devices": args.devices, "all": args.all,
                          "items": [f"{i['group']}.{i['item']}" for i in chosen]},
            "inventory": {"path": str(csv_path.resolve()), "sha256": sha256_file(csv_path),
                          "selected_rows": len(devices)},
            "tool": {"helper_py_sha256": sha256_file(Path(__file__).resolve()),
                     "helper_sh_sha256": sha256_file(args.items),
                     "helper_py_realpath": str(Path(__file__).resolve()),
                     "python_version": sys.version.split()[0], "repo_revision": None},
            "readonly_check": {"rules_version": RULES_VERSION, "checked_items": len(full_items), "passed": True},
            "ssh": {"jobs": args.jobs, "timeout": args.timeout, "auth_retry_types": failed_types},
            "counts": {"devices": len(meta_devices),
                       "ok": sum(1 for d in meta_devices if all(i["status"] not in ("CUT", "FAILED")
                                                                for i in d["items"])),
                       "failed": sum(1 for d in meta_devices if d["items"]
                                     and all(i["status"] == "FAILED" for i in d["items"])),
                       "cut": sum(1 for d in meta_devices if any(i["status"] == "CUT" for i in d["items"])),
                       "items_run": sum(1 for d in meta_devices for i in d["items"] if i["status"] != "FAILED"),
                       "items_not_applicable": sum(d["items_not_applicable"] for d in meta_devices)},
            "devices": meta_devices}
        write_atomically(host_dir / "meta.json",
                         (json.dumps(meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))

    if not args.quiet and rows:
        width = max(len(r["hostname"]) for r in rows)
        iwidth = max(len(r["item"]) for r in rows)
        for r in rows:
            extra = f"  {r['compare']}" if r["compare"] else ""
            print(f"{r['hostname']:<{width}}  {r['item']:<{iwidth}}  {r['status']:10}  {r['value']}{extra}"
                  + (f"  ({r['detail']})" if r["detail"] else ""))
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("summary: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    unlimited = [r["device"]["hostname"] for r in results if r["probe"].get("timeout") == "0"]
    if unlimited:
        print("note: no usable timeout on " + ", ".join(unlimited) + ": their items ran without their own limit")
    ungrouped = [r["device"]["hostname"] for r in results
                 if r["probe"].get("setsid") == "0" and r["probe"].get("timeout") == "0"]
    if ungrouped:
        print("note: background process cleanup unavailable on " + ", ".join(ungrouped)
              + ": neither setsid nor GNU timeout is usable")
    print(f"results: {host_dir}/  summary: {root / (stem + '.csv')}  log: {root / (stem + '.log')}")
    return 0 if not any(r["status"] in ("FAILED", "CUT") for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
