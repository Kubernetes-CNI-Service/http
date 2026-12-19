#!/usr/bin/env python3
"""Manual non-BCM host NIC/bond/SN collector for operator review (v3.1.22 REQ26).

Complies strictly with all three `AGENTS.md` `helper-*` rules:
1. Never called or imported by any other script in the repository; imports only
   Python standard library plus stdlib-only read-only modules under `tools/`.
2. `--help` returns before any action, network connection, or filesystem write.
3. Writes ONLY to `stdout` (default) or an explicit operator-chosen temporary
   staging file outside `DAY0-Prepare/` and outside the repository tree; refuses
   to touch `04-host-interfaces.csv` or any managed project/repo file.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
from typing import Iterable, Mapping, Optional, Sequence

HTTP_ROOT = Path(__file__).resolve().parents[2]
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

from tools import cli_args  # noqa: E402
from tools import device_identity  # noqa: E402
from tools.hostname_ranges import SelectorError, parse_selector, select  # noqa: E402

HOST_INTERFACES_COLUMNS: tuple[str, ...] = (
    "source",
    "hostname",
    "sn",
    "interface",
    "mac",
    "ip",
    "bond_master",
    "timestamp",
)

_SKIP_IFNAME_PREFIXES: tuple[str, ...] = (
    "lo",
    "docker",
    "virbr",
    "veth",
    "br-",
    "cni",
    "flannel",
    "cali",
    "tunl",
    "kube-ipvs",
)
_ZERO_MACS: frozenset[str] = frozenset({
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
})
_DMI_PLACEHOLDERS: frozenset[str] = frozenset({
    "",
    "na",
    "n/a",
    "none",
    "null",
    "tbd",
    "-",
    "unknown",
    "to be filled by o.e.m.",
    "default string",
    "not specified",
    "system serial number",
    "0123456789",
})

REMOTE_PROBE_PY = (
    "import json,os,pathlib,socket,subprocess\n"
    "def run(cmd):\n"
    "  try:\n"
    "    r=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=15)\n"
    "    return r.stdout if r.returncode==0 else ''\n"
    "  except Exception:\n"
    "    return ''\n"
    "hn=(run(['hostname','-s']).strip() or socket.gethostname().split('.',1)[0]).strip()\n"
    "sn=''\n"
    "p=pathlib.Path('/sys/class/dmi/id/product_serial')\n"
    "if p.is_file():\n"
    "  try: sn=p.read_text(encoding='utf-8',errors='ignore').strip()\n"
    "  except Exception: sn=''\n"
    "links_raw=run(['ip','-j','-d','link','show']) or run(['ip','-j','link','show'])\n"
    "addrs_raw=run(['ip','-j','-4','addr','show'])\n"
    "links=json.loads(links_raw) if links_raw.strip().startswith('[') else []\n"
    "addrs=json.loads(addrs_raw) if addrs_raw.strip().startswith('[') else []\n"
    "if not links and pathlib.Path('/sys/class/net').is_dir():\n"
    "  for entry in sorted(pathlib.Path('/sys/class/net').iterdir(),key=lambda x:x.name):\n"
    "    addr=''\n"
    "    ap=entry/'address'\n"
    "    if ap.is_file():\n"
    "      try: addr=ap.read_text(encoding='utf-8',errors='ignore').strip()\n"
    "      except Exception: pass\n"
    "    master=''\n"
    "    mp=entry/'master'\n"
    "    if mp.exists():\n"
    "      try: master=mp.resolve().name\n"
    "      except Exception: pass\n"
    "    links.append({'ifname':entry.name,'address':addr,'master':master})\n"
    "print(json.dumps({'hostname':hn,'sn':sn,'links':links,'addrs':addrs}))\n"
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _clean_sn(raw_sn: object) -> str:
    text = str(raw_sn or "").strip()
    if text.casefold() in _DMI_PLACEHOLDERS:
        return ""
    try:
        return device_identity.normalize_sn(text, allow_empty=True)
    except ValueError:
        cleaned = re.sub(r"[^A-Za-z0-9_-]", "", text).upper()
        if 4 <= len(cleaned) <= 32:
            try:
                return device_identity.normalize_sn(cleaned, allow_empty=True)
            except ValueError:
                return ""
        return ""


def _clean_mac(raw_mac: object) -> str:
    text = str(raw_mac or "").strip()
    if not text:
        return ""
    try:
        norm = device_identity.normalize_mac(text)
    except ValueError:
        return ""
    return "" if norm in _ZERO_MACS else norm


def _should_skip_ifname(ifname: str, link_type: str = "") -> bool:
    name = ifname.strip()
    if not name or name == "lo" or link_type == "loopback":
        return True
    lower = name.casefold()
    for prefix in _SKIP_IFNAME_PREFIXES:
        if lower == prefix or (prefix != "lo" and lower.startswith(prefix)):
            return True
    return False


def _is_bond_interface(ifname: str, link_entry: Mapping[str, object]) -> bool:
    if ifname.casefold().startswith("bond"):
        return True
    linkinfo = link_entry.get("linkinfo")
    if isinstance(linkinfo, Mapping) and str(linkinfo.get("info_kind") or "").casefold() == "bond":
        return True
    return False


def extract_host_interface_rows(
    probe: Mapping[str, object],
    *,
    timestamp: Optional[str] = None,
) -> list[dict[str, str]]:
    """Convert one host's JSON probe payload into canonical 8-column `source=manual` rows."""
    raw_host = str(probe.get("hostname") or "").strip()
    short_host = raw_host.split(".", 1)[0].strip()
    if not short_host:
        raise ValueError("host probe payload is missing hostname")
    sn_val = _clean_sn(probe.get("sn"))
    ts_val = timestamp or _utc_now_iso()

    ipv4_by_ifname: dict[str, str] = {}
    addrs = probe.get("addrs")
    if isinstance(addrs, list):
        for entry in addrs:
            if not isinstance(entry, Mapping):
                continue
            ifname = str(entry.get("ifname") or "").split("@", 1)[0].strip()
            addr_info = entry.get("addr_info")
            if not ifname or not isinstance(addr_info, list):
                continue
            for item in addr_info:
                if not isinstance(item, Mapping):
                    continue
                if str(item.get("family") or "") != "inet":
                    continue
                local_ip = str(item.get("local") or "").strip()
                try:
                    ip_obj = ipaddress.IPv4Address(local_ip)
                except ValueError:
                    continue
                if ip_obj.is_loopback:
                    continue
                ipv4_by_ifname.setdefault(ifname, str(ip_obj))

    rows: list[dict[str, str]] = []
    seen_ifaces: set[str] = set()
    links = probe.get("links")
    if isinstance(links, list):
        for entry in links:
            if not isinstance(entry, Mapping):
                continue
            raw_ifname = str(entry.get("ifname") or "").split("@", 1)[0].strip()
            link_type = str(entry.get("link_type") or "").strip().casefold()
            if _should_skip_ifname(raw_ifname, link_type) or raw_ifname in seen_ifaces:
                continue
            mac_val = _clean_mac(entry.get("address"))
            ip_val = ipv4_by_ifname.get(raw_ifname, "")
            is_bond = _is_bond_interface(raw_ifname, entry)
            if not mac_val and not ip_val:
                continue
            if not mac_val and not is_bond:
                continue
            raw_master = str(entry.get("master") or "").strip()
            bond_master = raw_master if raw_master.casefold().startswith("bond") else ""
            seen_ifaces.add(raw_ifname)
            rows.append({
                "source": "manual",
                "hostname": short_host,
                "sn": sn_val,
                "interface": raw_ifname,
                "mac": mac_val,
                "ip": ip_val,
                "bond_master": "" if is_bond else bond_master,
                "timestamp": ts_val,
            })

    rows.sort(key=lambda r: (0 if r["interface"].casefold().startswith("bond") else 1, r["interface"]))
    return rows


def _collect_local_probe() -> dict[str, object]:
    completed = subprocess.run(
        [sys.executable, "-B", "-c", REMOTE_PROBE_PY],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if completed.returncode != 0 or not completed.stdout.strip():
        return {
            "hostname": socket.gethostname().split(".", 1)[0],
            "sn": "",
            "links": [],
            "addrs": [],
        }
    return json.loads(completed.stdout.strip().splitlines()[-1])


def _collect_ssh_probe(
    target: str,
    *,
    user: str,
    port: int,
    connect_timeout: int,
) -> dict[str, object]:
    ssh_cmd = [
        "ssh",
        "-n",
        "-p",
        str(port),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        f"{user}@{target}",
        f"python3 -B -c {json.dumps(REMOTE_PROBE_PY)}",
    ]
    completed = subprocess.run(
        ssh_cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=max(connect_timeout + 20, 30),
        check=False,
    )
    if completed.returncode != 0 or not completed.stdout.strip():
        detail = (completed.stderr or completed.stdout or "").strip().splitlines()
        msg = detail[-1] if detail else f"ssh exit {completed.returncode}"
        raise RuntimeError(f"{target}: {msg}")
    return json.loads(completed.stdout.strip().splitlines()[-1])


def _validate_staging_output_path(raw_output: str) -> Path:
    expanded = Path(raw_output).expanduser()
    resolved_parent = expanded.parent.resolve(strict=False)
    candidate = resolved_parent / expanded.name
    if candidate.name.casefold() == "04-host-interfaces.csv":
        raise ValueError(
            "禁止直接写入受管项目文件 04-host-interfaces.csv；请输出到标准输出或临时文件人工审阅后再并入"
        )
    repo_resolved = HTTP_ROOT.resolve()
    if candidate == repo_resolved or repo_resolved in candidate.parents:
        raise ValueError(
            f"禁止将辅助采集输出写入代码仓库目录内（{candidate}）；请指定 /tmp 等仓外临时文件路径"
        )
    if any(part == "DAY0-Prepare" or part == "project-files" for part in expanded.parts + candidate.parts):
        raise ValueError(
            f"禁止直接写入 DAY0-Prepare 项目目录（{candidate}）；请输出到临时文件审阅后再合并"
        )
    if os.path.lexists(candidate) and candidate.is_symlink():
        raise ValueError(f"输出路径不能是软链接：{candidate}")
    return candidate


def _atomic_write_staging_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        prog="helper-host-info-collect.py",
        description=(
            "手工采集非 BCM 纳管服务器的网卡/Bond/序列号只读事实，生成供操作员审阅的 "
            "8 列 04-host-interfaces.csv 候选行（source=manual，绝不直接改写受管项目文件）。"
        ),
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="在本机直接只读采集当前服务器网卡与序列号信息。取值格式：布尔开关。默认关闭。约束：与 --hosts / --hosts-file / --from-probe-json 互斥。",
    )
    parser.add_argument(
        "--hosts",
        default=None,
        metavar="HOST_LIST",
        help="以逗号分隔的待采集目标服务器主机名或管理 IP 列表。取值格式：host1,host2。默认未指定。约束：仅执行只读探测命令，与 --local 互斥。",
    )
    parser.add_argument(
        "--hosts-file",
        default=None,
        metavar="FILE",
        help="每行一个目标服务器主机名或管理 IP 的纯文本清单文件。取值格式：可读文件路径。默认未指定。约束：忽略空行与 # 注释行，与 --local 互斥。",
    )
    parser.add_argument(
        "--from-probe-json",
        default=None,
        metavar="JSON_FILE",
        help="从离线保存的单机或多机探测 JSON 文件解析生成 8 列记录。取值格式：JSON 文件路径。默认未指定。约束：纯离线只读解析，与 --local / --hosts 互斥。",
    )
    cli_args.add_devices_arg(
        parser,
        help_extra="对 --hosts / --hosts-file 提供的候选主机列表按主机名范围表达式进一步过滤。",
    )
    parser.add_argument(
        "--user",
        default="root",
        metavar="USER",
        help="SSH 登录远端服务器使用的用户名。取值格式：非空 Linux 用户名。默认值：root。约束：仅在 --hosts / --hosts-file 远端采集模式生效。",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=22,
        metavar="PORT",
        help="SSH 连接远端服务器的 TCP 端口号。取值格式：1..65535 整数。默认值：22。约束：仅在远端 SSH 模式下生效。",
    )
    cli_args.add_connect_timeout_arg(parser, default=10, min_value=1, max_value=300)
    cli_args.add_jobs_arg(parser, default=8, min_value=1, max_value=64)
    parser.add_argument(
        "--no-header",
        action="store_true",
        help="输出 CSV 时省略首行表头（便于人工审阅后追加合并）。取值格式：布尔开关。默认输出完整 8 列表头。约束：仅在默认 CSV 输出模式下生效。",
    )
    cli_args.add_output_file_arg(
        parser,
        help_extra="严格仅限写入仓外/项目外临时文件供人工审阅；禁止指向 04-host-interfaces.csv 或 DAY0-Prepare 目录。",
    )
    cli_args.add_json_arg(parser)
    return parser


def _load_target_hosts(args: argparse.Namespace) -> list[str]:
    targets: list[str] = []
    if args.hosts:
        for item in str(args.hosts).split(","):
            cleaned = item.strip()
            if cleaned and cleaned not in targets:
                targets.append(cleaned)
    if args.hosts_file:
        p = Path(args.hosts_file)
        if not p.is_file():
            raise ValueError(f"--hosts-file 文件不存在：{p}")
        for raw in p.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line not in targets:
                targets.append(line)
    if args.devices:
        parsed_sel = parse_selector(args.devices, option="--devices")
        chosen = set(select(parsed_sel, targets))
        targets = [t for t in targets if t in chosen]
    return targets


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    modes = [
        bool(args.local),
        bool(args.from_probe_json),
        bool(args.hosts or args.hosts_file),
    ]
    if sum(modes) != 1:
        parser.exit(2, "helper-host-info-collect.py: error: 必须且只能指定 --local、--from-probe-json 或 --hosts/--hosts-file 之一\n")
    if not (1 <= int(args.port) <= 65535):
        parser.exit(2, "helper-host-info-collect.py: error: --port 必须在 1..65535 之间\n")

    output_path: Optional[Path] = None
    if args.output:
        try:
            output_path = _validate_staging_output_path(args.output)
        except ValueError as exc:
            parser.exit(2, f"helper-host-info-collect.py: error: {exc}\n")

    ts = _utc_now_iso()
    all_rows: list[dict[str, str]] = []
    had_errors = False

    if args.local:
        if args.devices:
            parser.exit(2, "helper-host-info-collect.py: error: --local 模式不支持同时指定 --devices\n")
        probe = _collect_local_probe()
        all_rows.extend(extract_host_interface_rows(probe, timestamp=ts))
    elif args.from_probe_json:
        src_path = Path(args.from_probe_json)
        if not src_path.is_file():
            print(f"ERROR: JSON file not found: {src_path}", file=sys.stderr)
            return 2
        try:
            loaded = json.loads(src_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"ERROR: invalid probe JSON: {exc}", file=sys.stderr)
            return 2
        probes = loaded if isinstance(loaded, list) else [loaded]
        if args.devices:
            try:
                sel = parse_selector(args.devices, option="--devices")
                names = [str(p.get("hostname") or "").strip() for p in probes if isinstance(p, Mapping)]
                chosen = set(select(sel, names))
                probes = [p for p in probes if isinstance(p, Mapping) and str(p.get("hostname") or "").strip() in chosen]
            except SelectorError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
        for item in probes:
            if not isinstance(item, Mapping):
                continue
            all_rows.extend(extract_host_interface_rows(item, timestamp=ts))
    else:
        try:
            targets = _load_target_hosts(args)
        except (ValueError, SelectorError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if not targets:
            print("ERROR: 未选中任何目标主机", file=sys.stderr)
            return 2
        max_workers = min(int(args.jobs or 8), len(targets))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                (t, pool.submit(_collect_ssh_probe, t, user=args.user, port=args.port, connect_timeout=int(args.connect_timeout or 10)))
                for t in targets
            ]
            for target, fut in futures:
                try:
                    probe = fut.result()
                    all_rows.extend(extract_host_interface_rows(probe, timestamp=ts))
                except Exception as exc:
                    print(f"[WARN] {exc}", file=sys.stderr)
                    had_errors = True

    if args.json:
        rendered = json.dumps(all_rows, ensure_ascii=False, indent=2) + "\n"
    else:
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=HOST_INTERFACES_COLUMNS, lineterminator="\n")
        if not args.no_header:
            writer.writeheader()
        for row in all_rows:
            writer.writerow(row)
        rendered = buf.getvalue()

    if output_path is not None:
        _atomic_write_staging_text(output_path, rendered)
    else:
        sys.stdout.write(rendered)

    return 1 if (had_errors and not all_rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
