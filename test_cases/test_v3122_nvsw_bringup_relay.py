#!/usr/bin/env python3
"""Direct and multi-script workflow tests for v3.1.22 WT-22-2C.

Covers:
1. P11 §4.2 #1: `initial-setup.py` NVSW branch (`nvlink/bringup/initial-setup/initial-setup.py`,
   `--device-type nvl`, `nvsw.csv`): filters `type=nvl` ONLY, uses NVSW `ip address` / `ip gateway`
   NVUE command tree (never IB `ipv4`/`ipv6`), handles factory `eth1 link state down` & `eth0-1 acl`
   from real `nvsw.log`, supports `Intra-Rack` wildcard OOB bindings, and preserves standalone
   zero-dependency execution with static parity to `cli_args.py` & `devices_csv.py`.
2. BUG-15 (§5.8): `initial-setup.py` jump-host `known_hosts` path dynamically derived from
   validated `--eth-user` (`/home/<eth_user>/.ssh/known_hosts` or `/root/.ssh/known_hosts`),
   default read-only, strictly gated to `apply=True` and matching warning path.
3. P11 §4.2 #2 & #3: NVSW `upgrade.py` + `tools/ibsw_*`:
   - `nv show system image` hierarchical `current / next` + `partition1 / partition2 -> build-id`;
   - NVSW OS `nv action fetch system image <FILE-URL>` (no `files` keyword) ->
     `nv action install system image files <NAME> reboot no` -> `nv action reboot system`;
   - NVSW CPLD single-entry whole-group `nv action fetch/install platform firmware CPLD1`
     with `CPLD1..3` slot readback (rejecting IB's dual `BURN+REFRESH` `.vme` on NVSW),
     BIOS `0ACTV_*` upgrade, and read-only `BMC`/`FPGA`/`EROT*` observation.
4. P11 §4.2 #4 (`Y22-3`): Single-tier NVOS Rack relay (`< 10G` uplink) grouped by confirmed
   `<rack_id>@<oob_short_key>` from `ztp.tools.p2p_standardize.resolve_oob_bindings`:
   `@unknown` excluded from relay, 1st-hop lowest physical index (`sw01`) pulls from server,
   followers (up to 8 per rack, 32 per session) SCP-pull from `sw01` with ZERO 2nd-tier
   promotion, fallback directly to HTTP server on 1st-hop failure, BIOS/CPLD direct from server.
5. REQ24 + REQ25 (§8.2 #6): `devices_csv` integration and `bool(eth0_mac or sn)` identity gate
   in `ibsw_upgrade_contract.py` & `ibsw_device.py` (`sn`-only verifies `nv show platform`
   `serial-number`, `mac+sn` verifies BOTH, missing both keeps `ETH0_MAC_MISSING`).
6. REQ23 (§7.3 & §7.4): CLI unification on `initial-setup.py` & `upgrade.py` / `upgrade.sh`.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
import uuid
from unittest import mock

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "tools"
TEST_DIR = ROOT / "test_cases"
for _p in (ROOT, TOOLS_DIR, TEST_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

try:
    import paramiko as _paramiko_probe  # noqa: F401
except ModuleNotFoundError:
    _py_tag = f"python{sys.version_info.major}.{sys.version_info.minor}"
    for _venv_candidate in ("~/.venvs/http/ibsw-upgrade", "~/.venv-upgrade"):
        _site = Path(os.path.expanduser(_venv_candidate)) / "lib" / _py_tag / "site-packages"
        if _site.is_dir() and str(_site) not in sys.path:
            sys.path.append(str(_site))
            break

from tools import cli_args  # noqa: E402
from tools import devices_csv  # noqa: E402
import fleet_distribution as dist  # noqa: E402
import fleet_probe as probe  # noqa: E402
import fleet_ssh as ssh  # noqa: E402
import ibsw_device as ib  # noqa: E402
import ibsw_upgrade_component as comp  # noqa: E402
import ibsw_upgrade_contract as contract  # noqa: E402
from ibsw_switch_sim import HEALTH_OK, PROGRAMS, SimFleet, _stub  # noqa: E402
from test_cases.ibsw_linux_fixture_tools import OWNED_MKTEMP_BODY  # noqa: E402

IB_INIT_SCRIPT = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
NVL_INIT_LINK = ROOT / "nvlink/bringup/initial-setup/initial-setup.py"
IB_UPG_SCRIPT = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"
IB_UPG_SH = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.sh"
NVL_UPG_LINK = ROOT / "nvlink/bringup/upgrade/upgrade.py"

SENTINEL = "PublicTestSecret99!"
FAST_TIMINGS = probe.Timings(
    upgrading_ping=0.02, reboot_wait=0.05, ladder_ping=0.02, ladder_retry=0.02,
    ssh_check=0.05, dwell=8.0, ladder_budget=4.0, deadline=15.0, post_ready_settle=0.02,
)

CSV_V2_HEADER = (
    "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
    "eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
    "bgp_asn,bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl,"
    "config_method,sn"
)

REAL_NVSW_PLATFORM = (
    "               operational                             \n"
    "-------------  ----------------------------------------\n"
    "system-mac     02:00:00:8F:14:00                       \n"
    "manufacturer   Nvidia                                  \n"
    "cpu            x86_64 AMD EPYC 3151 4-Core Processor x8\n"
    "memory         15.5 GB                                 \n"
    "disk-size      74.5 GB                                 \n"
    "port-layout    146 x 400G                              \n"
    "part-number    920-9K33R-00MV-GS0                      \n"
    "serial-number  MT2619606D3F                            \n"
    "asic-model     NVLink-5 switch                         \n"
    "asic-revision  0x00A0                                  \n"
    "system-uuid    689bcc4e-4c88-11f1-8000-0200008f1400    \n"
    "system-type    N5500_LD                                \n"
)

REAL_NVSW_FIRMWARE = (
    "Name         Actual FW            Part Number                     FW Source\n"
    "-----------  -------------------  ------------------------------  ---------\n"
    "ASIC         35.2014.5112         920-9K33R-00MV-GS0_Ax           default  \n"
    "BIOS         0ACTV_00.01.020      N/A                             N/A      \n"
    "BMC          88.0002.1962         692-13809-4404-000              N/A      \n"
    "CPLD1        CPLD000420_REV0300   0x01a4                          N/A      \n"
    "CPLD2        CPLD000419_REV0500   0x01a3                          N/A      \n"
    "CPLD3        CPLD000418_REV0300   0x01a2                          N/A      \n"
    "EROT         01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-ASIC1   01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-ASIC2   01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-BMC     01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-CPU     01.04.0031.0000_n04  N/A                             N/A      \n"
    "EROT-FPGA    01.04.0031.0000_n04  N/A                             N/A      \n"
    "FPGA         0.24                 N/A                             N/A      \n"
    "SSD          CE00A474             Virtium VTPM24CEXI080-BM110006  N/A      \n"
    "transceiver  N/A                  N/A                             N/A      \n"
)

REAL_NVSW_SYSTEM_IMAGE = (
    "            operational    \n"
    "----------  ---------------\n"
    "current     2              \n"
    "next        2              \n"
    "partition1                 \n"
    "  build-id  nvos-25.03.1015\n"
    "partition2                 \n"
    "  build-id  nvos-25.02.4354\n"
)

REAL_NVSW_UNCONFIGURED_COMMANDS = (
    "nv set cluster state enabled\n"
    "nv set interface eth0-1 acl ACL_MGMT_INBOUND_CP_DEFAULT inbound control-plane\n"
    "nv set interface eth0-1 acl ACL_MGMT_INBOUND_CP_DEFAULT_IPV6 inbound control-plane\n"
    "nv set interface eth0-1 acl ACL_MGMT_INBOUND_DEFAULT inbound\n"
    "nv set interface eth0-1 acl ACL_MGMT_INBOUND_DEFAULT_IPV6 inbound\n"
    "nv set interface eth0-1 acl ACL_MGMT_OUTBOUND_CP_DEFAULT outbound control-plane\n"
    "nv set interface eth0-1 acl ACL_MGMT_OUTBOUND_CP_DEFAULT_IPV6 outbound control-plane\n"
    "nv set interface eth0-1 type eth\n"
    "nv set interface eth1 link state down\n"
    "nv set interface lo acl ACL_LOOPBACK_INBOUND_CP_DEFAULT inbound control-plane\n"
    "nv set interface lo acl ACL_LOOPBACK_INBOUND_CP_DEFAULT_IPV6 inbound control-plane\n"
    "nv set interface lo type loopback\n"
    "nv set system aaa user admin hashed-password '*'\n"
    "nv set system dns server 192.0.2.53\n"
    "nv set system ntp server 192.0.2.123 state enabled\n"
    "nv set system security password-hardening state disabled\n"
    "nv set system ztp config-save enabled\n"
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def _save_xlsx(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> None:
    wb = openpyxl.Workbook()
    try:
        wb.remove(wb.active)
        for title, rows in sheets:
            ws = wb.create_sheet(title=title)
            for r in rows:
                ws.append(list(r))
        wb.save(path)
    finally:
        wb.close()


def _csv_row(
    hostname: str,
    dev_type: str,
    eth0_ip: str = "192.0.2.41",
    netmask: str = "24",
    eth0_gw: str = "192.0.2.1",
    eth0_mac: str = "02:00:00:00:00:29",
    config_method: str = "",
    sn: str = "",
) -> str:
    base = [hostname, dev_type, "nvos", eth0_ip, netmask, eth0_gw, eth0_mac]
    rest = ["na"] * 12 + [config_method, sn]
    return ",".join(base + rest)


class FakeIp:
    def __init__(self) -> None:
        self.routes: dict[str, tuple[str, str]] = {}
        self.on: dict[str, tuple[str, ...]] = {}

    def run(self, argv: list[str]) -> str:
        if argv[:3] == ["ip", "route", "get"]:
            if argv[3] not in self.routes:
                raise OSError("ip route get exited 2")
            dev, src = self.routes[argv[3]]
            return f"{argv[3]} dev {dev} src {src} uid 0\n    cache\n"
        if argv[:4] == ["ip", "-o", "addr", "show"]:
            devs = [argv[5]] if argv[4:5] == ["dev"] else list(self.on)
            return "".join(
                f"2: {d}    inet {addr}/24 scope global {d}\n"
                for d in devs for addr in self.on.get(d, ())
            )
        raise OSError("unexpected ip command: " + " ".join(argv))


NVSW_SIM_NV = """
import os, re, sys
state = os.environ["FAKE_STATE"]
def read(name):
    try:
        return open(os.path.join(state, name)).read()
    except FileNotFoundError:
        return ""
def write(name, text):
    open(os.path.join(state, name), "w").write(text)
def append(name, text):
    with open(os.path.join(state, name), "a") as fh:
        fh.write(text)

args = sys.argv[1:]
append("nv_argv.log", " ".join(args) + "\\n")
ver = read("version").strip()
if args == ["show", "platform"]:
    sn = read("sn").strip() or "N/A"
    print("               operational\\n-------------  -------------------------\\n"
          "system-mac     02:00:00:8F:14:00\\npart-number    920-9K33R-00MV-GS0\\n"
          f"serial-number  {sn}\\nasic-model     NVLink-5 switch\\nsystem-type    N5500_LD")
elif args == ["show", "system", "version"]:
    print("                 operational\\n---------------  -----------------------------------\\n"
          "onie             2025.05-5.3.0017-115200\\nkernel           6.1.0-22-2-amd64\\n"
          "base-os          NVOS Debian GNU/Linux 12 (bookworm)\\n"
          f"product-release  {ver}\\nimage\\n  build-id       nvos-{ver}\\n"
          "  build-date     Mon Jun  1 19:48:33 UTC 2026")
elif args == ["show", "system", "image"]:
    nxt = read("next_version").strip() or ver
    cur_slot = "2"
    nxt_slot = "1" if nxt != ver else "2"
    p1 = nxt if nxt != ver else (read("standby_version").strip() or "25.02.4000")
    print("            operational\\n----------  ---------------\\n"
          f"current     {cur_slot}\\nnext        {nxt_slot}\\n"
          f"partition1\\n  build-id  nvos-{p1}\\npartition2\\n  build-id  nvos-{ver}")
elif args == ["show", "platform", "firmware"]:
    bios = read("bios").strip() or "0ACTV_00.01.020"
    c1 = read("cpld1").strip() or "CPLD000420_REV0300"
    c2 = read("cpld2").strip() or "CPLD000419_REV0500"
    c3 = read("cpld3").strip() or "CPLD000418_REV0300"
    erot = read("erot").strip() or "01.04.0031.0000_n04"
    bmc = read("bmc").strip() or "88.0002.1962"
    fpga = read("fpga").strip() or "0.24"
    fmt = "%-12s  %-20s  %-30s  %s"
    print(fmt % ("Name", "Actual FW", "Part Number", "FW Source"))
    print(fmt % ("-----------", "-------------------", "------------------------------", "---------"))
    print(fmt % ("ASIC", "35.2014.5112", "920-9K33R-00MV-GS0_Ax", "default"))
    print(fmt % ("BIOS", bios, "N/A", "N/A"))
    print(fmt % ("BMC", bmc, "692-13809-4404-000", "N/A"))
    print(fmt % ("CPLD1", c1, "0x01a4", "N/A"))
    print(fmt % ("CPLD2", c2, "0x01a3", "N/A"))
    print(fmt % ("CPLD3", c3, "0x01a2", "N/A"))
    for ename in ("EROT", "EROT-ASIC1", "EROT-ASIC2", "EROT-BMC", "EROT-CPU", "EROT-FPGA"):
        print(fmt % (ename, erot, "N/A", "N/A"))
    print(fmt % ("FPGA", fpga, "N/A", "N/A"))
    print(fmt % ("SSD", "CE00A474", "Virtium", "N/A"))
    print(fmt % ("transceiver", "N/A", "N/A", "N/A"))
elif args == ["show", "system", "health"]:
    sys.stdout.write(read("health"))
elif args[:2] == ["config", "show"]:
    sys.stdout.write(read("config"))
elif args[:2] == ["config", "diff"]:
    sys.stdout.write(read("pending"))
elif args[:2] == ["config", "patch"]:
    write("pending", open(args[2]).read())
elif args[:2] == ["config", "apply"]:
    write("config", read("config") + read("pending")); write("pending", "")
elif args[:2] == ["config", "save"]:
    pass
elif args[:4] == ["action", "fetch", "system", "image"]:
    # NVSW strictly forbids 'files' keyword on fetch system image!
    if len(args) != 5 or args[4] == "files" or not args[4].startswith("file://"):
        sys.stderr.write("Error: invalid fetch system image syntax\\n"); sys.exit(2)
    src = args[4][len("file://"):]
    if not os.path.isfile(src):
        sys.stderr.write("Error: file not found\\n"); sys.exit(1)
    write("fetched_image", os.path.basename(src))
    print("Action succeeded")
elif args[:5] == ["action", "install", "system", "image", "files"]:
    # NVSW requires 'reboot no' on install system image files <NAME> reboot no
    img_name = args[5]
    tail = args[6:]
    if tail == ["reboot", "no"]:
        m = re.fullmatch(r"nvos-amd64-([0-9.]+)\\.bin", img_name)
        if not m or read("fetched_image").strip() != img_name:
            sys.stderr.write("Error: image not fetched\\n"); sys.exit(1)
        write("next_version", m.group(1))
        print("Action succeeded")
    elif tail == ["force"]:
        m = re.fullmatch(r"nvos-amd64-([0-9.]+)\\.bin", img_name)
        write("install_target", m.group(1))
        print("Action succeeded")
    else:
        sys.stderr.write("Error: unsupported install flags\\n"); sys.exit(2)
elif args[:3] == ["action", "reboot", "system"]:
    nxt = read("next_version").strip()
    write("install_target", nxt or ver)
    write("next_version", "")
    print("Action succeeded")
elif args[:4] == ["action", "fetch", "platform", "firmware"]:
    comp_id = args[4]
    if comp_id not in ("BIOS", "CPLD1") or len(args) != 6 or not args[5].startswith("file://"):
        sys.stderr.write("Error: forbidden or malformed firmware fetch\\n"); sys.exit(2)
    src = args[5][len("file://"):]
    if not os.path.isfile(src):
        sys.exit(1)
    write(f"fetched_{comp_id}", os.path.basename(src))
    print("Action succeeded")
elif args[:4] == ["action", "install", "platform", "firmware"]:
    comp_id = args[4]
    if comp_id not in ("BIOS", "CPLD1") or args[5] != "files":
        sys.stderr.write("Error: forbidden firmware component install\\n"); sys.exit(2)
    fname = args[6]
    if read(f"fetched_{comp_id}").strip() != fname:
        sys.stderr.write("Error: firmware file not fetched\\n"); sys.exit(1)
    if comp_id == "BIOS":
        write("bios_target", read("bios_offer").strip() or "0ACTV_00.01.022")
        write("install_target", ver)
    elif comp_id == "CPLD1":
        # Whole-group single-entry CPLD1 updates CPLD1..3 together!
        offers = read("cpld_offers").strip().splitlines()
        if len(offers) == 3:
            write("cpld1_target", offers[0])
            write("cpld2_target", offers[1])
            write("cpld3_target", offers[2])
        write("install_target", ver)
    print("Action succeeded")
else:
    sys.stderr.write("Error: unknown nv command: " + " ".join(args) + "\\n")
    sys.exit(2)
"""


class SimulatedNvswSwitch:
    """Simulated NVOS NVSW/IB switch supporting SN, NVSW image/CPLD1 commands, and SCP peer relay."""

    def __init__(
        self,
        base: Path,
        hostname: str,
        address: str,
        mac: str,
        sn: str,
        version: str,
        *,
        password: str = SENTINEL,
        down: float = 0.05,
        nvue: float = 0.03,
        bios: str = "0ACTV_00.01.020",
        bios_offer: str = "0ACTV_00.01.022",
        cplds: tuple[str, str, str] = ("CPLD000420_REV0300", "CPLD000419_REV0500", "CPLD000418_REV0300"),
        cpld_offers: tuple[str, str, str] = ("CPLD000420_REV0400", "CPLD000419_REV0600", "CPLD000418_REV0400"),
    ) -> None:
        self.hostname, self.address, self.mac, self.sn = hostname, address, mac, sn
        self.login_password = password
        self.down, self.nvue = down, nvue
        self.drop_keys_on_reboot = False
        self.lose_config_line = None
        root = Path(os.path.realpath(base)) / hostname
        self.home = root / "home" / "admin"
        self.sysroot, self.state, self.bin = root / "sysroot", root / "state", root / "bin"
        for p in (
            self.home, self.sysroot / "proc/sys/kernel/random",
            self.sysroot / "sys/class/net/eth0", self.sysroot / "usr/bin",
            self.sysroot / "bin", self.state, self.bin, self.home / ".ssh",
        ):
            p.mkdir(parents=True, exist_ok=True)
        for p in (root, root / "home", self.home):
            p.chmod(0o755)
        (self.home / ".ssh").chmod(0o700)
        keys = self.home / ".ssh" / "authorized_keys"
        op_key = ssh._sdk().ECDSAKey.generate()
        keys.write_text(f"{op_key.get_name()} {op_key.get_base64()} operator\n")
        keys.chmod(0o600)
        for prog in PROGRAMS:
            fake = self.sysroot / prog.lstrip("/")
            fake.write_text("#\n")
            fake.chmod(0o755)
        (self.sysroot / "proc/uptime").write_text("100.00 50.00\n")
        (self.sysroot / "sys/class/net/eth0/address").write_text((mac or "02:00:00:8f:14:99") + "\n")
        (self.state / "boot_id").write_text(str(uuid.uuid4()))
        (self.sysroot / "proc/sys/kernel/random/boot_id").write_text((self.state / "boot_id").read_text() + "\n")
        (self.state / "nvued").write_text("running")
        (self.state / "version").write_text(version)
        (self.state / "sn").write_text(sn)
        (self.state / "bios").write_text(bios)
        (self.state / "bios_offer").write_text(bios_offer)
        (self.state / "cpld1").write_text(cplds[0])
        (self.state / "cpld2").write_text(cplds[1])
        (self.state / "cpld3").write_text(cplds[2])
        (self.state / "cpld_offers").write_text("\n".join(cpld_offers) + "\n")
        (self.state / "health").write_text(HEALTH_OK)
        (self.state / "config").write_text(
            f"nv set system hostname {hostname}\n"
            f"nv set interface eth0 ip address {address}/24\n"
            "nv set interface eth0 ip gateway 192.0.2.1\n"
            "nv set interface eth0 type eth\n"
        )
        (self.state / "pending").write_text("")
        _stub(self.bin, "nv", NVSW_SIM_NV)
        _stub(self.bin, "hostname", f"print({hostname!r})\n")
        _stub(self.bin, "timeout", "import os, sys\nos.execvp(sys.argv[2], sys.argv[2:])\n")
        _stub(self.bin, "mktemp", OWNED_MKTEMP_BODY)
        _stub(self.bin, "stat", "import os, sys\nst = os.stat(sys.argv[-1])\nprint(st.st_size if sys.argv[2] == '%s' else int(st.st_mtime))\n")
        _stub(self.bin, "sha256sum", "import hashlib, sys\nprint(hashlib.sha256(open(sys.argv[-1], 'rb').read()).hexdigest() + '  ' + sys.argv[-1])\n")
        _stub(self.bin, "getent", f"import os\nprint('admin:x:%d:%d::{self.home}:/bin/bash' % (os.getuid(), os.getgid()))\n")
        _stub(self.bin, "id", "import os\nprint(os.getuid())\n")
        _stub(self.bin, "systemctl", """
            import os
            st = open(os.path.join(os.environ["FAKE_STATE"], "nvued")).read().strip()
            print("ActiveState=active\\nSubState=running" if st == "running" else "ActiveState=activating\\nSubState=start")
        """)
        _stub(self.bin, "pgrep", "import sys\nsys.exit(1)\n")
        _stub(self.bin, "df", "print('Filesystem 1024-blocks Used Available Capacity Mounted on\\nfake 99999999 0 88888888 1% /')\n")
        (self.bin / "sitecustomize.py").write_text(textwrap.dedent("""\
            import os, pty, socket
            _orig_fork = pty.fork
            def _safe_pty_fork():
                try:
                    return _orig_fork()
                except OSError:
                    p_sock, c_sock = socket.socketpair()
                    pid = os.fork()
                    if pid == 0:
                        p_sock.close()
                        fd = c_sock.fileno()
                        os.dup2(fd, 0)
                        os.dup2(fd, 1)
                        os.dup2(fd, 2)
                        if fd > 2:
                            c_sock.close()
                        return 0, -1
                    c_sock.close()
                    fd_out = os.dup(p_sock.fileno())
                    p_sock.close()
                    return pid, fd_out
            pty.fork = _safe_pty_fork
        """), encoding="utf-8")
        _stub(self.bin, "curl", """
            import os, shutil, sys
            argv = sys.argv[1:]
            out, url = argv[argv.index("-o") + 1], argv[-1]
            src = os.path.join(os.environ["FAKE_HTTP_ROOT"], url.split("/", 3)[3])
            if not os.path.isfile(src):
                sys.stdout.write("404|0|0.1|0"); sys.exit(22)
            shutil.copyfile(src, out)
            sys.stdout.write("200|%d|0.1|1000" % os.path.getsize(out))
        """)
        _stub(self.bin, "scp", """
            import json, os, shlex, shutil, sys
            argv = sys.argv[1:]
            sys.stdout.write("admin@peer's password: "); sys.stdout.flush()
            ans = sys.stdin.readline().rstrip("\\r\\n")
            peers = json.loads(os.environ["FAKE_PEERS"])
            spec, dest = argv[-2], argv[-1]
            host, path = spec.split(":", 1)
            host = host.split("@", 1)[-1]
            path = shlex.split(path)[0]
            peer_info = peers.get(host)
            if not peer_info or ans != peer_info["password"]:
                sys.stderr.write("Permission denied\\n"); sys.exit(5)
            real_src = path
            if not os.path.isfile(real_src):
                cand = os.path.join(peer_info["home"], os.path.basename(path))
                real_src = cand
            if not os.path.isfile(real_src):
                sys.stderr.write("No such file\\n"); sys.exit(1)
            shutil.copyfile(real_src, dest)
        """)
        self.reboot_until = 0.0
        self.nvued_until = 0.0
        self.host_key = ssh._sdk().ECDSAKey.generate()

    def advance(self) -> None:
        import time as _time
        target_file = self.state / "install_target"
        if target_file.exists():
            new_ver = target_file.read_text().strip()
            target_file.unlink()
            (self.state / "standby_version").write_text((self.state / "version").read_text().strip())
            (self.state / "version").write_text(new_ver)
            for slot_key in ("bios", "cpld1", "cpld2", "cpld3"):
                tf = self.state / f"{slot_key}_target"
                if tf.exists():
                    (self.state / slot_key).write_text(tf.read_text().strip())
                    tf.unlink()
            new_boot = str(uuid.uuid4())
            (self.state / "boot_id").write_text(new_boot)
            (self.sysroot / "proc/sys/kernel/random/boot_id").write_text(new_boot + "\n")
            (self.state / "nvued").write_text("starting")
            now = _time.monotonic()
            self.reboot_until = now + self.down
            self.nvued_until = self.reboot_until + self.nvue
        now = _time.monotonic()
        if self.nvued_until and now >= self.nvued_until:
            (self.state / "nvued").write_text("running")
            self.nvued_until = 0.0

    def up(self) -> bool:
        import time as _time
        self.advance()
        return _time.monotonic() >= self.reboot_until

    def key_allowed(self, base64_blob: str) -> bool:
        text = (self.home / ".ssh/authorized_keys").read_text()
        return any(
            len(ln.split()) >= 2 and ln.split()[1] == base64_blob
            for ln in text.splitlines() if ln.strip() and not ln.startswith("#")
        )

    def run(self, command: str, *, stdin: bytes | None = b"", timeout: float = 60, http_root: Path, peers: dict):
        import time as _time
        if not self.up():
            raise ssh.SshError("CONNECT_FAILED")
        rewritten = (
            command.replace("/proc/sys/kernel/random/boot_id", str(self.sysroot / "proc/sys/kernel/random/boot_id"))
            .replace("/sys/class/net/eth0/address", str(self.sysroot / "sys/class/net/eth0/address"))
            .replace("/usr/bin/python3", sys.executable)
        )
        eff_stdin = stdin or b""
        if stdin is not None and rewritten.startswith(sys.executable + " -c"):
            ctx = json.loads(stdin.decode("utf-8"))
            ctx.update(curl=str(self.bin / "curl"), scp=str(self.bin / "scp"), retry_sleep=0)
            eff_stdin = (json.dumps(ctx) + "\n").encode("utf-8")
        peers_payload = {
            addr: {"home": str(sw.home), "password": sw.login_password}
            for addr, sw in peers.items()
        }
        env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "PYTHONPATH": str(self.bin),
            "HOME": str(self.home),
            "IBSW_SYSROOT": str(self.sysroot),
            "FAKE_STATE": str(self.state),
            "FAKE_HTTP_ROOT": str(http_root),
            "FAKE_PEERS": json.dumps(peers_payload),
            "PYTHONDONTWRITEBYTECODE": "1",
            "LC_ALL": "C",
            "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
            "HTTP_TEST_OWNED_ROOT": os.environ.get("HTTP_TEST_OWNED_ROOT", os.environ.get("TMPDIR", "/tmp")),
        }
        t0 = _time.monotonic()
        done = subprocess.run(
            ["/bin/bash", "-c", rewritten],
            input=eff_stdin,
            capture_output=True,
            cwd=str(self.home),
            env=env,
            timeout=timeout,
        )
        return ssh.Result(done.returncode, done.stdout, done.stderr, True, _time.monotonic() - t0)


class _LocalFileHandle:
    def __init__(self, handle) -> None:
        self.handle = handle

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def write(self, data: bytes) -> int:
        return self.handle.write(data)

    def read(self, size: int = -1) -> bytes:
        return self.handle.read(size)

    def flush(self) -> None:
        self.handle.flush()

    def seek(self, offset: int) -> None:
        self.handle.seek(offset)

    def stat(self):
        return os.fstat(self.handle.fileno())

    def close(self) -> None:
        self.handle.close()


class _LocalSftp:
    """Minimal SFTP client over a SimulatedNvswSwitch private directory."""

    MODES = {"r": "rb", "rb": "rb", "wx": "xb", "w+x": "x+b", "w": "wb"}

    def __init__(self, switch: SimulatedNvswSwitch) -> None:
        self.switch = switch

    def lstat(self, path: str):
        return os.lstat(path)

    def mkdir(self, path: str, mode: int = 0o777) -> None:
        os.mkdir(path, mode)

    def chmod(self, path: str, mode: int) -> None:
        os.chmod(path, mode)

    def remove(self, path: str) -> None:
        os.unlink(path)

    def rename(self, old: str, new: str) -> None:
        if os.path.exists(new):
            raise OSError("target exists")
        os.rename(old, new)

    def posix_rename(self, old: str, new: str) -> None:
        os.replace(old, new)

    def open(self, path: str, mode: str = "r"):
        return _LocalFileHandle(open(path, self.MODES[mode]))

    def close(self) -> None:
        pass


class _SimSession:
    def __init__(self, fleet: "SimNvswFleet", switch: SimulatedNvswSwitch) -> None:
        self.fleet = fleet
        self.switch = switch
        self._sftp = _LocalSftp(switch)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def close(self) -> None:
        pass

    def sftp(self) -> _LocalSftp:
        if not self.switch.up():
            raise ssh.SshError("CONNECT_FAILED")
        return self._sftp

    def run(self, command: str, *, stdin: bytes = b"", timeout: float = 60):
        self.fleet.commands.append((self.switch.hostname, command))
        return self.switch.run(
            command, stdin=stdin, timeout=timeout,
            http_root=self.fleet.http_root, peers=self.fleet.by_addr,
        )


class SimNvswFleet:
    def __init__(self, switches: list[SimulatedNvswSwitch], http_root: Path) -> None:
        self.by_host = {s.hostname: s for s in switches}
        self.by_addr = {s.address: s for s in switches}
        self.http_root = http_root
        self.commands: list[tuple[str, str]] = []
        self.password_logins: list[str] = []

    def dir_for(self, device) -> str:
        return str(self.by_host[device.hostname].home)

    def ping_run(self, argv, **_kwargs):
        sw = self.by_addr.get(argv[-1])
        rc = 0 if (sw is not None and sw.up()) else 1
        return subprocess.CompletedProcess(argv, rc, b"", b"")

    def tcp(self, address: str, **_kwargs) -> bool:
        sw = self.by_addr.get(address)
        return bool(sw is not None and sw.up())

    def connector_for(self, credentials):
        def connect(device, method: str):
            sw = self.by_host[device.hostname]
            if not sw.up():
                raise ssh.SshError("CONNECT_FAILED")
            if method == "key":
                blob = credentials.key.get_base64()
                if not sw.key_allowed(blob):
                    raise ssh.SshError("AUTH_REJECTED")
                return _SimSession(self, sw)
            if method == "password":
                self.password_logins.append(sw.hostname)
                if credentials.password != sw.login_password:
                    raise ssh.SshError("PASSWORD_REJECTED")
                return _SimSession(self, sw)
            raise ValueError(f"unknown auth method: {method}")
        return connect


class NvswInitialSetupAndBug15Tests(unittest.TestCase):
    """Direct tests for P11 §4.2 #1 NVSW initial-setup, BUG-15 jump known_hosts, and REQ23 CLI."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _load_module("wt22_2c_initial_setup", IB_INIT_SCRIPT)

    def test_nvsw_desired_and_incremental_commands_use_ip_address_and_gateway_not_ipv4(self) -> None:
        nvl_dev = self.app.Device(
            "nvlsw-102-r02rack06-sw01", "nvl", "192.0.2.42", "192.0.2.42/22",
            "192.0.2.1", "02:00:00:5f:1b:92", "", "", "eth0",
        )
        cmds = self.app.desired_commands(nvl_dev)
        self.assertIn(["nv", "set", "interface", "eth0", "ip", "address", "192.0.2.42/22"], cmds)
        self.assertIn(["nv", "set", "interface", "eth0", "ip", "gateway", "192.0.2.1"], cmds)
        self.assertIn(["nv", "set", "interface", "eth0", "link", "state", "up"], cmds)
        self.assertIn(["nv", "set", "interface", "eth0", "type", "eth"], cmds)
        # Never emit IB's ipv4/ipv6 sub-tree or force eth1 up when eth1 is unconfigured on NVSW!
        flat = "\n".join(" ".join(c) for c in cmds)
        self.assertNotIn("ipv4", flat)
        self.assertNotIn("ipv6", flat)
        self.assertNotIn("eth0-1 link state up", flat)
        for c in cmds:
            self.assertEqual(c, self.app.ib_command_argv(c))

        # Parse real nvsw.log unconfigured readback (eth0-1 ACLs + eth1 link state down)
        inc = self.app._management_network_commands(nvl_dev, REAL_NVSW_UNCONFIGURED_COMMANDS)
        self.assertIn(["nv", "set", "interface", "eth0", "ip", "address", "192.0.2.42/22"], inc)
        self.assertIn(["nv", "set", "interface", "eth0", "ip", "gateway", "192.0.2.1"], inc)
        self.assertIn(["nv", "set", "system", "hostname", "nvlsw-102-r02rack06-sw01"], inc)
        self.assertFalse(any("ipv4" in c for c in inc))

        # Post-apply verification passes with NVSW ip address / ip gateway + eth1 link state down
        applied_readback = (
            REAL_NVSW_UNCONFIGURED_COMMANDS
            + "nv set interface eth0 ip address 192.0.2.42/22\n"
            + "nv set interface eth0 ip gateway 192.0.2.1\n"
            + "nv set interface eth0 link state up\n"
            + "nv set system hostname nvlsw-102-r02rack06-sw01\n"
        )
        verified_state = self.app._verify_management_network_state(nvl_dev, applied_readback)
        self.assertEqual(verified_state.eth0_addresses, ("192.0.2.42/22",))
        self.assertEqual(verified_state.eth0_gateways, ("192.0.2.1",))
        self.assertFalse(self.app.base_stage_needed(nvl_dev, verified_state, False))
        # Owned pending diff also accepts NVSW ip address / gateway setters
        pending = (
            "nv set interface eth0 ip address 192.0.2.42/22\n"
            "nv set interface eth0 ip gateway 192.0.2.1\n"
        )
        self.assertEqual(2, self.app._validate_owned_pending(nvl_dev, pending))

    def test_load_devices_nvl_filters_nvl_only_and_preserves_devices_csv_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt22-2c-nvl-csv-") as td:
            csv_path = Path(td) / "02-devices_config.csv"
            csv_path.write_text(
                "\n".join([
                    CSV_V2_HEADER,
                    _csv_row("ibsw-01", "ib", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11", "ztp", "MT26000001"),
                    _csv_row("nvlsw-01", "nvl", "192.0.2.21", "24", "192.0.2.1", "02:00:00:00:00:21", "ztp", "MT26000002"),
                    _csv_row("oob-jump01", "eth_jump", "192.0.2.250", "24", "192.0.2.1", "02:00:00:00:00:fe", "", ""),
                    "ufm-01,server_ufm,na,192.0.2.200,24,192.0.2.1,02:00:00:00:00:c8",
                ]) + "\n",
                encoding="utf-8",
            )
            nvl_devs, eth_devs = self.app.load_devices(csv_path, target_type="nvl")
            self.assertEqual(list(nvl_devs.keys()), ["nvlsw-01"])
            self.assertEqual(nvl_devs["nvlsw-01"].dev_type, "nvl")
            self.assertIn("oob-jump01", eth_devs)
            # Static parity check against tools/devices_csv.py registered extensions
            self.assertEqual(
                frozenset(self.app._BUILTIN_REGISTERED_EXTENSION_COLUMNS),
                frozenset(devices_csv.REGISTERED_EXTENSION_COLUMNS),
            )

    def test_bug15_jump_known_hosts_resolves_from_validated_eth_user_and_blocks_unsafe_paths(self) -> None:
        # 1) Path derivation & validation
        self.assertEqual("/home/cumulus/.ssh/known_hosts", self.app.jump_known_hosts_path("cumulus"))
        self.assertEqual("/home/netops/.ssh/known_hosts", self.app.jump_known_hosts_path("netops"))
        self.assertEqual("/root/.ssh/known_hosts", self.app.jump_known_hosts_path("root"))
        for bad_user in ("", "../etc", "a/b", "-bad", "user space", "root;id"):
            with self.subTest(bad_user=bad_user):
                with self.assertRaises(self.app.SetupError):
                    self.app.jump_known_hosts_path(bad_user)

        # 2) Read-only Ethernet argv allowlist accepts validated user's known_hosts, blocks arbitrary paths
        cmd_ok = ["ssh-keygen", "-l", "-F", "203.0.113.2", "-f", "/home/netops/.ssh/known_hosts"]
        self.assertEqual(cmd_ok, self.app.ethernet_command_argv(cmd_ok))
        for bad_kh in ("/tmp/known_hosts", "/home/../etc/passwd", "/var/lib/known_hosts"):
            with self.assertRaises(self.app.SetupError):
                self.app.ethernet_command_argv(["ssh-keygen", "-l", "-F", "203.0.113.2", "-f", bad_kh])

        # 3) _host_key_task_gate & remove_jump_known_hosts_entries work for non-cumulus --eth-user=netops
        #    ONLY when apply=True and warning path matches jump_known_hosts_path(eth_user)
        paths_lib = self.app._import_tools("tools.login_path")
        ib_dev = self.app.Device("nvlsw-01", "nvl", "203.0.113.2", "203.0.113.2/24", "203.0.113.1",
                                 "02:00:00:00:00:21", "", "", "eth0")
        jump_dev = self.app.Device("oob-jump01", "eth_jump", "192.0.2.250", "192.0.2.250", "", "",
                                   "", "", "eth0", (), (), (paths_lib.JumpCandidate("192.0.2.250", "JUMP_ETH0"),))
        route = paths_lib.Route("nvlsw-01", "jump", "JUMP_LINK", "oob-jump01", "swp1", None)
        target = self.app.Target(ib_dev, jump_dev, "swp1", "eth0", route=route)
        neighbor = self.app.Neighbor("fe80::200:ff:fe00:21", "vlan10", "02:00:00:00:00:21")
        task = self.app.PreparedIBTask(target, neighbor, SENTINEL, False)

        change_netops = paths_lib.HostKeyChange(
            "203.0.113.2", "ED25519", "SHA256:" + "B" * 43,
            "/home/netops/.ssh/known_hosts", (4,), "jump", "oob-jump01",
        )
        # Read-only mode (apply=False) refuses removal
        with self.assertRaises(self.app.SetupError):
            self.app._host_key_task_gate(task, change_netops, eth_user="netops", apply=False)
        # Mismatched user vs warning path refuses removal
        with self.assertRaises(self.app.SetupError):
            self.app._host_key_task_gate(task, change_netops, eth_user="cumulus", apply=True)
        # Matching validated --eth-user=netops + apply=True passes gate & executes ssh-keygen on /home/netops/.ssh/known_hosts
        self.app._host_key_task_gate(task, change_netops, eth_user="netops", apply=True)
        seen_eth_cmds: list[list[str]] = []
        seen_outer: list[list[str]] = []

        def fake_eth(_dev, user, _pw, cmd, _to):
            self.assertEqual(user, "netops")
            seen_eth_cmds.append(list(cmd))
            return "# Host 203.0.113.2 found: line 4\n203.0.113.2 ED25519 SHA256:" + "A" * 43 + "\n"

        def fake_interactive(cmd, _resp, _to):
            seen_outer.append(list(cmd))
            return self.app.SessionResult(
                "Original contents retained as /home/netops/.ssh/known_hosts.old\n", 0,
            )

        with mock.patch.object(self.app, "run_on_ethernet", side_effect=fake_eth), \
             mock.patch.object(self.app, "interactive_run", side_effect=fake_interactive), \
             mock.patch.object(self.app, "_jump_control_path_for", return_value=None):
            receipt = self.app.remove_jump_known_hosts_entries(
                task, change_netops, eth_user="netops", apply=True, timeout=5,
            )
        self.assertEqual(receipt.lines, (4,))
        self.assertTrue(receipt.old_file)
        self.assertEqual(
            seen_eth_cmds[0],
            ["ssh-keygen", "-l", "-F", "203.0.113.2", "-f", "/home/netops/.ssh/known_hosts"],
        )
        self.assertIn("/home/netops/.ssh/known_hosts", " ".join(seen_outer[0]))

    def test_initial_setup_cli_req23_jobs_allow_abbrev_and_standalone_leaf_copy(self) -> None:
        # 1) --help zero side effects, --jobs documented, no -v/--verbose/--force/--generate-json-only
        with tempfile.TemporaryDirectory(prefix="wt22-2c-init-cli-") as td:
            cwd = Path(td)
            res = subprocess.run(
                [sys.executable, "-B", str(NVL_INIT_LINK), "--help"],
                cwd=cwd, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            self.assertIn("--jobs", res.stdout)
            self.assertIn("--project-dir", res.stdout)
            self.assertIn("--device-type", res.stdout)
            self.assertNotIn("--generate-json-only", res.stdout)
            self.assertNotIn("--verbose", res.stdout)
            self.assertFalse(list(cwd.iterdir()), "--help must leave zero files")

            # Static parity check on shared CLI parameter descriptions
            self.assertIn(cli_args.CLI_PARAMETER_SPECS["jobs"].summary, res.stdout.replace("\n", ""))

            # allow_abbrev=False & retired flags exit 2
            for bad_argv in (["--proj", str(cwd)], ["-v"], ["--generate-json-only"], ["--jobs", "17"]):
                bad = subprocess.run(
                    [sys.executable, "-B", str(NVL_INIT_LINK), *bad_argv],
                    cwd=cwd, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(2, bad.returncode, f"{bad_argv} must exit 2: {bad.stderr}")

        # 2) Standalone zero-external-dependency Leaf copy (no tools/ for --help/--version; stdlib Leaf tools/ without PyYAML/openpyxl/cli_args/devices_csv for --plan)
        with tempfile.TemporaryDirectory(prefix="wt22-2c-leaf-copy-") as td:
            leaf_dir = Path(td)
            copied_script = leaf_dir / "initial-setup.py"
            shutil.copyfile(IB_INIT_SCRIPT, copied_script)
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(leaf_dir),
                "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
                "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            # Single-file copy with NO tools/ directory at all supports --help and --version cleanly
            for flag in ("--help", "--version"):
                bare_res = subprocess.run(
                    [sys.executable, "-I", "-B", str(copied_script), flag],
                    cwd=leaf_dir, env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(0, bare_res.returncode, bare_res.stderr)

            leaf_tools = leaf_dir / "tools"
            leaf_tools.mkdir()
            for stdlib_tool in ("device_identity.py", "credentials_fd.py", "inventory_subset.py",
                                "hostname_ranges.py", "login_path.py"):
                shutil.copyfile(TOOLS_DIR / stdlib_tool, leaf_tools / stdlib_tool)
            csv_content = "\n".join([
                CSV_V2_HEADER,
                _csv_row("nvlsw-pod01-r01rack01-sw01", "nvl", "192.0.2.41", "24", "192.0.2.1", "02:00:00:00:00:41", "ztp", "MT2619606D3F"),
                _csv_row("ibsw-pod01-r01-sw01", "ib", "192.0.2.51", "24", "192.0.2.1", "02:00:00:00:00:51", "initial-setup", ""),
                _csv_row("eth-pod01-r01rack01-tor01", "eth_jump", "192.0.2.250", "24", "192.0.2.1", "02:00:00:00:00:fe", "", ""),
            ]) + "\n"
            (leaf_dir / "02-devices_config.csv").write_text(csv_content, encoding="utf-8")
            (leaf_dir / "nvsw.csv").write_text(csv_content, encoding="utf-8")
            _save_xlsx(
                leaf_dir / "p2p.xlsx",
                [(
                    "Intra-Rack",
                    [
                        ["Hostname", "Port", "Hostname", "Port"],
                        ["nvlsw-*-r*rack*-sw01", "mgmt", "eth-*-r*rack*-tor01", "1"],
                    ],
                )],
            )
            plan_res = subprocess.run(
                [sys.executable, "-I", "-B", str(copied_script), "--project-dir", str(leaf_dir), "--plan", "--jobs", "2"],
                cwd=leaf_dir, env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(0, plan_res.returncode, plan_res.stderr + plan_res.stdout)
            self.assertIn("nvlsw-pod01-r01rack01-sw01", plan_res.stdout)
            self.assertNotIn("ibsw-pod01-r01-sw01", plan_res.stdout)
            self.assertIn("nv set interface eth0 ip address 192.0.2.41/24", plan_res.stdout)
            self.assertIn("nv set interface eth0 ip gateway 192.0.2.1", plan_res.stdout)
            self.assertNotIn("ipv4", plan_res.stdout)


class NvswUpgradeContractAndPureSnTests(unittest.TestCase):
    """Direct tests for P11 §4.2 #2 & #3 NVSW image/firmware contracts and REQ24/REQ25 pure-SN gate."""

    def test_parse_system_image_state_supports_real_nvsw_and_ib_hierarchical_partitions(self) -> None:
        state = contract.parse_system_image_state(REAL_NVSW_SYSTEM_IMAGE.encode("ascii"))
        self.assertEqual(state["current"], "2")
        self.assertEqual(state["next"], "2")
        self.assertEqual(state["slots"], {"1": "nvos-25.03.1015", "2": "nvos-25.02.4354"})
        self.assertEqual(state["conflicts"], ())
        self.assertEqual(state["ambiguous_lines"], ())
        decision, target_slot, _reason = contract.decide_bios_auto_image_cleanup(state)
        self.assertEqual((decision, target_slot), ("UNINSTALL", "1"))

        # Single-partition hierarchical output with issu-status: no-issu -> SKIP
        single_hier = (
            "             operational    \n"
            "-----------  ---------------\n"
            "current      1              \n"
            "next         1              \n"
            "issu-status  no-issu        \n"
            "partition1                  \n"
            "  build-id   nvos-25.02.4354\n"
        ).encode("ascii")
        st_single = contract.parse_system_image_state(single_hier)
        self.assertEqual(("SKIP", None), contract.decide_bios_auto_image_cleanup(st_single)[:2])

        # Post-install staged state (current=2, next=1) -> parsed cleanly without false parse error, HOLD for cleanup
        staged_next = (
            "            operational    \n"
            "----------  ---------------\n"
            "current     2              \n"
            "next        1              \n"
            "partition1                 \n"
            "  build-id  nvos-25.03.1015\n"
            "partition2                 \n"
            "  build-id  nvos-25.02.4354\n"
        ).encode("ascii")
        st_staged = contract.parse_system_image_state(staged_next)
        self.assertEqual(st_staged["current"], "2")
        self.assertEqual(st_staged["next"], "1")
        self.assertEqual(st_staged["conflicts"], ())
        self.assertEqual("HOLD", contract.decide_bios_auto_image_cleanup(st_staged)[0])

    def test_nvsw_upgrade_policy_and_step_rendering_os_bios_and_single_entry_cpld1(self) -> None:
        global_nvl = {
            "schema_version": 2,
            "common": {
                "mgmt": {
                    "http": {
                        "status": "enabled",
                        "address": "192.0.2.10",
                        "port": 8080,
                        "http_root": "/var/www/html",
                    }
                }
            },
            "switches": [{
                "nvl": {
                    "version": "25.02.4354",
                    "upgrade": {
                        "package_dir": "/var/www/html",
                        "packages": {
                            "os": {
                                "sub_dir": "image",
                                "files": [
                                    {"file": "nvos-amd64-25.02.4282.bin", "version": "25.02.4282"},
                                    {"file": "nvos-amd64-25.02.4354.bin", "version": "25.02.4354"},
                                ],
                            },
                            "bios": {
                                "sub_dir": "firmware",
                                "file": "0ACTV_00.01.022.fwpkg",
                                "version": "0ACTV_00.01.022",
                            },
                            "cpld": {
                                "sub_dir": "firmware",
                                "file": "CPLD000420_REV0400_CPLD000419_REV0600_CPLD000418_REV0400.vme",
                            },
                            "ssd": {"version": "CE00A474"},
                        },
                    },
                }
            }],
        }
        policy = contract.normalize_upgrade(
            global_nvl, selected=("os", "bios", "cpld"), method="http", family="nvl",
        )
        self.assertEqual(policy.family, "nvl")
        self.assertIsNotNone(policy.cpld_package)
        self.assertIsNone(policy.cpld_refresh)
        self.assertEqual(
            dict(policy.cpld_targets),
            {"CPLD000418": "REV0400", "CPLD000419": "REV0600", "CPLD000420": "REV0400"},
        )

        # Reject IB's dual burn+refresh .vme schema on NVSW!
        bad_dual = json.loads(json.dumps(global_nvl))
        bad_dual["switches"][0]["nvl"]["upgrade"]["packages"]["cpld"] = {
            "sub_dir": "firmware",
            "burn": {"file": "FUI0001_BURN_CPLD000420_REV0400.vme"},
            "refresh": {"file": "FUI0001_REFRESH_CPLD000420_REV0400.vme"},
        }
        with self.assertRaises(ValueError):
            contract.normalize_upgrade(bad_dual, selected=("cpld",), method="local", family="nvl")

        # Pure-SN NVSW device renders NVSW OS & single-entry CPLD1 scripts cleanly
        sn_dev = contract.InventoryDevice("nvlsw-r01-sw01", "192.0.2.41", "", sn="MT2619606D3F")
        os_step = comp.render_declared_step(
            policy, sn_dev, component="os", package_index=1, run_id="run-nvsw-1", method="local",
        )
        self.assertIn('nv action fetch system image "file://${IBSW_LOCAL_PACKAGE}"', os_step.script)
        self.assertNotIn("fetch system image files", os_step.script)
        self.assertIn('nv action install system image files "$IBSW_PACKAGE_FILE" reboot no', os_step.script)
        self.assertIn("nv action reboot system", os_step.script)

        cpld_step = comp.render_declared_step(
            policy, sn_dev, component="cpld", package_index=0, run_id="run-nvsw-1", method="local",
        )
        self.assertIn('nv action fetch platform firmware CPLD1 "file://${IBSW_LOCAL_PACKAGE}"', cpld_step.script)
        self.assertIn('nv action install platform firmware CPLD1 files "$IBSW_PACKAGE_FILE" force skip-version-check', cpld_step.script)
        self.assertNotIn("IBSW_REFRESH_FILE", cpld_step.script)
        self.assertNotIn("CPLD_REFRESH", cpld_step.script)

        # Read-only BMC/FPGA/EROT extraction from real nvsw.log firmware table (never flashed)
        ro_fw = contract.parse_readonly_firmware_info(REAL_NVSW_FIRMWARE.encode("ascii"))
        self.assertEqual(ro_fw["BMC"], "88.0002.1962")
        self.assertEqual(ro_fw["FPGA"], "0.24")
        self.assertEqual(ro_fw["EROT"], "01.04.0031.0000_n04")
        self.assertEqual(ro_fw["EROT-CPU"], "01.04.0031.0000_n04")
        slots = ib.cpld_slots(REAL_NVSW_FIRMWARE.encode("ascii"))
        self.assertEqual(
            slots,
            (
                ("CPLD1", "CPLD000420", "REV0300"),
                ("CPLD2", "CPLD000419", "REV0500"),
                ("CPLD3", "CPLD000418", "REV0300"),
            ),
        )
        self.assertTrue(comp._cpld_upgrade_needed(policy, slots))

    def test_req24_req25_pure_sn_inventory_gate_and_three_mode_ssh_identity_check(self) -> None:
        global_txt = "schema_version: 2\nswitches:\n- ib:\n    version: '25.03.1015'\n"
        csv_txt = "\n".join([
            CSV_V2_HEADER,
            # Case 1: pure-SN (eth0_mac empty/na, sn present) -> admitted!
            _csv_row("ib-sn-only", "ib", "192.0.2.11", "24", "192.0.2.1", "na", "ztp", "mt2619606d3f"),
            # Case 2: MAC-only -> admitted!
            _csv_row("ib-mac-only", "ib", "192.0.2.12", "24", "192.0.2.1", "02:00:00:00:00:12", "ztp", ""),
            # Case 3: MAC + SN -> admitted!
            _csv_row("ib-both", "ib", "192.0.2.13", "24", "192.0.2.1", "02:00:00:00:00:13", "ztp", "MT2625J00NGF"),
            # Case 4: neither MAC nor SN -> blocked with ETH0_MAC_MISSING!
            _csv_row("ib-neither", "ib", "192.0.2.14", "24", "192.0.2.1", "na", "ztp", "na"),
            # Case 5: invalid SN -> blocked with SN_INVALID!
            _csv_row("ib-bad-sn", "ib", "192.0.2.15", "24", "192.0.2.1", "na", "ztp", "ab"),
        ]) + "\n"
        snap = contract.snapshot_inventory(csv_txt, global_txt)
        self.assertEqual([d.hostname for d in snap.devices], ["ib-sn-only", "ib-mac-only", "ib-both"])
        self.assertEqual((snap.devices[0].mac, snap.devices[0].sn), ("", "MT2619606D3F"))
        self.assertEqual((snap.devices[1].mac, snap.devices[1].sn), ("02:00:00:00:00:12", ""))
        self.assertEqual((snap.devices[2].mac, snap.devices[2].sn), ("02:00:00:00:00:13", "MT2625J00NGF"))
        blocked_map = {b.hostname: b.reasons for b in snap.blocked_devices}
        self.assertEqual(blocked_map["ib-neither"], ("ETH0_MAC_MISSING",))
        self.assertEqual(blocked_map["ib-bad-sn"], ("SN_INVALID",))

        # Duplicate SN across CSV fails closed at batch level
        dup_csv = "\n".join([
            CSV_V2_HEADER,
            _csv_row("ib-01", "ib", "192.0.2.11", "24", "192.0.2.1", "na", "ztp", "MT2619606D3F"),
            _csv_row("nvl-01", "nvl", "192.0.2.21", "24", "192.0.2.1", "na", "ztp", "MT2619606D3F"),
        ]) + "\n"
        with self.assertRaises(ValueError):
            contract.snapshot_inventory(dup_csv, global_txt)

        # SSH check_identity 3-mode verification against real nvsw.log platform output
        d_sn = snap.devices[0]
        items_sn_ok = {
            "identity": (0, b"ib-sn-only\n02:00:00:5f:1b:92\n", b""),
            "platform": (0, REAL_NVSW_PLATFORM.encode("ascii"), b""),
        }
        ib.check_identity(items_sn_ok, d_sn)

        # Wrong SN in sn-only mode -> DEVICE_IDENTITY_MISMATCH
        items_sn_wrong = {
            "identity": (0, b"ib-sn-only\n02:00:00:5f:1b:92\n", b""),
            "platform": (0, REAL_NVSW_PLATFORM.replace("MT2619606D3F", "MT9999999999").encode("ascii"), b""),
        }
        with self.assertRaises(ib.DeviceError) as cm:
            ib.check_identity(items_sn_wrong, d_sn)
        self.assertEqual(cm.exception.code, "DEVICE_IDENTITY_MISMATCH")

        # Dual MAC + SN mode: BOTH must match!
        d_both = contract.InventoryDevice("ib-both", "192.0.2.13", "02:00:00:00:00:13", sn="MT2619606D3F")
        items_both_ok = {
            "identity": (0, b"ib-both\n02:00:00:00:00:13\n", b""),
            "platform": (0, REAL_NVSW_PLATFORM.encode("ascii"), b""),
        }
        ib.check_identity(items_both_ok, d_both)
        # MAC matches, SN mismatches -> DEVICE_IDENTITY_MISMATCH
        with self.assertRaises(ib.DeviceError):
            ib.check_identity({**items_both_ok, "platform": items_sn_wrong["platform"]}, d_both)
        # SN matches, MAC mismatches -> DEVICE_IDENTITY_MISMATCH
        with self.assertRaises(ib.DeviceError):
            ib.check_identity({"identity": (0, b"ib-both\n02:00:00:00:00:99\n", b""),
                               "platform": items_both_ok["platform"]}, d_both)


class SingleTierRackRelayDirectTests(unittest.TestCase):
    """Direct tests for Y22-3 SingleTierRackRelayScheduler (1st-hop lowest physical index, fanout<=8, no 2nd tier)."""

    def test_single_tier_scheduler_picks_lowest_physical_index_enforces_fanout8_and_forbids_2nd_tier(self) -> None:
        # CSV order deliberately scrambled: sw03, sw02, sw01..sw11 -> sw01 MUST be chosen as sole 1st-hop!
        rack_hosts = [f"nvlsw-102-r02rack06-sw{i:02d}" for i in (3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11)]
        groups = {
            "102-r02rack06@eth-102-r02rack06-tor01": rack_hosts,
            dist.UNKNOWN_GROUP: ["nvlsw-bench-unmapped-01", "nvlsw-bench-unmapped-02"],
        }
        gate = dist.ServerGate(cap=4)
        sched = ib.SingleTierRackRelayScheduler(groups, gate, fanout=8, max_transfers=32)

        # Round 1: sw01 (lowest physical index in rack) + @unknown switches pull directly from SERVER;
        # sw02..sw11 wait for sw01 and NEVER pull from @unknown or each other.
        started1 = sched.assignments(0.0)
        self.assertEqual(
            started1,
            [
                ("nvlsw-102-r02rack06-sw01", dist.SERVER),
                ("nvlsw-bench-unmapped-01", dist.SERVER),
                ("nvlsw-bench-unmapped-02", dist.SERVER),
            ],
        )
        # @unknown switches finish -> NEVER become relay sources for any rack or each other
        sched.finished("nvlsw-bench-unmapped-01", True)
        sched.finished("nvlsw-bench-unmapped-02", True)
        self.assertEqual(sched.assignments(1.0), [])

        # sw01 finishes server pull -> up to 8 followers start SCP from sw01 (2 remaining wait for fanout=8)
        sched.finished("nvlsw-102-r02rack06-sw01", True)
        started2 = sched.assignments(2.0)
        self.assertEqual(len(started2), 8)
        self.assertTrue(all(src == "nvlsw-102-r02rack06-sw01" for _rcv, src in started2))
        first_follower = started2[0][0]

        # Even if first_follower finishes early, NO 2nd-tier promotion: only 1 new slot opens on sw01 (not +8)!
        sched.finished(first_follower, True)
        started3 = sched.assignments(3.0)
        self.assertEqual(len(started3), 1)
        self.assertEqual(started3[0][1], "nvlsw-102-r02rack06-sw01")

        # Finish remaining followers -> rack group becomes releasable with all 11 switches
        for rcv, _src in started2[1:] + started3:
            sched.finished(rcv, True)
        started4 = sched.assignments(4.0)
        self.assertEqual(len(started4), 1)
        self.assertEqual(started4[0][1], "nvlsw-102-r02rack06-sw01")
        sched.finished(started4[0][0], True)

        rel = sched.releasable()
        self.assertIn("102-r02rack06@eth-102-r02rack06-tor01", rel)
        released_hosts = set()
        for grp in rel:
            released_hosts.update(sched.release(grp))
        self.assertEqual(released_hosts, set(rack_hosts) | {"nvlsw-bench-unmapped-01", "nvlsw-bench-unmapped-02"})
        self.assertTrue(sched.done())

    def test_first_hop_failure_falls_back_directly_to_server_without_promoting_sw02(self) -> None:
        groups = {
            "102-r01@eth-102-r01-tor01": [
                "nvlsw-102-r01-sw01", "nvlsw-102-r01-sw02", "nvlsw-102-r01-sw03",
            ],
        }
        gate = dist.ServerGate(cap=4)
        sched = ib.SingleTierRackRelayScheduler(groups, gate, fanout=8, max_transfers=32, retries=0)
        self.assertEqual(sched.assignments(0.0), [("nvlsw-102-r01-sw01", dist.SERVER)])
        # First-hop sw01 fails server pull -> sw02 and sw03 fall back directly to SERVER (sw02 NOT promoted!)
        sched.finished("nvlsw-102-r01-sw01", False, reason="DISTRIBUTION_HTTP_FAILED")
        fallback = sched.assignments(1.0)
        self.assertEqual(
            fallback,
            [("nvlsw-102-r01-sw02", dist.SERVER), ("nvlsw-102-r01-sw03", dist.SERVER)],
        )
        sched.finished("nvlsw-102-r01-sw02", True)
        sched.finished("nvlsw-102-r01-sw03", True)
        released = []
        for grp in sched.releasable():
            released.extend(sched.release(grp))
        self.assertEqual(set(released), {"nvlsw-102-r01-sw02", "nvlsw-102-r01-sw03"})
        self.assertIn("nvlsw-102-r01-sw01", sched.failed)


class NvswBringupMultiScriptWorkflowTests(unittest.TestCase):
    """End-to-end workflow tests across nvlink/bringup/upgrade/upgrade.py, upgrade.sh, p2p_standardize, and ibsw_*."""

    def test_upgrade_cli_req23_flags_retired_force_and_shell_wrapper(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt22-2c-upg-cli-") as td:
            cwd = Path(td)
            for entry_cmd in (
                [sys.executable, "-B", str(NVL_UPG_LINK), "--help"],
                ["bash", str(IB_UPG_SH), "--help"],
            ):
                res = subprocess.run(entry_cmd, cwd=cwd, capture_output=True, text=True, timeout=20)
                self.assertEqual(0, res.returncode, res.stderr)
                for flag in ("--project-dir", "--allow-unhealthy", "--all-components", "--global-file", "--device-type"):
                    self.assertIn(flag, res.stdout)
                self.assertNotIn("--verbose", res.stdout)
                self.assertFalse(list(cwd.iterdir()))

            # Retired --force, -v, --verbose, and prefix abbreviation exit 2
            upg_mod = _load_module("wt22_2c_upgrade_cli", IB_UPG_SCRIPT)
            for bad_argv, hint in (
                (["--force"], "--allow-unhealthy"),
                (["-v"], "verbose"),
                (["--verbose"], "verbose"),
                (["--allow-unhealth"], "unrecognized"),
            ):
                out = io.StringIO()
                with contextlib.redirect_stderr(out):
                    try:
                        rc = upg_mod.run(bad_argv, out=out)
                    except SystemExit as exc:
                        rc = exc.code
                self.assertEqual(2, rc, f"{bad_argv}: {out.getvalue()}")
                self.assertIn(hint, out.getvalue())

    def test_nvsw_fleet_end_to_end_single_tier_relay_os_bios_cpld1_and_pure_sn_workflow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt22-2c-e2e-") as td:
            base = Path(td)
            proj = base / "project"
            proj.mkdir()
            http = base / "http"
            (http / "image").mkdir(parents=True)
            (http / "firmware").mkdir(parents=True)
            for ver in ("25.02.4282", "25.02.4354"):
                (http / "image" / f"nvos-amd64-{ver}.bin").write_bytes(f"nvos-{ver}\n".encode() * 64)
            (http / "firmware" / "0ACTV_00.01.022.fwpkg").write_bytes(b"bios-payload" * 32)
            cpld_file = "CPLD000420_REV0400_CPLD000419_REV0600_CPLD000418_REV0400.vme"
            (http / "firmware" / cpld_file).write_bytes(b"cpld-whole-group" * 32)

            global_path = proj / "01-global.yaml"
            global_path.write_text(textwrap.dedent(f"""\
                schema_version: 2
                common:
                  mgmt:
                    http:
                      status: enabled
                      address: 192.0.2.10
                      port: 8080
                      http_root: {http}
                switches:
                - ib:
                    version: '25.03.1015'
                - nvl:
                    version: '25.02.4354'
                    upgrade:
                      package_dir: {http}
                      packages:
                        os:
                          sub_dir: image
                          files:
                          - file: nvos-amd64-25.02.4282.bin
                            version: '25.02.4282'
                          - file: nvos-amd64-25.02.4354.bin
                            version: '25.02.4354'
                        bios:
                          sub_dir: firmware
                          file: 0ACTV_00.01.022.fwpkg
                          version: 0ACTV_00.01.022
                        cpld:
                          sub_dir: firmware
                          file: {cpld_file}
                        ssd:
                          version: CE00A474
            """), encoding="utf-8")

            # Intra-Rack workbook: Rack 1 has sw01..sw04 (canary=sw01 or skip-canary tests sw01->sw02..sw04 relay),
            # plus 1 unmapped NVSW (@unknown -> direct server pull) and 1 IB row (ignored by NVSW upgrade!).
            _save_xlsx(
                proj / "p2p.xlsx",
                [(
                    "Intra-Rack",
                    [
                        ["Hostname", "Port", "Hostname", "Port"],
                        ["nvlsw-*-r*rack*-sw01", "mgmt", "eth-*-r*rack*-tor01", "1"],
                        ["nvlsw-*-r*rack*-sw02", "mgmt", "eth-*-r*rack*-tor01", "2"],
                        ["nvlsw-*-r*rack*-sw03", "mgmt", "eth-*-r*rack*-tor01", "3"],
                        ["nvlsw-*-r*rack*-sw04", "mgmt", "eth-*-r*rack*-tor01", "4"],
                    ],
                )],
            )

            mgmt_key = ssh._sdk().ECDSAKey.generate()
            key_dir = base / "keys"
            key_dir.mkdir(mode=0o700)
            priv, pub = key_dir / "id_mgmt", key_dir / "id_mgmt.pub"
            mgmt_key.write_private_key_file(str(priv))
            priv.chmod(0o600)
            pub.write_text(f"{mgmt_key.get_name()} {mgmt_key.get_base64()} mgmt\n", encoding="utf-8")

            specs = [
                # (hostname, ip, mac_in_csv, real_mac, sn_in_csv, real_sn)
                ("nvlsw-pod01-r01rack01-sw03", "192.0.2.43", "na", "02:00:00:00:00:43", "MT2619606D03", "MT2619606D03"),  # pure-SN!
                ("nvlsw-pod01-r01rack01-sw01", "192.0.2.41", "02:00:00:00:00:41", "02:00:00:00:00:41", "MT2619606D01", "MT2619606D01"),  # MAC+SN 1st-hop!
                ("nvlsw-pod01-r01rack01-sw02", "192.0.2.42", "02:00:00:00:00:42", "02:00:00:00:00:42", "", ""),  # MAC-only!
                ("nvlsw-pod01-r01rack01-sw04", "192.0.2.44", "na", "02:00:00:00:00:44", "MT2619606D04", "MT2619606D04"),  # pure-SN!
                ("nvlsw-unmapped-lab-sw01", "192.0.2.49", "na", "02:00:00:00:00:49", "MT2619606D49", "MT2619606D49"),  # @unknown pure-SN!
            ]
            csv_lines = [
                CSV_V2_HEADER,
                _csv_row("ibsw-ignored-01", "ib", "192.0.2.91", "24", "192.0.2.1", "02:00:00:00:00:91", "ztp", ""),
            ]
            switches: list[SimulatedNvswSwitch] = []
            pins_lines: list[str] = []
            fake_ip = FakeIp()
            fake_ip.on["eth0"] = ("192.0.2.10",)
            for host, ip, csv_mac, real_mac, csv_sn, real_sn in specs:
                csv_lines.append(_csv_row(host, "nvl", ip, "24", "192.0.2.1", csv_mac, "ztp", csv_sn))
                sw = SimulatedNvswSwitch(base / "switches", host, ip, real_mac, real_sn, "25.02.4282")
                switches.append(sw)
                pins_lines.append(f"{ip} {sw.host_key.get_name()} {sw.host_key.get_base64()}")
                fake_ip.routes[ip] = ("eth0", "192.0.2.10")

            (proj / "02-devices_config.csv").write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
            (proj / "nvsw.csv").symlink_to("02-devices_config.csv")
            known_hosts = base / "known_hosts"
            known_hosts.write_text("\n".join(pins_lines) + "\n", encoding="utf-8")
            fleet = SimNvswFleet(switches, http)

            upg_mod = _load_module("wt22_2c_nvsw_upgrade", NVL_UPG_LINK)

            def make_ops(**kwargs):
                return ib.LiveOps(
                    **kwargs,
                    connector=fleet.connector_for(kwargs["credentials"]),
                    ping_run=fleet.ping_run,
                    tcp_probe=fleet.tcp,
                    dir_for=fleet.dir_for,
                )

            out = io.StringIO()
            stdout_json = io.StringIO()
            with mock.patch.object(sys, "argv", [str(NVL_UPG_LINK)]):
                rc = upg_mod.run(
                    [
                        "--project-dir", str(proj),
                        "--global-file", str(global_path),
                        "--all-components",
                        "--skip-canary",
                        "--upgrade", "--yes",
                        "--identity", str(priv),
                        "--management-public-key", str(pub),
                        "--known-hosts", str(known_hosts),
                        "--server-link", "1G",
                        "--progress-seconds", "5",
                        "--json",
                    ],
                    out=out,
                    stdout=stdout_json,
                    password_reader=lambda _p: SENTINEL,
                    ops_factory=make_ops,
                    link_run=fake_ip.run,
                    timings=FAST_TIMINGS,
                )
            self.assertEqual(0, rc, out.getvalue())
            report = json.loads(stdout_json.getvalue())
            self.assertEqual(report["family"], "nvl-sw")
            self.assertEqual(report["counts"], {"UPGRADED": 5})

            # Verify single-tier Rack relay provenance in evidence!
            evidence_match = re.search(r"^evidence:\s*(.+)$", out.getvalue(), re.M)
            self.assertIsNotNone(evidence_match)
            run_dir = Path(evidence_match.group(1).strip())
            os_sources = {}
            bios_sources = {}
            cpld_sources = {}
            for sw in switches:
                dev_ev = run_dir / "devices" / sw.hostname
                os_sources[sw.hostname] = json.loads((dev_ev / "distribution-os-0.json").read_text())["source"]
                bios_sources[sw.hostname] = json.loads((dev_ev / "distribution-bios-0.json").read_text())["source"]
                cpld_sources[sw.hostname] = json.loads((dev_ev / "distribution-cpld-0.json").read_text())["source"]
                # Verify final versions on switch (OS + BIOS + all 3 CPLD slots!)
                self.assertEqual((sw.state / "version").read_text().strip(), "25.02.4354")
                self.assertEqual((sw.state / "bios").read_text().strip(), "0ACTV_00.01.022")
                self.assertEqual((sw.state / "cpld1").read_text().strip(), "CPLD000420_REV0400")
                self.assertEqual((sw.state / "cpld2").read_text().strip(), "CPLD000419_REV0600")
                self.assertEqual((sw.state / "cpld3").read_text().strip(), "CPLD000418_REV0400")

            # sw01 (lowest physical index despite row 2 in CSV!) + @unknown pulled OS from @server;
            # sw02, sw03, sw04 ALL pulled OS from sw01 (1st-tier ONLY, zero 2nd-tier promotion)!
            self.assertEqual(os_sources["nvlsw-pod01-r01rack01-sw01"], "@server")
            self.assertEqual(os_sources["nvlsw-unmapped-lab-sw01"], "@server")
            for follower in ("nvlsw-pod01-r01rack01-sw02", "nvlsw-pod01-r01rack01-sw03", "nvlsw-pod01-r01rack01-sw04"):
                self.assertEqual(os_sources[follower], "nvlsw-pod01-r01rack01-sw01")
            # BIOS & CPLD ALWAYS pulled directly from @server!
            self.assertTrue(all(v == "@server" for v in bios_sources.values()))
            self.assertTrue(all(v == "@server" for v in cpld_sources.values()))

    def test_pure_sn_ib_upgrade_and_mac_sn_mismatch_hold_plus_nvlink_initial_setup_symlink_workflow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt22-2c-ib-sn-wf-") as td:
            base = Path(td)
            proj = base / "project"
            proj.mkdir()
            http = base / "http"
            (http / "image").mkdir(parents=True)
            for ver in ("25.03.1014", "25.03.1015"):
                (http / "image" / f"nvos-amd64-{ver}.bin").write_bytes(f"ib-{ver}\n".encode() * 64)

            (proj / "01-global.yaml").write_text(textwrap.dedent(f"""\
                schema_version: 2
                common:
                  switch:
                    system:
                      dns:
                        server: [192.0.2.53]
                      ntp:
                        server: [192.0.2.123]
                      date-time:
                        timezone: Etc/UTC
                  mgmt:
                    http:
                      status: enabled
                      address: 192.0.2.10
                      port: 8080
                      http_root: {http}
                switches:
                - ib:
                    version: '25.03.1015'
                    system:
                      aaa:
                        user:
                          admin:
                            password: '*'
                    upgrade:
                      package_dir: {http}
                      packages:
                        os:
                          sub_dir: image
                          files:
                          - file: nvos-amd64-25.03.1014.bin
                            version: '25.03.1014'
                          - file: nvos-amd64-25.03.1015.bin
                            version: '25.03.1015'
                - nvl:
                    version: '25.02.4354'
                    system:
                      aaa:
                        user:
                          admin:
                            password: '*'
            """), encoding="utf-8")

            _save_xlsx(
                proj / "p2p.xlsx",
                [(
                    "Intra-Rack",
                    [
                        ["Hostname", "Port", "Hostname", "Port"],
                        ["nvlsw-*-r*rack*-sw01", "mgmt", "eth-*-r*rack*-tor01", "1"],
                    ],
                )],
            )

            mgmt_key = ssh._sdk().ECDSAKey.generate()
            key_dir = base / "keys"
            key_dir.mkdir(mode=0o700)
            priv, pub = key_dir / "id_mgmt", key_dir / "id_mgmt.pub"
            mgmt_key.write_private_key_file(str(priv))
            priv.chmod(0o600)
            pub.write_text(f"{mgmt_key.get_name()} {mgmt_key.get_base64()} mgmt\n", encoding="utf-8")
            (proj / "mgmt-server.pub").write_text(pub.read_text(encoding="utf-8"), encoding="utf-8")
            neutral_dir = proj / "infiniband/bringup/xdr-initial-setup"
            neutral_dir.mkdir(parents=True)
            (neutral_dir / "infra-neutral.conf").write_text("DNS=192.0.2.53\nNTP=192.0.2.123\nTIMEZONE=Etc/UTC\n")

            # ib-sn-ok: pure-SN ZTP switch (eth0_mac=na, sn=MT2625J00001) -> upgrades cleanly!
            # ib-mismatch: MAC matches, but remote SN differs -> REVIEW_REQUIRED DEVICE_IDENTITY_MISMATCH!
            sw_ok = SimulatedNvswSwitch(base / "switches", "ibsw-01", "192.0.2.61", "02:00:00:00:00:61", "MT2625J00001", "25.03.1014")
            sw_bad = SimulatedNvswSwitch(base / "switches", "ibsw-02", "192.0.2.62", "02:00:00:00:00:62", "MT9999999999", "25.03.1014")
            csv_text = "\n".join([
                CSV_V2_HEADER,
                _csv_row("ibsw-01", "ib", "192.0.2.61", "24", "192.0.2.1", "na", "ztp", "MT2625J00001"),
                _csv_row("ibsw-02", "ib", "192.0.2.62", "24", "192.0.2.1", "02:00:00:00:00:62", "ztp", "MT2625J00002"),
                _csv_row("nvlsw-102-r02rack06-sw01", "nvl", "192.0.2.71", "24", "192.0.2.1", "02:00:00:00:00:71", "ztp", "MT2619606D3F"),
                _csv_row("eth-102-r02rack06-tor01", "eth_jump", "192.0.2.250", "24", "192.0.2.1", "02:00:00:00:00:fe", "", ""),
            ]) + "\n"
            (proj / "02-devices_config.csv").write_text(csv_text, encoding="utf-8")
            (proj / "ib.csv").symlink_to("02-devices_config.csv")
            (proj / "nvsw.csv").symlink_to("02-devices_config.csv")

            # 1) Invoke nvlink/bringup/initial-setup/initial-setup.py symlink (--plan + --generate-json)
            init_plan = subprocess.run(
                [
                    sys.executable, "-B", str(NVL_INIT_LINK),
                    "--project-dir", str(proj),
                    "--target-cache", str(base / "nvl-targets.json"),
                    "--report", str(base / "nvl-plan.log"),
                    "--plan",
                ],
                cwd=base, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(0, init_plan.returncode, init_plan.stderr + init_plan.stdout)
            self.assertIn("nvlsw-102-r02rack06-sw01", init_plan.stdout)
            self.assertNotIn("ibsw-01", init_plan.stdout)
            self.assertIn("nv set interface eth0 ip address 192.0.2.71/24", init_plan.stdout)
            self.assertIn("nv set interface eth0 ip gateway 192.0.2.1", init_plan.stdout)
            cache_doc = json.loads((base / "nvl-targets.json").read_text(encoding="utf-8"))
            self.assertEqual(cache_doc["ib_candidate_count"], 1)
            self.assertEqual(cache_doc["targets"][0]["ethernet"]["hostname"], "eth-102-r02rack06-tor01")

            # 2) Invoke infiniband/bringup/xdr-upgrade/upgrade.py on pure-SN + dual-key mismatch IB switches
            known_hosts = base / "known_hosts"
            known_hosts.write_text(
                f"192.0.2.61 {sw_ok.host_key.get_name()} {sw_ok.host_key.get_base64()}\n"
                f"192.0.2.62 {sw_bad.host_key.get_name()} {sw_bad.host_key.get_base64()}\n",
                encoding="utf-8",
            )
            fake_ip = FakeIp()
            fake_ip.on["eth0"] = ("192.0.2.10",)
            fake_ip.routes["192.0.2.61"] = ("eth0", "192.0.2.10")
            fake_ip.routes["192.0.2.62"] = ("eth0", "192.0.2.10")
            fleet = SimNvswFleet([sw_ok, sw_bad], http)
            upg_mod = _load_module("wt22_2c_ib_sn_upgrade", IB_UPG_SCRIPT)

            def make_ops(**kwargs):
                return ib.LiveOps(
                    **kwargs,
                    connector=fleet.connector_for(kwargs["credentials"]),
                    ping_run=fleet.ping_run,
                    tcp_probe=fleet.tcp,
                    dir_for=fleet.dir_for,
                )

            out = io.StringIO()
            stdout_json = io.StringIO()
            with mock.patch.object(sys, "argv", [str(IB_UPG_SCRIPT)]):
                rc = upg_mod.run(
                    [
                        "--project-dir", str(proj),
                        "--os", "--skip-canary", "--upgrade", "--yes",
                        "--identity", str(priv), "--management-public-key", str(pub),
                        "--known-hosts", str(known_hosts), "--server-link", "10G",
                        "--json",
                    ],
                    out=out, stdout=stdout_json,
                    password_reader=lambda _p: SENTINEL,
                    ops_factory=make_ops, link_run=fake_ip.run, timings=FAST_TIMINGS,
                )
            self.assertEqual(3, rc, out.getvalue())
            rep = json.loads(stdout_json.getvalue())
            by_host = {r["hostname"]: r for r in rep["devices"]}
            self.assertEqual(by_host["ibsw-01"]["category"], "UPGRADED")
            self.assertEqual((sw_ok.state / "version").read_text().strip(), "25.03.1015")
            self.assertEqual(by_host["ibsw-02"]["category"], "REVIEW_REQUIRED")
            self.assertEqual(by_host["ibsw-02"]["reason"], "DEVICE_IDENTITY_MISMATCH")
            self.assertEqual((sw_bad.state / "version").read_text().strip(), "25.03.1014")


if __name__ == "__main__":
    unittest.main()

