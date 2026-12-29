#!/usr/bin/env python3
"""v3.1.22 WT-22-2D direct & workflow tests (`P11` `nmx-setup.py` + `helper-info-collect`).

Covers:
1. `nvlink/bringup/nmx-setup/nmx-setup.py` CLI (`REQ23` + `REQ19`):
   - `chmod 755`, `--help` zero side effects, `allow_abbrev=False`, zero `-v/--verbose` (rc=2),
   - `--project-dir` / `-p/--project` mutex + 3-tier `project_loader.resolve_project_dir` fallback,
   - `--devices` (`tools/hostname_ranges.py`), `--leader`, `--connect-timeout`, `--jobs`,
     `--credentials-fd`, `--refresh-host-key`, `--plan`/`--dry-run` (default read-only) vs `--apply`,
     `-y/--yes`, `--json`.
2. Whole-Rack / NVLink domain read-only preflight & state machine:
   - Single existing healthy leader (`nmx-controller` `ok` + `CONTROL_PLANE_STATE_CONFIGURED` and
     `nmx-telemetry` `ok`) -> idempotent reuse with 0 writes even under `--devices` subset + `--apply -y`;
   - Multiple conflicting leaders in same rack -> fail closed (rc=1) with conflict report and 0 writes;
   - Existing enabled leader that is unhealthy (`CONTROL_PLANE_STATE_UNCONFIGURED`) or conflicts with
     explicit `--leader` -> fail closed (rc=1) with 0 writes;
   - External leader in NVLink domain (`nmxc-conn up` while all rack CSV switches have cluster disabled)
     -> fail closed (rc=1) with 0 writes;
   - All rack switches unconfigured & identity-verified (`eth0_mac`, `sn`, `mac+sn` cross-check) ->
     `--plan` does 0 writes; `--apply -y` selects lowest-index physical switch (`sw01`, not `sw10`/`sw02`)
     or validated `--leader`, configures `cluster` + `fm_config` + manager ports, saves config, and polls
     until `nmx-controller` reaches `ok` + `CONTROL_PLANE_STATE_CONFIGURED` and `nmx-telemetry` reaches `ok`.
3. Multi-script workflow (`01-a-setup.py` -> `nvlink/bringup/nmx-setup/project-files` -> `nmx-setup.py` -> `02-unsetup.py`).
4. `tools/helper-info-collect.py` & `tools/helper-info-collect.sh` NVSW compatibility, `AGENTS.md`
   `helper-*` 3 rules, and `REQ23` CLI (`--device-type`, `--devices-file`, `--devices`, `allow_abbrev=False`,
   zero `-v/--verbose`).
"""

from __future__ import annotations

import ast
import base64
import csv
import json
import os
from pathlib import Path
import re
import shutil
import site
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

import openpyxl
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

from tools import operator_identity, project_contract  # noqa: E402

NMX_SETUP = ROOT / "nvlink/bringup/nmx-setup/nmx-setup.py"
HELPER_PY = ROOT / "tools/helper-info-collect.py"
HELPER_SH = ROOT / "tools/helper-info-collect.sh"


def _pubkey(seed: int, comment: str) -> str:
    part = lambda raw: struct.pack(">I", len(raw)) + raw
    blob = part(b"ssh-ed25519") + part(bytes([seed]) * 32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + f" {comment}\n"


FAKE_NVSW_SSH = r"""#!/usr/bin/env python3
import json, os, pathlib, re, subprocess, sys

state_dir = pathlib.Path(os.environ["NMX_FAKE_STATE"])
argv = sys.argv[1:]
dest = ""
batch_mode = False
known_hosts = None
strict_check = "yes"
idx = 0
while idx < len(argv):
    tok = argv[idx]
    if tok == "-o" and idx + 1 < len(argv):
        opt = argv[idx + 1]
        if opt == "BatchMode=yes":
            batch_mode = True
        elif opt.startswith("UserKnownHostsFile="):
            known_hosts = pathlib.Path(opt.split("=", 1)[1])
        elif opt.startswith("StrictHostKeyChecking="):
            strict_check = opt.split("=", 1)[1]
        idx += 2
        continue
    if "@" in tok and not tok.startswith("-"):
        dest = tok
        remote_cmd = " ".join(argv[idx + 1:])
        break
    idx += 1
else:
    remote_cmd = ""

target = dest.split("@", 1)[1] if "@" in dest else dest
cfg = json.loads((state_dir / "hosts.json").read_text(encoding="utf-8"))
host = cfg["hosts"].get(target)
if host is None:
    sys.stderr.write(f"ssh: connect to host {target} port 22: Connection refused\n")
    sys.exit(255)

calls_log = state_dir / "ssh_calls.jsonl"
with calls_log.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({"target": target, "dest": dest, "batch": batch_mode, "cmd": remote_cmd}) + "\n")

if host.get("unreachable"):
    sys.stderr.write(f"ssh: connect to host {target} port 22: Operation timed out\n")
    sys.exit(255)

if known_hosts is not None and str(known_hosts) != "/dev/null":
    known_hosts.parent.mkdir(parents=True, exist_ok=True)
    host_key = host.get("host_key", f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey{target}")
    existing = known_hosts.read_text(encoding="utf-8").splitlines() if known_hosts.exists() else []
    matched = [ln for ln in existing if ln.startswith(target + " ")]
    if matched and matched[0] != f"{target} {host_key}":
        sys.stderr.write("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n")
        sys.stderr.write("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n")
        sys.stderr.write("Host key verification failed.\n")
        sys.exit(255)
    if not matched and strict_check in ("accept-new", "no"):
        with known_hosts.open("a", encoding="utf-8") as kh:
            kh.write(f"{target} {host_key}\n")

if host.get("require_password"):
    if batch_mode:
        sys.stderr.write("Permission denied (publickey,password).\n")
        sys.exit(255)
    askpass = os.environ.get("SSH_ASKPASS", "")
    expected_pw = host.get("expected_password", "placeholder")
    got_pw = subprocess.check_output([askpass], text=True).rstrip("\r\n") if askpass else ""
    if got_pw != expected_pw:
        sys.stderr.write("Permission denied, please try again.\n")
        sys.exit(255)

script = sys.stdin.read() if remote_cmd.strip().endswith("bash -s") else remote_cmd
st_file = state_dir / f"runtime_{target}.json"
rt = json.loads(st_file.read_text(encoding="utf-8")) if st_file.exists() else dict(host)

def record_write(cmd_line):
    with (state_dir / "writes.jsonl").open("a", encoding="utf-8") as wf:
        wf.write(json.dumps({"target": target, "hostname": rt["hostname"], "cmd": cmd_line}) + "\n")

def render_apps(running_only=False):
    if not rt.get("cluster_enabled") and not rt.get("apps_running"):
        if running_only:
            return "Name            Status  Reason  Additional Information\n--------------  ------  ------  ------------------------------\n"
        return ""
    ctrl_status = rt.get("ctrl_status", "ok")
    ctrl_reason = rt.get("ctrl_reason", "")
    ctrl_info = rt.get("ctrl_info", "CONTROL_PLANE_STATE_CONFIGURED")
    tele_status = rt.get("tele_status", "ok")
    if rt.get("poll_transitions"):
        step = rt["poll_transitions"].pop(0)
        ctrl_status = step.get("ctrl_status", ctrl_status)
        ctrl_reason = step.get("ctrl_reason", ctrl_reason)
        ctrl_info = step.get("ctrl_info", ctrl_info)
        tele_status = step.get("tele_status", tele_status)
        rt["ctrl_status"], rt["ctrl_reason"], rt["ctrl_info"], rt["tele_status"] = ctrl_status, ctrl_reason, ctrl_info, tele_status
    lines = [
        "Name            Status  Reason              Additional Information          ",
        "--------------  ------  ------------------  --------------------------------",
    ]
    if rt.get("ctrl_running", True):
        lines.append(f"{'nmx-controller':<14}  {ctrl_status:<6}  {ctrl_reason:<18}  {ctrl_info}")
    if rt.get("tele_running", True):
        lines.append(f"{'nmx-telemetry':<14}  {tele_status:<6}  {'':<18}  ")
    return "\n".join(lines) + "\n"

def exec_one(cmd):
    c = cmd.strip()
    if not c or c.startswith("export ") or c.startswith("set "):
        return 0, ""
    if c == "hostname":
        return 0, rt["hostname"] + "\n"
    if c == "cat /sys/class/net/eth0/address":
        return (0, rt["eth0_mac"] + "\n") if rt.get("eth0_mac") else (1, "")
    if c == "nv show platform":
        st = rt.get("system_type", "N5500_LD")
        sn = rt.get("sn", "MT2619606D3F")
        return 0, (
            "               operational\n-------------  ----------------------------------------\n"
            f"manufacturer   Nvidia\nserial-number  {sn}\nasic-model     NVLink-5 switch\nsystem-type    {st}\n"
        )
    if c == "nv config show":
        cluster_block = "    cluster:\n      state: enabled\n" if rt.get("cluster_enabled") else ""
        return 0, f"- header:\n    model: n5500\n- set:\n{cluster_block}    system:\n      ztp:\n        config-save: enabled\n"
    if c in ("nv config diff -o commands", "nv config diff"):
        return 0, rt.get("config_diff", "")
    if c == "nv show cluster":
        st_val = "enabled" if rt.get("cluster_enabled") else "disabled"
        conn = rt.get("nmxc_conn", "up" if rt.get("cluster_enabled") else "down")
        return 0, f"           operational  applied\n---------  -----------  -------\nstate      {st_val:<11}  {st_val}\nnmxc-conn  {conn}\n"
    if c == "nv show cluster apps":
        return 0, render_apps(running_only=False)
    if c == "nv show cluster apps running":
        return 0, render_apps(running_only=True)
    if c in ("nv show sdn config app nmx-controller type fm_config files", "nv show sdn config apps nmx-controller type fm_config files"):
        files = rt.get("fm_files", ["fm_config.cfg"])
        body = "\n".join(f"{f:<22} /host/cluster_infra/app_config/nmx-controller/fm_config/{f}" for f in files)
        return 0, ("Available config file  File path\n---------------------  ----------------------------------------\n" + body + "\n") if files else (0, "No Data\n")
    if c in ("nv show cluster apps nmx-controller manager", "nv show cluster apps nmx-telemetry manager"):
        key = "ctrl_mgr" if "nmx-controller" in c else "tele_mgr"
        mgr_state = rt.get(key, "disabled")
        return 0, f"                operational\n--------------  -----------\nencryption      disabled\nstate           {mgr_state}\n"
    # Mutating commands:
    record_write(c)
    if c == "nv set cluster state enabled":
        rt["pending_cluster_enabled"] = True
        return 0, ""
    if c in ("nv config apply -y", "nv config apply"):
        if rt.get("pending_cluster_enabled"):
            rt["cluster_enabled"] = True
            rt.pop("pending_cluster_enabled", None)
            rt.setdefault("ctrl_status", rt.get("initial_apply_ctrl_status", "not ok"))
            rt.setdefault("ctrl_reason", rt.get("initial_apply_ctrl_reason", "GFM: UNINITIALIZED"))
            rt.setdefault("ctrl_info", rt.get("initial_apply_ctrl_info", "CONTROL_PLANE_STATE_UNCONFIGURED"))
            rt.setdefault("tele_status", "ok")
        return 0, ""
    if c == "nv config save":
        rt["saved"] = True
        return 0, "saved [rev_id: applied]\n"
    if c.startswith("nv action fetch sdn config app") and "fm_config" in c:
        fetched = c.rsplit("/", 1)[-1].strip("'\"")
        rt.setdefault("fm_files", []).append(fetched)
        return 0, "Action succeeded\n"
    if c.startswith("nv action generate sdn config app") and "fm_config" in c:
        gen = "nmx-controller_fm_config_20261219_080000"
        rt.setdefault("fm_files", []).append(gen)
        return 0, f"App config file {gen} is successfully generated\nAction succeeded\n"
    if c.startswith("nv action install sdn config app") and "fm_config" in c:
        rt["fm_installed"] = c.split("files", 1)[1].strip()
        return 0, "Action succeeded\n"
    if c == "nv action stop cluster apps nmx-controller":
        rt["ctrl_running"] = False
        return 0, "App has been successfully stopped\nAction succeeded\n"
    if c == "nv action start cluster apps nmx-controller":
        rt["ctrl_running"] = True
        if rt.get("fm_installed") or rt.get("fm_auto_ready", True):
            if not rt.get("keep_unhealthy"):
                rt["ctrl_status"] = rt.get("post_restart_ctrl_status", "ok")
                rt["ctrl_reason"] = rt.get("post_restart_ctrl_reason", "")
                rt["ctrl_info"] = rt.get("post_restart_ctrl_info", "CONTROL_PLANE_STATE_CONFIGURED")
        return 0, "App has been successfully started\nAction succeeded\n"
    if c == "nv action start cluster apps nmx-telemetry":
        rt["tele_running"] = True
        rt["tele_status"] = "ok"
        return 0, "App has been successfully started\nAction succeeded\n"
    if c == "nv action update cluster apps nmx-controller manager enabled":
        rt["ctrl_mgr"] = "enabled"
        return 0, "Cluster Manager Port updated successfully\nAction succeeded\n"
    if c == "nv action update cluster apps nmx-telemetry manager enabled":
        rt["tele_mgr"] = "enabled"
        return 0, "Cluster Manager Port updated successfully\nAction succeeded\n"
    return 1, f"Unhandled command: {c}\n"

out_parts = []
final_rc = 0
MARKER_RE = re.compile(r'^echo "(__NMX_\S+__.*)"$')
lines = script.splitlines()
i = 0
while i < len(lines):
    line = lines[i].strip()
    m_begin = re.match(r'^echo "(__NMX_BEGIN__\s+(\S+))"$', line)
    if m_begin and i + 2 < len(lines):
        header, sec_name = m_begin.group(1), m_begin.group(2)
        cmd_line = lines[i + 1].strip()
        rc, text = exec_one(cmd_line)
        out_parts.append(header + "\n")
        out_parts.append(text)
        if text and not text.endswith("\n"):
            out_parts.append("\n")
        out_parts.append(f"__NMX_END__ {sec_name} {rc}\n")
        i += 3
        continue
    rc, text = exec_one(line)
    if rc != 0:
        final_rc = rc
    out_parts.append(text)
    i += 1

st_file.write_text(json.dumps(rt), encoding="utf-8")
sys.stdout.write("".join(out_parts))
sys.exit(final_rc)
"""

FAKE_SSH_KEYGEN = r"""#!/usr/bin/env python3
import pathlib, sys
argv = sys.argv[1:]
if "-R" in argv and "-f" in argv:
    host = argv[argv.index("-R") + 1]
    kh = pathlib.Path(argv[argv.index("-f") + 1])
    if kh.is_file():
        kept = [ln for ln in kh.read_text(encoding="utf-8").splitlines() if not ln.startswith(host + " ")]
        kh.write_text(("\n".join(kept) + "\n") if kept else "", encoding="utf-8")
sys.exit(0)
"""


def _seed_day0_project(
    proj: Path,
    nvl_rows: list[tuple[str, str, str, str]],
    *,
    seed: int = 21,
) -> Path:
    """Create a valid schema-v2 DAY0 project with documentation IPs and locally-administered MACs."""
    proj.mkdir(parents=True, exist_ok=True)
    global_doc = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
    for item in global_doc["switches"]:
        if "eth" in item:
            item["eth"]["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = "$6$fixture$safe-eth-hash"
        elif "ib" in item:
            item["ib"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-ib-hash"
        elif "nvl" in item:
            item["nvl"]["system"]["aaa"]["user"]["admin"]["password"] = "$6$fixture$safe-nvl-hash"
    (proj / "01-global.yaml").write_text(yaml.safe_dump(global_doc, sort_keys=False), encoding="utf-8")
    shutil.copy2(ROOT / "DAY0-Prepare/template/02-dhcp-subnet_config.csv", proj / "02-dhcp-subnet_config.csv")

    tmpl_hdr = (ROOT / "DAY0-Prepare/template/02-devices_config.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
    header = [*tmpl_hdr, "config_method"] if "config_method" not in tmpl_hdr else list(tmpl_hdr)
    rows: list[list[str]] = []
    eth_row = [""] * len(header)
    for col_name, col_val in (
        ("hostname", "oob-leaf-01"),
        ("type", "eth"),
        ("template", "oob-leaf"),
        ("eth0_ip", "198.51.100.11"),
        ("eth0_gw", "198.51.100.254"),
        ("eth0_mac", "02:00:00:00:01:11"),
        ("eth1_ip", "NA"),
        ("eth1_gw", "NA"),
        ("eth1_mac", "NA"),
        ("lo_ip", "203.0.113.201"),
        ("bgp_asn", "65001"),
        ("bgp_ports", "swp49"),
        ("vrl", "false"),
        ("config_method", "ztp"),
        ("sn", "MT2601ETH011"),
    ):
        eth_row[header.index(col_name)] = col_val
    eth_row[header.index("eth0_ip") + 1] = "24"
    eth_row[header.index("eth1_ip") + 1] = "NA"
    rows.append(eth_row)

    for hostname, ip_addr, mac_addr, sn_val in nvl_rows:
        r = [""] * len(header)
        for col_name, col_val in (
            ("hostname", hostname),
            ("type", "nvl"),
            ("template", "NA"),
            ("eth0_ip", ip_addr),
            ("eth0_gw", "198.51.100.254"),
            ("eth0_mac", mac_addr or "NA"),
            ("eth1_ip", "NA"),
            ("eth1_gw", "NA"),
            ("eth1_mac", "NA"),
            ("lo_ip", "NA"),
            ("config_method", "ztp"),
            ("sn", sn_val or "NA"),
        ):
            r[header.index(col_name)] = col_val
        r[header.index("eth0_ip") + 1] = "24"
        r[header.index("eth1_ip") + 1] = "NA"
        rows.append(r)

    csv_path = proj / "02-devices_config.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(rows)
    if not os.path.lexists(proj / "ib.csv"):
        (proj / "ib.csv").symlink_to("02-devices_config.csv")
    if not os.path.lexists(proj / "nvsw.csv"):
        (proj / "nvsw.csv").symlink_to("02-devices_config.csv")
    (proj / "laptop.pub").write_text(_pubkey(seed, "op@laptop"), encoding="ascii")
    (proj / "mgmt-server.pub").write_text(_pubkey(seed + 1, "mgmt@server"), encoding="ascii")
    shutil.copytree(ROOT / "DAY0-Prepare/template/p2p-rules", proj / "p2p-rules", dirs_exist_ok=True)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "OOB_Links"
    ws.append(["Source Hostname", "Source Port", "Destination Hostname", "Destination Port"])
    ws.append(["oob-leaf-01", "swp1", nvl_rows[0][0], "eth0"])
    wb.save(proj / "Site_P2P_v1.xlsx")
    return csv_path


class NmxSetupCliAndWorkflowTests(unittest.TestCase):
    """CLI contract, whole-rack preflight, leader reuse/conflict/apply, identity & setup workflow."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt22-2d-nmx-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.state = self.base / "fake_state"
        self.state.mkdir(mode=0o700)
        self.bin_dir = self.base / "bin"
        self.bin_dir.mkdir(mode=0o700)
        self.ssh_bin = self.bin_dir / "ssh"
        self.ssh_bin.write_text(FAKE_NVSW_SSH, encoding="utf-8")
        self.ssh_bin.chmod(0o755)
        self.keygen_bin = self.bin_dir / "ssh-keygen"
        self.keygen_bin.write_text(FAKE_SSH_KEYGEN, encoding="utf-8")
        self.keygen_bin.chmod(0o755)
        self.known_hosts = self.base / "known_hosts"
        self.proj = self.base / "DAY0-Prepare/site-nvl"
        # Deliberately put sw10 and sw02 BEFORE sw01 in CSV to prove numeric physical-index selection!
        self.nvl_inventory = [
            ("nvlsw-102-r02rack06-sw10", "198.51.100.50", "02:00:00:06:00:10", "MT2619606D10"),
            ("nvlsw-102-r02rack06-sw02", "198.51.100.42", "02:00:00:06:00:02", "MT2619606D02"),
            ("nvlsw-102-r02rack06-sw01", "198.51.100.41", "02:00:00:06:00:01", "MT2619606D01"),
        ]
        _seed_day0_project(self.proj, self.nvl_inventory)
        self._write_hosts_state({})

    def _write_hosts_state(self, overrides: dict[str, dict[str, object]]) -> None:
        hosts: dict[str, dict[str, object]] = {}
        for hostname, ip_addr, mac_addr, sn_val in self.nvl_inventory:
            entry: dict[str, object] = {
                "hostname": hostname,
                "eth0_mac": mac_addr,
                "sn": sn_val,
                "system_type": "N5500_LD",
                "cluster_enabled": False,
                "nmxc_conn": "down",
            }
            entry.update(overrides.get(hostname, {}))
            hosts[ip_addr] = entry
        (self.state / "hosts.json").write_text(json.dumps({"hosts": hosts}), encoding="utf-8")
        for rt_path in self.state.glob("runtime_*.json"):
            rt_path.unlink()
        for log_name in ("ssh_calls.jsonl", "writes.jsonl"):
            (self.state / log_name).unlink(missing_ok=True)

    def _writes(self) -> list[dict[str, str]]:
        p = self.state / "writes.jsonl"
        return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()] if p.is_file() else []

    def _ssh_targets(self) -> list[str]:
        p = self.state / "ssh_calls.jsonl"
        return [json.loads(ln)["target"] for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()] if p.is_file() else []

    def _run_nmx(
        self,
        *args: str,
        script_path: Path = NMX_SETUP,
        cwd: Path | None = None,
        stdin_text: str | None = None,
        pass_fds: tuple[int, ...] = (),
        include_known_hosts: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PATH": f"{self.bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "NMX_FAKE_STATE": os.fspath(self.state),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        full_args = list(args)
        if include_known_hosts and "--help" not in full_args and "-h" not in full_args and "--known-hosts" not in full_args:
            full_args.extend(["--known-hosts", os.fspath(self.known_hosts)])
        return subprocess.run(
            [sys.executable, "-B", os.fspath(script_path), *full_args],
            cwd=cwd or self.base,
            env=env,
            input=stdin_text,
            stdin=subprocess.DEVNULL if stdin_text is None else None,
            capture_output=True,
            text=True,
            timeout=30,
            pass_fds=pass_fds,
            check=False,
        )

    def test_executable_mode_safe_help_strict_abbrev_and_no_verbose(self) -> None:
        self.assertTrue(NMX_SETUP.is_file(), f"missing {NMX_SETUP}")
        self.assertTrue(os.access(NMX_SETUP, os.X_OK))
        self.assertEqual(0o755, NMX_SETUP.stat().st_mode & 0o777)

        empty_dir = self.base / "empty_help_cwd"
        empty_dir.mkdir()
        help_res = self._run_nmx("--help", cwd=empty_dir, include_known_hosts=False)
        self.assertEqual(0, help_res.returncode, help_res.stderr)
        self.assertIn("usage:", help_res.stdout.casefold())
        for flag in (
            "--project-dir", "-p", "--project", "--devices", "--connect-timeout",
            "--jobs", "--credentials-fd", "--refresh-host-key", "--plan", "--dry-run",
            "--apply", "--leader", "--json", "-y", "--yes",
        ):
            self.assertIn(flag, help_res.stdout)
        self.assertNotRegex(help_res.stdout, r"(?<!\w)-v(?!\w)|--verbose")
        self.assertEqual([], list(empty_dir.iterdir()))
        self.assertEqual([], self._ssh_targets())

        # REQ23: allow_abbrev=False & retired -v/--verbose exit 2
        for bad_args in (
            ("--proj", os.fspath(self.proj)),
            ("--project-dir", os.fspath(self.proj), "--dev", "sw01"),
            ("-v",),
            ("--verbose",),
            ("--plan", "--apply", "--project-dir", os.fspath(self.proj)),
            ("--project-dir", os.fspath(self.proj), "-p", "site-nvl"),
            ("--project-dir", os.fspath(self.proj), "--devices", ""),
            ("--project-dir", os.fspath(self.proj), "--credentials-fd", "2"),
            ("--project-dir", os.fspath(self.proj), "--apply"),  # non-TTY stdin without --yes
        ):
            res = self._run_nmx(*bad_args, include_known_hosts=False)
            self.assertEqual(2, res.returncode, f"expected rc=2 for {bad_args}, got {res.returncode}: {res.stderr}")
        self.assertEqual([], self._writes())

    def test_single_existing_healthy_leader_reused_idempotently_with_zero_writes(self) -> None:
        # sw02 is ALREADY configured & healthy; operator passes subset --devices sw01 --apply -y!
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw02": {
                "cluster_enabled": True,
                "nmxc_conn": "up",
                "ctrl_status": "ok",
                "ctrl_reason": "",
                "ctrl_info": "CONTROL_PLANE_STATE_CONFIGURED",
                "tele_status": "ok",
            },
            "nvlsw-102-r02rack06-sw01": {"cluster_enabled": False, "nmxc_conn": "up"},
            "nvlsw-102-r02rack06-sw10": {"cluster_enabled": False, "nmxc_conn": "up"},
        })
        res = self._run_nmx(
            "--project-dir", os.fspath(self.proj),
            "--devices", "nvlsw-102-r02rack06-sw01",
            "--apply", "-y", "--json",
        )
        self.assertEqual(0, res.returncode, res.stderr + res.stdout)
        payload = json.loads(res.stdout)
        self.assertEqual("ok", payload["status"])
        rack = payload["racks"][0]
        self.assertEqual("reuse_existing_leader", rack["action"])
        self.assertEqual("nvlsw-102-r02rack06-sw02", rack["leader"])
        # All 3 switches in the rack were probed read-only, with 0 writes!
        self.assertEqual({"198.51.100.41", "198.51.100.42", "198.51.100.50"}, set(self._ssh_targets()))
        self.assertEqual([], self._writes())

        # Passing conflicting --leader sw01 when sw02 is already active leader MUST fail closed with 0 writes!
        res_conflict = self._run_nmx(
            "--project-dir", os.fspath(self.proj),
            "--leader", "nvlsw-102-r02rack06-sw01",
            "--apply", "-y", "--json",
        )
        self.assertEqual(1, res_conflict.returncode)
        self.assertEqual([], self._writes())

    def test_multiple_conflicting_leaders_and_external_or_unhealthy_leader_fail_closed(self) -> None:
        # 1) Multiple conflicting leaders (sw01 and sw10 both enabled) -> rc=1, 0 writes
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw01": {"cluster_enabled": True, "ctrl_status": "ok", "ctrl_info": "CONTROL_PLANE_STATE_CONFIGURED", "tele_status": "ok"},
            "nvlsw-102-r02rack06-sw10": {"cluster_enabled": True, "ctrl_status": "ok", "ctrl_info": "CONTROL_PLANE_STATE_CONFIGURED", "tele_status": "ok"},
        })
        res_multi = self._run_nmx("--project-dir", os.fspath(self.proj), "--apply", "-y", "--json")
        self.assertEqual(1, res_multi.returncode)
        doc_multi = json.loads(res_multi.stdout)
        self.assertEqual("conflicting_leaders", doc_multi["racks"][0]["action"])
        self.assertEqual(["nvlsw-102-r02rack06-sw01", "nvlsw-102-r02rack06-sw10"], sorted(doc_multi["racks"][0]["existing_leaders"]))
        self.assertEqual([], self._writes())

        # 2) Single existing leader is unhealthy (GFM: UNINITIALIZED / CONTROL_PLANE_STATE_UNCONFIGURED) -> rc=1, 0 writes
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw01": {
                "cluster_enabled": True,
                "ctrl_status": "not ok",
                "ctrl_reason": "GFM: UNINITIALIZED",
                "ctrl_info": "CONTROL_PLANE_STATE_UNCONFIGURED",
                "tele_status": "ok",
            },
        })
        res_deg = self._run_nmx("--project-dir", os.fspath(self.proj), "--apply", "-y", "--json")
        self.assertEqual(1, res_deg.returncode)
        self.assertEqual("unhealthy_existing_leader", json.loads(res_deg.stdout)["racks"][0]["action"])
        self.assertEqual([], self._writes())

        # 3) All CSV switches disabled, but nmxc-conn is up (external leader in domain) -> rc=1, 0 writes
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw01": {"cluster_enabled": False, "nmxc_conn": "up"},
        })
        res_ext = self._run_nmx("--project-dir", os.fspath(self.proj), "--apply", "-y", "--json")
        self.assertEqual(1, res_ext.returncode)
        self.assertEqual("external_leader_detected", json.loads(res_ext.stdout)["racks"][0]["action"])
        self.assertEqual([], self._writes())

        # 4) Unreachable sibling in rack during preflight -> fail closed (rc=1), 0 writes!
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw10": {"unreachable": True},
        })
        res_unreach = self._run_nmx("--project-dir", os.fspath(self.proj), "--apply", "-y", "--json")
        self.assertEqual(1, res_unreach.returncode)
        self.assertEqual([], self._writes())

    def test_unconfigured_rack_default_plan_is_readonly_and_apply_configures_sw01_with_polling(self) -> None:
        # Default mode (no --apply) is safe read-only plan: selects lowest physical index sw01 (NOT sw10/sw02) and writes NOTHING
        self._write_hosts_state({})
        plan_res = self._run_nmx("--project-dir", os.fspath(self.proj), "--json")
        self.assertEqual(0, plan_res.returncode, plan_res.stderr)
        plan_doc = json.loads(plan_res.stdout)
        self.assertEqual("plan", plan_doc["mode"])
        self.assertEqual("configure_leader", plan_doc["racks"][0]["action"])
        self.assertEqual("nvlsw-102-r02rack06-sw01", plan_doc["racks"][0]["leader"])
        self.assertEqual([], self._writes())

        # --apply -y configures ONLY sw01, installs fm_config when initial apply is UNCONFIGURED, and polls to healthy!
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw01": {
                "poll_transitions": [
                    {"ctrl_status": "not ok", "ctrl_reason": "GFM: UNINITIALIZED", "ctrl_info": "CONTROL_PLANE_STATE_UNCONFIGURED", "tele_status": "ok"},
                    {"ctrl_status": "not ok", "ctrl_reason": "INITIALIZING", "ctrl_info": "CONTROL_PLANE_STATE_UNCONFIGURED", "tele_status": "ok"},
                    {"ctrl_status": "ok", "ctrl_reason": "", "ctrl_info": "CONTROL_PLANE_STATE_CONFIGURED", "tele_status": "ok"},
                ],
            },
        })
        apply_res = self._run_nmx(
            "--project-dir", os.fspath(self.proj),
            "--apply", "-y", "--poll-interval", "1", "--verify-timeout", "15", "--json",
        )
        self.assertEqual(0, apply_res.returncode, apply_res.stderr + apply_res.stdout)
        apply_doc = json.loads(apply_res.stdout)
        self.assertEqual("ok", apply_doc["status"])
        rack_res = apply_doc["racks"][0]
        self.assertEqual("configured_leader", rack_res["action"])
        self.assertEqual("nvlsw-102-r02rack06-sw01", rack_res["leader"])
        self.assertTrue(rack_res["verified"])

        writes = self._writes()
        self.assertTrue(writes)
        # Strictly ONLY sw01 was written; sw02 and sw10 received 0 writes!
        self.assertEqual({"nvlsw-102-r02rack06-sw01"}, {w["hostname"] for w in writes})
        written_cmds = [w["cmd"] for w in writes]
        self.assertIn("nv set cluster state enabled", written_cmds)
        self.assertIn("nv config apply -y", written_cmds)
        self.assertTrue(any("install sdn config app" in c and "fm_config" in c for c in written_cmds), written_cmds)
        self.assertIn("nv config save", written_cmds)

        # Second --apply -y run on the now-configured rack reuses sw01 with 0 new writes!
        before_count = len(self._writes())
        second_res = self._run_nmx("--project-dir", os.fspath(self.proj), "--apply", "-y", "--json")
        self.assertEqual(0, second_res.returncode, second_res.stderr)
        self.assertEqual("reuse_existing_leader", json.loads(second_res.stdout)["racks"][0]["action"])
        self.assertEqual(before_count, len(self._writes()))

    def test_identity_verification_sn_only_dual_mismatch_credentials_fd_and_refresh_host_key(self) -> None:
        # 1) Pure SN-only NVSW (eth0_mac=NA) succeeds when SN matches, and fails closed when SN mismatches!
        proj_sn = self.base / "DAY0-Prepare/site-sn-only"
        self.nvl_inventory = [("nvlsw-r01-sw01", "198.51.100.61", "", "MT2699PURE01")]
        _seed_day0_project(proj_sn, self.nvl_inventory)

        self._write_hosts_state({"nvlsw-r01-sw01": {"eth0_mac": "02:00:00:99:00:01", "sn": "MT2699WRONG9"}})
        bad_sn = self._run_nmx("--project-dir", os.fspath(proj_sn), "--apply", "-y", "--json")
        self.assertEqual(1, bad_sn.returncode)
        self.assertEqual([], self._writes())

        # 2) Credentials-FD + --refresh-host-key workflow on pure-SN switch with rotated host key!
        self.known_hosts.write_text("198.51.100.61 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldStaleKey\n", encoding="utf-8")
        self._write_hosts_state({
            "nvlsw-r01-sw01": {
                "eth0_mac": "02:00:00:99:00:01",
                "sn": "MT2699PURE01",
                "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewRotatedKey",
                "require_password": True,
                "expected_password": "secret-value",
            },
        })
        # Without --refresh-host-key -> host key verification fails with 0 writes
        r_kh_fail = self._run_nmx("--project-dir", os.fspath(proj_sn), "--plan")
        self.assertEqual(1, r_kh_fail.returncode)
        self.assertEqual([], self._writes())

        # With --refresh-host-key + --credentials-fd + --apply -y -> refreshes key, authenticates via pipe, configures!
        r_fd, w_fd = os.pipe()
        with os.fdopen(w_fd, "w", encoding="utf-8") as writer:
            json.dump({"switch_password": "secret-value"}, writer)
        os.set_inheritable(r_fd, True)
        try:
            r_ok = self._run_nmx(
                "--project-dir", os.fspath(proj_sn),
                "--refresh-host-key", "nvlsw-r01-sw01",
                "--credentials-fd", str(r_fd),
                "--apply", "-y", "--json",
                pass_fds=(r_fd,),
            )
        finally:
            try:
                os.close(r_fd)
            except OSError:
                pass
        self.assertEqual(0, r_ok.returncode, r_ok.stderr + r_ok.stdout)
        self.assertNotIn("secret-value", r_ok.stdout + r_ok.stderr)
        self.assertIn("INewRotatedKey", self.known_hosts.read_text(encoding="utf-8"))

    def test_setup_creates_nmx_setup_project_files_link_and_zero_arg_resolution_works(self) -> None:
        # Multi-script workflow: 01-a-setup.py -> nvlink/bringup/nmx-setup/project-files -> nmx-setup.py -> 02-unsetup.py
        http_tree = self.base / "http_worktree"
        listed = subprocess.run(
            ["git", "--no-optional-locks", "-C", os.fspath(ROOT), "ls-files", "--cached", "-z"],
            check=True, capture_output=True,
        ).stdout
        for raw in listed.split(b"\0"):
            if not raw:
                continue
            rel = Path(os.fsdecode(raw))
            if rel.parts[0] == "test_cases":
                continue
            src, dst = ROOT / rel, http_tree / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_symlink():
                dst.symlink_to(os.readlink(src))
            elif src.is_file():
                shutil.copy2(src, dst)
        # Ensure current lane's nmx-setup.py is present in http_tree even before git add
        dst_nmx = http_tree / "nvlink/bringup/nmx-setup/nmx-setup.py"
        dst_nmx.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(NMX_SETUP, dst_nmx)
        dst_nmx.chmod(0o755)

        home_dir = self.base / "op_home"
        (home_dir / ".ssh").mkdir(parents=True, mode=0o700)
        (home_dir / ".ssh/id_ed25519.pub").write_text(_pubkey(41, "op@home"), encoding="ascii")
        lock_file = self.base / "deploy.lock"
        proj_in_tree = http_tree / "DAY0-Prepare/site-workflow"
        _seed_day0_project(proj_in_tree, self.nvl_inventory, seed=41)
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw01": {
                "cluster_enabled": True,
                "ctrl_status": "ok",
                "ctrl_info": "CONTROL_PLANE_STATE_CONFIGURED",
                "tele_status": "ok",
            },
        })

        setup_env = {
            **os.environ,
            "HOME": os.fspath(home_dir),
            "PYTHONUSERBASE": site.getuserbase(),
            "PYTHONDONTWRITEBYTECODE": "1",
            operator_identity.DEPLOYMENT_LOCK_ENV: os.fspath(lock_file),
        }
        r_setup = subprocess.run(
            [sys.executable, "-B", os.fspath(http_tree / "DAY0-Prepare/01-a-setup.py"), "--host-role=workstation", "--no-upgrade", "-y", "-p", "site-workflow"],
            cwd=http_tree, env=setup_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(0, r_setup.returncode, r_setup.stdout + r_setup.stderr)

        pf_link = http_tree / "nvlink/bringup/nmx-setup/project-files"
        self.assertTrue(pf_link.is_symlink(), "01-a-setup.py must create nvlink/bringup/nmx-setup/project-files")
        self.assertEqual(project_contract.project_files_link_target("nvlink/bringup/nmx-setup"), os.readlink(pf_link))
        self.assertEqual(proj_in_tree.resolve(), pf_link.resolve(strict=True))

        # Run dst_nmx with ZERO project flags -> resolves via sibling project-files!
        r_zero_arg = self._run_nmx("--json", script_path=dst_nmx, cwd=dst_nmx.parent)
        self.assertEqual(0, r_zero_arg.returncode, r_zero_arg.stderr)
        self.assertEqual("reuse_existing_leader", json.loads(r_zero_arg.stdout)["racks"][0]["action"])

        r_unsetup = subprocess.run(
            [sys.executable, "-B", os.fspath(http_tree / "DAY0-Prepare/02-unsetup.py"), "--expect-project", "site-workflow", "-y"],
            cwd=http_tree, env=setup_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(0, r_unsetup.returncode, r_unsetup.stdout + r_unsetup.stderr)
        self.assertFalse(os.path.lexists(pf_link))

    def test_explicit_leader_fm_url_redaction_dirty_diff_and_verify_timeout(self) -> None:
        # 1) Dirty uncommitted nv config diff on leader before write -> refuses write (rc=1, 0 writes)
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw02": {"config_diff": "nv set system hostname dirty-pending\n"},
        })
        dirty_res = self._run_nmx(
            "--project-dir", os.fspath(self.proj),
            "--leader", "nvlsw-102-r02rack06-sw02",
            "--apply", "-y", "--json",
        )
        self.assertEqual(1, dirty_res.returncode)
        self.assertIn("uncommitted NVUE config diff", json.loads(dirty_res.stdout)["racks"][0]["reason"])
        self.assertEqual([], self._writes())

        # 2) Explicit --leader sw02 + --fm-config-url fetches custom_fm.cfg and redacts URI secret in JSON
        self._write_hosts_state({})
        fm_uri = "scp://admin:placeholder@198.51.100.10/cfg/custom_fm.cfg"
        fm_res = self._run_nmx(
            "--project-dir", os.fspath(self.proj),
            "--leader", "nvlsw-102-r02rack06-sw02",
            "--fm-config-url", fm_uri,
            "--apply", "-y", "--json",
        )
        self.assertEqual(0, fm_res.returncode, fm_res.stderr + fm_res.stdout)
        fm_doc = json.loads(fm_res.stdout)
        self.assertEqual("scp://admin@198.51.100.10/cfg/custom_fm.cfg", fm_doc["fm_config_url"])
        self.assertNotIn("placeholder", fm_res.stdout + fm_res.stderr)
        self.assertEqual("nvlsw-102-r02rack06-sw02", fm_doc["racks"][0]["leader"])
        self.assertTrue(any("custom_fm.cfg" in w["cmd"] for w in self._writes()))

        # 3) --verify-timeout expires when nmx-controller stays unhealthy -> rc=1
        self._write_hosts_state({
            "nvlsw-102-r02rack06-sw01": {"keep_unhealthy": True},
        })
        to_res = self._run_nmx(
            "--project-dir", os.fspath(self.proj),
            "--apply", "-y", "--poll-interval", "1", "--verify-timeout", "1", "--json",
        )
        self.assertEqual(1, to_res.returncode)
        self.assertEqual("apply_failed", json.loads(to_res.stdout)["racks"][0]["action"])


class HelperInfoCollectNvswAndReq23Tests(unittest.TestCase):
    """NVSW command compatibility (`acp*`, no `nv show nvlink`), `helper-*` rules, and `REQ23` CLI."""

    def test_real_nvsw_log_parsers_and_selector_census_compliance(self) -> None:
        from test_cases import module_loader, test_device_selector_census

        # Prove nmx-setup.py and helper-info-collect.py both pass R-003 --devices census once registered in manifest
        self.assertEqual(
            {},
            test_device_selector_census.census(
                ROOT,
                ["nvlink/bringup/nmx-setup/nmx-setup.py", "tools/helper-info-collect.py"],
            ),
        )
        nmx_mod = module_loader.load_script("wt22_2d_nmx_setup_mod", NMX_SETUP)
        # Exact table layouts from nvsw.log:1978-1981 and NVOS 25.02 User Manual pp.410-411
        healthy_running = (
            "Name            Status  Reason  Additional Information        \n"
            "--------------  ------  ------  ------------------------------\n"
            "nmx-controller  ok              CONTROL_PLANE_STATE_CONFIGURED\n"
            "nmx-telemetry   ok                                            \n"
        )
        parsed_ok = nmx_mod.parse_cluster_apps_table(healthy_running)
        self.assertEqual("ok", parsed_ok["nmx-controller"].status)
        self.assertEqual("", parsed_ok["nmx-controller"].reason)
        self.assertEqual("CONTROL_PLANE_STATE_CONFIGURED", parsed_ok["nmx-controller"].additional_info)
        self.assertEqual("ok", parsed_ok["nmx-telemetry"].status)

        uninit_running = (
            "Name            Status  Reason              Additional Information          \n"
            "--------------  ------  ------------------  --------------------------------\n"
            "nmx-controller  not ok  GFM: UNINITIALIZED  CONTROL_PLANE_STATE_UNCONFIGURED\n"
            "nmx-telemetry   ok                                                          \n"
        )
        parsed_uninit = nmx_mod.parse_cluster_apps_table(uninit_running)
        self.assertEqual("not ok", parsed_uninit["nmx-controller"].status)
        self.assertEqual("GFM: UNINITIALIZED", parsed_uninit["nmx-controller"].reason)
        self.assertEqual("CONTROL_PLANE_STATE_UNCONFIGURED", parsed_uninit["nmx-controller"].additional_info)

    def test_helper_sh_removes_nonexistent_nvlink_cmds_and_uses_acp_phy_detail_and_counters(self) -> None:
        sh_text = HELPER_SH.read_text(encoding="utf-8")
        self.assertNotIn("nv show nvlink device", sh_text)
        self.assertNotIn("nv show nvlink port", sh_text)
        self.assertNotRegex(sh_text, r"\bnv\s+show\s+nvlink\b")
        self.assertIn("link phy-detail", sh_text)
        self.assertIn("link counters", sh_text)
        self.assertIn("acp", sh_text)

    def test_helper_py_obeys_agents_helper_rules_and_req23_cli(self) -> None:
        py_text = HELPER_PY.read_text(encoding="utf-8")
        tree = ast.parse(py_text)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertNotIn("yaml", imported)
        self.assertTrue(all(not m.startswith("yaml") for m in imported), imported)

        with tempfile.TemporaryDirectory(prefix="wt22-2d-hic-") as tmp:
            base = Path(tmp).resolve()
            repo = base / "repo"
            for rel in (
                "tools/helper-info-collect.py",
                "tools/helper-info-collect.sh",
                "tools/hostname_ranges.py",
                "tools/device_identity.py",
                "tools/project_pointer.py",
            ):
                dst = repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)
            (repo / "tools/helper-info-collect.py").chmod(0o755)
            nvl_mon = repo / "nvlink/monitor"
            nvl_mon.mkdir(parents=True)
            entry_link = nvl_mon / "helper-info-collect.py"
            entry_link.symlink_to("../../tools/helper-info-collect.py")

            # 1) --help in isolated helper tree has zero side effects and exposes --device-type & --devices-file
            before = sorted(str(p) for p in base.rglob("*"))
            h_res = subprocess.run(
                [sys.executable, "-I", "-B", os.fspath(entry_link), "--help"],
                cwd=nvl_mon, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(0, h_res.returncode, h_res.stderr)
            self.assertIn("--device-type", h_res.stdout)
            self.assertIn("--devices-file", h_res.stdout)
            self.assertIn("--devices", h_res.stdout)
            self.assertNotRegex(h_res.stdout, r"(?<!\w)-v(?!\w)|--verbose")
            self.assertEqual(before, sorted(str(p) for p in base.rglob("*")))

            # 2) allow_abbrev=False and -v/--verbose rejection (exit 2)
            for bad in (("-v",), ("--verbose",), ("--dev", "sw01"), ("--full-x",)):
                b_res = subprocess.run(
                    [sys.executable, "-I", "-B", os.fspath(entry_link), *bad],
                    cwd=nvl_mon, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL,
                )
                self.assertEqual(2, b_res.returncode, (bad, b_res.stderr))

            # 3) End-to-end NVSW run with --devices-file + --device-type + --devices on acp* ports!
            project = repo / "DAY0-Prepare/demo"
            project.mkdir(parents=True)
            (project.parent / "activate-project").symlink_to("demo")
            (repo / "tools/project-files").symlink_to("../DAY0-Prepare/activate-project")
            inv_csv = base / "custom_devices.csv"
            inv_csv.write_text(
                "hostname,type,eth0_ip,eth0_mac\n"
                "nvlsw-r06-sw01,nvl,198.51.100.41,02:00:00:06:00:01\n"
                "eth-r06-tor01,eth,198.51.100.11,02:00:00:06:01:01\n",
                encoding="utf-8",
            )
            fake_bin = base / "fake_bin"
            fake_bin.mkdir()
            nv_calls = base / "nv_calls.log"
            (fake_bin / "nv").write_text(
                "#!/bin/bash\n"
                f'printf "%s\\n" "$*" >> "{nv_calls}"\n'
                'if [ "$*" = "show interface" ]; then\n'
                '  printf "Interface  State  Speed  MTU    Type  Logical State  Physical State\\n"\n'
                '  printf "---------  -----  -----  -----  ----  -------------  --------------\\n"\n'
                '  printf "acp1       up     400G   256    nvl   Active         LinkUp\\n"\n'
                '  printf "acp2       down   400G   256    nvl   Down           Disabled\\n"\n'
                '  printf "fnm1       up     100G   256    fnm   Active         LinkUp\\n"\n'
                '  printf "eth0       up     1G     1500   eth                  \\n"\n'
                'elif [[ "$*" == *"link phy-detail" ]]; then\n'
                '  printf "effective-ber  15E-255\\neffective-errors  0\\n"\n'
                'elif [[ "$*" == *"link counters" ]]; then\n'
                '  printf "link-downed  1\\nqp1-drops  0\\n"\n'
                'else\n'
                '  printf "ok\\n"\n'
                'fi\n',
                encoding="utf-8",
            )
            (fake_bin / "nv").chmod(0o755)
            fake_ssh = base / "fake_ssh"
            fake_ssh.write_text(
                "#!/bin/bash\n"
                f'export PATH="{fake_bin}:/usr/bin:/bin"\n'
                "exec /bin/bash -s\n",
                encoding="utf-8",
            )
            fake_ssh.chmod(0o755)

            run_res = subprocess.run(
                [
                    sys.executable, "-I", "-B", os.fspath(entry_link),
                    "nvl,full-nvl.link-ports" if False else "full-nvl.link-ports",
                    "--devices-file", os.fspath(inv_csv),
                    "--device-type", "nvl",
                    "--devices", "nvlsw-r06-sw[01-02]",
                    "--quiet",
                    "--ssh", os.fspath(fake_ssh),
                ],
                cwd=nvl_mon, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(0, run_res.returncode, run_res.stderr + run_res.stdout)
            self.assertTrue(any((project / "99-output-info").iterdir()))
            self.assertFalse((nvl_mon / "99-output-info").exists())
            recorded_nv = nv_calls.read_text(encoding="utf-8").splitlines()
            self.assertIn("show interface acp1 link phy-detail", recorded_nv)
            self.assertIn("show interface acp1 link counters", recorded_nv)
            self.assertIn("show interface acp2 link phy-detail", recorded_nv)
            self.assertIn("show interface acp2 link counters", recorded_nv)
            # fnm1 and eth0 are NOT acp* ports and must not be queried as acp physical ports!
            self.assertFalse(any("fnm1" in c or "eth0" in c for c in recorded_nv), recorded_nv)
            self.assertFalse(any("nvlink" in c for c in recorded_nv), recorded_nv)


if __name__ == "__main__":
    unittest.main()
