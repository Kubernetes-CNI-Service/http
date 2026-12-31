#!/usr/bin/env python3
"""Comprehensive direct and workflow tests for v3.1.22 WT-22-1D.

Covers:
1. `ethernet/monitor/cron.sh` 5-line `exec` wrapper (zero subshells before `exec`,
   FD inheritance, `PATH` `python3` preservation, `/proc/<pid>/cmdline` worker match).
2. `monitor/collector-cron.py` REQ23 CLI (`cli_args`, `allow_abbrev=False`, no `-v`,
   `--type` retired on direct CLI, `--scope`, `--device-type` including IB `ib` + `server_ufm`).
3. All 12 capability domains of `cron.sh` migrated with zero feature loss, plus
   `15s/10s` switch/UFM-info polling (preserving UFM `ibdiagnet` `300s/30s/1020s`),
   `.21 BU1.5` `bringup_state` avoidance, `.report-writer.lock` `LOCK_SH` vs `LOCK_EX`,
   `publish_every_cycles` deduplicated gating, and P10 `--devices` never triggering sync.
4. `ethernet/monitor/sw-info.sh`: P7 `NV_CMDS` (`leakage`, `cluster apps running`) &
   REQ26 `ETH_CMDS` (`ip [-j] -d link`, `bridge [-j] fdb`, all-VRF `ip -j neigh`,
   `lldpcli -f json`, `/proc/net/bonding/*`).
5. `ethernet/monitor/helper-host-info-collect.py`: `AGENTS.md` `helper-*` 3-rule compliance,
   8-column `04-host-interfaces.csv` (`source=manual`) stdout/temp-file output, project-write refusal.
"""

from __future__ import annotations

import ast
import csv
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import threading

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import bringup_state  # noqa: E402

COLLECTOR_PY = ROOT / "monitor/collector-cron.py"
CRON_SH = ROOT / "ethernet/monitor/cron.sh"
SW_INFO_SH = ROOT / "ethernet/monitor/sw-info.sh"
HELPER_HOST_PY = ROOT / "ethernet/monitor/helper-host-info-collect.py"
WORKER_PY = ROOT / "monitor/switch-collection-worker.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _write_exec(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def _stage_collector_sandbox(base: Path) -> tuple[Path, Path]:
    """Create a complete hermetic repo sandbox with real collector-cron.py & cron.sh."""
    root = base / "repo"
    bin_dir = base / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    for rel in (
        "monitor/collector-cron.py",
        "monitor/switch-collection-worker.py",
        "monitor/tools/switch_collection_gate.py",
        "monitor/tools/collection_v2_emitter.py",
        "monitor/tools/collection_ufm_run_binding.py",
        "monitor/tools/issue_tracker_activity_source.py",
        "ethernet/monitor/cron.sh",
        "ethernet/monitor/sw-info.sh",
        "ethernet/monitor/sw-link.sh",
        "infiniband/monitor/ufm-info.sh",
        "infiniband/monitor/ufm-ibdiagnet.sh",
        "ztp/tools/dynamic_air_inventory.py",
        "ztp/tools/dhcp_runtime_inventory.py",
        "ztp/tools/environment_probe.py",
        "ztp/tools/ib_topology_provenance.py",
        "tools/cli_args.py",
        "tools/devices_csv.py",
        "tools/device_identity.py",
        "tools/hostname_ranges.py",
        "tools/credentials_fd.py",
        "tools/operator_identity.py",
        "tools/project_contract.py",
        "tools/project_pointer.py",
        "tools/bringup_state.py",
        "tools/collection_archive.py",
        "tools/log_rotation.py",
    ):
        src = ROOT / rel
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    for area in ("infiniband", "nvlink"):
        mon = root / area / "monitor"
        mon.mkdir(parents=True, exist_ok=True)
        for name in ("cron.sh", "sw-info.sh", "sw-link.sh"):
            link = mon / name
            if not os.path.lexists(link):
                link.symlink_to(f"../../ethernet/monitor/{name}")

    key_base = base / "mgmt-key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "v3122-test", "-f", str(key_base)],
        check=True,
        capture_output=True,
    )
    pub_bytes = key_base.with_suffix(".pub").read_bytes()
    for area in ("ethernet", "infiniband", "nvlink"):
        pk = root / area / "publickey"
        pk.mkdir(parents=True, exist_ok=True)
        (pk / "mgmt-server.pub").write_bytes(pub_bytes)

    _write_exec(
        root / "monitor/generate-monitor-html.py",
        f"#!{sys.executable}\nimport json, os, sys\n"
        "p = os.environ.get('FAKE_HTML_CALLS')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n",
    )
    _write_exec(
        root / "ethernet/monitor/post-collect.py",
        f"#!{sys.executable}\nimport json, os, sys\n"
        "p = os.environ.get('FAKE_POST_CALLS')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(json.dumps({'argv': sys.argv[1:], 'handoff': os.environ.get('HTTP_ZTP_ETH_HANDOFF', '')}) + '\\n')\n",
    )
    _write_exec(
        root / "infiniband/monitor/post-collect.py",
        f"#!{sys.executable}\nimport hashlib, json, os, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "arch = pathlib.Path(args[args.index('--archive') + 1])\n"
        "p2p = pathlib.Path(__file__).resolve().parent / '99-output-p2p'\n"
        "p2p.mkdir(parents=True, exist_ok=True)\n"
        "probe = os.environ.get('TEST_REPORT_LOCK_PROBE')\n"
        "if probe:\n"
        "    import fcntl\n"
        "    with open(p2p.resolve() / '.report-writer.lock', 'a') as lk:\n"
        "        try:\n"
        "            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "            st = 'free'\n"
        "        except BlockingIOError:\n"
        "            st = 'held'\n"
        "    pathlib.Path(probe).write_text(st, encoding='utf-8')\n"
        "name = arch.name\n"
        "stem = name[:-len('_ibdiagnet2.tgz')] + '-ibdiagnet-topology-validation' if name.endswith('_ibdiagnet2.tgz') else name[:-len('_iblinkinfo.log')] + '-iblinkinfo-topology-validation'\n"
        "(p2p / (stem + '.xlsx')).write_bytes(b'PK fake')\n"
        "(p2p / (stem + '.receipt.json')).write_text(json.dumps({'ok': True}), encoding='utf-8')\n",
    )
    _write_exec(
        root / "monitor/issue-tracker/switch-status.py",
        f"#!{sys.executable}\nimport json, os, sys\n"
        "p = os.environ.get('FAKE_SW_STATUS_CALLS')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n",
    )
    _write_exec(
        root / "monitor/issue-tracker/issue-tracker-sync.py",
        f"#!{sys.executable}\nimport json, os, sys\n"
        "p = os.environ.get('FAKE_SYNC_CALLS')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "sys.exit(int(os.environ.get('FAKE_SYNC_RC', '0')))\n",
    )
    (root / "ztp/config/isc-dhcp-server").mkdir(parents=True, exist_ok=True)
    (root / "ztp/config/isc-dhcp-server/p2p-air.json").write_text('{"nodes":{}}\n', encoding="utf-8")

    # Fast deterministic ssh / scp / sleep / sudo stand-ins.
    _write_exec(
        bin_dir / "sudo",
        f"#!{sys.executable}\nimport os, sys\n"
        "args = sys.argv[1:]\n"
        "if args[:2] == ['-n', '--']:\n"
        "    os.execvp(args[2], args[2:])\n"
        "sys.exit(0)\n",
    )
    _write_exec(
        bin_dir / "sleep",
        f"#!{sys.executable}\nimport os, sys\n"
        "p = os.environ.get('FAKE_SLEEP_CALLS')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(sys.argv[1] + '\\n')\n",
    )
    _write_exec(
        bin_dir / "ssh",
        f"#!{sys.executable}\nimport json, os, sys\n"
        "args = sys.argv[1:]\n"
        "target = next((a for a in args if '@' in a and not a.startswith('-')), '')\n"
        "host = target.split('@', 1)[1] if '@' in target else ''\n"
        "cmd = args[-1] if args else ''\n"
        "gate = os.environ.get('FAKE_IB_LAUNCH_GATE')\n"
        "if gate and 'nohup bash monitor/' in cmd:\n"
        "    import pathlib, time\n"
        "    root = pathlib.Path(gate)\n"
        "    job = cmd.split('nohup bash monitor/', 1)[1].split()[0]\n"
        "    (root / job.replace('/', '-')).touch()\n"
        "    if job in ('ufm-info.sh', 'sw-info.sh'):\n"
        "        peer = 'sw-info.sh' if job == 'ufm-info.sh' else 'ufm-ibdiagnet.sh'\n"
        "        deadline = time.monotonic() + 8\n"
        "        while not (root / peer).exists():\n"
        "            if time.monotonic() >= deadline:\n"
        "                (root / 'serial-launch').touch(); sys.exit(1)\n"
        "            time.sleep(0.02)\n"
        "        (root / (job + '.overlap')).touch()\n"
        "p = os.environ.get('FAKE_SSH_CALLS')\n"
        "if p:\n    open(p, 'a', encoding='utf-8').write(json.dumps({'host': host, 'cmd': cmd, 'argv': args}) + '\\n')\n"
        "fail_hosts = set(filter(None, os.environ.get('FAKE_SSH_DOWN', '').split(',')))\n"
        "if host in fail_hosts:\n    print('Connection timed out', file=sys.stderr); sys.exit(255)\n"
        "if 'system-type' in cmd:\n"
        "    vx = set(filter(None, os.environ.get('FAKE_VX_HOSTS', '').split(',')))\n"
        "    print('VX' if host in vx else 'SN5600'); sys.exit(0)\n"
        "if 'ip -br link' in cmd:\n"
        "    print('eno1 UP ' + os.environ.get('FAKE_VIP_MAC', '02:00:00:00:aa:01')); sys.exit(0)\n"
        "if '.done' in cmd and cmd.startswith('cat '):\n"
        "    rid = cmd.split('ibdiagnet2_', 1)[1].split('.done')[0]\n"
        "    sha = os.environ.get('FAKE_IBDIAG_SHA', '')\n"
        "    sz = os.environ.get('FAKE_IBDIAG_SIZE', '0')\n"
        "    print(f'result=ok\\nkind=ibdiagnet\\nrun_id={rid}\\nartifact=ibdiagnet2_{rid}.tgz\\nsha256={sha}\\nsize={sz}\\nrc=0\\nreason=\\n')\n"
        "    sys.exit(0)\n"
        "if '.node' in cmd and cmd.startswith('cat '):\n"
        "    print(os.environ.get('FAKE_VIP_MAC', '02:00:00:00:aa:01')); sys.exit(0)\n"
        "sys.exit(0)\n",
    )
    _write_exec(
        bin_dir / "scp",
        f"#!{sys.executable}\nimport os, pathlib, shutil, sys\n"
        "src, dst = sys.argv[-2], sys.argv[-1]\n"
        "if ':' not in dst:\n"
        "    dp = pathlib.Path(dst)\n"
        "    dp.parent.mkdir(parents=True, exist_ok=True)\n"
        "    if dst.endswith('.info'):\n"
        "        mac = os.environ.get('FAKE_UFM_MAC', '02:00:00:00:aa:01')\n"
        "        dp.write_text(f'Device: {dp.stem}\\neth0 {mac}\\n# Collect complete\\n', encoding='utf-8')\n"
        "    elif dst.endswith(('.ha', '.ha.part')):\n"
        "        mac = os.environ.get('FAKE_VIP_MAC', '02:00:00:00:aa:01')\n"
        "        dp.write_text(f'HA primary {mac}\\n# Collect complete\\n', encoding='utf-8')\n"
        "    elif dst.endswith('.link'):\n"
        "        dp.write_text('Hostname,Interface,State\\n' + dp.stem + ',swp1,up\\n', encoding='utf-8')\n"
        "    elif 'ibdiagnet2' in dst and dst.endswith('.part'):\n"
        "        shutil.copy2(os.environ['FAKE_IBDIAG_TGZ'], dst)\n"
        "sys.exit(0)\n",
    )
    return root, bin_dir


class CronWrapperAndWorkerCmdlineTests(unittest.TestCase):
    """Contract 1: `ethernet/monitor/cron.sh` 5-line wrapper, symlinks, FD safety & worker PID scan."""

    def test_cron_sh_is_five_line_zero_subshell_wrapper_and_symlinks_intact(self) -> None:
        self.assertTrue(os.access(CRON_SH, os.X_OK), "cron.sh must be executable")
        self.assertTrue(os.access(COLLECTOR_PY, os.X_OK), "collector-cron.py must be executable")
        lines = CRON_SH.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 5, lines)
        joined = "\n".join(lines)
        self.assertNotIn("$(", joined, "cron.sh must not spawn $(...) subshells before exec")
        self.assertNotIn("`", joined, "cron.sh must not spawn backtick subshells before exec")
        self.assertIn("--entry-path", joined)
        self.assertIn("${BASH_SOURCE[0]}", joined)
        self.assertIn("exec python3 -B", joined)
        for area in ("infiniband", "nvlink"):
            link = ROOT / area / "monitor/cron.sh"
            self.assertTrue(link.is_symlink(), area)
            self.assertEqual("../../ethernet/monitor/cron.sh", os.readlink(link))
            self.assertEqual(CRON_SH.resolve(), link.resolve())

    def test_worker_collection_process_ids_matches_execed_collector_cmdline(self) -> None:
        worker = _load_module("v3122_worker_pid_test", WORKER_PY)
        with tempfile.TemporaryDirectory(prefix="v3122-proc-") as td:
            proc_root = Path(td) / "proc"
            for pid, argv in (
                (41001, ["python3", "-B", str(COLLECTOR_PY), "--entry-path", str(ROOT / "infiniband/monitor/cron.sh"), "--wait-lock", "600"]),
                (41002, ["ssh", "admin@192.0.2.11", "true"]),
                (41003, ["python3", "-B", "/tmp/unrelated.py"]),
            ):
                entry = proc_root / str(pid)
                entry.mkdir(parents=True)
                (entry / "cmdline").write_bytes(b"\0".join(x.encode("utf-8") for x in argv) + b"\0")
                ppid = 41001 if pid == 41002 else 1
                (entry / "stat").write_text(f"{pid} (proc) S {ppid} {pid} {pid} 0 -1\n", encoding="utf-8")
            found = worker.collection_process_ids(proc_root)
            self.assertEqual({41001, 41002}, found)


class CollectorCliAndRetrieveTimingTests(unittest.TestCase):
    """Contracts 2, 3, 5, 8, 9, 11: REQ23 CLI, 15s/10s polling, LOCK_SH/LOCK_EX, BU1.5, P10, publish_every_cycles."""

    def test_direct_cli_enforces_req23_and_ib_supports_ib_and_server_ufm(self) -> None:
        help_res = subprocess.run(
            [sys.executable, "-B", str(COLLECTOR_PY), "--help"],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15, check=False,
        )
        self.assertEqual(0, help_res.returncode, help_res.stderr)
        self.assertIn("usage:", help_res.stdout.casefold())
        self.assertIn("--scope", help_res.stdout)
        self.assertIn("--device-type", help_res.stdout)
        self.assertNotIn("--verbose", help_res.stdout)

        # Direct collector-cron.py rejects retired --type and -v/--verbose with exit 2.
        for bad_args in (["--type", "prod"], ["--type=ib"], ["-v"], ["--verbose"], ["--scop", "prod"]):
            res = subprocess.run(
                [sys.executable, "-B", str(COLLECTOR_PY), *bad_args],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15, check=False,
            )
            self.assertEqual(2, res.returncode, f"{bad_args}: {res.stderr}")

        # Verify default polling constants in collector-cron.py: 15s/10s for switches & UFM info,
        # 300s/30s/1020s preserved for UFM ibdiagnet, and RETAIN_DAYS=8 for 168h retention.
        mod = _load_module("v3122_collector_mod_check", COLLECTOR_PY)
        self.assertEqual(15, mod.DEFAULT_RETRIEVE_FIRST_WAIT)
        self.assertEqual(10, mod.DEFAULT_RETRIEVE_POLL)
        self.assertEqual(300, mod.DEFAULT_UFM_IBDIAG_FIRST_WAIT)
        self.assertEqual(30, mod.DEFAULT_UFM_IBDIAG_POLL)
        self.assertEqual(1020, mod.DEFAULT_UFM_IBDIAG_WAIT)
        self.assertEqual(8, mod.RETAIN_DAYS)

    def test_ufm_snapshot_physical_ports_vip_and_exact_bmc(self):
        mod = _load_module("v26_ufm_facts", COLLECTOR_PY)
        text = """Device: ufm01
Serial: ABC123
Collect Time: 2026-12-22 09:19:00
# Execute Command: ip -br link
##################
lo UNKNOWN 00:00:00:00:00:00
eno8303 UP 02:00:00:00:00:01
eno8403 DOWN 02:00:00:00:00:02
eno12399np0 DOWN 02:00:00:00:00:03
eno12409np1 DOWN 02:00:00:00:00:04
idrac UP 02:00:00:00:00:05
ib0 UP 02:02:02:02:02:02:02:02:02:02:02:02:02:02:02:02:02:02:02:01
bond0 UP 02:00:00:00:00:07
docker0 UP 02:00:00:00:00:08
eno8303.17@eno8303 UP 02:00:00:00:00:01
# Execute Command: ip -br addr
##################
eno8303 UP 192.0.2.41/24 192.0.2.40/24 fe80::1/64
# Execute Command: ipmitool lan print 1 | grep -E ...
##################
Default Gateway MAC     : 02:00:00:00:00:09
"""
        def facts(snapshot):
            return {r["interface"]: r for r in mod.ufm_interface_facts(snapshot, "192.0.2.40")}
        ports = facts(text)
        self.assertEqual(set(ports), {"eno8303", "eno8403", "eno12399np0", "eno12409np1"})
        self.assertEqual(ports["eno8303"]["ip"], "192.0.2.41")
        self.assertEqual(ports["eno8403"]["mac"], "02:00:00:00:00:02")
        self.assertEqual(ports["eno8303"]["sn"], "ABC123")
        self.assertIn("2026-12-22T09:19:00", ports["eno8303"]["timestamp"])
        ports = facts(text + "MAC Address             : 02:00:00:00:00:10\n")
        self.assertEqual(ports["mgmt"]["mac"], "02:00:00:00:00:10")
        self.assertEqual(len(ports), 5)

    def test_network_classification_and_local_collection_subset(self):
        from tools import inventory_subset
        from monitor.tools import switch_collection_gate as gate
        mod = _load_module("v27_classified_cron", COLLECTOR_PY)
        worker = _load_module("v27_classified_worker", ROOT / "monitor/switch-collection-worker.py")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            project = root / "DAY0-Prepare/demo"
            project.mkdir(parents=True)
            (project.parent / "activate-project").symlink_to(project)
            master = project / "02-devices_config.csv"
            hdr = "hostname,type,template,eth0_ip"
            row1 = "ib001,ib,leaf,192.0.2.1"
            row2 = "ib002,ib,leaf,192.0.2.2"
            master.write_text("\n".join([hdr, row1, row2,
                "eth001,eth,leaf,192.0.2.3", "ufm01,server_ufm,NA,192.0.2.4"])+"\n")
            inventory_subset.refresh_classifications(master)
            base = root / "infiniband/monitor"
            base.mkdir(parents=True)
            (base / "project-files").symlink_to(project)
            entry = base / "cron.sh"
            output = project / "99-output-monitor/infiniband/ib-info"
            output.mkdir(parents=True)
            args = mod.ParsedCollectorArgs(entry_path=str(entry))
            runner = mod.CollectorRun(args)
            self.assertTrue(runner.prepare_static_inventory())
            self.assertEqual(project / "ib.csv", Path(runner.static_inventory_file).resolve())
            self.assertEqual(output, runner.data_path("ib-info"))
            self.assertTrue(runner._ufm_project_inventory(project))
            (base / "ib-info").mkdir()
            self.assertEqual(base / "ib-info", runner.data_path("ib-info"))
            with mock.patch.object(worker, "HTTP_ROOT", root):
                self.assertTrue(worker.has_ufm_targets(project_name="demo"))
            local = base / "ib.csv"
            local.write_text(hdr+"\n"+row2+"\n")
            runner = mod.CollectorRun(args)
            self.assertTrue(runner.prepare_static_inventory())
            self.assertEqual(local, Path(runner.static_inventory_file))
            self.assertFalse(runner._ufm_project_inventory(project))
            with mock.patch.object(worker, "HTTP_ROOT", root):
                self.assertFalse(worker.has_ufm_targets(project_name="demo"))
            binding = {"input_inventory": str(root / "frozen/ib.csv")}
            with mock.patch.dict(worker.SCRIPTS, {"infiniband":entry}):
                worker._collection_snapshot_inventory("infiniband/prod", binding)
                self.assertEqual([hdr,row2], Path(binding["input_inventory"]).read_text().splitlines())
                local.write_text(hdr+"\n"+row2.replace(".2.2",".2.99")+"\n")
                self.assertFalse(mod.CollectorRun(args).prepare_static_inventory())
                with self.assertRaises(ValueError):
                    worker._collection_snapshot_inventory("infiniband/prod", binding)
            self.assertEqual({"ib001","ib002","eth001"}, set(gate.project_inventory_targets(str(project),"prod")))
            (base / "project-files").unlink()
            (base / "project-files").symlink_to(project / "gone")
            with self.assertRaises(ValueError):
                gate.collector_inventory(base, "infiniband")

    def test_progress_counts_only_complete_distinct_targets(self):
        from unittest.mock import patch
        mod = _load_module("v27_lane_status", COLLECTOR_PY)
        runner = mod.CollectorRun(mod.ParsedCollectorArgs(network_override="ethernet"))
        runner.category = "all"
        runner.eth_hosts = ["a|192.0.2.1", "b|192.0.2.2", "c|192.0.2.3"]
        runner.spx_hosts = runner.eth_hosts[:1]
        with patch.dict(os.environ, HTTP_ZTP_LIVE_PROGRESS="1"), patch("builtins.print") as logged:
            runner.record_planned_devices()
            runner.record_device_failure("connect","c|192.0.2.3","auth failed")
            runner.record_device_failure("link","c|192.0.2.3","unreachable")
            runner._received_devices = {"a":{"info"}, "b":{"info"}}
            runner.progress("wait")
            runner._received_devices["a"].add("link")
            runner.progress("collect")
            views=[json.loads(call.args[0].split("] ",1)[1]) for call in logged.call_args_list]
        self.assertEqual([(3,0,0),(3,1,1),(3,2,1)],[(v["planned"],v["succeeded"],v["failed_count"]) for v in views])

    def test_spx_platform_bounded_parallel_order_and_unknown(self):
        mod = _load_module("v27_spx_filter", COLLECTOR_PY)
        runner = mod.CollectorRun(mod.ParsedCollectorArgs(network_override="ethernet"))
        entries = [f"leaf{i}|192.0.2.{i}" for i in range(1, 5)]
        logs = []
        runner.log = logs.append
        active = peak = 0
        calls = []
        first = threading.Event()
        lock = threading.Lock()

        def read_platform(cmd, **kwargs):
            nonlocal active, peak
            host = int(cmd[-2].rsplit(".", 1)[1])
            self.assertIn("nv show platform", cmd[-1])
            with lock:
                calls.append(host)
                active += 1
                peak = max(active, peak)
            if host == 1:
                first.wait(1)
            elif host == 2:
                first.set()
            with lock:
                active -= 1
            return subprocess.CompletedProcess(cmd, int(host == 3), stdout="VX" if host == 2 else "SN5600")

        with mock.patch.dict(os.environ, HTTP_COLLECTOR_MAX_PARALLEL="2"), mock.patch.object(
                mod, "_run_cmd", side_effect=read_platform):
            self.assertEqual((True, [entries[0], *entries[2:]]), runner.exclude_vx_from_spx(entries, "cumulus"))
            self.assertFalse(runner.exclude_vx_from_spx(["bad;name|192.0.2.88"], "cumulus")[0])
        self.assertEqual(2, peak)
        self.assertEqual([1,2,3,4], sorted(calls))
        self.assertIn("[SPX][WARN] leaf3", "\n".join(logs))
        self.assertRegex("\n".join(logs), r"eligible=3, skipped VX=1.*parallel=2.*elapsed=[0-9.]+s")

    def test_late_duplicate_wait_cannot_undo_ibdiagnet_success(self):
        mod = _load_module("v26_ib_cron_overlap", COLLECTOR_PY)
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / ".ibdiagnet-state"

            def launch():
                run = mod.CollectorRun(mod.ParsedCollectorArgs(network_override="infiniband"))
                run.ufm_ibdiag_state_path = str(state)
                run.configure_ibdiag_timing()
                run.ufm_ibdiag_kind = "ibdiagnet"
                run.ufm_ibdiag_outcome = "pending"
                return run

            first, late = launch(), launch()
            first.ufm_ibdiag_rc = 0
            first.ufm_ibdiag_duration = 124
            first.ufm_ibdiag_outcome = "ok"
            first.ufm_ibdiag_record()
            success = state.read_bytes()
            late.ufm_ibdiag_record()
            self.assertEqual(state.read_bytes(), success)
            fields = late.ufm_ibdiag_state()
            self.assertEqual([fields[k] for k in ("failures", "last_rc", "last_duration",
                                                  "last_success_duration", "next_timeout")],
                             [0, 0, 124, 124, 900])
            # A separate subsequent request with no completion is still a failure.
            later = launch()
            later.ufm_ibdiag_record()
            self.assertEqual(later.ufm_ibdiag_state()["failures"], 1)

    def test_ufm_duplicate_timeout_and_real_failed_rounds(self):
        mod = _load_module("v27_scan_count", COLLECTOR_PY)
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / ".ibdiagnet-state"

            def record(cycle, nonce, success):
                runner = mod.CollectorRun(mod.ParsedCollectorArgs(network_override="infiniband"))
                runner.context_data = {"identity": {"cycle_id": cycle}}
                runner.ufm_ibdiag_state_path = str(state)
                runner.ufm_ibdiag_run_id = f"20261230-0509-prod-{nonce}"
                runner.ufm_ibdiag_kind = "ibdiagnet"
                runner.ufm_ibdiag_outcome = "ok" if success else "pending"
                runner.ufm_ibdiag_duration = 124 if success else None
                runner.ufm_ibdiag_rc = 0 if success else None
                runner.ufm_ibdiag_record()
                return runner.ufm_ibdiag_state()

            record(1, "9ef64391ea6f5484", True)
            previous = state.read_bytes()
            saved = record(1, "9cdd926c9e303d99", False)
            self.assertEqual(previous, state.read_bytes())
            self.assertEqual([0, 0, 124, 124, 900], [saved[k] for k in (
                "failures", "last_rc", "last_duration", "last_success_duration", "next_timeout")])
            for i in range(1, 4):
                for _ in range(2):
                    self.assertEqual(i, record(i+1, f"{i:016x}", False)["failures"])
            self.assertEqual(0, record(5, "0" * 16, True)["failures"])

    def test_ufm_adaptive_timeout_state_and_polling(self):
        mod = _load_module("v26_ib_cron_timing", COLLECTOR_PY)
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / ".ibdiagnet-state"
            state.write_text("failures=0\nsince_probe=0\n", encoding="utf-8")
            def plan():
                runner = mod.CollectorRun(mod.ParsedCollectorArgs(network_override="infiniband"))
                runner.ufm_ibdiag_state_path = str(state)
                runner.configure_ibdiag_timing()
                return runner

            def record(rc, duration, outcome="ok", kind="ibdiagnet"):
                run = plan()
                run.ufm_ibdiag_rc = rc
                run.ufm_ibdiag_duration = duration
                run.ufm_ibdiag_outcome = outcome
                run.ufm_ibdiag_kind = kind
                run.ufm_ibdiag_record()
                nxt = plan()
                return (nxt.ufm_ibdiag_timeout, nxt.ufm_ibdiag_first_wait, nxt.ufm_ibdiag_wait)

            first = plan()
            self.assertEqual((900, 300, 30, 1020), (first.ufm_ibdiag_timeout, first.ufm_ibdiag_first_wait,
                                                     first.ufm_ibdiag_poll, first.ufm_ibdiag_wait))
            self.assertEqual((900, 102, 1020), record(0, 127))
            self.assertEqual((1200, 102, 1320), record(124, 900))
            self.assertEqual((1200, 102, 1320), record(None, None, "failed"))  # SSH
            self.assertEqual((1200, 102, 1320), record(0, 8, kind="iblinkinfo"))
            self.assertEqual((1560, 300, 1680), record(0, 1020))
            self.assertEqual((1860, 300, 1980), record(137, 1590, "failed"))
            self.assertEqual((1860, 300, 1980), record(1, 9))
            state.write_text("failures=0\nsince_probe=0\nnext_timeout=3540\n", encoding="utf-8")
            self.assertEqual((3600, 300, 3720), record(124, 3540, "failed"))
            self.assertEqual((3600, 300, 3720), record(0, 2840))
            self.assertEqual((900, 60, 1020), record(0, 15))

    def test_six_way_collection_15_10_polling_ufm_ibdiag_300_30_and_p10_subset_sync_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3122-coll-run-") as td:
            base = Path(td).resolve()
            root, bin_dir = _stage_collector_sandbox(base)
            project = root / "DAY0-Prepare/site"
            (project / "99-output-p2p").mkdir(parents=True)
            (project / "99-output-monitor/ethernet/eth-status").mkdir(parents=True, mode=0o750)
            (project / "99-output-monitor/infiniband/ufm-info").mkdir(parents=True)
            (project / "99-output-monitor/infiniband/ufm-ibdiagnet").mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site")

            (project / "01-global.yaml").write_text(
                "schema_version: 2\n"
                "common:\n"
                "  mgmt:\n"
                "    timezone: Etc/UTC\n"
                "    issue-tracker:\n"
                "      status: enabled\n"
                "      spreadsheet_id: 1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\n"
                "      publish_every_cycles: 2\n"
                "servers:\n"
                "  - ufm:\n"
                '      vip: "198.51.100.33"\n',
                encoding="utf-8",
            )
            # Include REQ25 trailing extension columns (config_method, sn) & short 7-col server_ufm row!
            (project / "02-devices_config.csv").write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,config_method,sn\n"
                "eth-spx01,eth_spx,leaf,192.0.2.11,24,192.0.2.254,02:00:00:00:00:11,,,,,,ztp,SN-ETH01\n"
                "eth-vx01,eth_spx,leaf,192.0.2.12,24,192.0.2.254,, ,,,,,ztp,SN-ETH02\n"
                "ib-sw01,ib,ib,192.0.2.21,24,192.0.2.254,02:00:00:00:00:21,,,,,,ztp,SN-IB01\n"
                "ib-sw02,ib,ib,192.0.2.22,24,192.0.2.254,02:00:00:00:00:22,,,,,,ztp,SN-IB02\n"
                "ufm01,server_ufm,NA,198.51.100.31,24,198.51.100.254,02:00:00:00:aa:01\n"
                "nvl-sw01,nvl,nvl,192.0.2.41,24,192.0.2.254,02:00:00:00:00:41,,,,,,ztp,SN-NV01\n",
                encoding="utf-8",
            )
            (root / "ethernet/monitor/eth.csv").symlink_to(project / "02-devices_config.csv")
            (root / "ethernet/monitor/99-output-p2p").symlink_to(project / "99-output-p2p")
            (root / "infiniband/monitor/ib.csv").symlink_to(project / "02-devices_config.csv")
            (root / "infiniband/monitor/01-global.yaml").symlink_to(project / "01-global.yaml")
            (root / "infiniband/monitor/ufm-info").symlink_to(project / "99-output-monitor/infiniband/ufm-info")
            (root / "infiniband/monitor/ufm-ibdiagnet").symlink_to(project / "99-output-monitor/infiniband/ufm-ibdiagnet")
            (root / "infiniband/monitor/99-output-p2p").symlink_to(project / "99-output-p2p")
            (root / "nvlink/monitor/nvsw.csv").symlink_to(project / "02-devices_config.csv")
            (root / "monitor/99-output-p2p").symlink_to(project / "99-output-p2p")

            # Prepare valid fake ibdiagnet tgz with /ibdiagnet2.net_dump.
            ibdiag_tgz = base / "fake_ibdiag.tgz"
            nd = base / "ibdiagnet2.net_dump"
            nd.write_text("# fake net_dump\n", encoding="utf-8")
            with tarfile.open(ibdiag_tgz, "w:gz") as tf:
                tf.add(nd, arcname="ibdiagnet2/ibdiagnet2.net_dump")
            tgz_bytes = ibdiag_tgz.read_bytes()

            sleep_log = base / "sleep.log"
            sync_log = base / "sync.jsonl"
            probe_file = base / "report-lock.probe"
            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(base),
                "HTTP_ZTP_RUNTIME_BACKEND": "supervisor",
                "FAKE_VX_HOSTS": "192.0.2.12",
                "FAKE_SLEEP_CALLS": str(sleep_log),
                "FAKE_SYNC_CALLS": str(sync_log),
                "FAKE_IBDIAG_TGZ": str(ibdiag_tgz),
                "FAKE_IBDIAG_SHA": hashlib.sha256(tgz_bytes).hexdigest(),
                "FAKE_IBDIAG_SIZE": str(len(tgz_bytes)),
                "TEST_REPORT_LOCK_PROBE": str(probe_file),
                "DHCP_LEASES_FILE": str(base / "empty.leases"),
                "DHCP_RUNTIME_LOG_FILE": str(base / "empty.dhcp.log"),
            }
            (base / "empty.leases").write_text("", encoding="utf-8")
            (base / "empty.dhcp.log").write_text("", encoding="utf-8")

            # 1) ETH + SPX run (direct collector-cron.py --network ethernet --scope prod):
            #    eth-vx01 (VX, pure SN!) collected in ETH info, excluded from SPX link; 15s wait logged!
            r_eth = subprocess.run(
                [sys.executable, "-B", str( root / "monitor/collector-cron.py" ), "--network", "ethernet", "--scope", "prod"],
                cwd=root, env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_eth.returncode, r_eth.stdout + r_eth.stderr)
            self.assertIn("waiting 15s, then checking every 10s", r_eth.stdout)
            self.assertRegex(r_eth.stdout, r"eligible=1, skipped VX=1, parallel=2, elapsed=[0-9.]+s")
            # Run both modes within the same minute, each with a fresh output directory.
            spx = root / "ethernet/monitor/eth_spx-link"
            spx.rename(base / "first-spx")
            spx.mkdir()
            r_link = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network",
                 "ethernet", "--scope", "prod", "--category", "link"],
                cwd=root, env={**env, "HTTP_COLLECTOR_MAX_PARALLEL": "1"},
                capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(0, r_link.returncode, r_link.stdout + r_link.stderr)
            self.assertRegex(r_link.stdout, r"eligible=1, skipped VX=1, parallel=1, elapsed=[0-9.]+s")
            self.assertEqual(["15", "15"], sleep_log.read_text(encoding="utf-8").splitlines()[:2])

            # 2) IB `--devices ib-sw01,ufm01` subset run via cron.sh MUST NOT trigger issue-tracker-sync!
            sleep_log.unlink(missing_ok=True)
            r_ib_sub = subprocess.run(
                ["/bin/bash", str(root / "infiniband/monitor/cron.sh"), "--devices", "ib-sw01,ufm01"],
                cwd=root, env={**env, "FAKE_IB_LAUNCH_GATE": str(base)},
                capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_ib_sub.returncode, r_ib_sub.stdout + r_ib_sub.stderr)
            self.assertFalse((base / "serial-launch").exists(), r_ib_sub.stdout)
            for marker in ("sw-info.sh.overlap", "ufm-info.sh.overlap", "ufm-ibdiagnet.sh", "sw-link.sh"):
                self.assertTrue((base / marker).exists(), (marker, r_ib_sub.stdout))
            self.assertFalse(sync_log.exists(), "P10: --devices subset must NEVER trigger issue-tracker-sync.py")
            # Verify UFM ibdiagnet used 300s initial wait while IB switches used 15s!
            sleeps = sleep_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("15", sleeps)
            self.assertIn("300", sleeps)
            # Verify .report-writer.lock was held shared (LOCK_SH) while IB post-collect ran!
            self.assertEqual("held", probe_file.read_text(encoding="utf-8"))

            # 3) IB full run #1 with publish_every_cycles=2 -> deferred (cycle 1/2), zero sync calls;
            #    IB full run #2 (distinct archive) -> cycle 2/2, triggers sync "--only ib" once!
            r_ib_full1 = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"),
                 "--network", "infiniband", "--device-type", "server_ufm"],
                cwd=root, env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_ib_full1.returncode, r_ib_full1.stdout + r_ib_full1.stderr)
            self.assertFalse(sync_log.exists(), "device-type server_ufm subset must not trigger full sync")

            # Clean existing ib/ufm archives from same minute and run full IB cycles.
            def _clean_ib_round_artifacts() -> None:
                for sub in ("ib-info", "ib-link"):
                    sub_dir = root / "infiniband/monitor" / sub
                    if sub_dir.is_dir():
                        shutil.rmtree(sub_dir)
                for f in (project / "99-output-monitor/infiniband/ufm-ibdiagnet").glob("*"):
                    if f.is_file() and not f.name.startswith("."):
                        f.unlink()
                for f in (project / "99-output-monitor/infiniband/ufm-info").glob("*.tar.gz"):
                    f.unlink()

            _clean_ib_round_artifacts()
            r_full_c1 = subprocess.run(
                ["/bin/bash", str(root / "infiniband/monitor/cron.sh")],
                cwd=root, env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_full_c1.returncode, r_full_c1.stdout + r_full_c1.stderr)
            self.assertIn("cycle 1/2", r_full_c1.stdout)
            self.assertFalse(sync_log.exists(), "cycle 1 of 2 must defer online sync")

            # Replay with identical archive SHA-256 MUST NOT inflate cycle count!
            _clean_ib_round_artifacts()
            r_replay = subprocess.run(
                ["/bin/bash", str(root / "infiniband/monitor/cron.sh")],
                cwd=root, env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_replay.returncode, r_replay.stdout + r_replay.stderr)
            self.assertIn("cycle 1/2", r_replay.stdout)
            self.assertFalse(sync_log.exists(), "replay of identical archive digest must not advance cycle count")

            # Distinct Round 2 archive advances to cycle 2/2 and triggers sync once!
            _clean_ib_round_artifacts()
            nd.write_text("# fake net_dump round 2\n", encoding="utf-8")
            with tarfile.open(ibdiag_tgz, "w:gz") as tf:
                tf.add(nd, arcname="ibdiagnet2/ibdiagnet2.net_dump")
            tgz_bytes_2 = ibdiag_tgz.read_bytes()
            env2 = {
                **env,
                "FAKE_IBDIAG_SHA": hashlib.sha256(tgz_bytes_2).hexdigest(),
                "FAKE_IBDIAG_SIZE": str(len(tgz_bytes_2)),
            }
            r_full_c2 = subprocess.run(
                ["/bin/bash", str(root / "infiniband/monitor/cron.sh")],
                cwd=root, env=env2, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_full_c2.returncode, r_full_c2.stdout + r_full_c2.stderr)
            self.assertTrue(sync_log.is_file(), r_full_c2.stdout)
            sync_calls = [json.loads(line) for line in sync_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(1, len(sync_calls))
            self.assertEqual(["--only", "ib"], sync_calls[0][:2])

            # 4) NVLink run via direct collector-cron.py --network nvlink --device-type nvl!
            r_nvl = subprocess.run(
                [sys.executable, "-B", str(root / "monitor/collector-cron.py"),
                 "--network", "nvlink", "--device-type", "nvl"],
                cwd=root, env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(0, r_nvl.returncode, r_nvl.stdout + r_nvl.stderr)
            self.assertIn('"planned":1,"succeeded":1', r_nvl.stdout)

    def test_bu15_bringup_lock_avoidance_skips_inflight_and_collects_completed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3122-bu15-") as td:
            base = Path(td).resolve()
            root, bin_dir = _stage_collector_sandbox(base)
            project = root / "DAY0-Prepare/site"
            project.mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site")
            (project / "02-devices_config.csv").write_text(
                "hostname,type,eth0_ip,eth0_mac\n"
                "ib-sw01,ib,192.0.2.21,02:00:00:00:00:21\n"
                "ib-sw02,ib,192.0.2.22,02:00:00:00:00:22\n",
                encoding="utf-8",
            )
            (root / "infiniband/monitor/ib.csv").symlink_to(project / "02-devices_config.csv")
            ssh_log = base / "ssh.jsonl"
            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(base),
                "HTTP_ZTP_RUNTIME_BACKEND": "supervisor",
                "FAKE_SSH_CALLS": str(ssh_log),
            }

            # Case A: All IB switches in-progress while .bringup.lock is held -> no_devices skip!
            doc = bringup_state.create_initial_device_state(
                ib_devices=["ib-sw01", "ib-sw02"], now="2026-12-19T00:00:00Z",
            )
            bringup_state.write_device_state(project, doc)
            with bringup_state.acquire_bringup_lock(project):
                r_skip = subprocess.run(
                    [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network", "infiniband"],
                    cwd=root, env=env, capture_output=True, text=True, timeout=30, check=False,
                )
            self.assertEqual(0, r_skip.returncode, r_skip.stdout + r_skip.stderr)
            self.assertIn("no_devices", r_skip.stdout)
            self.assertIn('"planned":0', r_skip.stdout)
            self.assertFalse(ssh_log.exists(), "in-flight bringup switches must never be contacted")

            # Case B: ib-sw02 finished all stages, ib-sw01 still in bringup -> ONLY ib-sw02 collected!
            for stg in bringup_state.IB_STAGES:
                doc = bringup_state.update_stage_state(
                    doc, "ib-sw02", stg, bringup_state.STATE_FINISHED, now="2026-12-19T00:05:00Z",
                )
            bringup_state.write_device_state(project, doc)
            with bringup_state.acquire_bringup_lock(project):
                r_part = subprocess.run(
                    [sys.executable, "-B", str(root / "monitor/collector-cron.py"), "--network", "infiniband"],
                    cwd=root, env=env, capture_output=True, text=True, timeout=30, check=False,
                )
            self.assertEqual(0, r_part.returncode, r_part.stdout + r_part.stderr)
            self.assertIn('"planned":1,"succeeded":1', r_part.stdout)
            contacted = {json.loads(line)["host"] for line in ssh_log.read_text(encoding="utf-8").splitlines()}
            self.assertEqual({"192.0.2.22"}, contacted)

    def test_credentials_fd_fifo_askpass_and_sudo_reexec_preserve_devices(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3122-credfd-") as td:
            base = Path(td).resolve()
            root, bin_dir = _stage_collector_sandbox(base)
            project = root / "DAY0-Prepare/site"
            project.mkdir(parents=True)
            (root / "DAY0-Prepare/activate-project").symlink_to("site")
            (project / "02-devices_config.csv").write_text(
                "hostname,type,eth0_ip,eth0_mac\n"
                "ib-sw01,ib,192.0.2.21,02:00:00:00:00:21\n",
                encoding="utf-8",
            )
            (root / "infiniband/monitor/ib.csv").symlink_to(project / "02-devices_config.csv")

            # Fake ssh: rejects BatchMode=yes, invokes SSH_ASKPASS on password retry and checks password!
            used_secret = "S3cr3t-UnitTest-Only!"
            askpass_verified = base / "askpass-verified.txt"
            _write_exec(
                bin_dir / "ssh",
                f"#!{sys.executable}\n"
                "import os, subprocess, sys\n"
                f"if os.path.exists({str(askpass_verified)!r}):\n"
                "    sys.exit(0)\n"
                "if 'BatchMode=yes' in sys.argv:\n"
                "    print('Permission denied (publickey,password).', file=sys.stderr)\n"
                "    sys.exit(255)\n"
                "askpass = os.environ.get('SSH_ASKPASS', '')\n"
                "if not askpass:\n"
                "    sys.exit(255)\n"
                "r = subprocess.run([askpass, \"admin@192.0.2.21's password: \"], capture_output=True, text=True)\n"
                f"if r.returncode == 0 and r.stdout.rstrip('\\r\\n') == {used_secret!r}:\n"
                f"    open({str(askpass_verified)!r}, 'w', encoding='utf-8').write('ok\\n')\n"
                "    sys.exit(0)\n"
                "print('Permission denied', file=sys.stderr)\n"
                "sys.exit(255)\n",
            )
            r_fd, w_fd = os.pipe()
            os.write(w_fd, json.dumps({"switch_password": used_secret}).encode("utf-8"))
            os.close(w_fd)
            try:
                env = {
                    **os.environ,
                    "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "TMPDIR": str(base),
                }
                for clr in ("HTTP_ZTP_RUNTIME_BACKEND", "HTTP_ZTP_ASKPASS_TMPDIR", "SUDO_USER", "SUDO_UID"):
                    env.pop(clr, None)
                res_fd = subprocess.run(
                    [
                        "/bin/bash",
                        str(root / "infiniband/monitor/cron.sh"),
                        "--devices", "ib-sw01",
                        "--credentials-fd", str(r_fd),
                    ],
                    cwd=root, env=env, pass_fds=(r_fd,), stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=30, check=False,
                )
            finally:
                os.close(r_fd)
            self.assertEqual(0, res_fd.returncode, res_fd.stdout + res_fd.stderr)
            self.assertTrue(askpass_verified.is_file(), "FIFO askpass was never exercised")
            self.assertNotIn(used_secret, res_fd.stdout + res_fd.stderr)

            # Verify SUDO_USER interactive root re-exec forwards `--devices` via runuser before lock/tmp!
            import pwd
            me = pwd.getpwuid(os.getuid())
            runuser_log = base / "runuser.json"
            _write_exec(bin_dir / "id", '#!/bin/sh\nif [ "$1" = "-u" ]; then echo 0; exit 0; fi\nexec /usr/bin/id "$@"\n')
            _write_exec(
                bin_dir / "runuser",
                f"#!{sys.executable}\nimport json, sys\nopen({str(runuser_log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n",
            )
            env_sudo = {
                **env,
                "FAKE_EUID": "0",
                "SUDO_USER": me.pw_name,
                "SUDO_UID": str(me.pw_uid),
            }
            res_reexec = subprocess.run(
                ["/bin/bash", str(root / "infiniband/monitor/cron.sh"), "--devices", "ib-sw01"],
                cwd=root, env=env_sudo, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=90, check=False,
            )
            self.assertEqual(0, res_reexec.returncode, res_reexec.stderr)
            ru_argv = json.loads(runuser_log.read_text(encoding="utf-8"))
            self.assertEqual(["-u", me.pw_name, "--", "env", "-i"], ru_argv[:5])
            self.assertEqual([str(root / "infiniband/monitor/cron.sh"), "--devices", "ib-sw01"], ru_argv[-3:])


class SwInfoAndHelperHostInfoCollectTests(unittest.TestCase):
    """Contracts 4 & 5: `sw-info.sh` (`P7` + `REQ26`) and `helper-host-info-collect.py` (`REQ26` + `helper-*`)."""

    def test_sw_info_nv_cmds_and_eth_cmds_branch_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v3122-swinfo-") as td:
            root = Path(td).resolve()
            bin_dir = root / "bin"
            tmp_dir = root / "tmp"
            bond_dir = root / "bonding"
            bin_dir.mkdir()
            tmp_dir.mkdir()
            bond_dir.mkdir()
            (bond_dir / "bond1").write_text(
                "Bonding Mode: IEEE 802.3ad Dynamic link aggregation\nSlave Interface: swp1\nMII Status: up\n",
                encoding="utf-8",
            )

            _write_exec(bin_dir / "hostname", "#!/bin/sh\necho sw-test01\n")
            _write_exec(
                bin_dir / "nv",
                "#!/bin/sh\n"
                'if [ "$1 $2" = "show platform" ] && [ -z "$3" ]; then\n'
                '    echo "system-type  $FAKE_SYS_TYPE"\n'
                "else\n"
                '    echo "nv-out:$*"\n'
                "fi\n",
            )
            _write_exec(
                bin_dir / "ip",
                "#!/bin/sh\n"
                'case "$*" in\n'
                '  "-o link show type vrf") printf "4: mgmt: <NOARP,MASTER,UP>\\n5: vrf-prod: <NOARP,MASTER,UP>\\n" ;;\n'
                '  "vrf list") printf "Name              Table\\n-----------------------\\nmgmt              1001\\nvrf-prod          1002\\n" ;;\n'
                '  "-j neigh show"*) printf "[{\\"dst\\":\\"192.0.2.50\\",\\"lladdr\\":\\"02:00:00:00:50:01\\"}]\\n" ;;\n'
                '  *) printf "ip-out:%s\\n" "$*" ;;\n'
                "esac\n",
            )
            for tool in ("bridge", "lldpcli", "clagctl", "timedatectl", "df", "free", "top", "uptime"):
                _write_exec(bin_dir / tool, f"#!/bin/sh\nprintf '{tool}-out:%s\\n' \"$*\"\n")

            def run_for(sys_type: str) -> list[str]:
                work = root / f"work-{sys_type}"
                work.mkdir()
                env = {
                    "PATH": f"{bin_dir}:/usr/bin:/bin",
                    "TMPDIR": str(tmp_dir),
                    "FAKE_SYS_TYPE": sys_type,
                    "PROC_NET_BONDING_DIR": str(bond_dir),
                }
                res = subprocess.run(
                    ["/bin/bash", str(SW_INFO_SH)], cwd=work, env=env,
                    capture_output=True, text=True, timeout=90, check=False,
                )
                self.assertEqual(0, res.returncode, res.stderr)
                text = (work / "monitor/sw-test01.info").read_text(encoding="utf-8")
                self.assertIn("# Collect complete\n", text)
                return re.findall(r"^# Execute Command: (.*)$", text, re.M)

            nv_cmds = run_for("N5500_LD")
            self.assertIn("nv show platform environment leakage", nv_cmds)
            self.assertIn("nv show cluster apps running", nv_cmds)
            self.assertNotIn("bridge fdb show", nv_cmds)

            ib_cmds = run_for("QM9700")
            self.assertIn("nv show ib device", ib_cmds)
            self.assertNotIn("nv show platform environment leakage", ib_cmds)
            self.assertNotIn("nv show cluster apps running", ib_cmds)
            self.assertNotIn("bridge fdb show", ib_cmds)

            eth_cmds = run_for("SN5600")
            for expected in (
                "ip -d link show",
                "ip -j -d link show",
                "bridge fdb show",
                "bridge -j fdb show",
                "ip neigh show",
                "ip -j neigh show",
                "ip vrf list",
                "ip -j neigh show vrf mgmt",
                "ip -j neigh show vrf vrf-prod",
                "lldpcli -f json show neighbors details",
                "cat /proc/net/bonding/bond1",
            ):
                self.assertIn(expected, eth_cmds)
            self.assertNotIn("nv show platform environment leakage", eth_cmds)

    def test_helper_host_info_collect_obeys_all_three_helper_rules_and_8col_contract(self) -> None:
        self.assertTrue(HELPER_HOST_PY.is_file(), "helper-host-info-collect.py must exist")
        self.assertTrue(os.access(HELPER_HOST_PY, os.X_OK), "helper-host-info-collect.py must be executable")

        # Rule 1: stdlib + tools/ stdlib-only modules only; zero references in other scripts.
        allowed_roots = set(getattr(sys, "stdlib_module_names", ())) | {
            "__future__", "argparse", "concurrent", "csv", "datetime", "io",
            "ipaddress", "json", "os", "pathlib", "re", "secrets", "socket",
            "subprocess", "sys", "typing", "tools",
        }
        tree = ast.parse(HELPER_HOST_PY.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".", 1)[0], allowed_roots)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertIn(node.module.split(".", 1)[0], allowed_roots)

        # Rule 2: --help zero side effects in an empty scratch directory without PYTHONPATH.
        with tempfile.TemporaryDirectory(prefix="v3122-helper-help-") as scratch:
            res = subprocess.run(
                [sys.executable, "-B", str(HELPER_HOST_PY), "--help"],
                cwd=scratch,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "LANG": "C"},
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            self.assertIn("usage:", res.stdout.casefold())
            self.assertEqual([], list(Path(scratch).iterdir()))

        # Rule 3 & REQ26 8-col output: stdout + user temp file allowed; project/repo writes refused!
        mod = _load_module("v3122_helper_host_mod", HELPER_HOST_PY)
        sample_payload = {
            "hostname": "gpu-node01.cluster.local",
            "sn": "  sn_gpu_001  ",
            "links": [
                {"ifname": "lo", "address": "00:00:00:00:00:00", "link_type": "loopback"},
                {"ifname": "enp1s0f0", "address": "02-aa-bb-cc-dd-01", "master": "bond0"},
                {"ifname": "enp1s0f1", "address": "02:AA:BB:CC:DD:02", "master": "bond0"},
                {"ifname": "bond0", "address": "", "linkinfo": {"info_kind": "bond"}},
                {"ifname": "enp9s0", "address": "", "operstate": "DOWN"},
            ],
            "addrs": [
                {"ifname": "bond0", "addr_info": [{"family": "inet", "local": "198.51.100.51"}]},
                {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
            ],
        }
        rows = mod.extract_host_interface_rows(sample_payload, timestamp="2026-12-19T00:00:00Z")
        self.assertEqual(
            [
                {
                    "source": "manual",
                    "hostname": "gpu-node01",
                    "sn": "SN_GPU_001",
                    "interface": "bond0",
                    "mac": "",
                    "ip": "198.51.100.51",
                    "bond_master": "",
                    "timestamp": "2026-12-19T00:00:00Z",
                },
                {
                    "source": "manual",
                    "hostname": "gpu-node01",
                    "sn": "SN_GPU_001",
                    "interface": "enp1s0f0",
                    "mac": "02:aa:bb:cc:dd:01",
                    "ip": "",
                    "bond_master": "bond0",
                    "timestamp": "2026-12-19T00:00:00Z",
                },
                {
                    "source": "manual",
                    "hostname": "gpu-node01",
                    "sn": "SN_GPU_001",
                    "interface": "enp1s0f1",
                    "mac": "02:aa:bb:cc:dd:02",
                    "ip": "",
                    "bond_master": "bond0",
                    "timestamp": "2026-12-19T00:00:00Z",
                },
            ],
            rows,
        )

        with tempfile.TemporaryDirectory(prefix="v3122-helper-out-") as out_dir:
            out_root = Path(out_dir).resolve()
            # Refuses writing 04-host-interfaces.csv or inside repo root or DAY0-Prepare!
            for forbidden in (
                out_root / "04-host-interfaces.csv",
                out_root / "DAY0-Prepare/site/staging.csv",
                ROOT / "ethernet/monitor/staging.csv",
            ):
                bad = subprocess.run(
                    [sys.executable, "-B", str(HELPER_HOST_PY), "--local", "-o", str(forbidden)],
                    capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15, check=False,
                )
                self.assertEqual(2, bad.returncode, f"expected refusal for {forbidden}: {bad.stderr}")
                self.assertFalse(forbidden.exists())

            # Allows writing to an explicit temporary file outside repo/project!
            in_json = out_root / "probe.json"
            in_json.write_text(json.dumps(sample_payload), encoding="utf-8")
            staging_csv = out_root / "host-interfaces-staging.csv"
            ok = subprocess.run(
                [sys.executable, "-B", str(HELPER_HOST_PY), "--from-probe-json", str(in_json), "-o", str(staging_csv)],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15, check=False,
            )
            self.assertEqual(0, ok.returncode, ok.stderr)
            parsed = list(csv.DictReader(staging_csv.read_text(encoding="utf-8").splitlines()))
            self.assertEqual(
                ["source", "hostname", "sn", "interface", "mac", "ip", "bond_master", "timestamp"],
                list(parsed[0].keys()),
            )
            self.assertEqual(3, len(parsed))


if __name__ == "__main__":
    unittest.main()
