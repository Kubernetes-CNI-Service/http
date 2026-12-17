#!/usr/bin/env python3
"""WT-3C1 tests: Completion Point A lock handoff, cb40cfa frozen inventory, C185 timeout streams, BUG-05 cron."""

from __future__ import annotations

import csv
from dataclasses import replace
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
for _path in (str(ROOT), str(ROOT / "monitor/tools"), str(ROOT / "tools")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

CRON_SH = ROOT / "ethernet/monitor/cron.sh"
WORKER_PY = ROOT / "monitor/switch-collection-worker.py"
GATE_PY = ROOT / "monitor/tools/switch_collection_gate.py"

PICKED_AIR = ("AIR-picked-a", "AIR-picked-b")
EXCLUDED_AIR = ("AIR-excluded-a", "AIR-excluded-b")
PROD_TARGETS = ("prod-leaf", "prod-spx", "prod-spectrum", "prod-ib", "prod-nvl")
EXPECTED_AIR_PLAN = ["AIR-picked-a|192.0.2.21", "AIR-picked-b|192.0.2.22"]
AREAS = {"ethernet": "eth.csv", "infiniband": "ib.csv", "nvlink": "nvsw.csv"}
PINNED_PATH = "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def write_exec(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def csv_bytes(rows: list[list[str]]) -> bytes:
    stream = io.StringIO(newline="")
    csv.writer(stream).writerows(rows)
    return stream.getvalue().encode("utf-8")


ASYNC_POST_COLLECT_RECORDER = r'''#!/usr/bin/env python3
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import time

lock_target = Path(os.environ["WT3C1_EXPECTED_CRON_LOCK"])
records_path = Path(os.environ["WT3C1_POST_RECORDS"])
hold_file = Path(os.environ["WT3C1_B1_HOLD_FILE"])
pid_file = Path(os.environ["WT3C1_B1_PID_FILE"])

try:
    lock_stat = lock_target.lstat()
    lock_id = (lock_stat.st_dev, lock_stat.st_ino)
except OSError:
    lock_id = None

inherited_lock_fds = []
context_stdin_valid = False
for fd in range(0, 256):
    try:
        st = os.fstat(fd)
    except OSError:
        continue
    if lock_id is not None and (st.st_dev, st.st_ino) == lock_id:
        inherited_lock_fds.append(fd)

argv = sys.argv[1:]
if "--worker-context-fd" in argv:
    ctx_fd = int(argv[argv.index("--worker-context-fd") + 1])
    raw = os.pread(ctx_fd, 65536, 0)
    parsed = json.loads(raw.decode("utf-8"))
    context_stdin_valid = "identity" in parsed and "artifacts" in parsed

spawned_pid = None
if os.environ.get("WT3C1_SPAWN_SLOW_B1") == "1" and not pid_file.exists():
    child_pid = os.fork()
    if child_pid == 0:
        os.setsid()
        # Detach stdio like a real background post-collect worker while keeping
        # any inherited fd >= 3 open so a leaked cron.lock fd would block Round 2.
        devnull = os.open(os.devnull, os.O_RDWR)
        for stdio_fd in (0, 1, 2):
            os.dup2(devnull, stdio_fd)
        if devnull > 2:
            os.close(devnull)
        deadline = time.monotonic() + 120.0
        while hold_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        os._exit(0)
    spawned_pid = child_pid
    pid_file.write_text(str(child_pid) + "\n", encoding="utf-8")

record = {
    "argv": argv,
    "inherited_lock_fds": inherited_lock_fds,
    "context_stdin_valid": context_stdin_valid,
    "spawned_b1_pid": spawned_pid,
}
with records_path.open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(record, sort_keys=True) + "\n")
'''


class CompletionPointALockHandoffTests(unittest.TestCase):
    """Completion Point A (.11 §9.1): post-collect handoff never inherits cron.lock."""

    def _stage_collector_root(self, base: Path) -> Path:
        root = base / "http"
        bin_dir = base / "bin"
        tmp_dir = base / "tmp"
        tmp_dir.mkdir(parents=True, mode=0o700)
        tmp_dir.chmod(0o700)
        bin_dir.mkdir(parents=True)

        # Keep mktemp inside owned 0700 tmp_dir on Darwin and Linux.
        template = shlex.quote(str(tmp_dir / "cron-item.XXXXXXXXXX"))
        write_exec(
            bin_dir / "mktemp",
            "#!/bin/sh\n"
            f'if [ "$#" -eq 0 ]; then set -- {template}; fi\n'
            'exec /usr/bin/mktemp "$@"\n',
        )
        write_exec(
            bin_dir / "python3",
            f"#!/bin/sh\nexec {shlex.quote(sys.executable)} \"$@\"\n",
        )
        write_exec(bin_dir / "sleep", "#!/bin/sh\nexit 0\n")
        # Real kernel flock via Python fcntl.flock so FD inheritance is genuinely tested!
        write_exec(
            bin_dir / "flock",
            f"#!{sys.executable}\n"
            "import fcntl, os, sys, time\n"
            "args = sys.argv[1:]\n"
            "shared = '-s' in args\n"
            "nonblock = '-n' in args\n"
            "wait_sec = 0.0\n"
            "if '-w' in args:\n"
            "    idx = args.index('-w')\n"
            "    wait_sec = float(args[idx + 1])\n"
            "fd_str = args[-1]\n"
            "if fd_str.isdigit():\n"
            "    fd = int(fd_str)\n"
            "    op = fcntl.LOCK_SH if shared else fcntl.LOCK_EX\n"
            "    deadline = time.monotonic() + wait_sec\n"
            "    while True:\n"
            "        try:\n"
            "            fcntl.flock(fd, op | fcntl.LOCK_NB)\n"
            "            sys.exit(0)\n"
            "        except BlockingIOError:\n"
            "            if nonblock or time.monotonic() >= deadline:\n"
            "                sys.exit(1)\n"
            "            time.sleep(0.02)\n"
            "sys.exit(2)\n",
        )
        write_exec(
            bin_dir / "ssh",
            f"#!{sys.executable}\n"
            "import sys\n"
            "remote = sys.argv[-1] if len(sys.argv) > 1 else ''\n"
            "if 'actual_raw=' in remote:\n"
            "    sys.exit(0)\n"
            "sys.exit(0)\n",
        )
        write_exec(
            bin_dir / "scp",
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "dst = sys.argv[-1]\n"
            "if ':' not in dst and dst.endswith('.info'):\n"
            "    os.makedirs(os.path.dirname(dst), exist_ok=True)\n"
            "    with open(dst, 'w', encoding='utf-8') as f:\n"
            "        f.write('fixture-info\\n# Collect complete\\n')\n"
            "elif ':' not in dst and dst.endswith('.link'):\n"
            "    os.makedirs(os.path.dirname(dst), exist_ok=True)\n"
            "    with open(dst, 'w', encoding='utf-8') as f:\n"
            "        f.write('Interface,Oper Status,Remote Host,Remote Port\\nswp1s0,up,peer01,swp1s0\\n')\n"
            "sys.exit(0)\n",
        )

        source = CRON_SH.read_text(encoding="utf-8")
        self.assertEqual(1, source.count(PINNED_PATH))
        patched_cron = source.replace(PINNED_PATH, PINNED_PATH.replace("PATH=", f"PATH={bin_dir}:"))

        for area in ("ethernet", "infiniband", "nvlink"):
            (root / area / "monitor").mkdir(parents=True, exist_ok=True)
            (root / area / "publickey").mkdir(parents=True, exist_ok=True)
        write_exec(root / "ethernet/monitor/cron.sh", patched_cron)
        for name in ("sw-info.sh", "sw-link.sh"):
            shutil.copy2(ROOT / "ethernet/monitor" / name, root / "ethernet/monitor" / name)
        for area in ("infiniband", "nvlink"):
            for name in ("cron.sh", "sw-info.sh", "sw-link.sh"):
                (root / area / "monitor" / name).symlink_to(f"../../ethernet/monitor/{name}")

        (root / "tools").mkdir(parents=True, exist_ok=True)
        for name in (
            "collection_archive.py",
            "log_rotation.py",
            "operator_identity.py",
            "project_contract.py",
            "project_pointer.py",
            "device_identity.py",
            "generation_report.py",
            "ssh_key_preparation.py",
        ):
            shutil.copy2(ROOT / "tools" / name, root / "tools" / name)
        import yaml
        (root / "tools/yaml").symlink_to(Path(yaml.__file__).resolve().parent, target_is_directory=True)

        (root / "monitor/tools").mkdir(parents=True, exist_ok=True)
        for name in (
            "switch_collection_gate.py",
            "collection_v2_emitter.py",
            "collection_ufm_run_binding.py",
            "issue_tracker_activity_source.py",
        ):
            shutil.copy2(ROOT / "monitor/tools" / name, root / "monitor/tools" / name)
        shutil.copy2(WORKER_PY, root / "monitor/switch-collection-worker.py")
        write_exec(root / "monitor/generate-monitor-html.py", "#!/usr/bin/env python3\nraise SystemExit(0)\n")

        (root / "ztp/tools").mkdir(parents=True, exist_ok=True)
        for name in ("dynamic_air_inventory.py", "dhcp_runtime_inventory.py", "environment_probe.py"):
            shutil.copy2(ROOT / "ztp/tools" / name, root / "ztp/tools" / name)
        (root / "ztp/config/isc-dhcp-server").mkdir(parents=True, exist_ok=True)
        (root / "ztp/config/isc-dhcp-server/p2p-air.json").write_text('{"nodes":{}}\n', encoding="utf-8")
        (root / "tools/lldp-analyze-tool/99-output-p2p").mkdir(parents=True, exist_ok=True)

        key_base = base / "mgmt-key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wt3c1", "-f", str(key_base)],
            check=True,
            capture_output=True,
        )
        pubkey_bytes = key_base.with_suffix(".pub").read_bytes()
        for area in ("ethernet", "infiniband", "nvlink"):
            (root / area / "publickey/mgmt-server.pub").write_bytes(pubkey_bytes)

        (root / "ethernet/monitor/eth.csv").write_text(
            "hostname,type,eth0_ip,netmask,eth0_mac\n"
            "EXAMPLE-Leaf01,eth,192.0.2.11,24,02:00:00:00:00:11\n",
            encoding="utf-8",
        )
        (root / "infiniband/monitor/ib.csv").write_text(
            "hostname,type,eth0_ip,netmask,eth0_mac\n"
            "EXAMPLE-IB01,ib,192.0.2.21,24,02:00:00:00:00:21\n",
            encoding="utf-8",
        )
        (root / "nvlink/monitor/nvsw.csv").write_text(
            "hostname,type,eth0_ip,netmask,eth0_mac\n"
            "EXAMPLE-NV01,nvl,192.0.2.31,24,02:00:00:00:00:31\n",
            encoding="utf-8",
        )
        write_exec(root / "ethernet/monitor/post-collect.py", ASYNC_POST_COLLECT_RECORDER)
        (base / "dhcpd.leases").write_text("", encoding="utf-8")
        (base / "dhcp-runtime.log").write_text("", encoding="utf-8")
        return root

    def _stop_b1_child(self, hold_file: Path, pid_file: Path) -> None:
        hold_file.unlink(missing_ok=True)
        if pid_file.is_file():
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return
                time.sleep(0.05)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def test_standalone_cron_handoff_closes_collection_lock_fd_and_unblocks_next_round(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt3c1-point-a-standalone-") as td:
            base = Path(td).resolve()
            root = self._stage_collector_root(base)
            records_file = base / "post-records.jsonl"
            hold_file = base / "b1.hold"
            pid_file = base / "b1.pid"
            hold_file.write_text("hold\n", encoding="utf-8")
            env = {
                "PATH": f"{base / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin",
                "TMPDIR": str(base / "tmp"),
                "TMP": str(base / "tmp"),
                "TEMP": str(base / "tmp"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "DHCP_LEASES_FILE": str(base / "dhcpd.leases"),
                "DHCP_RUNTIME_LOG_FILE": str(base / "dhcp-runtime.log"),
                "WT3C1_EXPECTED_CRON_LOCK": str(root / "ethernet/monitor/cron.lock"),
                "WT3C1_POST_RECORDS": str(records_file),
                "WT3C1_B1_HOLD_FILE": str(hold_file),
                "WT3C1_B1_PID_FILE": str(pid_file),
                "WT3C1_SPAWN_SLOW_B1": "1",
            }
            try:
                round1 = subprocess.run(
                    ["/bin/bash", str(root / "ethernet/monitor/cron.sh"), "--prod"],
                    cwd=root / "ethernet/monitor",
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(0, round1.returncode, round1.stdout + round1.stderr)
                self.assertTrue(pid_file.is_file(), "B1 child was not spawned")
                b1_pid = int(pid_file.read_text(encoding="utf-8").strip())
                # B1 analysis is still alive in the background!
                os.kill(b1_pid, 0)

                # Remove existing minute archive so Round 2 can publish its own archive in the same minute.
                for old_archive in (root / "ethernet/monitor/eth-info").glob("*.tar.gz"):
                    old_archive.unlink()

                # Round 2 with --wait-lock 0 MUST NOT be blocked by slow B1!
                round2 = subprocess.run(
                    ["/bin/bash", str(root / "ethernet/monitor/cron.sh"), "--prod", "--wait-lock", "0"],
                    cwd=root / "ethernet/monitor",
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(0, round2.returncode, round2.stdout + round2.stderr)
                self.assertNotIn("上一轮采集仍在运行", round2.stderr)

                records = [
                    json.loads(line)
                    for line in records_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertEqual(2, len(records))
                self.assertEqual([], records[0]["inherited_lock_fds"])
                self.assertEqual([], records[1]["inherited_lock_fds"])
            finally:
                self._stop_b1_child(hold_file, pid_file)

    def test_point_a_mutant_without_lock_fd_close_blocks_next_round(self) -> None:
        """Mutant flip: disabling without_collection_lock leaks FD 200 to B1 and blocks Round 2."""
        with tempfile.TemporaryDirectory(prefix="wt3c1-point-a-mutant-") as td:
            base = Path(td).resolve()
            root = self._stage_collector_root(base)
            cron_path = root / "ethernet/monitor/cron.sh"
            original = cron_path.read_text(encoding="utf-8")
            mutant = re.sub(
                r"^without_collection_lock\(\) \(\n.*?^\)\n",
                'without_collection_lock() { "$@"; }\n',
                original,
                count=1,
                flags=re.S | re.M,
            )
            self.assertNotEqual(original, mutant)
            write_exec(cron_path, mutant)

            records_file = base / "post-records.jsonl"
            hold_file = base / "b1.hold"
            pid_file = base / "b1.pid"
            hold_file.write_text("hold\n", encoding="utf-8")
            env = {
                "PATH": f"{base / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin",
                "TMPDIR": str(base / "tmp"),
                "TMP": str(base / "tmp"),
                "TEMP": str(base / "tmp"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "DHCP_LEASES_FILE": str(base / "dhcpd.leases"),
                "DHCP_RUNTIME_LOG_FILE": str(base / "dhcp-runtime.log"),
                "WT3C1_EXPECTED_CRON_LOCK": str(root / "ethernet/monitor/cron.lock"),
                "WT3C1_POST_RECORDS": str(records_file),
                "WT3C1_B1_HOLD_FILE": str(hold_file),
                "WT3C1_B1_PID_FILE": str(pid_file),
                "WT3C1_SPAWN_SLOW_B1": "1",
            }
            try:
                round1 = subprocess.run(
                    ["/bin/bash", str(cron_path), "--prod"],
                    cwd=root / "ethernet/monitor",
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(0, round1.returncode, round1.stdout + round1.stderr)
                for old_archive in (root / "ethernet/monitor/eth-info").glob("*.tar.gz"):
                    old_archive.unlink()

                round2 = subprocess.run(
                    ["/bin/bash", str(cron_path), "--prod", "--wait-lock", "0"],
                    cwd=root / "ethernet/monitor",
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(1, round2.returncode)
                self.assertIn("上一轮采集仍在运行", round2.stderr)
                records = [
                    json.loads(line)
                    for line in records_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertEqual([200], records[0]["inherited_lock_fds"])
            finally:
                self._stop_b1_child(hold_file, pid_file)

    def test_worker_managed_cycle_closes_preheld_lock_fd_across_post_collect_and_appends_c3_log_under_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt3c1-point-a-worker-") as td:
            base = Path(td).resolve()
            root = self._stage_collector_root(base)
            # Also stage NVLink post-collect.py to verify NVLink handoff FD isolation.
            write_exec(root / "nvlink/monitor/post-collect.py", ASYNC_POST_COLLECT_RECORDER)
            records_file = base / "post-records.jsonl"
            hold_file = base / "b1.hold"
            pid_file = base / "b1.pid"
            hold_file.write_text("hold\n", encoding="utf-8")

            worker = load_script("wt3c1_worker_point_a", root / "monitor/switch-collection-worker.py")
            scripts = {
                area: root / area / "monitor/cron.sh"
                for area in ("ethernet", "infiniband", "nvlink")
            }
            env_patch = {
                "PATH": f"{base / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin",
                "TMPDIR": str(base / "tmp"),
                "TMP": str(base / "tmp"),
                "TEMP": str(base / "tmp"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "DHCP_LEASES_FILE": str(base / "dhcpd.leases"),
                "DHCP_RUNTIME_LOG_FILE": str(base / "dhcp-runtime.log"),
                "WT3C1_EXPECTED_CRON_LOCK": str(root / "ethernet/monitor/cron.lock"),
                "WT3C1_POST_RECORDS": str(records_file),
                "WT3C1_B1_HOLD_FILE": str(hold_file),
                "WT3C1_B1_PID_FILE": str(pid_file),
                "WT3C1_SPAWN_SLOW_B1": "1",
            }
            try:
                with mock.patch.object(worker, "HTTP_ROOT", root), \
                        mock.patch.dict(worker.SCRIPTS, scripts), \
                        mock.patch.object(worker, "HTML_SCRIPT", root / "monitor/generate-monitor-html.py"), \
                        mock.patch.dict(os.environ, env_patch):
                    id1 = worker.build_collection_cycle_identity(
                        "/wt3c1-project", "prod", 1, "12345678123442348123456789abcdef"
                    )
                    res1 = worker.run_collection_slots(id1, artifact_bindings={}, timeout=30, lock_wait=0)
                    self.assertEqual(
                        ["accepted", "accepted", "accepted"],
                        [item["outcome"] for item in res1["outcomes"]],
                        res1,
                    )
                    self.assertIsNotNone(res1["summary"])
                    self.assertTrue(res1["summary"]["qualifying"])
                    self.assertTrue(pid_file.is_file())
                    os.kill(int(pid_file.read_text(encoding="utf-8").strip()), 0)

                    # Verify .6 C3 cronjob.log received plan + collect segments while lock was held,
                    # and cron.lock is now unlocked even though B1 is still running!
                    eth_log = (root / "ethernet/monitor/cronjob.log").read_text(encoding="utf-8")
                    self.assertIn("phase=plan", eth_log)
                    self.assertIn("phase=collect", eth_log)
                    lock_probe = os.open(root / "ethernet/monitor/cron.lock", os.O_RDWR)
                    try:
                        fcntl.flock(lock_probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        fcntl.flock(lock_probe, fcntl.LOCK_UN)
                    finally:
                        os.close(lock_probe)

                    # Clear archives from minute N so cycle 2 can publish fresh archives immediately.
                    for pattern in ("ethernet/monitor/eth-info/*.tar.gz",
                                    "infiniband/monitor/ib-info/*.tar.gz",
                                    "infiniband/monitor/ib-link/*",
                                    "nvlink/monitor/nvsw-info/*.tar.gz",
                                    "nvlink/monitor/nvsw-link/*"):
                        for item in root.glob(pattern):
                            if item.is_file():
                                item.unlink()

                    id2 = worker.build_collection_cycle_identity(
                        "/wt3c1-project", "prod", 2, "abcdef12345642348123456789abcdef"
                    )
                    res2 = worker.run_collection_slots(id2, artifact_bindings={}, timeout=30, lock_wait=0)
                    self.assertEqual(
                        ["accepted", "accepted", "accepted"],
                        [item["outcome"] for item in res2["outcomes"]],
                        res2,
                    )

                records = [
                    json.loads(line)
                    for line in records_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertGreaterEqual(len(records), 2)
                for rec in records:
                    self.assertEqual([], rec["inherited_lock_fds"], rec)
            finally:
                self._stop_b1_child(hold_file, pid_file)


class FrozenReleaseInventoryBindingTests(unittest.TestCase):
    """cb40cfa (.15 §3.2 item 1): gate, worker, and cron bind committed frozen release inventory."""

    def setUp(self) -> None:
        from test_cases import test_mini_target_producer_workflow as mini_inputs

        self.fixture = mini_inputs.MiniTargetProducerWorkflowTests(methodName="runTest")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.private = self.fixture.private
        self.project = self.fixture.project
        self.source = self.fixture.source
        self.effective = self.fixture.effective
        with self.source.open(newline="", encoding="utf-8") as stream:
            source_rows = list(csv.reader(stream))
        extras = [
            ["prod-spx", "eth_spx", "leaf", "192.0.2.12", "24", "192.0.2.1", "02:00:00:00:00:12", "", "", "", ""],
            ["prod-spectrum", "spx", "leaf", "192.0.2.13", "24", "192.0.2.1", "02:00:00:00:00:13", "", "", "", ""],
            ["prod-ib", "ib", "leaf", "192.0.2.14", "24", "192.0.2.1", "02:00:00:00:00:14", "", "", "", ""],
            ["prod-nvl", "nvl", "leaf", "192.0.2.15", "24", "192.0.2.1", "02:00:00:00:00:15", "", "", "", ""],
            ["transport-jump", "eth_jump", "na", "192.0.2.16", "24", "192.0.2.1", "02:00:00:00:00:16", "", "", "", ""],
        ]
        source_rows.extend(extras)
        selected_rows = [source_rows[0], *source_rows[1:4], *extras]
        self.source_bytes = csv_bytes(source_rows)
        self.effective_bytes = csv_bytes(selected_rows)
        self.source.write_bytes(self.source_bytes)
        self.effective.write_bytes(self.effective_bytes)
        self.effective.chmod(0o600)
        self.fixture.inputs = replace(
            self.fixture.inputs,
            device_types=frozenset({"air", "eth", "eth_spx", "spx", "ib", "nvl", "eth_jump"}),
            effective_devices_sha256=sha256_bytes(self.effective_bytes),
        )
        self.gate = load_script("wt3c1_gate", GATE_PY)
        self.worker = load_script("wt3c1_worker", WORKER_PY)
        self.parent_path = self.project / "99-output-ztp/current-release.json"

    def _commit_release(self) -> dict:
        with mock.patch.object(self.fixture.load, "ZTP_DIR", self.fixture.ztp):
            parent = self.fixture.load.validate_and_publish_release(
                self.project, self.fixture.inputs, publish=False
            )
            candidate = self.fixture.load.prepare_current_release(self.project, parent)
            try:
                self.fixture.load.commit_prepared_release(candidate)
            finally:
                self.fixture.load.discard_prepared_release(candidate)
        return parent

    def _stage_collectors(self) -> None:
        tools = self.private / "tools"
        tools.mkdir(exist_ok=True)
        for name in (
            "project_contract.py",
            "project_pointer.py",
            "generation_report.py",
            "ssh_key_preparation.py",
            "device_identity.py",
            "hostname_ranges.py",
        ):
            shutil.copy2(ROOT / "tools" / name, tools / name)
        import yaml
        if not (tools / "yaml").exists():
            (tools / "yaml").symlink_to(Path(yaml.__file__).resolve().parent, target_is_directory=True)
        (tools / "__init__.py").write_bytes(b"")

        ztp_tools = self.private / "ztp/tools"
        ztp_tools.mkdir(parents=True, exist_ok=True)
        for name in ("dynamic_air_inventory.py", "dhcp_runtime_inventory.py", "environment_probe.py"):
            shutil.copy2(ROOT / "ztp/tools" / name, ztp_tools / name)

        monitor_tools = self.private / "monitor/tools"
        monitor_tools.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "monitor/tools/collection_v2_emitter.py", monitor_tools / "collection_v2_emitter.py")

        bin_dir = self.private / "bin"
        bin_dir.mkdir(exist_ok=True)
        stage_tmp = self.private / "stage-tmp"
        stage_tmp.mkdir(mode=0o700, exist_ok=True)
        stage_tmp.chmod(0o700)
        self.stage_tmp = stage_tmp
        template = shlex.quote(str(stage_tmp / "cron-mktemp.XXXXXXXXXX"))
        write_exec(
            bin_dir / "mktemp",
            "#!/bin/sh\n"
            f'if [ "$#" -eq 0 ]; then set -- {template}; fi\n'
            'exec /usr/bin/mktemp "$@"\n',
        )
        write_exec(
            bin_dir / "python3",
            f"#!/bin/sh\nexec {shlex.quote(sys.executable)} \"$@\"\n",
        )
        write_exec(bin_dir / "ssh", "#!/bin/sh\nprintf 'UNEXPECTED_SSH\\n' >&2; exit 99\n")
        write_exec(bin_dir / "scp", "#!/bin/sh\nprintf 'UNEXPECTED_SCP\\n' >&2; exit 99\n")

        source_text = CRON_SH.read_text(encoding="utf-8")
        patched = source_text.replace(PINNED_PATH, PINNED_PATH.replace("PATH=", f"PATH={bin_dir}:"))
        canonical = self.private / "ethernet/monitor/cron.sh"
        write_exec(canonical, patched)

        key = self.private / "fixture-mgmt-key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
            check=True,
            capture_output=True,
        )
        shutil.copy2(key.with_suffix(".pub"), self.project / "mgmt-server.pub")
        for area, csv_name in AREAS.items():
            monitor = self.private / area / "monitor"
            monitor.mkdir(parents=True, exist_ok=True)
            if area != "ethernet":
                (monitor / "cron.sh").symlink_to("../../ethernet/monitor/cron.sh")
            (self.private / area / csv_name).symlink_to(
                os.path.relpath(self.source, self.private / area)
            )
            (monitor / csv_name).symlink_to("../" + csv_name)
            pubkey_dir = self.private / area / "publickey"
            pubkey_dir.mkdir(parents=True, exist_ok=True)
            (pubkey_dir / "mgmt-server.pub").symlink_to(
                os.path.relpath(self.project / "mgmt-server.pub", pubkey_dir)
            )
        self.leases = self.private / "empty.leases"
        self.leases.write_bytes(b"")

    def _run_cron_plan(
        self,
        area: str,
        *,
        context: dict | None = None,
        extra_args: tuple[str, ...] = (),
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], bytes]:
        directory = self.private / area / "monitor"
        lock_fd = os.open(directory / "cron.lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            with tempfile.TemporaryFile(dir=self.private) as plan_out, \
                    tempfile.TemporaryFile(dir=self.private) as ctx_fd:
                cmd = [
                    "/bin/bash",
                    str(directory / "cron.sh"),
                    "--type",
                    {"ethernet": "air", "infiniband": "ib", "nvlink": "nvl"}[area],
                    "--preheld-lock-fd",
                    str(lock_fd),
                    "--emit-target-plan-fd",
                    str(plan_out.fileno()),
                    *extra_args,
                ]
                pass_fds = [lock_fd, plan_out.fileno()]
                if context is not None:
                    ctx_fd.write((json.dumps(context, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
                    ctx_fd.flush()
                    ctx_fd.seek(0)
                    cmd.extend(["--worker-context-fd", str(ctx_fd.fileno())])
                    pass_fds.append(ctx_fd.fileno())
                env = {
                    "PATH": f"{self.private / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin",
                    "LC_ALL": "C",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "TMPDIR": str(self.stage_tmp),
                    "TMP": str(self.stage_tmp),
                    "TEMP": str(self.stage_tmp),
                    "DHCP_LEASES_FILE": str(self.leases),
                    **(extra_env or {}),
                }
                completed = subprocess.run(
                    cmd,
                    cwd=directory,
                    env=env,
                    pass_fds=tuple(pass_fds),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                plan_out.seek(0)
                return completed, plan_out.read()
        finally:
            os.close(lock_fd)

    def test_gate_project_inventory_targets_reads_frozen_release_and_never_falls_back_on_corrupt_authority(self) -> None:
        self._commit_release()
        self.assertEqual(PICKED_AIR, self.gate.project_inventory_targets(str(self.project), "air"))
        self.assertEqual(PROD_TARGETS, self.gate.project_inventory_targets(str(self.project), "prod"))
        self.assertEqual(
            ("prod-leaf", *PICKED_AIR, *PROD_TARGETS[1:]),
            self.gate.project_inventory_targets(str(self.project), "all"),
        )

        # Corrupt / empty {} / missing parent behind current / drifted CSV MUST raise CollectionGateError!
        parent_backup = self.parent_path.read_bytes()
        effective_backup = self.effective.read_bytes()
        try:
            self.parent_path.write_bytes(b"{}\n")
            with self.assertRaises(self.gate.CollectionGateError):
                self.gate.project_inventory_targets(str(self.project), "air")

            self.parent_path.write_bytes(parent_backup)
            self.effective.write_bytes(effective_backup.replace(b"AIR-picked-a", b"AIR-forged-a"))
            with self.assertRaises(self.gate.CollectionGateError):
                self.gate.project_inventory_targets(str(self.project), "air")

            self.effective.write_bytes(effective_backup)
            self.effective.chmod(0o600)
            record = json.loads(parent_backup.decode("utf-8"))
            gen_dir = self.parent_path.parent / "generations" / record["release_id"]
            gen_dir.mkdir(parents=True, mode=0o700)
            (gen_dir / "current-release.json").write_bytes(parent_backup)
            selector = self.parent_path.parent / "current"
            selector.symlink_to("generations/" + record["release_id"])
            self.parent_path.unlink()
            with self.assertRaises(self.gate.CollectionGateError):
                self.gate.project_inventory_targets(str(self.project), "air")
        finally:
            selector = self.parent_path.parent / "current"
            if selector.is_symlink():
                selector.unlink()
            shutil.rmtree(self.parent_path.parent / "generations", ignore_errors=True)
            self.parent_path.write_bytes(parent_backup)
            self.effective.write_bytes(effective_backup)
            self.effective.chmod(0o600)

    def test_worker_snapshot_and_cron_worker_context_fd_bind_frozen_release_and_reject_tamper(self) -> None:
        self._commit_release()
        self._stage_collectors()
        scripts = {area: self.private / area / "monitor/cron.sh" for area in AREAS}
        for area in AREAS:
            scope = "air" if area == "ethernet" else "prod"
            identity = self.worker.build_collection_cycle_identity(
                str(self.project), scope, 7, "12345678123442348123456789abcdef"
            )
            with mock.patch.object(self.worker, "HTTP_ROOT", self.private), \
                    mock.patch.object(self.worker, "SCRIPTS", scripts):
                bindings = self.worker._collection_managed_bindings(identity, f"{area}/{scope}")
                frozen = self.worker._collection_snapshot_inventory(f"{area}/{scope}", bindings)
            self.assertEqual(self.effective_bytes, frozen)
            self.assertEqual(self.effective_bytes, Path(bindings["input_inventory"]).read_bytes())

            context = {
                "identity": identity,
                "source_slot": f"{area}/{scope}",
                "artifacts": bindings,
                "input_inventory_sha256": sha256_bytes(frozen),
                "air_dynamic_rows": [],
                "prod_runtime_rows": [],
                "runtime_input_hashes": {},
            }
            # Even if live current-release.json changes after worker freeze, managed FD uses frozen copy!
            saved_parent = self.parent_path.read_bytes()
            try:
                self.parent_path.write_bytes(b"corrupted-after-worker-freeze\n")
                completed, plan_bytes = self._run_cron_plan(area, context=context)
                self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
                plan = json.loads(plan_bytes.decode("utf-8"))
                expected = {
                    "ethernet": EXPECTED_AIR_PLAN,
                    "infiniband": ["prod-ib|192.0.2.14"],
                    "nvlink": ["prod-nvl|192.0.2.15"],
                }[area]
                self.assertEqual(expected, plan[{"ethernet": "eth", "infiniband": "ib", "nvlink": "nv"}[area]])

                # Tampered input_inventory_sha256 MUST fail closed in both plan and target_plan modes!
                bad_ctx = {**context, "input_inventory_sha256": "f" * 64}
                bad_plan, _ = self._run_cron_plan(area, context=bad_ctx)
                self.assertNotEqual(0, bad_plan.returncode)
            finally:
                self.parent_path.write_bytes(saved_parent)

    def test_standalone_cron_stages_0600_frozen_inventory_in_private_0700_dir_and_preserves_exit_codes(self) -> None:
        self._commit_release()
        self._stage_collectors()

        # Spy python3 wrapper that inspects the staged inventory file & parent directory during --devices / plan!
        spy_record = self.private / "stage-spy.json"
        tamper_mode_file = self.private / "tamper-mode.txt"
        write_exec(
            self.private / "bin/python3",
            f"#!{sys.executable}\n"
            "import json, os, pathlib, stat, sys\n"
            f"stage_tmp = pathlib.Path({str(self.stage_tmp)!r})\n"
            f"spy_path = pathlib.Path({str(spy_record)!r})\n"
            f"tamper_file = pathlib.Path({str(tamper_mode_file)!r})\n"
            "for entry in stage_tmp.glob('selected-inventory-*'):\n"
            "    if entry.is_dir():\n"
            "        dir_mode = stat.S_IMODE(entry.lstat().st_mode)\n"
            "        files = list(entry.iterdir())\n"
            "        if files and not spy_path.exists():\n"
            "            leaf = files[0]\n"
            "            spy_path.write_text(json.dumps({\n"
            "                'stage_dir': str(entry),\n"
            "                'dir_mode': oct(dir_mode),\n"
            "                'leaf': str(leaf),\n"
            "                'leaf_mode': oct(stat.S_IMODE(leaf.lstat().st_mode)),\n"
            "                'leaf_sha256': __import__('hashlib').sha256(leaf.read_bytes()).hexdigest(),\n"
            "            }), encoding='utf-8')\n"
            "        if tamper_file.is_file():\n"
            "            mode = tamper_file.read_text(encoding='utf-8').strip()\n"
            "            if mode == 'extra_file_at_cleanup' and len(sys.argv) > 2 and sys.argv[2] == 'cleanup':\n"
            "                (entry / 'unexpected-extra').write_bytes(b'x')\n"
            f"os.execv({sys.executable!r}, [{sys.executable!r}, *sys.argv[1:]])\n",
        )

        # 1. Normal standalone run: stages 0600 file in 0700 dir, crops AIR targets to frozen effective set, cleans up.
        completed, plan_bytes = self._run_cron_plan("ethernet")
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        plan = json.loads(plan_bytes.decode("utf-8"))
        self.assertEqual(EXPECTED_AIR_PLAN, plan["eth"])
        self.assertTrue(spy_record.is_file(), "0700 stage dir was never observed")
        observed = json.loads(spy_record.read_text(encoding="utf-8"))
        self.assertEqual("0o700", observed["dir_mode"])
        self.assertEqual("0o600", observed["leaf_mode"])
        self.assertEqual(sha256_bytes(self.effective_bytes), observed["leaf_sha256"])
        self.assertFalse(Path(observed["stage_dir"]).exists(), "stage_dir must be cleaned up on normal exit")

        # 2. Cleanup failure when main flow exited 0 -> exit code MUST become non-zero (1)!
        spy_record.unlink(missing_ok=True)
        tamper_mode_file.write_text("extra_file_at_cleanup\n", encoding="utf-8")
        try:
            cleanup_failed, _ = self._run_cron_plan("ethernet")
            self.assertEqual(1, cleanup_failed.returncode, cleanup_failed.stdout + cleanup_failed.stderr)
            obs2 = json.loads(spy_record.read_text(encoding="utf-8"))
            shutil.rmtree(obs2["stage_dir"], ignore_errors=True)

            # 3. Cleanup failure when main flow ALREADY failed with exit code 2 (--devices '[unclosed') ->
            # original exit code 2 MUST NOT be masked to 1 or 0!
            spy_record.unlink(missing_ok=True)
            prior_failed, _ = self._run_cron_plan("ethernet", extra_args=("--devices", "AIR-picked-[1-"))
            self.assertEqual(2, prior_failed.returncode, prior_failed.stdout + prior_failed.stderr)
            if spy_record.is_file():
                obs3 = json.loads(spy_record.read_text(encoding="utf-8"))
                shutil.rmtree(obs3["stage_dir"], ignore_errors=True)
        finally:
            tamper_mode_file.unlink(missing_ok=True)


class CollectorTimeoutAndCleanupTests(unittest.TestCase):
    """C185 (.15 §3.2 item 2): preserve stdout/stderr on collector timeout & never wash failed cleanup."""

    def setUp(self) -> None:
        self.worker = load_script("wt3c1_worker_c185", WORKER_PY)

    def test_run_interruptible_timeout_preserves_flushed_stdout_and_stderr_with_rc_124(self) -> None:
        child_code = (
            "import sys, time\n"
            "sys.stdout.write('[HTTP_ZTP_TASK_RESULT] {\"schema_version\":1,\"task\":\"switch_collection\","
            "\"state\":\"success\",\"planned\":1,\"succeeded\":1,\"failed_count\":0,\"failed_devices\":[]}\\n')\n"
            "sys.stdout.write('partial-stdout-before-hang\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stderr.write('partial-stderr-without-newline')\n"
            "sys.stderr.flush()\n"
            "time.sleep(20)\n"
        )
        result, cancelled = self.worker.run_interruptible(
            [sys.executable, "-B", "-c", child_code],
            ROOT,
            1,
        )
        self.assertFalse(cancelled)
        self.assertEqual(124, result["returncode"])
        self.assertIn("[HTTP_ZTP_TASK_RESULT]", result["stdout"])
        self.assertIn("partial-stdout-before-hang\n", result["stdout"])
        self.assertEqual(
            "partial-stderr-without-newline\ntimeout after 1s",
            result["stderr"],
        )

        # Verify through run_collection_slots that an expired child with a success marker becomes
        # returncode_conflict (non-qualifying) while retaining full stream digests!
        identity = self.worker.build_collection_cycle_identity(
            "/wt3c1-timeout-proj", "air", 3, "12345678123442348123456789abcdef"
        )
        with mock.patch.object(
            self.worker,
            "commands_for_scope",
            return_value=[[sys.executable, "-B", "-c", child_code]],
        ):
            cycle_res = self.worker.run_collection_slots(
                identity, artifact_bindings={}, timeout=1, lock_wait=0
            )
        outcome = cycle_res["outcomes"][0]
        self.assertEqual("returncode_conflict", outcome["outcome"])
        self.assertIsNone(cycle_res["summary"])
        self.assertEqual(124, outcome["evidence"]["returncode"])
        self.assertEqual(
            sha256_bytes(result["stdout"].encode("utf-8")),
            outcome["evidence"]["stdout"]["sha256"],
        )
        self.assertEqual(
            sha256_bytes(result["stderr"].encode("utf-8")),
            outcome["evidence"]["stderr"]["sha256"],
        )

    def test_cleanup_failure_raises_runtime_error_and_is_never_washed_by_subsequent_cleanup_success(self) -> None:
        # 1. Real child timeout where cleanup reports False cannot escape through early return.
        real_terminate = self.worker.terminate_collector_process
        stopped = []

        def inject_failed_cleanup(proc):
            stopped.append(proc)
            self.assertTrue(real_terminate(proc))
            return False

        try:
            with mock.patch.object(
                self.worker, "terminate_collector_process", side_effect=inject_failed_cleanup
            ):
                with self.assertRaisesRegex(RuntimeError, "did not stop after escalation"):
                    self.worker.run_interruptible(
                        [sys.executable, "-B", "-c", "import time; time.sleep(20)"],
                        ROOT,
                        1,
                    )
        finally:
            for proc in stopped:
                real_terminate(proc)
        self.assertIsNone(self.worker._ACTIVE_COLLECTORS[self.worker.COLLECTION_LANE])

        # 2. First cleanup False followed by finally cleanup True must call terminate twice AND still raise!
        for branch in ("cancel", "timeout", "normal"):
            with self.subTest(branch=branch):
                proc = mock.Mock(pid=424242, returncode=0)
                proc.poll.return_value = 0 if branch == "normal" else None
                cleanup_seq = [False] if branch == "normal" else [False, True]
                with mock.patch.object(self.worker.subprocess, "Popen", return_value=proc), \
                        mock.patch.object(self.worker, "_set_active_collector"), \
                        mock.patch.object(self.worker, "_clear_active_collector") as clear_mock, \
                        mock.patch.object(self.worker, "_process_group_exists", return_value=True), \
                        mock.patch.object(
                            self.worker, "terminate_collector_process", side_effect=cleanup_seq
                        ) as term_mock, \
                        mock.patch.object(self.worker, "_shutdown_requested", return_value=False), \
                        mock.patch.object(self.worker, "lane_cancelled", return_value=(branch == "cancel")), \
                        mock.patch.object(self.worker.time, "monotonic", side_effect=(0.0, 2.0)):
                    with self.assertRaisesRegex(RuntimeError, "did not stop after escalation"):
                        self.worker.run_interruptible(["stub-collector"], ROOT, 1)
                self.assertEqual(len(cleanup_seq), term_mock.call_count)
                clear_mock.assert_called_once_with(proc, self.worker.COLLECTION_LANE)


class CronBug05NetmaskAndUfmNodeTests(unittest.TestCase):
    """BUG-05 (.15 §3.2 item 3): cron.sh same_network dotted netmask & UFM underscore node names."""

    def test_same_network_converts_contiguous_dotted_netmasks_and_rejects_invalid_masks(self) -> None:
        source = CRON_SH.read_text(encoding="utf-8")
        mac_fn = re.search(r"^load_inventory_macs\(\) \{\n.*?^\}\n", source, re.S | re.M)
        self.assertIsNotNone(mac_fn)
        start = source.index("parse_csv_hosts() {")
        end = source.index("\n# ── Phase 1:", start)
        parser = source[start:end]

        header = ["hostname", "type", "eth0_ip", "netmask", "eth0_mac", "svi_ip", "netmask"]
        rows = [
            # Dotted /24 same-subnet SVI -> fallback selected!
            ["leaf-dotted24", "eth", "192.0.2.10", "255.255.255.0", "02:00:00:00:00:01", "192.0.2.250", "24"],
            # Paired AIR row inheriting same-subnet SVI fallback from dotted /24 Production peer!
            ["AIR-leaf-dotted24", "air", "192.0.2.10", "255.255.255.0", "02:00:00:00:00:11", "", ""],
            # Dotted /25: 192.0.2.10 and 192.0.2.100 are both in .0/25 -> fallback selected!
            ["leaf-dotted25-in", "eth", "192.0.2.11", "255.255.255.128", "02:00:00:00:00:02", "192.0.2.100", "25"],
            # Dotted /25: 192.0.2.12 and 192.0.2.200 are in different /25 halves -> NO fallback!
            ["leaf-dotted25-out", "eth", "192.0.2.12", "255.255.255.128", "02:00:00:00:00:03", "192.0.2.200", "25"],
            # Non-contiguous mask 255.255.0.255 -> invalid, NO fallback!
            ["leaf-noncontig", "eth", "192.0.2.13", "255.255.0.255", "02:00:00:00:00:04", "192.0.2.13", "24"],
            ["leaf-noncontig2", "eth", "192.0.2.14", "255.255.255.129", "02:00:00:00:00:05", "192.0.2.15", "24"],
            # Out-of-range octet 255.255.255.256 -> invalid, NO fallback!
            ["leaf-bad-octet", "eth", "192.0.2.16", "255.255.255.256", "02:00:00:00:00:06", "192.0.2.17", "24"],
        ]
        with tempfile.TemporaryDirectory(prefix="wt3c1-netmask-") as td:
            root = Path(td)
            (root / "eth.csv").write_bytes(csv_bytes([header, *rows]))
            paths = {name: root / name.lower() for name in ("ETH", "SPX", "IB", "NV", "UFM", "INVENTORY_MACS")}
            for path in paths.values():
                path.write_text("", encoding="utf-8")

            for type_filter, expected_lines in (
                (
                    "ethernet",
                    [
                        "leaf-dotted24|192.0.2.10|192.0.2.250",
                        "leaf-dotted25-in|192.0.2.11|192.0.2.100",
                        "leaf-dotted25-out|192.0.2.12",
                        "leaf-noncontig|192.0.2.13",
                        "leaf-noncontig2|192.0.2.14",
                        "leaf-bad-octet|192.0.2.16",
                    ],
                ),
                (
                    "air",
                    [
                        "AIR-leaf-dotted24|192.0.2.10|192.0.2.250",
                    ],
                ),
            ):
                paths["ETH"].write_text("", encoding="utf-8")
                script = "\n".join((
                    "set -u",
                    f"BASE={shlex.quote(str(root))}",
                    f"TYPE_FILTER={shlex.quote(type_filter)}",
                    "COLLECTION_ENV=prod",
                    "DYNAMIC_AIR_DISCOVERED=0",
                    *(f"{k}={shlex.quote(str(v))}" for k, v in paths.items()),
                    "log() { :; }",
                    "append_dynamic_air_hosts() { :; }",
                    "append_unbound_prod_cumulus_hosts() { :; }",
                    mac_fn.group(0),
                    parser,
                    "parse_csv_hosts",
                ))
                completed = subprocess.run(
                    ["/bin/bash", "-c", script],
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
                self.assertEqual(expected_lines, paths["ETH"].read_text(encoding="utf-8").splitlines())

    def test_ufm_ibdiag_fetch_accepts_underscored_ufm_node_names_and_rejects_unsafe_names(self) -> None:
        source = CRON_SH.read_text(encoding="utf-8")
        extracted = []
        for fn_name in ("file_sha256", "ufm_discard", "inventory_mac", "ufm_ibdiag_error", "ufm_ibdiag_fetch"):
            match = re.search(rf"^{fn_name}\(\) \{{\n.*?^\}}\n", source, re.S | re.M)
            self.assertIsNotNone(match, fn_name)
            extracted.append(match.group(0))

        run_id = "20261217-0930-prod-0123456789abcdef"
        with tempfile.TemporaryDirectory(prefix="wt3c1-ufm-underscore-") as td:
            root = Path(td)
            base = root / "infiniband/monitor"
            (base / "ufm-ibdiagnet").mkdir(parents=True)
            remote_root = root / "remote-ufm"
            remote_root.mkdir()

            # Build a minimal valid ibdiagnet2_<run_id>.tgz containing /ibdiagnet2.net_dump.
            tgz_path = remote_root / f"ibdiagnet2_{run_id}.tgz"
            net_dump = remote_root / "ibdiagnet2.net_dump"
            net_dump.write_text("# synthetic net_dump\n", encoding="utf-8")
            with tarfile.open(tgz_path, "w:gz") as tar:
                tar.add(net_dump, arcname="out/ibdiagnet2.net_dump")
            tgz_bytes = tgz_path.read_bytes()
            tgz_sha = sha256_bytes(tgz_bytes)
            tgz_size = len(tgz_bytes)

            done_text = (
                f"result=ok\nkind=ibdiagnet\nrun_id={run_id}\n"
                f"artifact=ibdiagnet2_{run_id}.tgz\nsha256={tgz_sha}\nsize={tgz_size}\nrc=0\nreason=\n"
            )
            mac = "02:00:00:00:aa:01"
            inv_macs = root / "inv_macs"
            inv_macs.write_text(f"ufm_primary_01.example.test|{mac}\n_bad_ufm.example.test|{mac}\n", encoding="utf-8")

            harness = root / "run_fetch.sh"
            harness.write_text(
                "#!/bin/bash\n"
                f"BASE={shlex.quote(str(base))}\n"
                f"INVENTORY_MACS={shlex.quote(str(inv_macs))}\n"
                "UFM_SSH_USER=root\n"
                "UFM_REMOTE_DIR=/root/monitor\n"
                "SSH_OPTS=''\n"
                "UFM_ALIVE_OPTS=''\n"
                "UFM_IBDIAG_WAIT=10\n"
                "UFM_IBDIAG_FIRST_WAIT=0\n"
                "UFM_IBDIAG_POLL=1\n"
                "UFM_IBDIAG_STARTED=$SECONDS\n"
                f"UFM_IBDIAG_RUN_ID={shlex.quote(run_id)}\n"
                "UFM_IBDIAG_KIND=ibdiagnet\n"
                'UFM_IBDIAG_NODE="$1"\n'
                "UFM_IBDIAG_HOST=198.51.100.50\n"
                "UFM_IBDIAG_DONE_FILE=''\n"
                "UFM_IBDIAG_ARCHIVE=''\n"
                "UFM_IBDIAG_OUTCOME=pending\n"
                "UFM_RUN_STATUS=''\n"
                "UFM_RUN_REASON=''\n"
                "log() { printf '%s\\n' \"$*\"; }\n"
                "ufm_ssh() {\n"
                "    case \"$2\" in\n"
                f"        *.done) printf '%s' {shlex.quote(done_text)} ;;\n"
                f"        *.node) printf 'eth0 %s\\n' {shlex.quote(mac)} ;;\n"
                "        *) return 1 ;;\n"
                "    esac\n"
                "}\n"
                f"scp() {{ cp {shlex.quote(str(tgz_path))} \"${{@: -1}}\"; }}\n"
                + "\n".join(extracted)
                + "\nufm_ibdiag_fetch\nrc=$?\n"
                "printf 'RC=%s\\nSTATUS=%s\\nDONE=%s\\nARCHIVE=%s\\n' "
                "\"$rc\" \"$UFM_RUN_STATUS\" \"$UFM_IBDIAG_DONE_FILE\" \"$UFM_IBDIAG_ARCHIVE\"\n",
                encoding="utf-8",
            )

            # Positive: underscored UFM hostname ufm_primary_01.example.test MUST succeed and write both .done & .tgz!
            ok = subprocess.run(
                ["/bin/bash", str(harness), "ufm_primary_01.example.test"],
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(0, ok.returncode, ok.stdout + ok.stderr)
            kv = dict(line.split("=", 1) for line in ok.stdout.splitlines() if "=" in line)
            self.assertEqual("0", kv["RC"], ok.stdout)
            self.assertEqual("ok", kv["STATUS"], ok.stdout)
            expected_done = base / f"ufm-ibdiagnet/{run_id}_ufm_primary_01_ibdiagnet2.done"
            expected_tgz = base / f"ufm-ibdiagnet/{run_id}_ufm_primary_01_ibdiagnet2.tgz"
            self.assertEqual(str(expected_done), kv["DONE"])
            self.assertEqual(str(expected_tgz), kv["ARCHIVE"])
            self.assertTrue(expected_done.is_file())
            self.assertTrue(expected_tgz.is_file())

            # Negative: leading underscore _bad_ufm MUST still be rejected!
            bad = subprocess.run(
                ["/bin/bash", str(harness), "_bad_ufm.example.test"],
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            bad_kv = dict(line.split("=", 1) for line in bad.stdout.splitlines() if "=" in line)
            self.assertEqual("1", bad_kv["RC"], bad.stdout)
            self.assertEqual("failed", bad_kv["STATUS"], bad.stdout)
            self.assertEqual("", bad_kv["DONE"])
            self.assertEqual("", bad_kv["ARCHIVE"])


if __name__ == "__main__":
    unittest.main()
