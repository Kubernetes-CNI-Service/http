"""cron.sh --devices (v3.1.7 H10 WP-10, R-003): the three lanes' shared collector takes a name list.

Expected values come from 需求文档 R-003 (:119-132) and :608-614 (the owner's bringup steps 2 and 8), P3b :107-124
(the list, short names, the unmatched items listed together), R-012 设计 :407, :422, H10b-O3 (a), H10b-O7 (a),
H10b-O11 (a) and the guide WP-10 (:1533-1618).  A staged copy of the real cron.sh runs with ssh/scp stand-ins on
its pinned PATH, as test_ufm_monitor_cron_workflow.UfmCronCase does; the operator re-run uses the id/runuser
recorders of test_cron_operator_identity (guide 2.2 item 3: the process stays the test user).  Nothing connects to
a device.
"""

import hashlib
import json
import os
import pty
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_cases import test_cron_operator_identity as identity
from test_cases import test_ufm_monitor_cron_workflow as ufm_cron

ROOT = Path(__file__).resolve().parents[1]
UFM01, UFM02 = "198.51.101.130", "198.51.101.132"
IBSW01, IBSW02 = "198.51.100.21", "198.51.100.22"
LIGHT_INVENTORY = ("hostname,type,eth0_ip\n"
                   "ib-sw01,ib,192.0.2.11\nib-sw02,ib,192.0.2.12\n"
                   "ew-leaf01,eth,192.0.2.21\new-leaf02,eth,192.0.2.22\n")


def copy_selector_modules(root):
    """cron.sh imports tools.hostname_ranges (and through it tools.device_identity) from its own tree."""
    (root / "tools").mkdir(exist_ok=True)
    for name in ("hostname_ranges.py", "device_identity.py"):
        shutil.copy2(ROOT / "tools" / name, root / "tools" / name)


class CronSelectionCase(ufm_cron.UfmCronCase):
    """UfmCronCase with two IB switches beside the two UFMs and the selector modules in the staged tree."""

    def setUp(self):
        super().setUp()
        copy_selector_modules(self.root)
        csv = self.project / "02-devices_config.csv"
        csv.write_text(csv.read_text(encoding="utf-8") + "".join(
            f"{name},ib,NA,{ip},24,198.51.100.254,\n" for name, (ip, _mac) in ufm_cron.SWITCHES.items()),
            encoding="utf-8")
        monitor = self.root / "infiniband/monitor"
        self.write_exec(monitor / "sw-info.sh", ufm_cron.SW_INFO)
        self.write_exec(monitor / "sw-link.sh", ufm_cron.SW_LINK)
        for name, (ip, mac) in ufm_cron.SWITCHES.items():
            self.state["ufms"][ip] = {"hostname": name, "mac": mac}

    def context(self, plan):
        line = (json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
        inventory = self.project / "02-devices_config.csv"
        return {"identity": {"cycle_id": "c" * 64, "project_key": "site", "run_token": "t" * 32,
                             "scope": "infiniband/prod", "sequence": 7, "source": "page"},
                "target_plan": plan, "target_plan_sha256": hashlib.sha256(line).hexdigest(),
                "artifacts": {"input_inventory": str(inventory)},
                "input_inventory_sha256": hashlib.sha256(inventory.read_bytes()).hexdigest()}

    def run_with_context(self, plan, *args):
        with tempfile.TemporaryFile() as handle:
            handle.write(json.dumps(self.context(plan)).encode())
            handle.flush()
            handle.seek(0)
            return self.run_cron("--worker-context-fd", str(handle.fileno()), *args, pass_fds=(handle.fileno(),))

    def emitted_plan(self, *args):
        with tempfile.TemporaryFile() as handle:
            result = self.run_cron("--emit-target-plan-fd", str(handle.fileno()), *args, pass_fds=(handle.fileno(),))
            handle.seek(0)
            text = handle.read().decode()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(text)


class CronDeviceSelectionTests(CronSelectionCase):
    def light_tree(self, *, pointer=False):
        """test_cron_operator_identity's staged tree (recorders only), with an inventory of IB and ETH rows."""
        directory = tempfile.TemporaryDirectory(prefix="cron-devices-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        identity.stage_tree(root, pointer=pointer)
        copy_selector_modules(root)
        (root / "DAY0-Prepare" / identity.PROJECT / "02-devices_config.csv").write_text(LIGHT_INVENTORY, encoding="utf-8")
        return root

    def run_light(self, root, *args, area="infiniband", tty=False, pass_fds=(), **extra):
        command = ["bash", str(root / area / "monitor/cron.sh"), *args]
        environment = identity.fixture_environment(root, area, **extra)
        if not tty:
            return subprocess.run(command, cwd=root, env=environment, stdin=subprocess.DEVNULL, pass_fds=pass_fds,
                                  capture_output=True, text=True, timeout=120, check=False)
        controller, terminal = pty.openpty()
        try:
            return subprocess.run(command, cwd=root, env=environment, stdin=terminal,
                                  capture_output=True, text=True, timeout=120, check=False)
        finally:
            os.close(terminal)
            os.close(controller)

    def test_usage_names_devices(self):
        # guide WP-10 step 1 (usage: the three forms, the list, together with --type) and step 4 (--devices does not
        # narrow the environment probe; give --type as well); 需求文档 :137「帮助文本和用户手册同步更新」
        with tempfile.TemporaryDirectory(prefix="cron-help-") as workspace:
            result = subprocess.run(["bash", str(ROOT / "ethernet/monitor/cron.sh"), "--help"], capture_output=True,
                                    text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=workspace)
        self.assertEqual(result.returncode, 0, result.stderr)
        text = " ".join(result.stdout.split())
        for literal in ("--devices LIST", "ew-leaf*", "ew-leaf[001-039]", "ib-pod[a-d]", "comma",
                        "together with --type", "does not narrow the environment probe"):
            self.assertIn(literal, text)

    def test_bad_or_unmatched_devices_exit_2_without_ssh(self):
        # P3b :112, :123; H10b-O7 (a): one python3 at the filter point parses and matches, [CSV] ERROR, exit 2;
        # IB lane, and the Ethernet lane with --type (without --type the read-only environment probe comes first)
        cases = (("infiniband", ("--devices", "ib-sw0?"), "ib-sw0?"),
                 ("infiniband", ("--devices", "ib-sw0[1-12]"), "[1-12]"),
                 ("infiniband", ("--devices=ib-sw01,absent01,ew-leaf01",), "absent01, ew-leaf01"),
                 ("infiniband", ("--type", "ib", "--devices", "ib-sw03"), "ib-sw03"),
                 ("ethernet", ("--type", "eth", "--devices", "ew-leaf0[3-4]"), "ew-leaf0[3-4]"),
                 ("ethernet", ("--devices", "ew-leaf01,", "--type", "eth"), "empty item"),
                 ("infiniband", ("--devices",), "--devices requires a value"),
                 ("infiniband", ("--devices=",), "--devices requires a value"))
        for area, args, named in cases:
            with self.subTest(area=area, args=args):
                root = self.light_tree()
                result = self.run_light(root, *args, area=area)
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 2, output)
                self.assertIn("--devices", output)
                self.assertIn(named, output)
                self.assertEqual(identity.records(root, "remote.jsonl"), [], "no ssh or scp at all")

    def test_list_spans_ib_and_ufm(self):
        # 需求文档 :608-609 (step 2: the scripts get a device list); R-012 设计 :407: only the listed devices
        result = self.run_cron("--devices", "ibsw01,ufm0[1-2]")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        contacted = self.contacted()
        self.assertIn(IBSW01, contacted)
        self.assertNotIn(IBSW02, contacted, "the switch not on the list is never contacted")
        self.assertLessEqual({UFM01, UFM02}, contacted)
        self.assertLessEqual(contacted, {IBSW01, UFM01, UFM02, ufm_cron.VIP})
        self.assertIn('"planned":1', result.stdout, "the switch result plans the listed switch only")

    def test_type_and_devices_together(self):
        # H10b-O11 (a): select matches only the rows --type keeps; a name --type filtered out is unmatched (P3b :123)
        result = self.run_cron("--type", "server_ufm", "--devices", "ufm01,ufm02")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.contacted() - {ufm_cron.VIP}, {UFM01, UFM02})
        self.calls.write_text("")
        result = self.run_cron("--type", "server_ufm", "--devices", "ufm01,ibsw01")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("ibsw01", result.stdout + result.stderr)
        self.assertEqual(self.contacted(), set(), "no ssh before the error")

    def test_frozen_plan_and_emitted_plan_are_filtered(self):
        # R-012 设计 :407; v3.1.6 guide :1924 (BU1.5 will pass --devices through the worker): the plan written by
        # --emit-target-plan-fd holds the listed devices only, and the frozen-plan path filters again to the same rows
        plan = self.emitted_plan("--devices", "ibsw01,ufm01,ufm02")
        self.assertEqual(plan["ib"], [f"ibsw01.example.test|{IBSW01}"])
        self.assertEqual(plan["ufm"], [f"ufm01.example.test|{UFM01}", f"ufm02.example.test|{UFM02}"])
        self.assertEqual(self.contacted(), set(), "planning contacts no device")
        full = self.emitted_plan()
        self.assertEqual(len(full["ib"]), 2)
        seen = []
        for frozen in (plan, full):
            self.calls.write_text("")
            result = self.run_with_context(frozen, "--devices", "ibsw01,ufm0[1-2]")
            self.assertIn("loaded frozen target plan", result.stdout, result.stdout + result.stderr)
            self.assertIn('"planned":1', result.stdout, result.stdout + result.stderr)
            # both UFMs of the pair are listed: the frozen inventory copy says so, nothing is skipped for the list
            # (guide WP-10 step 3: the formal pass reads frozen_csv); the VIP gets its usual try
            self.assertNotIn("名单只含 HA 两台中的一台", result.stdout)
            self.assertIn("[UFM] SKIPPED: VIP", result.stdout, "no machine holds the VIP in this fixture")
            seen.append(self.contacted() - {ufm_cron.VIP})
        self.assertEqual(seen, [{IBSW01, UFM01, UFM02}] * 2)

    def test_ethernet_and_nvlink_lanes_keep_only_the_listed_rows(self):
        # guide WP-10 step 2 (:1547) "对 ETH、SPX、IB、NV、UFM 五个文件的主机名并集做 parse_selector + select，每个文件只留
        # 选中的行"; the three lanes share one file (:1556). Independent review M1: the Ethernet (ETH and SPX) and NVLink lanes.
        root = self.light_tree()
        project = root / "DAY0-Prepare" / identity.PROJECT
        (project / "02-devices_config.csv").write_text(
            "hostname,type,eth0_ip\new-spx01,eth_spx,192.0.2.31\new-spx02,eth_spx,192.0.2.32\n"
            "nv-sw01,nvl,192.0.2.41\nnv-sw02,nvl,192.0.2.42\n", encoding="utf-8")
        monitor = root / "nvlink/monitor"
        monitor.mkdir(parents=True)
        for name in ("cron.sh", "sw-info.sh", "sw-link.sh"):
            (monitor / name).symlink_to(f"../../ethernet/monitor/{name}")
        (monitor / "nvsw.csv").symlink_to(project / "02-devices_config.csv")
        (root / "nvlink/publickey").mkdir()
        (root / "nvlink/publickey/mgmt-server.pub").symlink_to(project / "mgmt-server.pub")
        cases = (("ethernet", ("--type", "eth_spx", "--devices", "ew-spx02"), ("eth", "spx"), "ew-spx02|192.0.2.32"),
                 ("nvlink", ("--devices", "nv-sw0[1-1]"), ("nv",), "nv-sw01|192.0.2.41"))
        for area, args, kept_in, row in cases:
            with self.subTest(area=area):
                with tempfile.TemporaryFile() as handle:
                    result = self.run_light(root, "--emit-target-plan-fd", str(handle.fileno()), *args, area=area,
                                            pass_fds=(handle.fileno(),))
                    handle.seek(0)
                    text = handle.read().decode()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                plan = json.loads(text)
                for name in ("eth", "spx", "ib", "nv", "ufm"):
                    self.assertEqual(plan[name], [row] if name in kept_in else [], name)
        self.assertEqual(identity.records(root, "remote.jsonl"), [], "planning contacts no device")
        # a collection run of the Ethernet lane logs in to the listed switch only
        result = self.run_light(root, "--type", "eth_spx", "--devices", "ew-spx02", area="ethernet")
        contacted = {address for call in identity.records(root, "remote.jsonl") for argument in call["argv"]
                     for address in re.findall(r"@([0-9.]+)", argument)}
        self.assertEqual(contacted, {"192.0.2.32"}, result.stdout + result.stderr)

    def test_devices_survive_the_operator_reexec(self):
        # ethernet/monitor/cron.sh@ab54e0c :60, :210 (CRON_ARGS re-run as the operator, v3.1.2 WP-11): root on a
        # terminal is re-run with runuser and --devices goes along unchanged (the id/runuser recorders on PATH)
        root = self.light_tree(pointer=True)
        args = ("--type", "ib", "--devices", "ib-sw0[1-2],ew-leaf*", "--devices=ib-sw01")
        result = self.run_light(root, *args, tty=True, FAKE_EUID="0")
        calls = identity.records(root, "runuser.jsonl")
        self.assertEqual(len(calls), 1, result.stdout + result.stderr)
        argv = calls[0]["argv"]
        self.assertEqual(argv[argv.index("bash") + 1:], [str(root / "infiniband/monitor/cron.sh"), *args])
        self.assertEqual(identity.records(root, "remote.jsonl"), [])


if __name__ == "__main__":
    unittest.main()
