"""Workflow: cron.sh --devices with the real tools/hostname_ranges.py and tools/device_identity.py (v3.1.7 H10 WP-10).

The real cron.sh runs in the staged tree of test_ufm_monitor_cron_workflow (ssh/scp reach per-IP sandboxes, the UFM
commands are fakes) with three IB switches and the two UFMs of one HA pair; the switch-status step is a recorder of
the devices it is given.  Expected values: R-012 设计 :407 (only the listed devices), :422 (a listed UFM pair is
collected through the VIP on the primary, as cron.sh does today), H10b-O3 (a) (one UFM of the pair: the HA state and
ibdiagnet are SKIPPED with the reason, nothing logs in to the VIP), 需求文档 :608-609 and :614 (the owner's steps 2
and 8: the scripts get a device list; only devices that finished configuration and upgrade are collected).
"""

import json
import unittest

from test_cases import test_cron_device_selection as selection
from test_cases import test_ufm_monitor_cron_workflow as ufm_cron

UFM01, UFM02 = selection.UFM01, selection.UFM02
IBSW = {"ibsw01.example.test": "198.51.100.21", "ibsw02.example.test": "198.51.100.22",
        "ibsw03.example.test": "198.51.100.23"}
REASON = "名单只含 HA 两台中的一台"
STATUS_RECORDER = """import json, sys
args = sys.argv[1:]
with open(args[args.index("--planned") + 1], encoding="utf-8") as stream:
    planned = stream.read().splitlines()
with open(%r, "a", encoding="utf-8") as stream:
    stream.write(json.dumps({"type": args[args.index("--type") + 1], "planned": planned}) + "\\n")
"""


class CronDeviceSelectionWorkflowTests(selection.CronSelectionCase):
    def setUp(self):
        super().setUp()
        csv = self.project / "02-devices_config.csv"
        csv.write_text(csv.read_text(encoding="utf-8") + "ibsw03.example.test,ib,NA,198.51.100.23,24,198.51.100.254,\n",
                       encoding="utf-8")
        self.state["ufms"]["198.51.100.23"] = {"hostname": "ibsw03.example.test", "mac": "02:00:00:00:0a:03"}
        self.statuses = self.root / "switch-status.jsonl"
        (self.root / "monitor/issue-tracker").mkdir(parents=True, exist_ok=True)
        self.write_exec(self.root / "monitor/issue-tracker/switch-status.py", STATUS_RECORDER % str(self.statuses))

    def planned(self, kind):
        rows = [json.loads(line) for line in self.statuses.read_text().splitlines()] if self.statuses.exists() else []
        # the host names of the planned list it is given (the UFM list holds "name|eth0_ip" rows)
        return [[line.split("|", 1)[0] for line in row["planned"]] for row in rows if row["type"] == kind]

    def run_record(self):
        [record] = sorted(self.ibdiag_output.glob("*.ufm-run.json"))
        return json.loads(record.read_text())

    def scp_to_vip(self):
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()] if self.calls.exists() else []
        return [call for call in calls if call["ip"] == ufm_cron.VIP]

    def test_two_ib_switches_only(self):
        # R-012 设计 :407; 需求文档 :608-609「写一个通用的读取这个设备状态文件的模块来」(核对 B, B-L5)
        result = self.run_cron("--devices", "ibsw0[1-2]")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.contacted(), {IBSW["ibsw01.example.test"], IBSW["ibsw02.example.test"]},
                         "neither ibsw03 nor a UFM is contacted")
        self.assertIn('"planned":2', result.stdout)
        self.assertEqual(self.planned("ib"), [["ibsw01.example.test", "ibsw02.example.test"]])
        self.assertEqual(self.planned("ufm"), [], "no UFM is planned in this run")

    def test_a_ufm_pair_is_collected_through_the_vip(self):
        # R-012 设计 :422「名单里有一对 UFM 时，按 cron.sh 现在的规则经 VIP 在主节点上采」; H10b-O3 (a)
        self.state["vip"] = {ufm_cron.VIP: UFM02}
        result = self.run_cron("--devices", "ufm01,ufm02.example.test")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        members = self.members(self.archives()[0])
        self.assertEqual(sorted(members), ["ufm01.example.test.info", "ufm02.example.test.ha", "ufm02.example.test.info"])
        self.assertEqual(len(self.ibdiag_archives()), 1, result.stdout)
        self.assertTrue(self.scp_to_vip(), "the HA state and ibdiagnet start through the VIP")
        self.assertEqual(self.run_record()["outcome"], "ok")
        self.assertNotIn(REASON, result.stdout)
        self.assertEqual(self.planned("ufm"), [["ufm01.example.test", "ufm02.example.test"]])

    def test_one_ufm_of_the_pair_skips_ha_and_ibdiagnet(self):
        # H10b-O3 (a); 需求文档 :614「只有有设备完成配置和升级，可以调用cron.sh来采集它们的信息」
        self.state["vip"] = {ufm_cron.VIP: UFM02}
        result = self.run_cron("--devices", "ufm01,ibsw03")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"[UFM] SKIPPED: {REASON}", result.stdout)
        self.assertIn(f"[UFM-IBDIAG] SKIPPED: {REASON}", result.stdout)
        self.assertEqual(self.contacted(), {UFM01, IBSW["ibsw03.example.test"]}, "never the VIP, never ufm02")
        self.assertEqual(sorted(self.members(self.archives()[0])), ["ufm01.example.test.info"])
        self.assertEqual(self.ibdiag_archives(), [])
        record = self.run_record()
        self.assertEqual((record["outcome"], record["reason"], record["run_id"]), ("skipped", REASON, None))
        self.assertEqual(self.planned("ufm"), [["ufm01.example.test"]])
        self.assertNotIn("UFM warnings", result.stdout, "a skipped pair half is not a failure")

    def test_one_ufm_through_the_frozen_plan_never_touches_the_vip(self):
        # H10b-O3 (a); 核对 B, B-H1: in the worker's formal pass the plan was filtered when it was made, so only the
        # frozen inventory copy tells that the pair is split
        self.state["vip"] = {ufm_cron.VIP: UFM02}
        plan = self.emitted_plan("--devices", "ufm01")
        self.assertEqual(plan["ufm"], [f"ufm01.example.test|{UFM01}"])
        result = self.run_with_context(plan, "--devices", "ufm01")
        self.assertIn("loaded frozen target plan", result.stdout, result.stdout + result.stderr)
        self.assertIn(f"[UFM] SKIPPED: {REASON}", result.stdout)
        self.assertIn(f"[UFM-IBDIAG] SKIPPED: {REASON}", result.stdout)
        self.assertEqual(self.contacted(), {UFM01}, "neither ssh nor scp reaches the VIP")
        self.assertEqual(self.scp_to_vip(), [])
        self.assertEqual(self.run_record()["outcome"], "skipped")


if __name__ == "__main__":
    unittest.main()
