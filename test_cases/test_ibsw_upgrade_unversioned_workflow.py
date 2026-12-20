"""v3.1.9 A6 WP-4b: the IB upgrade scripts and logs no longer carry a version; eth0 MAC is one rule (M4).

Expectations are taken from owner words and the approved v3.1.9 guide (tag guide-v3.1.9-approved-r1037), never
from the implementation:
- O6 (owner 11-05, plan §2.3 A6) 「脚本和日志文件不要体现版本，都用xdr-upgrade-log」; guide :267
  「git mv 四个文件（upgrade2.py→upgrade.py，覆盖已删的 v1 名）；三常量改为 xdr-upgrade-logs/_upgrade_/去 v2 的 VERSION；
  模板去 xdr-upgrade-v2-logs；canary-routes.jsonl 一次性迁移（源/目标存在性、字节身份、持既有互斥、冲突不覆盖、失败留旧、
  重跑幂等）」 and :270 先写的测试 「运行目录名新格式；迁移：重复迁、第二项目、目标冲突、失败保旧；upgrade.sh → 新 upgrade.py
  workflow；v1 旧运行目录（<UTC>_upgrade_<32hex> 含 plan.json 等）存在时新入口不误读」;
- O2 (owner 04 Q-024) 「等v3.1.9版本再改成一致的行为」, O3 (04 Q-026) 「mac的检查或支持都尽量保持一致」 and guide :268
  「snapshot_inventory 先 tools.device_identity.normalize_mac 再 normalize_redundancy_mac；check_identity 两侧都过 M4」:
  the spellings of test_cases/fixtures/mac_spellings.tsv (P3b points 5-7) are one MAC on both sides; zero and
  multicast stay refused.
The workflow cases run the real entry, IB adapter and fleet engine through test_cases.ibsw_upgrade_runtime_fixture
(fake device I/O, owned temporary project).
"""
from __future__ import annotations

import csv
import errno
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest
from unittest import mock

from test_cases.ibsw_upgrade_runtime_fixture import HEADER, OwnedWorkflow, ib

ROOT = Path(__file__).resolve().parents[1]
XDR = ROOT / "infiniband/bringup/xdr-upgrade"
# guide :267 / 2.3 「后续版本使用本版的地方」: old name -> unversioned name
RENAMED = {
    "infiniband/bringup/xdr-upgrade/upgrade2.py": "infiniband/bringup/xdr-upgrade/upgrade.py",
    "tools/ibsw_v2_device.py": "tools/ibsw_device.py",
    "infiniband/bringup/xdr-upgrade/V2-DESIGN.md": "docs/scripts/infiniband/bringup/xdr-upgrade/upgrade.md",
    "infiniband/bringup/xdr-upgrade/ibsw-v2-check.sh": "infiniband/bringup/xdr-upgrade/ibsw-check.sh",
}
LOGS = "99-output-ib_nvl/bringup/xdr-upgrade-logs"          # O6, guide :267
OLD_LOGS = "99-output-ib_nvl/bringup/xdr-upgrade-v2-logs"
RUN_ID = re.compile(r"[0-9]{8}_[0-9]{6}Z_upgrade_[0-9a-f]{32}")   # guide :267 运行编号 `_upgrade_`
ROUTES = "canary-routes.jsonl"
OLD_ROUTE_BYTES = (b'{"canary": true, "component": "os", "from_version": "25.02.6077", "hostname": "example-ib01", '
                   b'"image_files": ["nvos-amd64-25.02.7002.bin"], "run_id": "20261101_000000Z_upgrade-v2_'
                   + b"0" * 32 + b'", "sha256": ["' + b"a" * 64 + b'"], "to_version": "25.02.7002", '
                   b'"utc": "2026-11-01T00:00:00Z"}\nnot json\n')


def snapshot(root: Path) -> dict:
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


class UnversionedNameTests(unittest.TestCase):
    def test_scripts_and_design_carry_no_version(self):
        # O6; guide :267 「git mv 四个文件」
        for old, new in RENAMED.items():
            with self.subTest(new=new):
                self.assertTrue((ROOT / new).is_file(), new + " missing")
                self.assertFalse((ROOT / old).exists(), old + " still present")

    def test_upgrade_sh_runs_the_unversioned_entry(self):
        # guide :270 「upgrade.sh → 新 upgrade.py workflow」; 2.3 「upgrade.sh 继续 exec python3 -B …/upgrade.py」
        owned = os.environ["HTTP_TEST_OWNED_ROOT"]
        done = subprocess.run(["/bin/bash", str(XDR / "upgrade.sh"), "--version"], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60,
                              env={"HOME": os.environ["HOME"], "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                                   "LANG": "en_US.UTF-8", "TMPDIR": owned, "HTTP_TEST_OWNED_ROOT": owned,
                                   "PYTHONPYCACHEPREFIX": str(Path(owned) / "pyc")})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(done.stdout.startswith("ibsw-upgrade "), done.stdout)
        self.assertNotIn("v2", done.stdout)
        help_text = subprocess.run(["/bin/bash", str(XDR / "upgrade.sh"), "--help"], stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=60,
                                   env={"HOME": os.environ["HOME"], "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                                        "LANG": "en_US.UTF-8", "TMPDIR": owned, "HTTP_TEST_OWNED_ROOT": owned,
                                        "PYTHONPYCACHEPREFIX": str(Path(owned) / "pyc")})
        self.assertEqual(help_text.returncode, 0, help_text.stderr)
        self.assertIn("usage: upgrade.py", help_text.stdout)
        self.assertIn("--plan", help_text.stdout)


class RunDirectoryWorkflowTests(unittest.TestCase):
    def test_evidence_goes_to_xdr_upgrade_logs_under_an_unversioned_run_id(self):
        # O6; guide :267 三常量, :270 「运行目录名新格式」
        fixture = OwnedWorkflow(self)
        self.assertEqual(fixture.run(["--plan"]), 3, fixture.out.getvalue())
        bringup = fixture.project / "99-output-ib_nvl/bringup"
        self.assertEqual(sorted(path.name for path in bringup.iterdir()), ["xdr-upgrade-logs"])
        [run] = [path for path in (fixture.project / LOGS).iterdir() if path.is_dir()]
        self.assertRegex(run.name, RUN_ID)
        plan = json.loads((run / "plan.json").read_text())
        self.assertEqual(plan["run_id"], run.name)
        self.assertTrue(plan["version"].startswith("ibsw-upgrade "), plan["version"])
        self.assertNotIn("v2", plan["version"])
        self.assertIn("[RUN] evidence: " + str(run.resolve()), fixture.out.getvalue())

    def test_a_v1_run_directory_beside_it_is_neither_read_nor_touched(self):
        # guide :270 「v1 旧运行目录（<UTC>_upgrade_<32hex> 含 plan.json 等）存在时新入口不误读」
        fixture = OwnedWorkflow(self)
        logs = fixture.project / LOGS
        old = logs / ("20261020_101010Z_upgrade_" + "1" * 32)
        (old / "ew-spine01.example/os-0000").mkdir(parents=True)
        (old / "plan.json").write_text('{"schema": "v1 plan", "devices": ["ew-spine01.example"]}\n')
        (old / "run-report.json").write_text('{"v1": "report"}\n')
        (old / "facts.json").write_text('{"v1": "facts"}\n')
        (old / "ew-spine01.example/os-0000/step.sh").write_text("#!/bin/bash\nexit 0\n")
        before = snapshot(logs)
        self.assertEqual(fixture.run(["--plan"]), 3, fixture.out.getvalue())
        after = snapshot(logs)
        self.assertEqual({name: data for name, data in after.items() if name.startswith(old.name + "/")}, before)
        runs = sorted(path.name for path in logs.iterdir() if path.is_dir())
        self.assertEqual(len(runs), 2)
        [new] = [name for name in runs if name != old.name]
        self.assertRegex(new, RUN_ID)
        self.assertNotIn(old.name, fixture.out.getvalue())
        report = json.loads((logs / new / "run-report.json").read_text())
        self.assertEqual([row["hostname"] for row in report["devices"]], ["example-ib01", "example-ib02"])


class CanaryRoutesMigrationWorkflowTests(unittest.TestCase):
    """guide :267 canary-routes.jsonl 一次性迁移; :270 「迁移：重复迁、第二项目、目标冲突、失败保旧」."""

    def seed(self, project: Path, data: bytes = OLD_ROUTE_BYTES) -> Path:
        old = project / OLD_LOGS / ROUTES
        old.parent.mkdir(parents=True)
        old.write_bytes(data)
        return old

    def run_capturing_routes(self, fixture, extra):
        import fleet_engine
        seen = []
        original = fleet_engine.CanaryRoutes.__init__

        def init(routes, path, warn):
            seen.append(Path(path))
            return original(routes, path, warn)
        with mock.patch.object(fleet_engine.CanaryRoutes, "__init__", init):
            code = fixture.run(extra)
        return code, seen

    def test_old_records_move_once_byte_for_byte_and_rerun_is_idempotent(self):
        fixture = OwnedWorkflow(self)
        old = self.seed(fixture.project)
        new = fixture.project / LOGS / ROUTES
        code, seen = self.run_capturing_routes(fixture, ["--plan"])
        self.assertEqual(code, 3, fixture.out.getvalue())
        self.assertEqual(new.read_bytes(), OLD_ROUTE_BYTES)
        self.assertFalse(old.exists())
        self.assertEqual(seen, [new])
        code, seen = self.run_capturing_routes(fixture, ["--plan"])
        self.assertEqual(code, 3, fixture.out.getvalue())
        self.assertEqual(new.read_bytes(), OLD_ROUTE_BYTES)
        self.assertFalse(old.exists())
        self.assertNotIn("Traceback", fixture.out.getvalue())

    def test_identical_leftover_source_is_finished_not_duplicated(self):
        # an interrupted earlier move leaves both names with the same bytes; the rerun completes it
        fixture = OwnedWorkflow(self)
        old = self.seed(fixture.project)
        new = fixture.project / LOGS / ROUTES
        new.parent.mkdir(parents=True)
        new.write_bytes(OLD_ROUTE_BYTES)
        self.assertEqual(fixture.run(["--plan"]), 3, fixture.out.getvalue())
        self.assertEqual(new.read_bytes(), OLD_ROUTE_BYTES)
        self.assertFalse(old.exists())

    def test_an_existing_different_target_is_never_overwritten(self):
        fixture = OwnedWorkflow(self)
        old = self.seed(fixture.project)
        new = fixture.project / LOGS / ROUTES
        new.parent.mkdir(parents=True)
        newer = b'{"canary": false}\n'
        new.write_bytes(newer)
        self.assertEqual(fixture.run(["--plan"]), 3, fixture.out.getvalue())
        self.assertEqual(new.read_bytes(), newer)
        self.assertEqual(old.read_bytes(), OLD_ROUTE_BYTES)
        output = fixture.out.getvalue()
        self.assertIn(str(old), output)
        self.assertIn(str(new), output)

    def test_a_failed_move_keeps_the_old_file(self):
        fixture = OwnedWorkflow(self)
        old = self.seed(fixture.project)
        new = fixture.project / LOGS / ROUTES
        with mock.patch("os.link", side_effect=OSError(errno.EXDEV, "Invalid cross-device link")):
            code = fixture.run(["--plan"])
        self.assertEqual(code, 3, fixture.out.getvalue())
        self.assertEqual(old.read_bytes(), OLD_ROUTE_BYTES)
        self.assertFalse(new.exists())
        self.assertIn(str(old), fixture.out.getvalue())
        self.assertNotIn("Traceback", fixture.out.getvalue())

    def test_a_second_project_is_migrated_only_by_its_own_run(self):
        fixture = OwnedWorkflow(self)
        second = fixture.project.parent / "example-project-2"
        shutil.copytree(fixture.project, second, symlinks=True)
        first_old, second_old = self.seed(fixture.project), self.seed(second, OLD_ROUTE_BYTES + b"\n")
        self.assertEqual(fixture.run(["--plan"]), 3, fixture.out.getvalue())
        self.assertFalse(first_old.exists())
        self.assertEqual(second_old.read_bytes(), OLD_ROUTE_BYTES + b"\n")
        self.assertFalse((second / LOGS).exists())
        self.assertEqual(fixture.run(["--plan", "--project", str(second)]), 3, fixture.out.getvalue())
        self.assertFalse(second_old.exists())
        self.assertEqual((second / LOGS / ROUTES).read_bytes(), OLD_ROUTE_BYTES + b"\n")
        self.assertEqual((fixture.project / LOGS / ROUTES).read_bytes(), OLD_ROUTE_BYTES)

    def test_nothing_moves_while_another_run_holds_the_runtime_guard(self):
        # guide :267 「持既有互斥」: the move runs inside the existing runtime instance guard, never beside it
        import fcntl
        import sys
        import tempfile
        from test_cases import test_ibsw_upgrade_runtime_lock_workflow as lock
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            launcher, project, guard = base / "guard-launcher.py", base / "project", base / "guard.lock"
            launcher.write_text(lock.GUARD_LAUNCHER)
            old = self.seed(project)
            guard.write_bytes(b"")
            guard.chmod(0o600)
            with guard.open("rb") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                busy = subprocess.run([sys.executable, "-B", str(launcher), str(XDR / "upgrade.py"), str(guard),
                                       str(project)], capture_output=True, text=True, timeout=60,
                                      env=lock.child_environment())
            self.assertEqual(busy.returncode, 75, busy.stderr)
            self.assertIn("ALREADY_RUNNING", busy.stderr)
            self.assertEqual(old.read_bytes(), OLD_ROUTE_BYTES)
            self.assertFalse((project / LOGS).exists())

    def test_input_errors_move_nothing(self):
        # the existing zero-write rule for exit 2 (README 参数错误/输入错误) holds for the migration too
        fixture = OwnedWorkflow(self)
        old = self.seed(fixture.project)
        self.assertEqual(fixture.run(["--plan", "--devices", "absent-ib*"]), 2, fixture.out.getvalue())
        self.assertEqual(old.read_bytes(), OLD_ROUTE_BYTES)
        self.assertFalse((fixture.project / LOGS).exists())


class FormerLogsRecheckWorkflowTests(unittest.TestCase):
    """v3.1.6 G9 (R-049, README 「上次无最终结论的补核」) must survive the A6 log rename (coordinator 2026-12-01, P-7;
    原则 8: 保住前序已落地的补核，不让改名绕过它): a switch already at target whose last --upgrade run (written before A6
    into xdr-upgrade-v2-logs) left no final result is still a recheck, not AT_TARGET; the former directory is read only."""

    OLD_RUN = "20261120_101010Z_upgrade-v2_" + "3" * 32

    def at_target(self):
        fixture = OwnedWorkflow(self)
        factory = fixture.factory

        def done(**kwargs):
            ops = factory(**kwargs)
            for sim in ops.sims.values():
                sim.version = "25.02.8008"
            return ops
        fixture.factory = done
        return fixture

    def previous(self, logs: Path, name: str, category):
        device = logs / name / "devices/example-ib01"
        device.mkdir(parents=True)
        (logs / name / "plan.json").write_text("{}\n")
        (device / "dispatch.json").write_text(json.dumps(dict(
            state="REQUESTED", component="os", stage="os-0000", target_version="25.02.8008",
            remote_dir="/home/admin/.ibsw-x", boot_before="b0", script_sha256="0" * 64)))
        events = [dict(host="example-ib01", state="DISPATCHING", t=1.0)]
        if category:
            events.append(dict(host="example-ib01", state="DONE", category=category, reason="VERIFY_COMMAND_TIMEOUT",
                               t=2.0))
        (logs / name / "events.jsonl").write_text("".join(json.dumps(item) + "\n" for item in events))

    def rows(self, fixture):
        [plan] = (fixture.project / LOGS).glob("*/run-report.json")
        return {row["hostname"]: (row["category"], row["reason"]) for row in json.loads(plan.read_text())["devices"]}

    def test_an_unknown_switch_of_a_run_before_the_rename_is_still_rechecked(self):
        fixture = self.at_target()
        old_logs = fixture.project / OLD_LOGS
        self.previous(old_logs, self.OLD_RUN, "UNKNOWN")
        before = snapshot(old_logs)
        code = fixture.run(["--plan"])
        rows = self.rows(fixture)
        self.assertEqual(rows["example-ib01"],
                         ("NOT_EXECUTED", f"RECHECK_NEEDED: last run {self.OLD_RUN} has no final result"))
        self.assertEqual(rows["example-ib02"], ("AT_TARGET", None))
        self.assertEqual(code, 3, fixture.out.getvalue())
        self.assertEqual(snapshot(old_logs), before, "the former directory is only read")

    def test_a_run_in_the_new_directory_takes_precedence(self):
        fixture = self.at_target()
        self.previous(fixture.project / LOGS, "20261205_101010Z_upgrade_" + "4" * 32, "UPGRADED")
        self.previous(fixture.project / OLD_LOGS, self.OLD_RUN, "UNKNOWN")
        old_dispatch = fixture.project / OLD_LOGS / self.OLD_RUN / "devices/example-ib01/dispatch.json"
        os.utime(old_dispatch, ns=(old_dispatch.stat().st_atime_ns, old_dispatch.stat().st_mtime_ns + 10 ** 9))
        code = fixture.run(["--plan"])
        self.assertEqual(self.rows(fixture)["example-ib01"], ("AT_TARGET", None))
        self.assertEqual(code, 0, fixture.out.getvalue())


class MacSpellingTests(unittest.TestCase):
    """O2/O3, guide :268: the M4 spellings are one eth0 MAC in the inventory and in the identity check."""

    @staticmethod
    def spellings():
        with (ROOT / "test_cases/fixtures/mac_spellings.tsv").open(encoding="utf-8", newline="") as handle:
            return [(row["input"], row["expected"]) for row in csv.DictReader(handle, delimiter="\t")]

    def inventory(self, macs):
        from ibsw_upgrade_contract import snapshot_inventory
        fixture = OwnedWorkflow(self)
        rows = [",".join([f"example-ib{index:02d}", "ib", "nvos", f"192.0.2.{40 + index}", "24", "192.0.2.1",
                          '"' + mac + '"'] + ["na"] * 12) for index, mac in enumerate(macs, 1)]
        return snapshot_inventory(HEADER + "\n" + "\n".join(rows) + "\n", fixture.global_path.read_text())

    def test_inventory_takes_every_m4_spelling_as_the_canonical_mac(self):
        for spelling, expected in self.spellings():
            with self.subTest(spelling=spelling):
                snapshot = self.inventory([spelling])
                if expected == "INVALID":
                    self.assertEqual([issue.reasons for issue in snapshot.blocked_devices], [("ETH0_MAC_INVALID",)])
                elif expected == "MISSING":
                    self.assertEqual([issue.reasons for issue in snapshot.blocked_devices], [("ETH0_MAC_MISSING",)])
                else:
                    self.assertEqual([device.mac for device in snapshot.devices], [expected])

    def test_two_spellings_of_one_mac_are_one_identity(self):
        with self.assertRaisesRegex(ValueError, "duplicate IB target identity"):
            self.inventory(["02-00-00-00-00-29", "0200.0000.0029"])

    def test_zero_and_multicast_stay_refused_in_any_spelling(self):
        zero, multicast = ["00"] * 6, ["01", "00", "5E", "00", "00", "01"]       # all-zero and a group address
        for spelling in ("-".join(zero), ".".join("".join(zero[i:i + 2]) for i in (0, 2, 4)), "-".join(multicast),
                         ".".join("".join(multicast[i:i + 2]) for i in (0, 2, 4)).lower()):
            with self.subTest(spelling=spelling):
                snapshot = self.inventory([spelling])
                self.assertEqual(snapshot.devices, ())
                self.assertEqual([issue.reasons for issue in snapshot.blocked_devices], [("ETH0_MAC_INVALID",)])

    def test_identity_check_compares_both_sides_through_m4(self):
        from ibsw_upgrade_contract import InventoryDevice
        reported = ("02:00:00:00:00:29", "02-00-00-00-00-29", "0200.0000.0029", "020000000029", "02:00:00:00:00:29 ")
        for expected_mac in ("02:00:00:00:00:29", "02-00-00-00-00-29", "0200.0000.0029"):
            device = InventoryDevice("example-ib01", "192.0.2.41", expected_mac)
            for observed in reported + tuple(value.upper() for value in reported):
                with self.subTest(expected=expected_mac, observed=observed):
                    ib.check_identity({"identity": (0, ("example-ib01\n" + observed + "\n").encode(), b"")}, device)
        device = InventoryDevice("example-ib01", "192.0.2.41", "02:00:00:00:00:29")
        for observed in ("02:00:00:00:00:2a", "0200.0000.002A", ":".join(["00"] * 6), "not-a-mac", "N/A", ""):
            with self.subTest(observed=observed):
                with self.assertRaises(ib.DeviceError) as caught:
                    ib.check_identity({"identity": (0, ("example-ib01\n" + observed + "\n").encode(), b"")}, device)
                self.assertEqual(caught.exception.code, "DEVICE_IDENTITY_MISMATCH")


if __name__ == "__main__":
    unittest.main()
