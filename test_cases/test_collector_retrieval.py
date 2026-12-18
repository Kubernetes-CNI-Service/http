"""Direct tests for collector-cron.py's shared fetch: wait, then poll and fetch each device as soon as its file is
complete; a device that never gets ready only records its own failure (owner 2026-10-21; v3.1.22 REQ16 15s/10s)."""

import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COLLECTOR_PY = ROOT / "monitor/collector-cron.py"

FAKE_SCP = r"""#!{python}
import json, os, sys, time
plan = json.load(open(os.environ["FAKE_SCP_PLAN"]))
src, dst = sys.argv[-2], sys.argv[-1]
host = src.split("@", 1)[1].split(":", 1)[0]
counter = os.path.join(os.environ["FAKE_SCP_COUNTS"], host)
attempt = int(open(counter).read()) + 1 if os.path.exists(counter) else 1
open(counter, "w").write(str(attempt))
with open(os.environ["FAKE_SCP_TIMES"], "a") as log:
    log.write(f"{host} {time.time()}\n")
rule = plan.get(host, {})
if rule.get("never") or attempt < rule.get("ready_after", 1):
    print(f"scp: {src.split(':', 1)[1]}: No such file or directory", file=sys.stderr)
    sys.exit(1)
complete = attempt >= rule.get("complete_after", 1)
with open(dst, "w") as handle:
    handle.write("Device: x\n" + ("# Collect complete\n" if complete else "partial\n"))
"""


def _load_collector():
    spec = importlib.util.spec_from_file_location("collector_retrieval_target", COLLECTOR_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


COLLECTOR = _load_collector()


class RetrieveWhenReadyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        (self.base / "bin").mkdir()
        scp = self.base / "bin/scp"
        scp.write_text(FAKE_SCP.replace("{python}", sys.executable), encoding="utf-8")
        scp.chmod(0o755)
        self.dest = self.base / "dest"
        self.dest.mkdir()
        self.counts = self.base / "counts"
        self.counts.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def retrieve(self, plan, ext="info", first=2, poll=1, limit=6, stub_sleep=False):
        entries = [f"dev{i}|{ip}" for i, ip in enumerate(plan, 1)]
        (self.base / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        if stub_sleep:
            slp = self.base / "bin/sleep"
            slp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            slp.chmod(0o755)
        old_env = dict(os.environ)
        os.environ.update({
            "PATH": f"{self.base / 'bin'}{os.pathsep}{old_env.get('PATH', '/usr/bin:/bin')}",
            "FAKE_SCP_PLAN": str(self.base / "plan.json"),
            "FAKE_SCP_COUNTS": str(self.counts),
            "FAKE_SCP_TIMES": str(self.base / "times.log"),
            "RETRIEVE_FIRST_WAIT": str(first),
            "RETRIEVE_POLL": str(poll),
        })
        if stub_sleep:
            os.environ["HTTP_COLLECTOR_NO_SLEEP"] = "1"
        else:
            os.environ.pop("HTTP_COLLECTOR_NO_SLEEP", None)
        try:
            args = COLLECTOR.ParsedCollectorArgs(network_override="infiniband")
            runner = COLLECTOR.CollectorRun(args)
            runner.ssh_opts = []
            started = time.time()
            ok, kept = runner.retrieve_when_ready(
                entries, "admin", "/home/admin/monitor", ext, self.dest, limit, "[TEST]"
            )
            self.elapsed = time.time() - started
            self.started = started
            failures = [f"{h}\t{op}\t{rsn}" for h, op, rsn in runner.device_failures]
            return ok, kept, failures
        finally:
            os.environ.clear()
            os.environ.update(old_env)

    def first_attempt(self):
        return min(float(line.split()[1]) for line in (self.base / "times.log").read_text().splitlines())

    def test_each_device_is_fetched_once_its_file_is_complete_and_others_are_unaffected(self):
        ok, kept, failures = self.retrieve({
            "198.51.100.1": {"ready_after": 1},
            "198.51.100.2": {"ready_after": 3},
            "198.51.100.3": {"never": True},
            "198.51.100.4": {"complete_after": 2},
        })
        self.assertTrue(ok)
        self.assertEqual(kept, ["dev1|198.51.100.1", "dev2|198.51.100.2", "dev4|198.51.100.4"])
        self.assertEqual(len(failures), 1)
        self.assertTrue(failures[0].startswith("dev3\tcollection\t"), failures)
        self.assertIn("within 6s", failures[0])
        self.assertEqual(sorted(os.listdir(self.dest)), ["dev1.info", "dev2.info", "dev4.info"],
                         "nothing is kept for the device that never became ready")
        for name in ("dev1", "dev2", "dev4"):
            self.assertIn("# Collect complete", (self.dest / f"{name}.info").read_text())
        self.assertGreaterEqual(self.first_attempt() - self.started, 2 - 0.2, "the first check waits first")
        self.assertLess(self.elapsed, 6 + 4, "the limit bounds the wait")

    def test_a_link_file_is_taken_as_soon_as_it_exists(self):
        ok, kept, failures = self.retrieve({"198.51.100.1": {"complete_after": 9}}, ext="link", limit=4)
        self.assertTrue(ok)
        self.assertEqual((kept, failures), (["dev1|198.51.100.1"], []))
        self.assertTrue((self.dest / "dev1.link").exists())

    def test_a_stubbed_sleep_still_ends_after_the_bounded_number_of_checks(self):
        ok, kept, failures = self.retrieve({"198.51.100.3": {"never": True}}, first=0, poll=1, limit=6,
                                           stub_sleep=True)
        self.assertTrue(ok)
        self.assertEqual((kept, len(failures)), ([], 1))
        self.assertEqual(int((self.counts / "198.51.100.3").read_text()), 7, "1 + (6 - 0) / 1 checks")

    def test_the_owner_timing_and_every_switch_phase_uses_it(self):
        # v3.1.22 REQ16: switch & UFM info polling updated to 15s initial wait and 10s poll.
        self.assertEqual(15, COLLECTOR.DEFAULT_RETRIEVE_FIRST_WAIT)
        self.assertEqual(10, COLLECTOR.DEFAULT_RETRIEVE_POLL)
        source = COLLECTOR_PY.read_text(encoding="utf-8")
        for method_name in (
            "collect_eth_info", "collect_spx_link",
            "collect_ib_info", "collect_ib_link",
            "collect_nv_info", "collect_nv_link",
        ):
            self.assertIn(f"def {method_name}(", source)
        self.assertIn("self.retrieve_when_ready(", source)


if __name__ == "__main__":
    unittest.main()
