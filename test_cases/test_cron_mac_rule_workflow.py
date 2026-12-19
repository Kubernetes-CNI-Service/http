"""Workflow: collector-cron.py's MAC rule agrees with tools/device_identity.py normalize_mac (I-018, v3.1.6 C1)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COLLECTOR_PY = ROOT / "monitor/collector-cron.py"
MAC_SPELLINGS = ROOT / "test_cases/fixtures/mac_spellings.tsv"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.device_identity import normalize_mac  # noqa: E402


class CronMacRuleWorkflowTests(unittest.TestCase):
    def test_load_inventory_macs_agrees_with_device_identity(self):
        rows = MAC_SPELLINGS.read_text(encoding="utf-8").splitlines()
        self.assertEqual(rows[0], "input\texpected")
        inputs = [row.split("\t", 1)[0] for row in rows[1:]]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            csv_path = root / "inventory.csv"
            csv_path.write_text(
                "hostname,type,eth0_ip,eth0_mac\n"
                + "".join(f"dev{index:02d},ib,192.0.2.{index},{text}\n" for index, text in enumerate(inputs, 1)),
                encoding="utf-8",
            )
            probe = (
                "import importlib.util, json, sys\n"
                "spec = importlib.util.spec_from_file_location('cc', sys.argv[1])\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "sys.modules[spec.name] = mod\n"
                "spec.loader.exec_module(mod)\n"
                "print(json.dumps(mod.load_inventory_macs_dict(sys.argv[2])))\n"
            )
            result = subprocess.run(
                [sys.executable, "-B", "-c", probe, str(COLLECTOR_PY), str(csv_path)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(result.returncode, 0, result)
            cron_side = json.loads(result.stdout)
        for index, text in enumerate(inputs, 1):
            name = f"dev{index:02d}"
            with self.subTest(spelling=text):
                try:
                    python_side = normalize_mac(text)
                except ValueError:
                    self.assertEqual(cron_side.get(name), "invalid")
                    continue
                if python_side:
                    self.assertEqual(cron_side.get(name), python_side)
                else:
                    self.assertNotIn(name, cron_side, "a missing MAC is no row on the cron side")
        self.assertLessEqual(set(cron_side), {f"dev{index:02d}" for index in range(1, len(inputs) + 1)})


if __name__ == "__main__":
    unittest.main()
