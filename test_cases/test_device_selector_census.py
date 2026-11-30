"""Repository census: every production script that defines --devices (UFM: --node) selects with tools.hostname_ranges.

需求文档 R-003 :117「以后新增的脚本只要带 --devices，也必须使用同一个公共模块，最好有一个全仓测试来检查这一点」;
v3.1.7 guide WP-11 (:1619-1665).  The census reads the production files of the manifest `scripts` map:
- a Python file defines the option when any string constant is exactly "--devices" (or "--node"), found with
  AST, so a tuple walked by a loop (v1 upgrade.py) and a hand-written parser (the v1 driver) count as well as a
  literal add_argument; text that only mentions the option ("--devices matched no IB devices") does not;
- a bash file defines it when a `case` branch starts with --devices (`--devices)`, `--devices=*)`).
Such a file must import tools.hostname_ranges (Python: an import statement, found with AST; bash: the
literal text tools.hostname_ranges, the module its python3 heredoc imports).  tools/hostname_ranges.py itself
is the shared module.  Three whitelist entries, each with a condition this test checks (guide WP-11 step 2):
- v1 infiniband/bringup/xdr-upgrade/upgrade.py and tools/ibsw_upgrade_driver.py: owner 04 Q-023 (H10b-O1 (a))
  「v1 不要写范围，要用范围请用 v2。R-003「所有脚本」是指我们最终要使用的脚本版本，不是要退役的脚本版本」;
  valid only while tools/ibsw_upgrade_driver.py is in the tree (v3.1.9 A6 removes it and renames upgrade2.py
  to upgrade.py, which then has to pass the census);
- ztp/config/nvos/template/P2P/p2p-to-validation.py: its --devices is the path of 02-devices_config.csv, not
  a selector (renamed by K5); valid only while its help still names 02-devices_config.csv.
"""
from __future__ import annotations

import ast
import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "test_cases/script_test_manifest.json"
SHARED = "tools/hostname_ranges.py"
MODULE = "tools.hostname_ranges"
OPTIONS = ("--devices", "--node")
V1_DRIVER = "tools/ibsw_upgrade_driver.py"
P2PV = "ztp/config/nvos/template/P2P/p2p-to-validation.py"
WHITELIST = {
    "infiniband/bringup/xdr-upgrade/upgrade.py": "v1 retires in v3.1.9 A6 (owner 04 Q-023)",
    V1_DRIVER: "v1 retires in v3.1.9 A6 (owner 04 Q-023)",
    P2PV: "--devices is the path of 02-devices_config.csv, renamed by K5",
}
# A bash case branch whose first pattern is --devices: "--devices)", "--devices=*)", "--devices|--x)".
_BASH_BRANCH = re.compile(r"^[ \t]*\(?[ \t]*(--devices|--node)(=\*)?[ \t]*[|)]", re.M)


def _python_census(text: str) -> tuple:
    tree = ast.parse(text)
    options = {node.value for node in ast.walk(tree)
               if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in OPTIONS}
    imported = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= any(alias.name == MODULE for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported |= node.module == MODULE or (node.module == "tools" and any(
                alias.name == "hostname_ranges" for alias in node.names))
    return options, imported


def _bash_census(text: str) -> tuple:
    return {match.group(1) for match in _BASH_BRANCH.finditer(text)}, MODULE in text


def census(root: Path, paths) -> dict:
    """{path: sorted options} for every file that defines --devices or --node without tools.hostname_ranges."""
    missing = {}
    for relative in sorted(set(paths)):
        if relative == SHARED:
            continue
        text = (root / relative).read_text(encoding="utf-8")
        if relative.endswith(".py"):
            options, imported = _python_census(text)
        elif relative.endswith(".sh"):
            options, imported = _bash_census(text)
        else:
            continue
        if options and not imported:
            missing[relative] = sorted(options)
    return missing


def production_files() -> list:
    scripts = json.loads(MANIFEST.read_text(encoding="utf-8"))["scripts"]
    return sorted({canonical for canonical in scripts.values() if (ROOT / canonical).is_file()})


class DeviceSelectorCensusTests(unittest.TestCase):
    def test_every_devices_option_uses_hostname_ranges(self):
        # 需求文档 :117「以后新增的脚本只要带 --devices，也必须使用同一个公共模块」; R-003「涉及脚本」
        files = production_files()
        self.assertIn("infiniband/bringup/xdr-upgrade/upgrade2.py", files)
        self.assertIn("ethernet/monitor/cron.sh", files)
        found = census(ROOT, files)
        self.assertEqual({path: options for path, options in found.items() if path not in WHITELIST}, {},
                         "these scripts define --devices/--node without tools.hostname_ranges (R-003)")

    def test_whitelist_entries_still_apply(self):
        # guide WP-11 step 2: an entry whose condition no longer holds must be deleted from WHITELIST
        files = production_files()
        self.assertTrue((ROOT / V1_DRIVER).is_file(),
                        "tools/ibsw_upgrade_driver.py is gone (v3.1.9 A6): delete the two v1 whitelist entries; "
                        "the renamed upgrade.py must pass the census")
        found = census(ROOT, files)
        for path in WHITELIST:
            with self.subTest(path=path):
                self.assertIn(path, files, "a whitelisted file left the manifest: delete its entry")
                if path == P2PV:   # guide :1629: P2PV's condition is its help below; it imports compress (WP-12)
                    continue
                self.assertIn("--devices", found.get(path, []),
                              "a whitelisted file no longer defines --devices without the shared module: delete "
                              "its entry")
        tree = ast.parse((ROOT / P2PV).read_text(encoding="utf-8"))
        helps = [keyword.value.value for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and any(isinstance(arg, ast.Constant) and arg.value == "--devices" for arg in node.args)
                 for keyword in node.keywords if keyword.arg == "help" and isinstance(keyword.value, ast.Constant)]
        self.assertEqual(len(helps), 1, helps)
        self.assertIn("02-devices_config.csv", helps[0],
                      "P2PV --devices is no longer the 02-devices_config.csv path (K5): delete its entry")

    def test_census_sees_loop_and_hand_written_definitions(self):
        # guide WP-11 (核对 B, B-M5): the census must not be green on a literal-only rule; synthetic files here
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {
                "loop.py": 'OPTIONS = ("--project", "--devices")\n'
                           "def build(parser):\n    for option in OPTIONS:\n        parser.add_argument(option)\n",
                "hand.py": "def parse(args):\n    taking = {'--devices', '--global'}\n    return taking\n",
                "branch.sh": '#!/bin/bash\nwhile (( $# )); do\n    case "$1" in\n        --devices)\n'
                             '            SELECTOR="$2"; shift 2 ;;\n        --devices=*)\n'
                             '            SELECTOR=${1#*=}; shift ;;\n    esac\ndone\n',
                "node.py": "import argparse\nargparse.ArgumentParser().add_argument('--node')\n",
                "imports.py": "import tools.hostname_ranges as ranges\nOPTIONS = ('--devices',)\n",
                "from_import.py": "def f():\n    from tools.hostname_ranges import select\n    return '--devices'\n",
                "heredoc.sh": "case \"$1\" in\n    --devices=*) S=${1#*=} ;;\nesac\n"
                              "python3 - <<'PY'\nimport tools.hostname_ranges\nPY\n",
                "message.py": "raise ValueError('--devices matched no IB devices')\n",
                "devices_file.sh": 'case "$1" in\n    --devices-file) F="$2" ;;\nesac\n',
                # independent review M3: only the --devices=*) form, no import
                "equals_only.sh": 'case "$1" in\n    --devices=*) S=${1#*=}; shift ;;\nesac\n',
            }
            for name, text in files.items():
                (root / name).write_text(text, encoding="utf-8")
            self.assertEqual(census(root, files), {"loop.py": ["--devices"], "hand.py": ["--devices"],
                                                   "branch.sh": ["--devices"], "node.py": ["--node"],
                                                   "equals_only.sh": ["--devices"]})


if __name__ == "__main__":
    unittest.main()
