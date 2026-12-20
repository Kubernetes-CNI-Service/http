"""v3.1.9 A6 WP-4a (R-015): the IB switch upgrade v1 retires; only the v2 engine stays.

Expectations are taken from the approved v3.1.9 guide (tag guide-v3.1.9-approved-r1037), WP-4 :253-289, and the plan
§1/§2.3 A6, never from the implementation:
- guide :258 「v1 文件：V1、tools/ibsw_upgrade_driver.py …、tools/ibsw_upgrade_inputs.py、tools/ibsw_upgrade_pipeline.py、
  tools/ibsw_upgrade_scp.py、infiniband/bringup/xdr-upgrade/requirements.txt」 and :266 「按 v2 真实 import、上传闭包、
  venv 审计建 v1-only 反向依赖表，逐文件移到 ~/Desktop/http-to-delete」: these files leave the tree (the v1 entry
  upgrade.py is replaced by the renamed v2 entry in WP-4b, so only its v1 identity is checked here);
- guide :266 「README 只留 v2」;
- owner 04 Q-023 (guide O1) 「R-003「所有脚本」是指我们最终要使用的脚本版本，不是要退役的脚本版本」: the v1 options are
  not carried into the remaining documentation.
The upgrade-component.sh and upgrade-owned-runner.sh templates stay: v2 renders and runs them through
tools/ibsw_upgrade_component.py and tools/ibsw_upgrade_executor.py (guide :260, checked by the v2 tests).
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
XDR = ROOT / "infiniband/bringup/xdr-upgrade"
# guide :258 (the v1 files) plus the v1 hand-over note of the same directory (guide :259 lists it as present)
RETIRED = (
    "tools/ibsw_upgrade_driver.py",
    "tools/ibsw_upgrade_inputs.py",
    "tools/ibsw_upgrade_pipeline.py",
    "tools/ibsw_upgrade_scp.py",
    "infiniband/bringup/xdr-upgrade/requirements.txt",
    "infiniband/bringup/xdr-upgrade/HANDOFF-CODEX-TEST.md",
)
# Options only the v1 entry had (its parser :141-292 at 96c2ca2, guide :257); v2 has none of them.
V1_ONLY_OPTIONS = ("--inspect-only", "--scripts-only", "--diagnose-inputs", "--verify-only", "--dry-run")


class UpgradeV1RetirementTests(unittest.TestCase):
    def test_v1_only_files_have_left_the_tree(self):
        # guide :258, :266
        self.assertEqual([path for path in RETIRED if (ROOT / path).exists()], [],
                         "v1-only files still in the tree (R-015, guide WP-4a)")

    def test_the_upgrade_py_name_no_longer_holds_the_v1_entry(self):
        # guide :267 「upgrade2.py→upgrade.py，覆盖已删的 v1 名」: whatever upgrade.py is, it is not the v1 driver entry
        path = XDR / "upgrade.py"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        self.assertNotIn("ibsw_upgrade_driver", text, "upgrade.py is still the v1 entry")

    def test_dependency_table_names_no_retired_file(self):
        # guide :266 「venv 审计」: the deps table must not keep a consumer or a requirement list that left the tree
        table = json.loads((ROOT / "infra/dependencies.json").read_text(encoding="utf-8"))
        text = json.dumps(table)
        self.assertEqual([path for path in RETIRED if path in text], [])

    def test_upgrade_readme_documents_only_v2(self):
        # guide :266 「README 只留 v2」; v3.1.23 D-04 consolidated into docs/scripts/.../upgrade.md
        self.assertFalse((ROOT / "infiniband/bringup/xdr-upgrade/README.md").exists())
        text = (ROOT / "docs/scripts/infiniband/bringup/xdr-upgrade/upgrade.md").read_text(encoding="utf-8")
        self.assertEqual([option for option in V1_ONLY_OPTIONS if option in text], [],
                         "upgrade.md still documents v1-only options")
        self.assertNotIn("v1 仍是默认", text)


if __name__ == "__main__":
    unittest.main()
