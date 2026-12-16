#!/usr/bin/env python3
"""R-039 ZTP-MOVE: the shared ZTP/monitor modules move to ztp/tools/ and monitor/tools/ as one pure path move.

Expectations come from the approved v3.1.10 guide WP-6 (tag guide-v3.1.10-approved-r1073, lines 489-543):
:519 every ZTP A module goes to ztp/tools/, unchanged bytes keep their SHA, only the needed path/import lines
change, and yaml-collect keeps both bounded-process pins; :520 the five monitor A modules go to monitor/tools/,
with no second import identity, no whole-directory sys.path fallback and no old compatibility copy; :521/:527
issue_tracker_cycle_source moves (ZM-O1 default (a)) and is imported as one ordinary monitor.tools module; :528
every caller, path pin and fixture list moves in the same batch and behaviour stays the same; :530 the golden
is frozen before the move and compared after it, with the negative controls (a missed caller, a second import
identity, a changed yaml-collect pin, an unapproved HTTP path).

The frozen golden below (BASE_SHA256, BASE_MODE, BASE_HELP_SHA256, the base import inventory) was taken on the
pre-move base d5682a6e0797190df33d5437739511de20d91e0c (H2 preview of integration head
7c0c1ca90c65144c10c5a9b074005d88c101a521) before any file moved.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import os
import re
import runpy
import site
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]

# guide :519 (ten ZTP starting points, all to ztp/tools/), :520 (five monitor A modules to monitor/tools/),
# :521/:527 (issue_tracker_cycle_source, ZM-O1 default (a)).
MOVES = {
    "ztp/config_sync_authority.py": "ztp/tools/config_sync_authority.py",
    "ztp/dhcp_runtime_inventory.py": "ztp/tools/dhcp_runtime_inventory.py",
    "ztp/dynamic_air_inventory.py": "ztp/tools/dynamic_air_inventory.py",
    "ztp/environment_probe.py": "ztp/tools/environment_probe.py",
    "ztp/nvue_normalizer.py": "ztp/tools/nvue_normalizer.py",
    "ztp/config/topology_rules.py": "ztp/tools/topology_rules.py",
    "ztp/config/ib_topology_provenance.py": "ztp/tools/ib_topology_provenance.py",
    "ztp/backup/_bounded_process.py": "ztp/tools/_bounded_process.py",
    "ztp/backup/_bounded_process_launcher.py": "ztp/tools/_bounded_process_launcher.py",
    "ztp/optimize/sample_links.py": "ztp/tools/sample_links.py",
    "monitor/collection_ufm_run_binding.py": "monitor/tools/collection_ufm_run_binding.py",
    "monitor/collection_v2_emitter.py": "monitor/tools/collection_v2_emitter.py",
    "monitor/dot_to_html.py": "monitor/tools/dot_to_html.py",
    "monitor/issue_tracker_activity_source.py": "monitor/tools/issue_tracker_activity_source.py",
    "monitor/switch_collection_gate.py": "monitor/tools/switch_collection_gate.py",
    "monitor/issue_tracker_cycle_source.py": "monitor/tools/issue_tracker_cycle_source.py",
}
STEMS = frozenset(Path(old).stem for old in MOVES)

# Frozen before the move (guide :530 "移前冻结"; :519 "未改字节保原 SHA").
BASE_SHA256 = {
    "monitor/collection_ufm_run_binding.py": "874417691e00e1b97e0437acf21125bf91afed4d9626a2e697ae73e2bc637dc1",
    "monitor/collection_v2_emitter.py": "6ed318dee9a44be9ba12a5defe23afbc6befed10ecc1e14821c612cf22f38fdd",
    "monitor/dot_to_html.py": "64f66ba238ca82ad9939009b19eb9cfa5802ddc74e9f3402ad7cac0f40a42f45",
    "monitor/issue_tracker_activity_source.py": "60be694026b9ae8b080fafa0a5c2392e794f8b2f415cfcdef2019f2162a734b7",
    "monitor/issue_tracker_cycle_source.py": "3c2419cc326150df5fe047ad8ffcb25c3492c77aeac449d30a315b9845ecf793",
    "monitor/switch_collection_gate.py": "9575b161598a771650ef57de28704216191dd0c3a049fd5ec6111a225dc34855",
    "ztp/backup/_bounded_process.py": "3ec254c596423a0fc93ef895f6226c62584672ec37a878c068524b30f30d221e",
    "ztp/backup/_bounded_process_launcher.py": "2ef142cf049d1496d8d5321015529592576d6a724c4b9c6b5b50c5c551a8c1fa",
    "ztp/config/ib_topology_provenance.py": "6e60f0d99b4c03b308491b6157290a51733bc87f7dc37f4b58b8eaab9876cbf1",
    "ztp/config/topology_rules.py": "94ec5a24fd1adc2a7146b72384381868de481a18b4af3b3d60f46857a3c47fba",
    "ztp/config_sync_authority.py": "9bb136361bc6c870db530cafa8aa9c17e04fc22523ae07de483dba95c17b3c16",
    "ztp/dhcp_runtime_inventory.py": "c31581def4ca59768547be98a590fe0f2416c575e81f77633f073663afa57da5",
    "ztp/dynamic_air_inventory.py": "af2d3429317a3200f48b09f053950da79229b298f07c79b0315dca00bd4196f1",
    "ztp/environment_probe.py": "ebe4e96fde14e4faa1e3ab31400bc96d4c94705330bf04944adcbdbce0a93bab",
    "ztp/nvue_normalizer.py": "df197b4025fcaeac452dd9a2fdefbf8e9007ba2c46a399e3f7f573c152da6d0e",
    "ztp/optimize/sample_links.py": "23d298729932260ad390cfbbb901e1b08c03f918030bf4e3bba9f15cc4df28af",
}
# WP8 Q116 only: independent donor da2ee1ff..338575c2, one-file full-index diff
# SHA256 7bb75e605ef04f79c85a2347de8b91d2cd484397c85dfb113cb1f424db07d16b.
WP8_REVERSE_BLOCKS = {
    "ztp/tools/ib_topology_provenance.py": (
        (29, 2, 'd70d5a6746acaaaac050465af353d3ffdd170d69f07ab1cb8b5fb82df945d09a', b'# - writers record exactly CVT_ROLES; `devices` is refused on write;\n'),
        (493, 1, '865753f3a68d5902ad2e1e4993afc3d4c00070a116027a09984d4a795d334989', b''),
        (495, 14, '6bba5468f35534d4c3af583ccf33e62793683c8394058944f9e906d9ff7b2214', b''),
        (513, 3, '8b6866c8db1556791159275284b3102b12853f725e992f048eaebf312c0a0595', b''),
        (518, 1, '84c8ac3606485953a806756fb14c5fd3996aa32e2478e5c7ca07eca68dc184b4', b'            "cvt": _identity(cvt),\n'),
        (524, 2, '130cc4a3f692ed5be8956dbefc2e3ba4a46eff78bac47dd6d648c13ff639dcce', b''),
        (530, 14, '6970d8e05079648e759d0c282cb48385c12d58529c094e14857b9b8890b4cf1c', b'def read_cvt_provenance(cvt: Path) -> dict[str, object]:\n'),
        (561, 1, '563e6b02edb765acab1996911915ebd555310128cca84a1dd6d24f32e252df64', b''),
        (565, 9, '3b86da6439f8ecf5104a7d66d3f61174e1c13269c88b881576424d5d855228a2', b''),
        (576, 10, '25cf4ba26bbc39bd342ef2fa8169452b4ccd521f0426dc3fe1633561d8608c72', b'    return record\n'),
    ),
}
# Q-172 approved WP7 delta. Independent WP7 donor 620ef815..2e986342, two-file
# full-index diff SHA256 f1a3a99e023df057af825e7583d295c2058d263ba417557b72325c78b476643d.
# (one-based post-change line, length, exact block digest, original bytes)
WP7_REVERSE_BLOCKS = {
    "ztp/tools/ib_topology_provenance.py": (
        (10, 1, "ac580dadffeea2191ae6e8a139f2d83a843a2bba10383db992ac08c7091b9843",
         b""),
        (22, 1, "41f99984c5d3b3032ec3be24b465ed5e0d7233e0bf0202848962c28b2fc2d60d",
         b"CVT_ROLES = frozenset({\n"),
        (25, 1, "aae810d93bb1894389163f34aecbffb74312187b85ec2ea53593594a70e7c398",
         b""),
        (30, 2, "df4eb2c15aa9346b3c4122f0ffdba6c19a8a3d134a3176d4573c1df9931d2b72",
         b"# - reading still accepts a `devices` entry in an existing sidecar and checks its shape, but never re-reads\n#   its bytes, so editing the list never makes a CVT stale; the CVT and the six roles stay byte-checked;\n"),
        (35, 1, "a7e4386c84ec076a6a250d26146ce27226cc9e934e742376c91eae81ba652e83",
         b"# CVT keeps, beside the six verified roles, an optional top-level \"advisory\" object: the list's path and\n"),
        (58, 62, "c0a39a8484a589d8624854cb393449c62b2d69bff48a6aa87802a944e19f6782",
         b""),
        (460, 1, "a9d13cd17c0d3335419f6ee4f87d369c20ded8937d5acf8e96bb09f410c63671",
         b"        raise ProvenanceError(\"CVT provenance requires exactly six named source roles (devices is not recorded)\")\n"),
        (521, 4, "865c75a83b509b8700545359ee14679400598d4c5017cdab8d1374e5f4e08a34",
         b""),
    ),
    "ztp/tools/topology_rules.py": (
        (12, 38, "6667af1d4702220704fcd103c9349fa27a31715befcc468eee31e2b69449e030",
         b""),
    ),
}
BASE_MODE = {old: 0o644 for old in MOVES}
BASE_MODE["monitor/dot_to_html.py"] = 0o755
# --help of the six command-line modules (stdout sha256, exit 0), run on the base before the move.
BASE_HELP_SHA256 = {
    "monitor/collection_v2_emitter.py": "107ce457cf4c23dcb128c7414f073101cc15ecc68376c0975c6a2d2d584e8374",
    "monitor/dot_to_html.py": "7cee9cee4a8e6205deea42abde9465412fb46a01b96d151fd9b45e1a07f661c3",
    "ztp/config_sync_authority.py": "9f6d875083968bc5a7d3708a630ee82fb95e975609ac2cf53f3cb227a37c154c",
    "ztp/dhcp_runtime_inventory.py": "e20feab64eb812880b0d85e5541efdd49884b68deb1104b63011d44a5cb33705",
    "ztp/dynamic_air_inventory.py": "d79e625c97b96408c1be36f2052b22b6d80c479b843c88ea420b76bf171ff15f",
    "ztp/environment_probe.py": "78c5bf0abb76cadf7ac13526608680fed5361c76b35bbf8e866a95b98dcb944a",
}

# guide :519 "必要的路径 import 内文改动逐块审": the only lines a moved file may change, as (base line, moved line).
# One level deeper means parents[1]/parent.parent become parents[2]; package imports follow the new location.
PATH_LINE_EDITS = {
    "ztp/tools/config_sync_authority.py": (
        ("_HTTP_ROOT = Path(__file__).resolve().parent.parent",
         "_HTTP_ROOT = Path(__file__).resolve().parents[2]"),
        ('    source = Path(__file__).resolve().parent.parent / "infiniband/bringup/xdr-initial-setup/initial-setup.py"',
         '    source = Path(__file__).resolve().parents[2] / "infiniband/bringup/xdr-initial-setup/initial-setup.py"'),
        ('            source = Path(__file__).resolve().parent.parent / "infiniband/bringup/xdr-initial-setup/initial-setup.py"',
         '            source = Path(__file__).resolve().parents[2] / "infiniband/bringup/xdr-initial-setup/initial-setup.py"'),
    ),
    "ztp/tools/dhcp_runtime_inventory.py": (
        ("_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[1])",
         "_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[2])"),
        # ztp/config/isc-dhcp-server/ defaults stay where they are (entry default links unchanged).
        ("SCRIPT_DIR = Path(__file__).resolve().parent",
         "SCRIPT_DIR = Path(__file__).resolve().parents[1]"),
    ),
    "ztp/tools/dynamic_air_inventory.py": (
        ("_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[1])",
         "_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[2])"),
    ),
    "ztp/tools/environment_probe.py": (
        ("_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[1])",
         "_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[2])"),
    ),
    "monitor/tools/collection_ufm_run_binding.py": (
        ("ROOT = Path(__file__).resolve().parents[1]",
         "ROOT = Path(__file__).resolve().parents[2]"),
        ("        from ztp.config.ib_topology_provenance import (",
         "        from ztp.tools.ib_topology_provenance import ("),
    ),
    "monitor/tools/collection_v2_emitter.py": (
        ("ROOT = Path(__file__).resolve().parent.parent",
         "ROOT = Path(__file__).resolve().parents[2]"),
        ("        from monitor.issue_tracker_activity_source import (  # noqa: E402",
         "        from monitor.tools.issue_tracker_activity_source import (  # noqa: E402"),
        ("                from monitor.collection_ufm_run_binding import UfmRunBindingHold, derive_ufm_run_roles",
         "                from monitor.tools.collection_ufm_run_binding import UfmRunBindingHold, derive_ufm_run_roles"),
        ("            from monitor.collection_ufm_run_binding import validate_ufm_run_binding",
         "            from monitor.tools.collection_ufm_run_binding import validate_ufm_run_binding"),
    ),
    "monitor/tools/switch_collection_gate.py": (
        ("HTTP_ROOT = Path(__file__).resolve().parent.parent",
         "HTTP_ROOT = Path(__file__).resolve().parents[2]"),
    ),
}

# Base import inventory of the moved modules in tracked production .py files (AST, symlinks skipped), with
# each package path moved as the guide says. Flat imports keep their bare name (guide :520: no second
# identity), so the set of identities a module is imported under is the base set.
EXPECTED_IMPORTS = frozenset({
    ("collection_ufm_run_binding", "from monitor.tools.collection_ufm_run_binding", "monitor/tools/collection_v2_emitter.py"),
    ("collection_ufm_run_binding", "from monitor.tools.collection_ufm_run_binding", "monitor/switch-collection-worker.py"),
    ("config_sync_authority", "from ztp.tools import", "DAY0-Prepare/02-unsetup.py"),
    ("config_sync_authority", "from ztp.tools import", "DAY0-Prepare/12-ztp-monitor.py"),
    ("config_sync_authority", "from ztp.tools import", "monitor/manual-ztp-worker.py"),
    ("config_sync_authority", "from ztp.tools import", "ztp/manual-ztp.py"),
    ("config_sync_authority", "from ztp.tools.config_sync_authority", "monitor/generate-monitor-html.py"),
    ("dhcp_runtime_inventory", "from ztp.tools.dhcp_runtime_inventory", "DAY0-Prepare/12-ztp-monitor.py"),
    ("dot_to_html", "from dot_to_html", "monitor/generate-monitor-html.py"),
    ("dynamic_air_inventory", "from dynamic_air_inventory", "ztp/backup/yaml-collect.py"),
    ("dynamic_air_inventory", "from dynamic_air_inventory", "ztp/config/cumulus/template/90-c2-generate_configs.py"),
    ("dynamic_air_inventory", "from ztp.tools.dynamic_air_inventory", "DAY0-Prepare/12-ztp-monitor.py"),
    ("dynamic_air_inventory", "from ztp.tools.dynamic_air_inventory", "monitor/generate-monitor-html.py"),
    ("dynamic_air_inventory", "from ztp.tools.dynamic_air_inventory", "ztp/manual-ztp.py"),
    ("environment_probe", "from environment_probe", "ztp/backup/yaml-collect.py"),
    ("ib_topology_provenance", "from ib_topology_provenance", "tools/ibdiagnet-analyze-tool/analyze.py"),
    ("ib_topology_provenance", "from ib_topology_provenance", "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"),
    ("ib_topology_provenance", "from ib_topology_provenance", "ztp/config/nvos/template/P2P/p2p-to-validation.py"),
    ("ib_topology_provenance", "from ztp.tools.ib_topology_provenance", "monitor/tools/collection_ufm_run_binding.py"),
    ("ib_topology_provenance", "from ztp.tools.ib_topology_provenance", "monitor/generate-monitor-html.py"),
    ("issue_tracker_activity_source", "from monitor.tools.issue_tracker_activity_source", "ethernet/monitor/post-collect.py"),
    ("issue_tracker_activity_source", "from monitor.tools.issue_tracker_activity_source", "monitor/tools/collection_v2_emitter.py"),
    ("issue_tracker_activity_source", "from monitor.tools.issue_tracker_activity_source", "monitor/switch-collection-worker.py"),
    ("issue_tracker_activity_source", "from monitor.tools.issue_tracker_activity_source", "tools/lldp-analyze-tool/analyze_lldp.py"),
    ("nvue_normalizer", "from nvue_normalizer", "ztp/config/cumulus/template/90-c2-generate_configs.py"),
    ("nvue_normalizer", "from ztp.tools.nvue_normalizer", "DAY0-Prepare/12-ztp-monitor.py"),
    ("nvue_normalizer", "from ztp.tools.nvue_normalizer", "ztp/manual-ztp.py"),
    ("nvue_normalizer", "from ztp.tools.nvue_normalizer", "ztp/optimize/feedback.py"),
    ("sample_links", "from sample_links", "DAY0-Prepare/01-a-setup.py"),
    ("sample_links", "from sample_links", "ztp/optimize/feedback.py"),
    ("switch_collection_gate", "from monitor.tools.switch_collection_gate", "DAY0-Prepare/12-ztp-monitor.py"),
    ("switch_collection_gate", "from monitor.tools.switch_collection_gate", "monitor/switch-collection-worker.py"),
    ("topology_rules", "from topology_rules", "tools/lldp-analyze-tool/analyze_lldp.py"),
    ("topology_rules", "from topology_rules", "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py"),
    ("topology_rules", "from topology_rules", "ztp/config/nvos/template/P2P/p2p-to-validation.py"),
})
# WP7 adds consumers, not alternative import identities.
WP7_IMPORTS = frozenset({
    ("ib_topology_provenance", "from ib_topology_provenance", "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py"),
    ("ib_topology_provenance", "from ztp.tools.ib_topology_provenance", "monitor/issue-tracker/issue-tracker-sync.py"),
    ("topology_rules", "from topology_rules", "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"),
    ("topology_rules", "from topology_rules", "ztp/tools/ib_topology_provenance.py"),
})
WP8_IMPORTS = frozenset({
    ("ib_topology_provenance", "from ztp.tools import", "infiniband/monitor/post-collect.py"),
})
IMPORT_PACKAGES = frozenset({
    "ztp", "ztp.config", "ztp.backup", "ztp.optimize", "ztp.tools", "monitor", "monitor.tools", "tools",
})

# Runner-owned registration files are rewritten once at the release closeout from the manifest spec
# (guide 5.1 :835, A.5); this module names the old paths on purpose; the two public-phase contracts pin
# the script set of fixed historical commits (Q02_BASE_REVISION, S_COMMIT), which keep the old paths.
OLD_NAME_ALLOWED_FILES = frozenset({
    "test_cases/script_test_manifest.json",
    "test_cases/script_test_approved_hashes.json",
    "test_cases/full_shard_plan.json",
    "test_cases/test_ztp_monitor_shared_module_move.py",
    "test_cases/test_public_clean_clone_workflow.py",
    "test_cases/test_public_s_phase_contract.py",
})


def tracked_files() -> list[str]:
    output = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"], check=True, capture_output=True,
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"),
    ).stdout.decode()
    return [name for name in output.split("\0") if name]


def old_location_patterns() -> tuple[re.Pattern[str], ...]:
    patterns = []
    for old, new in MOVES.items():
        old_dir, name = old.rsplit("/", 1)
        stem = name[:-3]
        # whole relative path (also ./, ${BASE}/../../ and /var/www/html/ prefixes)
        patterns.append(re.compile(r"(?<![\w.-])" + re.escape(old) + r"(?![\w.-])"))
        # dotted module path and "from <package> import <module>"
        dotted = old[:-3].replace("/", ".")
        patterns.append(re.compile(r"(?<![\w.])" + re.escape(dotted) + r"(?![\w])"))
        package = old_dir.replace("/", ".")
        patterns.append(re.compile(r"\bfrom\s+" + re.escape(package) + r"\s+import\s+[^\n]*\b" + stem + r"\b"))
        # split path pieces whose last two pieces still name the old directory
        last_dir = old_dir.rsplit("/", 1)[-1]
        patterns.append(re.compile(r"""["']""" + re.escape(last_dir) + r"""["']\s*[/,]\s*["']""" + re.escape(name) + r"""["']"""))
        patterns.append(re.compile(r"""["']""" + re.escape(last_dir) + "/" + re.escape(name) + r"""["']"""))
    return tuple(patterns)


def production_python_files() -> list[str]:
    return [name for name in tracked_files()
            if name.endswith(".py") and not name.startswith("test_cases/") and not (ROOT / name).is_symlink()]


def import_inventory(relatives) -> set[tuple[str, str, str]]:
    found = set()
    for relative in relatives:
        tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.rpartition(".")[2] in STEMS:
                        found.add((alias.name.rpartition(".")[2], f"import {alias.name}", relative))
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                last = node.module.rpartition(".")[2]
                if last in STEMS:
                    found.add((last, f"from {node.module}", relative))
                if node.module in IMPORT_PACKAGES:
                    for alias in node.names:
                        if alias.name in STEMS:
                            found.add((alias.name, f"from {node.module} import", relative))
    return found


class SharedModuleLocationTests(unittest.TestCase):
    def test_each_module_lives_only_at_its_new_path(self):
        # guide :519/:520: moved, not copied; :520 no old compatibility copy.
        tracked = tracked_files()
        names = {}
        for relative in tracked:
            names.setdefault(relative.rsplit("/", 1)[-1], []).append(relative)
        for old, new in MOVES.items():
            with self.subTest(module=old):
                self.assertTrue((ROOT / new).is_file() and not (ROOT / new).is_symlink(), f"{new} is not a regular file")
                self.assertFalse(os.path.lexists(ROOT / old), f"{old} still exists")
                self.assertEqual([new], names.get(new.rsplit("/", 1)[-1]), "one tracked copy at the new path")
                self.assertEqual(BASE_MODE[old], (ROOT / new).stat().st_mode & 0o777, "file mode kept")

    def test_new_directories_hold_only_the_moved_modules_and_stay_namespace_directories(self):
        # guide :520: one identity per module. A regular package named tools under monitor/ or ztp/ would
        # shadow the repository tools/ namespace for scripts that run from those directories.
        for directory in ("ztp/tools", "monitor/tools"):
            with self.subTest(directory=directory):
                self.assertTrue((ROOT / directory).is_dir(), f"{directory} is missing")
                present = sorted(f"{directory}/{entry.name}" for entry in (ROOT / directory).iterdir()
                                 if entry.name != "__pycache__")
                expected = sorted(new for new in MOVES.values() if new.startswith(directory + "/"))
                self.assertEqual(expected, present)
                self.assertFalse((ROOT / directory / "__init__.py").exists())
        top_level = {path.stem for path in (ROOT / "tools").glob("*.py")}
        self.assertEqual(set(), top_level & STEMS, "a tools/ module would share a name with a moved module")

    def test_moved_bytes_are_the_frozen_base_bytes_except_the_reviewed_path_lines(self):
        # guide :519 "未改字节保原 SHA，必要的路径 import 内文改动逐块审"; :530 "移后同路径对照".
        for old, new in MOVES.items():
            with self.subTest(module=new):
                path = ROOT / new
                self.assertTrue(path.is_file(), f"{new} is missing")
                data = path.read_bytes()
                self._assert_moved_bytes(old, new, data)

    def _assert_moved_bytes(self, old, new, data):
        for layer, blocks in (("WP8", WP8_REVERSE_BLOCKS), ("WP7", WP7_REVERSE_BLOCKS)):
            if new not in blocks:
                continue
            chunks = data.splitlines(keepends=True)
            for start, count, digest, prior in reversed(blocks[new]):
                region = slice(start - 1, start - 1 + count)
                self.assertEqual(digest, hashlib.sha256(b"".join(chunks[region])).hexdigest(),
                                 f"{new}: unexpected {layer} block at {start}")
                chunks[region] = prior.splitlines(keepends=True)
            data = b"".join(chunks)
        lines = data.decode("utf-8").split("\n")
        for base_line, moved_line in PATH_LINE_EDITS.get(new, ()):
            self.assertEqual(1, lines.count(moved_line), f"reviewed line not found once: {moved_line}")
            self.assertEqual(0, lines.count(base_line), f"base line left in place: {base_line}")
            lines[lines.index(moved_line)] = base_line
        restored = "\n".join(lines).encode("utf-8")
        self.assertEqual(BASE_SHA256[old], hashlib.sha256(restored).hexdigest())

    def test_wp8_rejects_changed_reviewed_block_and_unreviewed_bytes(self):
        old = "ztp/config/ib_topology_provenance.py"
        new = MOVES[old]
        data = (ROOT / new).read_bytes()
        marker = b"# - new CVTs record exactly CVT_ROLES;"
        self.assertEqual(1, data.count(marker))
        with self.assertRaisesRegex(AssertionError, "unexpected WP8 block at 29"):
            self._assert_moved_bytes(old, new, data.replace(marker, marker + b" altered"))
        with self.assertRaisesRegex(AssertionError, BASE_SHA256[old]):
            self._assert_moved_bytes(old, new, data + b"# unapproved extra line\n")

    def test_command_line_help_is_the_frozen_base_help(self):
        # guide :528 "确认输出、退出…不变": the cron/worker/diagnostics command lines answer exactly as before.
        # Only --help is asked for (argparse exits before any action); PATH, HOME and cwd are an empty private
        # directory so nothing else on this machine is reachable even by mistake.
        with tempfile.TemporaryDirectory(prefix="ztp-move-help-") as scratch:
            results = {}
            # PYTHONUSERBASE keeps the interpreter's own user site (PyYAML for tools/project_contract.py)
            # visible although HOME is the scratch directory.
            environment = {"PATH": scratch, "HOME": scratch, "LANG": "en_US.UTF-8",
                           "PYTHONUSERBASE": site.getuserbase()}
            for old in BASE_HELP_SHA256:
                if (ROOT / MOVES[old]).is_file():
                    results[old] = subprocess.run(
                        [sys.executable, "-B", str(ROOT / MOVES[old]), "--help"], cwd=scratch, env=environment,
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                    )
        for old, digest in BASE_HELP_SHA256.items():
            new = MOVES[old]
            with self.subTest(module=new):
                self.assertTrue((ROOT / new).is_file(), f"{new} is missing")
                result = results[old]
                self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))
                self.assertEqual(digest, hashlib.sha256(result.stdout).hexdigest())


class SharedModuleCallerTests(unittest.TestCase):
    def test_monitor_and_worker_share_one_canonical_gate_identity(self):
        # WP-6 requires one actual import identity, not just one pathname.
        monitor = ROOT / "DAY0-Prepare/12-ztp-monitor.py"
        worker = ROOT / "monitor/switch-collection-worker.py"
        gate_path = ROOT / "monitor/tools/switch_collection_gate.py"
        canonical = "monitor.tools.switch_collection_gate"
        legacy = "switch_collection_gate"
        # Simulate direct script import paths (source directory/stdlib), not
        # our loader's test-only insertion of the repository and its tools.
        external_path = [item for item in sys.path
                         if not Path(os.path.abspath(item)).is_relative_to(ROOT)]

        for order in ((monitor, worker), (worker, monitor)):
            with self.subTest(first=order[0].name), mock.patch.dict(sys.modules), \
                    mock.patch.object(sys, "path", list(sys.path)), \
                    mock.patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected launch")):
                for name in ("monitor", "monitor.tools", canonical, legacy):
                    sys.modules.pop(name, None)
                callers = {}
                for path in order:
                    # A non-main run name uses the real loader and imports,
                    # but never enters either service or allocates gate state.
                    sys.path[:] = [str(path.parent), *external_path]
                    callers[path] = runpy.run_path(str(path), run_name="_r039_gate_source_probe_" + path.stem)

                for key in ("CollectionGate", "CollectionGateError"):
                    left, right = callers[monitor][key], callers[worker][key]
                    for value in (left, right):
                        self.assertEqual(gate_path, Path(sys.modules[value.__module__].__file__).resolve())
                    self.assertIs(left, right, "same gate source loaded as two identities")
                    self.assertIs(left, vars(sys.modules[canonical])[key])
                self.assertNotIn(legacy, sys.modules)

    def _wp8_reviewed_lines(self, relative, text, *, bare=False):
        # Match complete, unique contexts, never a file or a basename. Offsets are zero-based.
        windows = []
        if relative == "test_cases/test_ib_post_collect.py" and not bare:
            windows = [
                ("""        release = "8872744c50435143cee5541df7dc375fe1f755f7"
        expected = {
            "ztp/config/nvos/template/P2P/p2p-to-validation.py": ("100755", "ee18dfa38e5cae0848e72bd8b8c7414c3646471f"),
            "ztp/config/ib_topology_provenance.py": ("100644", "a71d5f85693cbfb1e10e79aabb5d1c0b943136ce"),
            "ztp/config/topology_rules.py": ("100644", "caa892607d9eda3b0e025c895a5aca51a2c49507"),
        }""", (3, 4)),
                ("""                self.assertEqual(str(root / "ztp/config/topology_rules.py"),
                                 record["sources"]["topology_rules"]["path"])""", (0,)),
            ]
        if relative == "ztp/tools/ib_topology_provenance.py":
            windows = [
                ('''    previous = installed.parent / "config" / "topology_rules.py"
    if (role == "topology_rules" and path == previous and old["resolved_path"] == str(previous)
            and not os.path.lexists(previous)):
        target = installed / "topology_rules.py"''', (0, 3) if bare else (0,)),
            ]
        allowed = set()
        for context, offsets in windows:
            needle = "\n" + context + "\n"
            self.assertEqual(1, text.count(needle), relative)
            start = text.count("\n", 0, text.index(needle)) + 2
            allowed.update(start + i for i in offsets)
        return allowed

    def test_no_tracked_file_names_an_old_location(self):
        # guide :518 (import, flat import, path/string calls, manifest/sync/package/image/HTTP), :528 (callers,
        # path pins, fixture lists such as test_cron_operator_identity_workflow.PAGE_FILES move together).
        combined = re.compile("|".join(f"(?:{pattern.pattern})" for pattern in old_location_patterns()))
        stems = tuple(stem.encode() for stem in STEMS)
        hits = []
        for relative in tracked_files():
            path = ROOT / relative
            if relative in OLD_NAME_ALLOWED_FILES or path.is_symlink() or not path.is_file():
                continue
            data = path.read_bytes()
            if b"\0" in data[:8192] or not any(stem in data for stem in stems):
                continue
            text = data.decode("utf-8", errors="replace")
            allowed = self._wp8_reviewed_lines(relative, text)
            for number, line in enumerate(text.split("\n"), 1):
                if combined.search(line) and number not in allowed:
                    hits.append(f"{relative}:{number}: {line.strip()[:160]}")
        self.assertEqual([], hits)

    def test_wp8_old_path_must_not_be_duplicated_or_repurposed(self):
        relative = "test_cases/test_ib_post_collect.py"
        data = (ROOT / relative).read_bytes()
        line, = [s for s in data.splitlines(keepends=True) if b'root / "ztp/config/topology_rules.py"' in s]
        for altered in (data + line, data.replace(line, line.replace(b"assertEqual", b"assertNotEqual"))):
            with mock.patch.dict(globals(), tracked_files=lambda: [relative]), \
                    mock.patch.object(Path, "read_bytes", return_value=altered):
                with self.assertRaises(AssertionError):
                    self.test_no_tracked_file_names_an_old_location()

    def test_bare_name_joins_to_a_moved_module_go_through_a_tools_directory(self):
        # guide :518 "按路径/字符串调用": a path built as <directory> / "<module>.py" must name the new tools
        # directory on the same line; a missed caller keeps its old directory variable.
        names = "|".join(re.escape(old.rsplit("/", 1)[1]) for old in MOVES)
        join = re.compile(r"""/\s*["'](?:""" + names + r""")["']""")
        hits = []
        for relative in production_python_files():
            text = (ROOT / relative).read_text(encoding="utf-8")
            allowed = self._wp8_reviewed_lines(relative, text, bare=True)
            for number, line in enumerate(text.split("\n"), 1):
                if join.search(line) and "tools" not in line.lower() and number not in allowed:
                    hits.append(f"{relative}:{number}: {line.strip()[:160]}")
        self.assertEqual([], hits)

    def test_every_module_keeps_its_base_import_identities(self):
        # Guide :520: keep the frozen inventory except the shared gate's one
        # canonical identity across both real entrypoints, verified above.
        post = (ROOT / "infiniband/monitor/post-collect.py").read_text(encoding="utf-8")
        aliases = [a.asname for node in ast.walk(ast.parse(post)) if isinstance(node, ast.ImportFrom)
                   and not node.level and node.module == "ztp.tools" for a in node.names
                   if a.name == "ib_topology_provenance"]
        self.assertEqual(["provenance"], aliases)
        self.assertEqual(sorted(EXPECTED_IMPORTS | WP7_IMPORTS | WP8_IMPORTS), sorted(import_inventory(production_python_files())))

    def test_no_moved_module_is_reachable_as_a_tools_namespace_member(self):
        # guide :520: scripts in ztp/ or monitor/ see both tools/ directories through the namespace; no file
        # may import a moved module as tools.<module>.
        everything = [name for name in tracked_files() if name.endswith(".py") and not (ROOT / name).is_symlink()]
        leaks = sorted(entry for entry in import_inventory(everything)
                       if entry[1].startswith(("import tools.", "from tools.", "from tools import")))
        self.assertEqual([], leaks)

    def test_cron_helper_paths_resolve_to_the_moved_modules(self):
        # guide :523 (cron path calls), :524 (cron/emitter/worker path closure).
        source = (ROOT / "ethernet/monitor/cron.sh").read_text(encoding="utf-8")
        base = ROOT / "ethernet/monitor"
        expected = {
            "V2_EMITTER": "monitor/tools/collection_v2_emitter.py",
            "DYNAMIC_AIR_HELPER": "ztp/tools/dynamic_air_inventory.py",
            "DHCP_RUNTIME_HELPER": "ztp/tools/dhcp_runtime_inventory.py",
        }
        for name, relative in expected.items():
            with self.subTest(variable=name):
                match = re.search(r"^" + name + r"=\$\{BASE\}/([^\s]+)$", source, re.MULTILINE)
                self.assertIsNotNone(match, f"{name} is not set from BASE")
                self.assertEqual(ROOT / relative, Path(os.path.normpath(base / match.group(1))))
        probes = re.findall(r'python3 "\$\{BASE\}/([^"]*environment_probe\.py)"', source)
        self.assertEqual(1, len(probes))
        self.assertEqual(ROOT / "ztp/tools/environment_probe.py", Path(os.path.normpath(base / probes[0])))


class SharedModuleBoundaryTests(unittest.TestCase):
    def test_new_locations_are_denied_over_http_without_touching_the_apache_rules(self):
        # guide :520 (no change to the Apache py deny gate), :530 negative control "未批准的 HTTP 可达".
        from test_cases import test_apache_publication_boundary as boundary

        configs = {
            "infra-setup.sh": boundary.rendered_boundary(),
            "infra-setup.py": boundary.rendered_python_boundary(),
            "docker": boundary.APACHE_CONFIG.read_text(encoding="utf-8"),
        }
        self.assertEqual(boundary.APACHE_CONFIG_SHA256,
                         hashlib.sha256(boundary.APACHE_CONFIG.read_bytes()).hexdigest())
        for label, config in configs.items():
            patterns = boundary.location_patterns(config)
            self.assertIn("Options -Indexes", config)
            for new in MOVES.values():
                with self.subTest(config=label, path=new):
                    self.assertTrue(any(pattern.search("/" + new) for pattern in patterns))
                    self.assertTrue(any(pattern.search("/custom-prefix/" + new.split("/", 1)[1])
                                        for pattern in patterns))

    def test_yaml_collect_keeps_both_bounded_process_pins_and_loads_them_from_ztp_tools(self):
        # guide :519 "yaml-collect 两处固定路径/内容 pin"; :504 "yaml-collect 两字节 pin 要保".
        source = (ROOT / "ztp/backup/yaml-collect.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        pins = [ast.literal_eval(node.value) for node in tree.body
                if isinstance(node, ast.Assign)
                and [getattr(target, "id", None) for target in node.targets] == ["_BOUNDED_SOURCE_SHA256"]]
        self.assertEqual([{
            "_bounded_process.py": BASE_SHA256["ztp/backup/_bounded_process.py"],
            "_bounded_process_launcher.py": BASE_SHA256["ztp/backup/_bounded_process_launcher.py"],
        }], pins)
        self.assertTrue((ROOT / "ztp/tools/_bounded_process.py").is_file(), "ztp/tools/_bounded_process.py is missing")
        module_name = "_ztp_move_yaml_collect"
        spec = importlib.util.spec_from_file_location(module_name, ROOT / "ztp/backup/yaml-collect.py")
        collector = importlib.util.module_from_spec(spec)
        saved_path = list(sys.path)
        sys.modules[module_name] = collector
        try:
            spec.loader.exec_module(collector)
            sources = collector._verify_bounded_sources()
            bounded = collector._load_bounded_process()
        finally:
            sys.modules.pop(module_name, None)
            sys.path[:] = saved_path
        for name in ("_bounded_process.py", "_bounded_process_launcher.py"):
            self.assertEqual((ROOT / "ztp/tools" / name).read_bytes(), sources[name])
        self.assertEqual(str(ROOT / "ztp/tools/_bounded_process.py"), bounded.__file__)
        self.assertEqual(ROOT / "ztp/tools/_bounded_process_launcher.py", bounded.LAUNCHER)

    def test_cycle_source_is_one_ordinary_monitor_tools_module(self):
        # guide :521 "普通 monitor.tools.issue_tracker_cycle_source import，单模块、单一
        # _HELD_CYCLE_REPLAY/_LIVE_CYCLE_REPLAYS"; the old dotted name is no longer an entry (ZM-O1 (a)).
        self.assertTrue((ROOT / "monitor/tools/issue_tracker_cycle_source.py").is_file(),
                        "monitor/tools/issue_tracker_cycle_source.py is missing")
        first = importlib.import_module("monitor.tools.issue_tracker_cycle_source")
        from monitor.tools import issue_tracker_cycle_source as second
        self.assertIs(first, second)
        self.assertEqual(str(ROOT / "monitor/tools/issue_tracker_cycle_source.py"), first.__file__)
        self.assertIs(first._HELD_CYCLE_REPLAY, second._HELD_CYCLE_REPLAY)
        self.assertIs(first._LIVE_CYCLE_REPLAYS, second._LIVE_CYCLE_REPLAYS)
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module("monitor.issue_tracker_cycle_source")
        for workflow in ("test_eth_activity_cycle_handoff_workflow", "test_setup_collection_link_evidence_workflow",
                         "test_ufm_req7_ib_cycle_workflow"):
            with self.subTest(workflow=workflow):
                tree = ast.parse((ROOT / "test_cases" / f"{workflow}.py").read_text(encoding="utf-8"))
                modules = {node.module for node in ast.walk(tree)
                           if isinstance(node, ast.ImportFrom) and node.module
                           and node.module.endswith("issue_tracker_cycle_source")}
                self.assertEqual({"monitor.tools.issue_tracker_cycle_source"}, modules)


if __name__ == "__main__":
    unittest.main()
