"""Unified dependency table workflow: infra/deps.py → cron.sh, Dockerfile → activate.py, table ↔ upgrade.py.

Scenarios across real scripts: deps.py installs the cabletracker venv (fake base python, temporary
HOME, no network) and cron.sh's real issue_tracker_sync() then selects it; the image build installs
the engine list before activate.py's engine gate and couples that list to the image; the table's
venv paths are the ones cron.sh and upgrade.py use; the files check of every hard-coded copy is
green on the repository; the new files travel with sync/upload/image. The F01 SDK venv routing and
the full proof's venv-ibsw-upgrade prerequisite were retired with D-6 (v3.1.10 H2).
"""

from __future__ import annotations

import ast

import html
import importlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from test_cases.module_loader import load_script
from test_cases.test_deps_table import LINUX_312, RETIRED_LISTS, run_deps, write_fake_python


ROOT = Path(__file__).resolve().parents[1]
COLLECTOR_PY = ROOT / "monitor/collector-cron.py"
ENGINE = "infra/requirements-issue-tracker-engine.txt"
IBSW = "infra/requirements-ibsw-upgrade.txt"
IBSW_MACOS = "infra/requirements-ibsw-upgrade-macos-cp39.txt"
TABLE = "infra/dependencies.json"
NEW_FILES = ("infra/deps.py", TABLE, ENGINE, IBSW, IBSW_MACOS)


class DependencyTableWorkflowTests(unittest.TestCase):
    def test_installed_cabletracker_venv_is_the_engine_cron_selects(self):
        with tempfile.TemporaryDirectory(prefix="deps-cron-") as directory:
            base = Path(directory).resolve()
            home = base / "home"
            home.mkdir()
            fake = write_fake_python(base)
            env = {"HOME": str(home), "FAKE_PY_IDENTITY": LINUX_312}
            installed = run_deps("install", "--target", "venv-cabletracker", "--python", str(fake), env=env)
            self.assertEqual(0, installed.returncode, installed.stdout + installed.stderr)
            checked = run_deps("check", "--target", "venv-cabletracker", "--json", env=env)
            self.assertEqual(0, checked.returncode, checked.stdout)
            self.assertIs(True, json.loads(checked.stdout)["ok"])

            (base / "bin").mkdir()
            recorder = base / "bin/python3"
            recorder.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$TEST_ARGS"\n', encoding="utf-8")
            recorder.chmod(0o755)
            sync = base / "monitor/issue-tracker/issue-tracker-sync.py"
            sync.parent.mkdir(parents=True, exist_ok=True)
            sync.write_text("# placeholder\n", encoding="utf-8")
            (base / "ethernet/monitor").mkdir(parents=True, exist_ok=True)
            driver = (
                "import importlib.util, sys\n"
                "from pathlib import Path\n"
                "spec = importlib.util.spec_from_file_location('cc_wf', sys.argv[1])\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "sys.modules[spec.name] = mod\n"
                "spec.loader.exec_module(mod)\n"
                "base_root = Path(sys.argv[2])\n"
                "runner = mod.CollectorRun(mod.ParsedCollectorArgs(entry_path=str(base_root / 'ethernet/monitor/cron.sh')))\n"
                "runner.log = lambda _m: None\n"
                "runner.issue_tracker_sync('ib', container_python=str(base_root / 'no-image/venv/bin/python'))\n"
            )
            result = subprocess.run(
                [sys.executable, "-B", "-c", driver, str(COLLECTOR_PY), str(base)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                env={"PATH": f"{base / 'bin'}:/usr/bin:/bin", "HOME": str(home), "TEST_ARGS": str(base / "args")},
            )
            self.assertEqual(0, result.returncode, result.stderr)
            args = (base / "args").read_text(encoding="utf-8").splitlines()
            self.assertEqual(str(home / ".venvs/http/cabletracker/bin/python"),
                             args[args.index("--engine-python") + 1])

    def test_engine_list_and_table_cover_engine_imports_without_retired_locks(self):
        deps = load_script("deps_workflow_engine_check", ROOT / "infra/deps.py")
        table = deps.load_table(ROOT)
        for retired in RETIRED_LISTS:
            self.assertFalse((ROOT / retired).exists(), retired)
            self.assertNotIn(retired, table["requirement_files"])
        probe = tuple(table["python_sets"]["issue-tracker-engine"]["import_probe"])
        third_party = ("google", "googleapiclient", "google_auth_httplib2", "httplib2", "httpx", "requests", "openai")
        engine_modules = set()
        for relative in (
            "monitor/issue-tracker/cabletracker/cabletracker_runner.py",
            "monitor/issue-tracker/format_precheck.py",
        ):
            for node in ast.walk(ast.parse((ROOT / relative).read_bytes())):
                if isinstance(node, ast.Import):
                    engine_modules.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    engine_modules.add(node.module)
        engine_modules = {name for name in engine_modules if name.split(".")[0] in third_party}
        self.assertTrue(engine_modules)
        for module in sorted(engine_modules):
            self.assertTrue(any(entry == module or entry.startswith(module + ".") for entry in probe), module)

    def test_table_venv_paths_are_the_ones_cron_and_upgrade_use(self):
        deps = load_script("deps_workflow_deps", ROOT / "infra/deps.py")
        table = deps.load_table(ROOT)
        cabletracker = table["targets"]["venv-cabletracker"]
        self.assertEqual(ENGINE, cabletracker["requirements"])
        self.assertIn(cabletracker["path"][2:] + "/bin/python", COLLECTOR_PY.read_text(encoding="utf-8"))
        upgrade_paths = deps.module_constant(ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py", "_RUNTIME_VENV_PATHS")
        self.assertEqual(table["targets"]["venv-ibsw-upgrade"]["path"], upgrade_paths[0])
        self.assertEqual(IBSW, table["targets"]["venv-ibsw-upgrade"]["requirements"])

    def test_files_check_covers_every_hard_coded_copy_across_scripts(self):
        result = run_deps("check", "--target", "files", "--json")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        rows = json.loads(result.stdout)["targets"]["files"]["items"]
        items = {row["item"] for row in rows if row["status"] == "ok"}
        self.assertEqual([], sorted(row["item"] for row in rows if "req7" in row["item"]),
                         "the retired REQ7 lists and contracts are no longer checked (step 3b)")
        self.assertEqual([], sorted(row["item"] for row in rows if "f01" in row["item"]),
                         "the retired f01 lock and pins are no longer checked (v3.1.10 H2, guide :412)")
        for expected in (
            "infra/infra-setup.py::MGMT_CACHE_PACKAGES",
            "tools/ibsw_upgrade_observer.py::SSH_RUNTIME_PINS",
            "infiniband/bringup/xdr-upgrade/upgrade.py::_RUNTIME_VENV_PATHS",
            "DAY0-Prepare/11-load.py::MACOS_GENERATION_MODULES",
            ENGINE, IBSW, IBSW_MACOS,
        ):
            self.assertIn(expected, items)

    def test_new_files_travel_with_sync_and_upload(self):
        sys.path.insert(0, str(ROOT / "tools"))
        try:
            from project_contract import path_disposition, transfer_exclude_reason
        finally:
            sys.path.remove(str(ROOT / "tools"))
        for relative in NEW_FILES:
            self.assertEqual("production", path_disposition(relative), relative)
            self.assertIsNone(transfer_exclude_reason(Path(relative)), relative)
        self.assertTrue(os.access(ROOT / "infra/deps.py", os.X_OK))


def section(text: str, heading: str) -> str:
    """From `heading` up to the next heading of the same or a higher level."""
    start = text.index(heading)
    level = len(heading) - len(heading.lstrip("#"))
    following = re.compile(r"^#{1,%d} " % level, re.M).search(text, start + len(heading))
    return text[start:following.start() if following else len(text)]


def manual_hand_written() -> str:
    text = (ROOT / "user-manual.html").read_text(encoding="utf-8")
    for begin, end in re.findall(r"(<!-- BEGIN GENERATED [^>]*-->).*?(<!-- END GENERATED [^>]*-->)", text, re.S):
        text = text[:text.index(begin)] + text[text.index(end) + len(end):]
    return html.unescape(text)


def outside_optional_upgrade_commands(manual):
    """Exclude only the two operator commands under the Native venv heading, not the proof instructions."""
    heading = '<h3 id="v2-native-python-venvs"'
    if manual.count(heading) != 1:
        return None
    start = manual.index(heading)
    end = manual.find("</div>", start)
    if end < 0:
        return None
    commands = ("<pre><code>/usr/bin/python3 infra/deps.py install --target venv-ibsw-upgrade\n"
                "/usr/bin/python3 infra/deps.py check --target venv-ibsw-upgrade</code></pre>")
    section = manual[start:end]
    if section.count(commands) != 1:
        return None
    pos = section.index(commands)
    intro = re.search(r"<p>((?:(?!</?p\b).)*)</p>\s*\Z", section[:pos], re.S)
    if not intro:
        return None
    clauses = re.split(r"[。；;！？!?]", re.sub(r"<[^>]+>", "", intro.group(1)))
    proof = r"证明.*?(?:不再.*?要求|无需|不需要|不必).*?(?:venv|虚拟环境)"
    operator = r"(?=.*(?:升级|upgrade\.py))(?=.*(?:操作员|运维人员).*?(?:如需|按需|需要时|可选))"
    if not any(re.search(proof, c) for c in clauses) or not any(re.match(operator, c) for c in clauses):
        return None
    return manual[:start + pos] + manual[start + pos + len(commands):]


class DependencyDocumentationTests(unittest.TestCase):
    """The operator-facing statements that cron, deps.py and the manual actually implement."""

    def setUp(self):
        self.table = json.loads((ROOT / TABLE).read_text(encoding="ascii"))
        self.card = section((ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(encoding="utf-8"),
                            "## TC-REAL-DEPS-ENGINE-IMAGE-001")
        self.issue_tracker = (
            ROOT / "docs/scripts/monitor/issue-tracker/issue-tracker-sync.md"
        ).read_text(encoding="utf-8")
        self.collector_src = COLLECTOR_PY.read_text(encoding="utf-8")

    def test_the_native_engine_venv_belongs_to_the_user_who_runs_11_load(self):
        # S1: setup and load install no crontab; the worker started by 11-load.py runs collector-cron.py.
        installed_by = self.table["targets"]["venv-cabletracker"]["installed_by"]
        self.assertIn("11-load.py", installed_by)
        self.assertNotIn("crontab", installed_by)
        for label, text in (("issue-tracker README", self.issue_tracker), ("card", self.card)):
            with self.subTest(document=label):
                self.assertIn("执行 11-load.py 的用户", text)
                self.assertNotIn("运行 cron 的那个用户", text)
                self.assertNotIn("crontab 运行", text)
        self.assertIn(".venvs/http/cabletracker/bin/python", self.collector_src)
        self.assertNotIn("the user this cron runs as", self.collector_src)

    def test_full_proof_machine_no_longer_needs_the_ibsw_venv(self):
        readme = (ROOT / "test_cases/README.md").read_text(encoding="utf-8")
        proof_manual = outside_optional_upgrade_commands(manual_hand_written())
        self.assertIsNotNone(proof_manual, "keep the separately labelled optional Native operator commands")
        for label, text in (("test_cases README", readme), ("user manual outside operator example", proof_manual)):
            for phrase in ("/usr/bin/python3 infra/deps.py install --target venv-ibsw-upgrade",
                           "/usr/bin/python3 infra/deps.py check --target venv-ibsw-upgrade",
                           "全量证明机器的前置条件", "@sdk_identity_test", "F01"):
                with self.subTest(document=label, phrase=phrase):
                    self.assertNotIn(phrase, text)
        for relative in (TABLE, "infra/deps.py"):
            text = (ROOT / relative).read_text(encoding="utf-8")
            for phrase in ("F01", "full proof", "full-proof"):
                with self.subTest(document=relative, phrase=phrase):
                    self.assertNotIn(phrase, text)

    def test_manual_carries_the_native_venv_steps(self):
        # S6: the hand-written part of the user manual, not only the generated catalog.
        required = (
            "python3 infra/deps.py check",
            "python3 infra/deps.py install --target venv-cabletracker",
            "python3 infra/deps.py install --target venv-ibsw-upgrade",
            "~/.venvs/http/cabletracker",
            "~/.venvs/http/ibsw-upgrade",
            "11-load.py",
        )
        text = manual_hand_written()
        for phrase in required:
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()
