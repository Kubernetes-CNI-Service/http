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
from test_cases.test_issue_tracker_engine_runtime import CONTAINER_PYTHON, cron_function


ROOT = Path(__file__).resolve().parents[1]
ENGINE = "infra/docker/requirements-issue-tracker-engine.txt"
IBSW = "infra/requirements-ibsw-upgrade.txt"
IBSW_MACOS = "infra/requirements-ibsw-upgrade-macos-cp39.txt"
TABLE = "infra/dependencies.json"
NEW_FILES = ("infra/deps.py", TABLE, ENGINE, IBSW, IBSW_MACOS)
INSTALL = ("/opt/http-ztp/venv/bin/python -m pip install --only-binary=:all: --no-deps --require-hashes "
           "-r /opt/http-ztp/source-tree/")
GATE = "/opt/http-ztp/venv/bin/python /opt/http-ztp/source-tree/infra/docker/activate.py "


class DependencyTableWorkflowTests(unittest.TestCase):
    def test_installed_cabletracker_venv_is_the_engine_cron_selects(self):
        with tempfile.TemporaryDirectory(prefix="deps-cron-") as directory:
            base = Path(directory)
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
            sync = base / "issue-tracker-sync.py"
            sync.write_text("# placeholder\n", encoding="utf-8")
            harness = "\n".join([
                'log() { :; }',
                f'ISSUE_TRACKER_SYNC="{sync}"',
                cron_function().replace(CONTAINER_PYTHON, str(base / "no-image/venv/bin/python")),
                "issue_tracker_sync ib",
            ]) + "\n"
            result = subprocess.run(["/bin/bash", "-c", harness], stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, timeout=30,
                                    env={"PATH": f"{base / 'bin'}:/usr/bin:/bin", "HOME": str(home),
                                         "TEST_ARGS": str(base / "args")})
            self.assertEqual(0, result.returncode, result.stderr)
            args = (base / "args").read_text(encoding="utf-8").splitlines()
            self.assertEqual(str(home / ".venvs/http/cabletracker/bin/python"),
                             args[args.index("--engine-python") + 1])

    def test_image_installs_the_engine_list_before_its_gate_and_couples_it(self):
        text = (ROOT / "infra/docker/Dockerfile").read_text(encoding="utf-8")
        lines = text.splitlines()
        engine_install = INSTALL + ENGINE
        engine_gate = GATE + "verify-issue-tracker-engine-runtime"
        for command in (engine_install, engine_gate):
            self.assertEqual(1, text.count(command), command)
            self.assertIn("    && " + command + " \\", lines)
        toplevel = "-r /opt/http-ztp/source-tree/requirements-container-top-level.lock"
        self.assertLess(text.index(toplevel), text.index(engine_install))
        self.assertLess(text.index(engine_install), text.index(GATE + "verify-python-runtime "))
        self.assertLess(text.index(GATE + "verify-python-runtime "), text.index(engine_gate))
        # REQ7 retirement step 3b (2026-10-24): the engine list is the image's only Issue Tracker list; the two
        # old REQ7 locks and their build-time gates are gone from the image and from activate.py.
        for retired in (*RETIRED_LISTS, "verify-req7-python-runtime", "verify-req7-cable-python-runtime"):
            self.assertNotIn(retired, text)
        activate = load_script("deps_workflow_activate", ROOT / "infra/docker/activate.py")
        [action] = [item for item in activate.parser()._actions if item.dest == "action"]
        self.assertIn("verify-issue-tracker-engine-runtime", action.choices)
        self.assertEqual([], sorted(choice for choice in action.choices if "req7" in choice))
        self.assertEqual([], sorted(path for path in activate.IMAGE_COUPLED_SOURCE_PATHS if "req7" in path))
        self.assertEqual(ENGINE, activate.ISSUE_TRACKER_ENGINE_REQUIREMENTS)
        self.assertIn(ENGINE, activate.IMAGE_COUPLED_SOURCE_PATHS)
        # The table itself and the native-only ibsw list are not image-coupled: editing them must not
        # force an image rebuild.
        self.assertNotIn(TABLE, activate.IMAGE_COUPLED_SOURCE_PATHS)
        self.assertNotIn(IBSW, activate.IMAGE_COUPLED_SOURCE_PATHS)
        self.assertNotIn(IBSW_MACOS, activate.IMAGE_COUPLED_SOURCE_PATHS)
        image_paths = set(activate.image_source_paths(ROOT))
        for relative in NEW_FILES:
            self.assertIn(relative, image_paths)

    def test_table_venv_paths_are_the_ones_cron_and_upgrade_use(self):
        deps = load_script("deps_workflow_deps", ROOT / "infra/deps.py")
        table = deps.load_table(ROOT)
        cabletracker = table["targets"]["venv-cabletracker"]
        self.assertEqual(ENGINE, cabletracker["requirements"])
        self.assertIn("$HOME/" + cabletracker["path"][2:] + "/bin/python", cron_function())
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
            "infra/docker/activate.py::ISSUE_TRACKER_ENGINE_IMPORTS",
            "infra/docker/activate.py::CONTAINER_TOPLEVEL_REQUIREMENTS",
            "infra/docker/Dockerfile::apt-get install",
            "infra/infra-setup.py::MGMT_CACHE_PACKAGES",
            "tools/tar-for-upload.py::REQUIRED_OFFLINE_PACKAGES",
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
    """The operator-facing statements that cron.sh, deps.py and the image actually implement."""

    def setUp(self):
        self.table = json.loads((ROOT / TABLE).read_text(encoding="ascii"))
        self.docker = section((ROOT / "infra/docker/README.md").read_text(encoding="utf-8"), "### 镜像内 Python 依赖")
        self.card = section((ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(encoding="utf-8"),
                            "## TC-REAL-DEPS-ENGINE-IMAGE-001")
        self.issue_tracker = (ROOT / "monitor/issue-tracker/README.md").read_text(encoding="utf-8")
        self.cron = cron_function()

    def test_the_native_engine_venv_belongs_to_the_user_who_runs_11_load(self):
        # S1: setup and load install no crontab; the worker started by 11-load.py runs cron.sh.
        installed_by = self.table["targets"]["venv-cabletracker"]["installed_by"]
        self.assertIn("11-load.py", installed_by)
        self.assertNotIn("crontab", installed_by)
        for label, text in (("issue-tracker README", self.issue_tracker), ("card", self.card)):
            with self.subTest(document=label):
                self.assertIn("执行 11-load.py 的用户", text)
                self.assertNotIn("运行 cron 的那个用户", text)
                self.assertNotIn("crontab 运行", text)
        self.assertIn("11-load.py", self.cron)
        self.assertNotIn("the user this cron runs as", self.cron)

    def test_every_docker_host_rebuilds_the_image_with_pypi_access_before_its_next_load(self):
        # S3: activate.py is image-coupled and changed, so an old image refuses the new release.
        for label, text in (("docker README", self.docker), ("card", self.card)):
            with self.subTest(document=label):
                self.assertIn("每台 Docker 主机", text)
                self.assertIn("deploy.sh build", text)
                self.assertIn("PyPI", text)
                self.assertIn("拒绝", text)
        self.assertNotIn("cron.sh 的在线同步会在 cronjob.log 里记 WARNING", self.docker)
        self.assertNotIn("在此之前构建的镜像没有 httpx/openai，引擎在导入阶段失败，cron 只记 WARNING", self.card)
        self.assertNotIn("older images lack", self.cron)
        self.assertIn("rebuild", self.cron)

    def test_full_proof_machine_no_longer_needs_the_ibsw_venv(self):
        # v3.1.10 H2 (guide :418 "去掉 macOS ibsw-upgrade venv 前置"; OD-2 = A, 04 Q-124; 待owner决定 Q21 A: the
        # macOS venv existed only for the F01 SDK identity tests): the formal proof on /usr/bin/python3 no longer
        # asks for ~/.venvs/http/ibsw-upgrade.  upgrade.py keeps the venv (the native venv steps below).
        readme = (ROOT / "test_cases/README.md").read_text(encoding="utf-8")
        proof_manual = outside_optional_upgrade_commands(manual_hand_written())
        self.assertIsNotNone(proof_manual, "keep the separately labelled optional Native operator commands")
        for label, text in (("test_cases README", readme), ("user manual outside operator example", proof_manual)):
            for phrase in ("/usr/bin/python3 infra/deps.py install --target venv-ibsw-upgrade",
                           "/usr/bin/python3 infra/deps.py check --target venv-ibsw-upgrade",
                           "全量证明机器的前置条件", "@sdk_identity_test", "F01"):
                with self.subTest(document=label, phrase=phrase):
                    self.assertNotIn(phrase, text)
        # The dependency table and deps.py no longer tie the venv to F01 or the full proof.  (infra/docker/README.md
        # is byte-pinned by test_ztp_container_runtime and Docker items wait for v3.1.22, so it is not edited here.)
        for relative in (TABLE, "infra/deps.py"):
            text = (ROOT / relative).read_text(encoding="utf-8")
            for phrase in ("F01", "full proof", "full-proof"):
                with self.subTest(document=relative, phrase=phrase):
                    self.assertNotIn(phrase, text)

    def test_manual_and_docker_readme_carry_the_native_venv_steps(self):
        # S6: the hand-written part of the user manual, not only the generated catalog.
        required = (
            "python3 infra/deps.py check",
            "python3 infra/deps.py install --target venv-cabletracker",
            "python3 infra/deps.py install --target venv-ibsw-upgrade",
            "~/.venvs/http/cabletracker",
            "~/.venvs/http/ibsw-upgrade",
            "11-load.py",
        )
        for label, text in (("user manual", manual_hand_written()), ("docker README", self.docker)):
            for phrase in required:
                with self.subTest(document=label, phrase=phrase):
                    self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()
