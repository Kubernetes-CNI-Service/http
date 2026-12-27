"""Issue Tracker engine runtime: activate.py verify-issue-tracker-engine-runtime and cron.sh's engine choice.

activate.py runs in a cold child interpreter that models the managed Linux CPython 3.12 venv:
metadata, module specs and imports are synthetic, so no Google/OpenAI/httpx package is needed
or imported (CI installs only requirements-dev.txt). cron.sh's real issue_tracker_sync() body is
executed by bash with a fake python3; only the absolute container interpreter path is replaced
by a temporary path so that all three choices can be exercised on any host.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
ENGINE = "infra/requirements-issue-tracker-engine.txt"
CRON = ROOT / "ethernet/monitor/cron.sh"
CONTAINER_PYTHON = "/opt/http-ztp/venv/bin/python"
EXPECTED_IMPORTS = [
    "httplib2", "httpx", "google_auth_httplib2", "google.oauth2.service_account",
    "googleapiclient.discovery", "googleapiclient.errors", "requests", "openai",
]


def engine_versions() -> dict:
    versions = {}
    for raw in (ROOT / ENGINE).read_text(encoding="ascii").splitlines():
        line = raw.strip()
        if line and not line.startswith(("#", "--")):
            name, version = line.split()[0].split("==")
            versions[name] = version
    return versions


class EngineRequirementsAndImportCoverageTests(unittest.TestCase):
    def test_engine_requirements_and_import_probe_cover_engine_and_precheck(self):
        versions = engine_versions()
        self.assertEqual(36, len(versions))
        table = json.loads((ROOT / "infra/dependencies.json").read_text(encoding="ascii"))
        self.assertEqual(EXPECTED_IMPORTS, table["python_sets"]["issue-tracker-engine"]["import_probe"])
        third_party = ("google", "googleapiclient", "google_auth_httplib2", "httplib2", "httpx", "requests", "openai")
        engine_modules = set()
        for relative in ("monitor/issue-tracker/cabletracker/cabletracker_runner.py",
                         "monitor/issue-tracker/format_precheck.py"):
            for node in ast.walk(ast.parse((ROOT / relative).read_bytes())):
                if isinstance(node, ast.Import):
                    engine_modules.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    engine_modules.add(node.module)
        engine_modules = {name for name in engine_modules if name.split(".")[0] in third_party}
        self.assertTrue(engine_modules)
        for module in sorted(engine_modules):
            self.assertTrue(any(entry == module or entry.startswith(module + ".") for entry in EXPECTED_IMPORTS), module)


COLLECTOR_PY = ROOT / "monitor/collector-cron.py"


class CronEngineSelectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cron-engine-")
        self.base = Path(self.temporary.name)
        (self.base / "bin").mkdir()
        fake = self.base / "bin/python3"
        fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$TEST_ARGS"\nexit "${FAKE_RC:-0}"\n', encoding="utf-8")
        fake.chmod(0o755)
        self.sync = self.base / "monitor/issue-tracker/issue-tracker-sync.py"
        self.sync.parent.mkdir(parents=True, exist_ok=True)
        self.sync.write_text(
            "import os, pathlib, sys\n"
            "pathlib.Path(os.environ['TEST_ARGS']).write_text("
            "'\\n'.join([__file__, *sys.argv[1:]]) + '\\n', encoding='utf-8')\n"
            "raise SystemExit(int(os.environ.get('FAKE_RC', '0')))\n",
            encoding="utf-8",
        )
        (self.base / "ethernet/monitor").mkdir(parents=True, exist_ok=True)
        self.container = self.base / "image/venv/bin/python"

    def tearDown(self):
        self.temporary.cleanup()

    def _exec_driver(self, home=None, rc=0, domains=("eth",)) -> subprocess.CompletedProcess:
        driver = (
            "import importlib.util, os, sys\n"
            "from pathlib import Path\n"
            "spec = importlib.util.spec_from_file_location('cc_eng', sys.argv[1])\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "sys.modules[spec.name] = mod\n"
            "spec.loader.exec_module(mod)\n"
            "base_root = Path(sys.argv[2])\n"
            "container_py = sys.argv[3]\n"
            "domains = sys.argv[4:]\n"
            "runner = mod.CollectorRun(mod.ParsedCollectorArgs(entry_path=str(base_root / 'ethernet/monitor/cron.sh')))\n"
            "logs = []\n"
            "runner.log = logs.append\n"
            "all_args = []\n"
            "for dom in domains:\n"
            "    runner.issue_tracker_sync(dom, container_python=container_py)\n"
            "    all_args.extend(Path(os.environ['TEST_ARGS']).read_text(encoding='utf-8').splitlines())\n"
            "Path(os.environ['TEST_ARGS'] + '.all').write_text(''.join(x + '\\n' for x in all_args), encoding='utf-8')\n"
            "Path(os.environ['TEST_LOG']).write_text(''.join(x + '\\n' for x in logs), encoding='utf-8')\n"
        )
        env = {"PATH": f"{self.base / 'bin'}:/usr/bin:/bin", "TEST_ARGS": str(self.base / "args"),
               "TEST_LOG": str(self.base / "log"), "FAKE_RC": str(rc)}
        if home is not None:
            env["HOME"] = str(home)
        for stale in ("args", "args.all", "log"):
            (self.base / stale).unlink(missing_ok=True)
        return subprocess.run(
            [sys.executable, "-B", "-c", driver, str(COLLECTOR_PY), str(self.base), str(self.container), *domains],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
        )

    def run_function(self, home=None, rc=0, domains=("eth",)) -> tuple:
        result = self._exec_driver(home=home, rc=rc, domains=domains)
        self.assertEqual(0, result.returncode, result.stderr)
        args = (self.base / "args").read_text(encoding="utf-8").splitlines()
        log = (self.base / "log").read_text(encoding="utf-8")
        every = (self.base / "args.all").read_text(encoding="utf-8").splitlines()
        self.engines = [every[index + 1] for index, value in enumerate(every) if value == "--engine-python"]
        return args[args.index("--engine-python") + 1], args, log

    def assert_refused_fail_closed(self, home=None, domains=("eth",)) -> str:
        result = self._exec_driver(home=home, domains=domains)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("InterpreterIdentityError", result.stderr)
        self.assertFalse((self.base / "args").exists())
        return result.stderr

    def make_executable(self, path: Path, mode: int = 0o755) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(mode)
        return path

    def test_container_venv_wins_then_the_users_cabletracker_venv_then_python3(self):
        resolved_self = str(Path(sys.executable).resolve())
        home = self.base / "home"
        user_python = self.make_executable(home / ".venvs/http/cabletracker/bin/python")
        self.make_executable(self.container)
        self.assertEqual(str(self.container), self.run_function(home)[0])
        self.container.unlink()
        chosen, args, log = self.run_function(home)
        self.assertEqual(str(user_python), chosen)
        self.assertEqual([str(self.sync), "--only", "eth", "--engine-python", str(user_python)], args)
        self.assertIn("[ISSUE-TRACKER] eth: done", log)
        user_python.chmod(0o644)
        self.assertIn("not executable", self.assert_refused_fail_closed(home))
        user_python.chmod(0o755)
        self.assertEqual(resolved_self, self.run_function(None)[0])
        self.assertEqual(resolved_self, self.run_function(self.base / "nobody")[0])

    def test_user_venv_is_used_only_when_nobody_else_can_change_it(self):
        """R25-07 fail-closed: from ~/.venvs down to the resolved interpreter, every component must belong
        to a trusted uid and must not be group/other writable, and no directory may be a symlink; otherwise
        InterpreterIdentityError aborts before spawning sync (never falling back to bare PATH python3)."""
        home = self.base / "home"
        venv = home / ".venvs/http/cabletracker"
        user_python = self.make_executable(venv / "bin/python")
        both = ("eth", "ib")

        chosen, _args, log = self.run_function(home, domains=both)
        self.assertEqual([str(user_python)] * 2, self.engines)
        self.assertNotIn("not using", log)

        unsafe = {
            "group-writable ~/.venvs/http": (home / ".venvs/http", 0o775),
            "other-writable ~/.venvs": (home / ".venvs", 0o757),
            "other-writable bin": (venv / "bin", 0o757),
            "group-writable interpreter": (user_python, 0o775),
        }
        for label, (path, mode) in unsafe.items():
            with self.subTest(case=label):
                path.chmod(mode)
                try:
                    err = self.assert_refused_fail_closed(home, domains=both)
                finally:
                    path.chmod(0o755)
                self.assertIn("writable", err)

        # A symlinked directory component is refused even when its target looks safe.
        real = self.base / "elsewhere/cabletracker"
        real.parent.mkdir(parents=True)
        venv.rename(real)
        venv.symlink_to(real)
        try:
            err = self.assert_refused_fail_closed(home, domains=both)
            self.assertIn("symlink", err)
        finally:
            venv.unlink()
            real.rename(venv)

        # bin/python may be a symlink (a real venv's is) when what it resolves to is safe:
        # a root-owned interpreter in a root-owned directory is accepted ...
        user_python.unlink()
        user_python.symlink_to("/bin/sh")
        self.assertEqual(str(user_python), self.run_function(home)[0])
        # ... a group-writable target is refused fail-closed.
        target = self.make_executable(self.base / "tools/python", mode=0o775)
        user_python.unlink()
        user_python.symlink_to(target)
        self.assertIn("writable", self.assert_refused_fail_closed(home))

    def test_exit_codes_keep_their_log_lines(self):
        for rc, line in ((75, "another sync is running; skipped"), (1, "WARNING: eth sync exited 1")):
            with self.subTest(rc=rc):
                _chosen, _args, log = self.run_function(self.base / "home", rc=rc)
                self.assertIn(line, log)

    def test_all_cron_entry_paths_carry_the_same_function(self):
        wrapper = CRON.read_text(encoding="utf-8")
        for relative in ("ethernet/monitor/cron.sh", "infiniband/monitor/cron.sh", "nvlink/monitor/cron.sh"):
            self.assertEqual(wrapper, (ROOT / relative).read_text(encoding="utf-8"), relative)
        py_src = COLLECTOR_PY.read_text(encoding="utf-8")
        self.assertIn(".venvs/http/cabletracker/bin/python", py_src)
        self.assertNotIn("keeps the engine's Google/OpenAI client libraries in its venv", py_src)


if __name__ == "__main__":
    unittest.main()
