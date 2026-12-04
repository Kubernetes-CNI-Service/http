"""Direct contract: upgrade.py re-runs as the operator when root runs it (v3.1.2 WP-10, I-006).

v3.1.9 A6 (R-015, guide WP-4 :271): the v1 upgrade.py retired with its inline copy of the rule (O15 (a)) and its
flat bundle; its cases left this module, which keeps the cases of the remaining entry (the former upgrade2.py,
renamed upgrade.py by owner 11-05 O6) and the requirement texts below.

Expectations come from the requirement texts, never from the entries under test:
- design `设计/I-006与R-005实现计划.md` §4.3 (:97): root running upgrade/upgrade2 for another account's project re-runs
  as the operator before doing anything or asking any password; another ordinary user is refused;
- 问题文档 I-006 :351 (owner 2026-10-27): running as a different identity is refused, saying who owns the project and
  who is running;
- v3.1.2 guide WP-10 steps 1-5: -h/--help/--version skip the step; the project is --project, else the one
  DAY0-Prepare/activate-project selects; no project (flat bundle, clean clone, no pointer) runs unchanged; an
  invalid pointer stops before anything runs; root re-runs once in exec form
  `runuser -u <op> -- env -i <PATH LANG LC_ALL TERM> HOME/USER/LOGNAME of the operator <python> <entry> <args>`;
  the venv switch comes after the identity switch; upgrade2 switches before the shared runtime guard
  (test_ibsw_entry.py :98-117); the identity line is printed;
- guide WP-4 / 已定 2: HTTP_ZTP_ROOT_PARENT (started by a root parent) never re-runs;
- guide 3.2 O15 (a): upgrade.py does not import tools/operator_identity.py (the flat bundle lacks it); it keeps an
  inline copy of the rule, and this module keeps the two equal: same decision, same runuser argv and environment
  for the same inputs.

No real uid switch happens here (guide 2.2 item 6).  euid, environ, passwd and stat are the identity rule's inputs:
the tests wrap the entries' rule functions with injected inputs instead of mocking os.geteuid globally.  os.execvp,
os.execve, password prompts and the runtime guard are recorders that stop the run.
"""
from __future__ import annotations

import ast
import contextlib
import functools
import importlib.util
import io
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
ENTRY = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"
ENTRY2 = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import ib_bringup_runtime_guard as GUARD2  # noqa: E402  upgrade2 imports the guard by this bare name
import operator_identity as OI  # noqa: E402


def _load_upgrade2():
    spec = importlib.util.spec_from_file_location("ibsw_upgrade2_operator_reexec_under_test", ENTRY2)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


app2 = _load_upgrade2()

ROOT_ENTRY = pwd.struct_passwd(("root", "x", 0, 0, "root", "/root", "/bin/bash"))
# The operator's primary group differs from its uid so a uid-for-gid slip is visible (O9).
U_ENTRY = pwd.struct_passwd(("opuser", "x", 1001, 2001, "operator", "/home/opuser", "/bin/bash"))
V_ENTRY = pwd.struct_passwd(("otheruser", "x", 1002, 2002, "other", "/home/otheruser", "/bin/bash"))
ACCOUNTS = (ROOT_ENTRY, U_ENTRY, V_ENTRY)
U_PROJECT = "/srv/fixture/DAY0-Prepare/u-project"
ROOT_PROJECT = "/srv/fixture/DAY0-Prepare/root-project"
NEW_PROJECT = "/srv/fixture/DAY0-Prepare/new-project"
GHOST_PROJECT = "/srv/fixture/DAY0-Prepare/ghost-project"
OWNERS = {U_PROJECT: 1001, ROOT_PROJECT: 0, GHOST_PROJECT: 3003}
SUDO_U = {"SUDO_USER": "opuser", "SUDO_UID": "1001", "SUDO_GID": "2001"}
SUDO_V = {"SUDO_USER": "otheruser", "SUDO_UID": "1002", "SUDO_GID": "2002"}
MARKER = "HTTP_ZTP_ROOT_PARENT"
VENV_MARKER = "IBSW_UPGRADE_VENV_REEXEC"
SHELL_ENV = {"PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8", "TERM": "xterm"}
RUNUSER_HEAD = ["runuser", "-u", "opuser", "--", "env", "-i"]
REAL_SHARED_RULE = OI.resolve_operator
# requirements.txt of the entry directory: eight exact pins plus PyYAML (test_ibsw_upgrade_usability PINS).
VENV_VERSIONS = (("paramiko", "5.0.0"), ("bcrypt", "5.0.0"), ("cryptography", "50.0.1"), ("invoke", "2.2.1"),
                 ("PyNaCl", "1.6.2"), ("cffi", "2.0.0"), ("pycparser", "2.23"), ("typing-extensions", "4.16.0"),
                 ("PyYAML", "6.0.2"))


def getpwuid(uid):
    for entry in ACCOUNTS:
        if entry.pw_uid == uid:
            return entry
    raise KeyError(f"getpwuid(): uid not found: {uid}")


def getpwnam(name):
    for entry in ACCOUNTS:
        if entry.pw_name == name:
            return entry
    raise KeyError(f"getpwnam(): name not found: {name!r}")


def fake_stat(path):
    try:
        uid = OWNERS[str(path)]
    except KeyError:
        raise FileNotFoundError(2, "No such file or directory", str(path)) from None
    return os.stat_result((0o40755, 1, 1, 3, uid, 0, 4096, 0, 0, 0))


def injected(rule, euid, environ):
    """The entry's own rule with the identity inputs fixed: what the process would see as euid, env and passwd."""
    return functools.partial(rule, euid=euid, environ=dict(environ), getpwuid=getpwuid, getpwnam=getpwnam,
                             stat=fake_stat)


def split_runuser(argv):
    """(head, NAME=VALUE assignments after env -i, command) of a runuser argv."""
    head, rest = list(argv[:6]), list(argv[6:])
    assignments = {}
    while rest and "=" in rest[0] and not rest[0].startswith("/"):
        name, _, value = rest.pop(0).partition("=")
        assignments[name] = value
    return head, assignments, rest


def make_venv(home):
    """A fixed-candidate venv (~/.venvs/http/ibsw-upgrade) whose metadata satisfies requirements.txt."""
    venv = home / ".venvs" / "http" / "ibsw-upgrade"
    site = venv / "lib" / "python3.9" / "site-packages"
    (venv / "bin").mkdir(parents=True)
    site.mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    python = venv / "bin" / "python3"
    python.write_text("#!/bin/sh\nexit 97\n")
    python.chmod(0o755)
    for name, version in VENV_VERSIONS:
        info = site / (name.replace("-", "_") + "-" + version + ".dist-info")
        info.mkdir()
        (info / "METADATA").write_text("Metadata-Version: 2.1\nName: %s\nVersion: %s\n" % (name, version))
    for directory in (home, home / ".venvs", home / ".venvs" / "http", venv, venv / "bin", venv / "lib",
                      site.parent, site):
        directory.chmod(0o755)
    return venv


class _Stop(BaseException):
    """Ends a run at an exec, a prompt or the guard; BaseException so the entry cannot swallow it."""


class _Recorder:
    def __init__(self):
        self.events = []

    def execvp(self, file, argv):
        self.events.append(("execvp", file, list(argv)))
        raise _Stop()

    def execve(self, path, argv, env):
        self.events.append(("execve", path, list(argv), dict(env)))
        raise _Stop()

    def prompt(self, *_args, **_kwargs):
        self.events.append(("prompt",))
        raise _Stop()

    def guard(self):
        recorder = self

        class Guard:
            def __enter__(self):
                recorder.events.append(("guard",))
                raise _Stop()

            def __exit__(self, *_exc):
                return False
        return Guard

    def kinds(self):
        return [event[0] for event in self.events]


class _EntryHarness(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix="w10-upgrade-reexec-")
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()   # macOS /var -> /private/var
        self.home = self.root / "invoking-home"
        make_venv(self.home)


    def run_upgrade2(self, args, *, euid, environ=(), extra=()):
        environ = dict(environ)
        recorder = _Recorder()
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            for patcher in (
                patch.object(OI, "resolve_operator", injected(REAL_SHARED_RULE, euid, environ)),
                patch.dict(os.environ, {**SHELL_ENV, "HOME": str(self.home), **environ}, clear=True),
                patch.object(os, "execvp", recorder.execvp),
                # WP-A2 runtime is after identity. This identity-only harness
                # explicitly supplies the matching interpreter; its old guard
                # and return-code expectations remain unchanged.
                patch.object(app2.metadata, "version", side_effect=lambda name: dict(VENV_VERSIONS)[name]),
                patch.object(os, "execve", recorder.execve),
                patch.object(GUARD2, "_runtime_instance_guard", recorder.guard()),
                patch.object(app2, "run", side_effect=AssertionError("run() before the identity step")),
                patch.object(sys, "argv", ["upgrade.py", *args]),
                contextlib.redirect_stderr(stderr),
                *extra,
            ):
                stack.enter_context(patcher)
            try:
                code = app2.main()
            except _Stop:
                pass
            else:
                recorder.events.append(("exit", code))
        return recorder, stderr.getvalue()

    def assert_runuser(self, event, entry, args, *, environ=()):
        self.assertEqual("execvp", event[0], event)
        self.assertEqual("runuser", event[1])
        head, assignments, command = split_runuser(event[2])
        self.assertEqual(RUNUSER_HEAD, head)
        expected = {name: value for name, value in {**SHELL_ENV, **dict(environ)}.items()
                    if name in ("PATH", "LANG", "LC_ALL", "TERM")}
        expected.update(HOME="/home/opuser", USER="opuser", LOGNAME="opuser")
        self.assertEqual(expected, assignments)
        self.assertEqual([sys.executable, str(entry), *args], command)

    def pointer_tree(self):
        """A tree whose DAY0-Prepare/activate-project selects site-a; returns (tree, project path)."""
        tree = self.root / "tree"
        (tree / "DAY0-Prepare/site-a").mkdir(parents=True)
        os.symlink("site-a", tree / "DAY0-Prepare/activate-project")
        return tree, str(tree / "DAY0-Prepare/site-a")

    def broken_pointer_tree(self):
        """A regular file is not a pointer: project_contract raises ActiveProjectPointerError."""
        tree = self.root / "broken"
        (tree / "DAY0-Prepare").mkdir(parents=True)
        (tree / "DAY0-Prepare/activate-project").write_text("site-a\n", encoding="utf-8")
        return tree


class UpgradeReexecEntryTests(_EntryHarness):
    """Guide WP-10 direct table, plus the pointer, marker and help rows of steps 1-4."""


    def test_upgrade2_root_on_user_project_execs_before_guard(self):
        # Design §4.3 :97; the shared guard (test_ibsw_entry :98-117) is taken only after the switch.
        args = ["--project", U_PROJECT, "--plan"]
        for label, environ in (("root login", {}), ("sudo by the owner", SUDO_U)):
            with self.subTest(label):
                recorder, _err = self.run_upgrade2(args, euid=0, environ=environ)
                self.assertEqual(["execvp"], recorder.kinds(), recorder.events)
                self.assert_runuser(recorder.events[0], ENTRY2, args, environ=environ)

    def test_upgrade2_foreign_user_refused(self):
        # 问题文档 :351.
        for label, euid, environ in (("V directly", 1002, {}), ("V with sudo (O7 ②)", 0, SUDO_V)):
            with self.subTest(label):
                recorder, err = self.run_upgrade2(["--project", U_PROJECT], euid=euid, environ=environ)
                self.assertEqual([("exit", 2)], recorder.events)
                for needle in (U_PROJECT, "opuser", "otheruser"):
                    self.assertIn(needle, err)

    def test_upgrade2_operator_marker_and_pointer_rows(self):
        # The operator itself and a root-parent child go straight to the guard; the pointer is the default project;
        # an invalid pointer stops with 2 before the guard.
        for label, euid, environ in (("operator", 1001, {}), ("root parent marker", 0, {MARKER: "1"})):
            with self.subTest(label):
                recorder, err = self.run_upgrade2(["--project", U_PROJECT], euid=euid, environ=environ)
                self.assertEqual(["guard"], recorder.kinds(), recorder.events)
                self.assertEqual(1, sum(line.startswith("操作员：") for line in err.splitlines()), err)
        tree, project = self.pointer_tree()
        with patch.dict(OWNERS, {project: 1001}):
            recorder, _err = self.run_upgrade2(["--plan"], euid=0, extra=(patch.object(app2, "REPOSITORY", tree),))
        self.assertEqual(["execvp"], recorder.kinds(), recorder.events)
        self.assert_runuser(recorder.events[0], ENTRY2, ["--plan"])
        recorder, err = self.run_upgrade2(["--plan"], euid=0,
                                          extra=(patch.object(app2, "REPOSITORY", self.broken_pointer_tree()),))
        self.assertEqual([("exit", 2)], recorder.events)
        self.assertIn("activate-project", err)


if __name__ == "__main__":
    unittest.main()
