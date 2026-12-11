"""I-014: real entry -> IB family -> fleet engine while owned inputs change.

Fake I/O is in-process only; no SimFleet shell/system temporary files or SSH runs.
"""
from __future__ import annotations

import os
import contextlib
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from test_cases.ibsw_upgrade_runtime_fixture import OwnedWorkflow

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"

GUARD_LAUNCHER = '''import importlib.util, pathlib, sys
entry, guard_path, project = sys.argv[1:]
spec = importlib.util.spec_from_file_location("a2_guard_entry", entry)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module._runtime_problems = lambda version: []
import ib_bringup_runtime_guard as guard
guard._RUNTIME_GUARD_PATH = pathlib.Path(guard_path)
sys.argv = [entry, "--project", project, "--plan"]
raise SystemExit(module.main())
'''

RUNTIME_LAUNCHER = '''import importlib.util, json, os, pathlib, sys
entry, record, descriptor, *args = sys.argv[1:]
spec = importlib.util.spec_from_file_location("a2_exec_entry", entry)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
switched = "IBSW_UPGRADE_VENV_REEXEC" in os.environ
module._runtime_problems = lambda version: [] if switched else ["paramiko"]
module._runtime_venv_candidates = lambda: (pathlib.Path(record).parent / "venv",)
module._audited_runtime_venv = lambda candidate: (sys.executable, "usable")
with open(record, "a") as handle:
    handle.write(json.dumps({"switched": switched, "args": args}) + "\\n")
result = module._reexec_in_runtime_venv(sys.argv[1:])
if result != "NOT_NEEDED" or not switched:
    raise SystemExit(91)
if os.read(int(descriptor), 32) != b"owned-fd-control":
    raise SystemExit(92)
'''


def child_environment():
    # Every spawned interpreter inherits the runner's explicit owned test root.
    owned = os.environ["HTTP_TEST_OWNED_ROOT"]
    return {"HOME": os.environ["HOME"], "USER": os.environ.get("USER", ""),
            "LOGNAME": os.environ.get("LOGNAME", ""), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "LANG": "en_US.UTF-8", "TMPDIR": owned, "HTTP_TEST_OWNED_ROOT": owned,
            "PYTHONPYCACHEPREFIX": str(Path(owned) / "pyc")}


# XDR entry, M6 runuser-shaped handoff and A2's second interpreter launch.
# Only the identity inputs and executable bindings are synthetic. Never invoke
# system runuser/sudo, an installed venv or any switch/session.
FD_ENTRY_LAUNCHER = r'''import contextlib, hashlib, importlib.util, os, pathlib, pwd, subprocess, sys
launcher, stage, scenario, entry, base, expected, *cli = sys.argv
base = pathlib.Path(base)
assert os.geteuid() != 0 and os.environ["HOME"] == str(base/"home")
spec = importlib.util.spec_from_file_location("fixture_xdr", entry)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
import operator_identity as oi, ib_bringup_runtime_guard as guard
from tools import credentials_fd
real_resolve, real_read = oi.resolve_operator, credentials_fd.read_credentials
operator = pwd.struct_passwd(("fixture-op", "x", os.getuid(), os.getgid(), "", str(base/"home"), "/bin/sh"))
root_leg = stage == "start" and scenario == "root-then-runtime"
def resolve(project):
    assert pathlib.Path(project) == base/"project"
    return real_resolve(project, euid=0 if root_leg else os.getuid(), environ={},
                        getpwuid=lambda uid: operator, getpwnam=lambda name: operator)
oi.resolve_operator = resolve
def event(value):
    print("FD-STAGE " + value, flush=True)
business = os.fstat(int(cli[-1]))
business_id = f"{business.st_dev}:{business.st_ino}:{business.st_mode}"
if stage == "start":
    (base/"business-id").write_text(business_id)
else:
    assert (base/"business-id").read_text() == business_id, "a different pipe reached the entry"
if stage == "start" and scenario in ("runtime-only", "root-then-runtime"):
    # A run caller can own unrelated inheritable FDs: the final runtime must not retain one.
    ambient = os.open(base/"unrelated", os.O_RDONLY)
    os.set_inheritable(ambient, True)
    (base/"unrelated-number").write_text(str(ambient))
elif stage in ("operator", "runtime"):
    try: ambient_stat = os.fstat(int((base/"unrelated-number").read_text()))
    except OSError: pass
    else: assert not os.path.samestat(ambient_stat, (base/"unrelated").stat())
real_popen = subprocess.Popen
def launch_runtime(words, **options):
    if words[0] == "runuser":
        assert root_leg and words[:6] == ["runuser", "-u", "fixture-op", "--", "env", "-i"]
        assert options.get("pass_fds") == (int(cli[-1]),) and options.get("close_fds", True)
        i = words.index("/usr/bin/python3", 6)
        assert words[i+1:] == ["-I", "-B", entry, *cli]
        clean = dict(word.split("=", 1) for word in words[6:i])
        assert set(clean) <= {"HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "TERM", "HTTP_ZTP_ROOT_PARENT"}
        assert clean["HOME"] == str(base/"home") and clean["USER"] == "fixture-op"
        assert clean["HTTP_ZTP_ROOT_PARENT"] == "1"
        event("operator")
        return real_popen([sys.executable, "-I", "-S", "-B", launcher, "operator", scenario,
                           entry, str(base), expected, *cli], env=clean, **options)
    assert not root_leg and words == [sys.executable, "-I", "-B", entry, *cli]
    assert options.get("pass_fds") == (int(cli[-1]),) and options.get("close_fds", True)
    assert options["env"].get("IBSW_UPGRADE_VENV_REEXEC") == "1"
    event("runtime")
    return real_popen([sys.executable, "-I", "-S", "-B", launcher, "runtime", scenario,
                       entry, str(base), expected, *cli], **options)
subprocess.Popen = launch_runtime
ready = scenario == "already-ready" or stage == "runtime"
app._runtime_problems = lambda version: [] if ready else ["paramiko"]
app._runtime_venv_candidates = lambda: (base/"operator-venv",)
def audit_runtime(path):
    assert not root_leg, "root inspected the private operator venv"
    return (sys.executable, "usable") if path == base/"operator-venv" else (None, "not allowed")
app._audited_runtime_venv = audit_runtime
real_os_read = os.read
def checked_os_read(fd, size):
    if fd == int(cli[-1]) and (root_leg or not ready):
        raise AssertionError("intermediate entry read the credential pipe")
    return real_os_read(fd, size)
os.read = checked_os_read
guard._RUNTIME_GUARD_PATH = base/"guard"
real_guard = guard._runtime_instance_guard
@contextlib.contextmanager
def checked_guard():
    assert ready and not root_leg
    with real_guard() as lock:
        event("guard")
        yield lock
guard._runtime_instance_guard = checked_guard
def read(fd, **kwargs):
    assert ready and not root_leg and not os.get_inheritable(fd)
    answers = real_read(fd, **kwargs)
    assert set(answers) == {"switch_password"}
    assert hashlib.sha256(answers["switch_password"].encode()).hexdigest() == expected
    try: os.fstat(fd)
    except OSError: pass
    else: raise AssertionError("business fd still open")
    event("read-closed")
    raise SystemExit(23)  # identified handoff only; no inventory/device action
credentials_fd.read_credentials = read
def prohibit(event_name, args):
    if event_name in ("socket.connect", "os.system"):
        raise AssertionError("unexpected process/network action")
    if event_name == "subprocess.Popen" and (args[0] != sys.executable or
                                             list(args[1][1:5]) != ["-I", "-S", "-B", launcher]):
        raise AssertionError("only the owned fixture interpreter may be launched")
    if event_name == "os.exec":
        raise AssertionError("must not inherit ambient descriptors through an unscoped exec")
sys.addaudithook(prohibit)
sys.argv = [entry, *cli]
raise SystemExit(app.main())
'''


class UpgradeRuntimeLockWorkflowTests(unittest.TestCase):
    def _fd_entry_handoff(self, scenario, expected_stages):
        import hashlib, secrets
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            (base/"home").mkdir()
            (base/"project").mkdir()
            (base/"guard").touch()
            (base/"unrelated").touch()
            launcher = base/"fd-entry.py"
            launcher.write_text(FD_ENTRY_LAUNCHER)
            secret = secrets.token_hex(24)
            expected = hashlib.sha256(secret.encode()).hexdigest()
            reader, writer = os.pipe()
            try:
                with os.fdopen(writer, "wb") as stream:
                    stream.write(json.dumps({"switch_password": secret}).encode())
                env = dict(child_environment(), HOME=str(base/"home"))
                child = subprocess.run([sys.executable, "-I", "-S", "-B", str(launcher), "start",
                                        scenario, str(ENTRY), str(base), expected, "--project", str(base/"project"),
                                        "--plan", "--credentials-fd", str(reader)], pass_fds=(reader,),
                                       cwd=base, env=env, stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, timeout=20)
            finally:
                os.close(reader)
            self.assertFalse(secret in child.stdout + child.stderr, "credential appeared in launcher output")
            self.assertEqual(child.returncode, 23, child.stderr)
            self.assertEqual(child.stdout.splitlines(), ["FD-STAGE " + stage for stage in expected_stages])

    def test_direct_fd_reader_in_ready_operator_runtime_control(self):
        self._fd_entry_handoff("already-ready", ["guard", "read-closed"])

    def test_direct_fd_survives_only_audited_runtime_then_reader_closes_it(self):
        self._fd_entry_handoff("runtime-only", ["runtime", "guard", "read-closed"])

    def test_direct_fd_survives_simulated_operator_then_audited_runtime_in_order(self):
        self._fd_entry_handoff("root-then-runtime", ["operator", "runtime", "guard", "read-closed"])

    def test_runtime_guard_exit_codes_through_the_real_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            launcher, project, guard = base / "guard-launcher.py", base / "project", base / "guard.lock"
            launcher.write_text(GUARD_LAUNCHER)
            project.mkdir()
            guard.write_bytes(b"")
            guard.chmod(0o600)
            with guard.open("rb") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                busy = subprocess.run([sys.executable, "-B", str(launcher), str(ENTRY), str(guard), str(project)],
                                      capture_output=True, text=True, timeout=30, env=child_environment())
            self.assertEqual(busy.returncode, 75, busy.stderr)
            self.assertIn("ALREADY_RUNNING", busy.stderr)
            guard.chmod(0o666)
            unsafe = subprocess.run([sys.executable, "-B", str(launcher), str(ENTRY), str(guard), str(project)],
                                    capture_output=True, text=True, timeout=30, env=child_environment())
            self.assertEqual(unsafe.returncode, 2, unsafe.stderr)
            self.assertIn("INSTANCE_GUARD_UNAVAILABLE", unsafe.stderr)
            self.assertEqual(list(project.iterdir()), [])

    def test_runtime_real_exec_preserves_arguments_and_inheritable_fd(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            launcher, record = base / "runtime-launcher.py", base / "events.jsonl"
            launcher.write_text(RUNTIME_LAUNCHER)
            reader, writer = os.pipe()
            try:
                os.write(writer, b"owned-fd-control")
                os.close(writer)
                writer = None
                args = [str(ENTRY), str(record), str(reader), "--devices", "example-ib*", "--plan"]
                child = subprocess.run([sys.executable, "-B", str(launcher), *args], pass_fds=(reader,),
                                       capture_output=True, text=True, timeout=30, env=child_environment())
            finally:
                os.close(reader)
                if writer is not None:
                    os.close(writer)
            self.assertEqual(child.returncode, 0, child.stderr)
            rows = [json.loads(line) for line in record.read_text().splitlines()]
            self.assertEqual(rows, [{"switched": False, "args": ["--devices", "example-ib*", "--plan"]},
                                    {"switched": True, "args": ["--devices", "example-ib*", "--plan"]}])

    def test_replaced_management_key_mid_upgrade_holds_and_names_it(self):
        fixture = OwnedWorkflow(self)
        changed = []
        def replace(device, _step):
            if not changed:
                changed.append(device.hostname)
                new = fixture.public.with_suffix(".new")
                new.write_bytes(fixture.public.read_bytes())
                os.replace(new, fixture.public)
        fixture.change = replace
        self.assertEqual(fixture.run(["--upgrade", "-y"]), 2)
        [report] = fixture.reports()
        self.assertEqual(report["hold"], "INPUT_CHANGED: " + str(fixture.public))
        outcomes = {row["hostname"]: row for row in report["devices"]}
        self.assertEqual(outcomes["example-ib01"]["category"], "UPGRADED")
        self.assertEqual(outcomes["example-ib02"]["category"], "NOT_EXECUTED")
        self.assertTrue(outcomes["example-ib02"]["reason"].startswith("INPUT_CHANGED: " + str(fixture.public)))
        self.assertIn("HOLD: INPUT_CHANGED: " + str(fixture.public), fixture.out.getvalue())
        self.assertEqual(len([item for item in fixture.ops.log if item[1] == "dispatch"]), 1)
        self.assertNotIn("synthetic-private-never-parsed", fixture.out.getvalue())
        self.assertNotIn("synthetic-public-never-sent", str(report))

    def test_touched_known_hosts_mid_upgrade_does_not_hold(self):
        import fleet_ssh
        for kind in ("append", "replace"):
            with self.subTest(kind=kind):
                fixture = OwnedWorkflow(self)
                def change(_device, _step):
                    if kind == "replace":
                        new = fixture.hosts.with_suffix(".new")
                        new.write_bytes(fixture.hosts.read_bytes() + b"# changed\n")
                        os.replace(new, fixture.hosts)
                    else:
                        fixture.hosts.write_bytes(fixture.hosts.read_bytes() + b"# changed\n")
                fixture.change = change
                with mock.patch.object(fleet_ssh.HostPins, "load", wraps=fleet_ssh.HostPins.load) as load:
                    self.assertEqual(fixture.run(["--upgrade", "-y"]), 0)
                self.assertEqual(load.call_count, 1)
                self.assertEqual(str(load.call_args.args[0]), str(fixture.hosts))
                [report] = fixture.reports()
                self.assertIsNone(report["hold"])
                self.assertEqual({row["category"] for row in report["devices"]}, {"UPGRADED"})
                expected = "[KNOWN_HOSTS] " + str(fixture.hosts) + ": modified during the run; this run keeps the snapshot taken at start"
                self.assertEqual(fixture.out.getvalue().splitlines().count(expected), 1)
