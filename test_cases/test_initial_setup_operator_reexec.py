"""Direct: initial-setup run by root re-runs as the project's operator and waits (I-006, v3.1.3 guide WP-9).

What: before the runtime guard, _guarded_main hands the run to one switch step.  Help, version and the
password-hash worker never compute an identity; the project is --project-dir as given, else the one
DAY0-Prepare/activate-project selects in the repository layout (an invalid pointer exits 2, never "no
project"); a Leaf directory or a desktop copy runs unchanged.  Root acting for another operator starts
the run again as that operator with operator_identity's wait form (env whitelist with the initial-password
variable, --credentials-fd in pass_fds), never takes the guard itself and exits with the child's code;
a refused identity exits 2 before the guard.  LeafLayoutImportTests pins O5's two layouts at run time.

Expectation sources (not derived from the implementation):
- v3.1.3 guide WP-9 :981-990 (switch point, steps 1-5, entry structure, import timing), its test tables
  :994-1015 and table 6-1 row 11 (exit codes by the moment of Ctrl-C); O5 (:258, WP-5 :656-674);
- v3.1.2 guide :1423, :1427 (wait form, whitelist, pass_fds, the parent never takes the guard), WP-4
  :487 ff. (help/version skip identity; the rule table; no project means unchanged; an invalid pointer is
  never treated as no project, :515-516), :528 (exit with the child's code, 128 + n on a signal);
- v3.1.2 已定 2 (落地记录.md:1614): a process that sees the root-parent marker never re-runs;
- 问题文档 I-006 (owner 2026-10-27, :351 「身份一致」).

Root is never real here.  Tests play root by replacing operator_identity.resolve_operator with the real
rule on injected inputs (euid, SUDO_*, passwd, project owner), never by mocking os.geteuid as a whole
(guide 2.2 #5); the wait form's process start is a recorder.  Real uid switching is
TC-REAL-I006-OPERATOR-REEXEC-001 (NOT RUN).
"""

from __future__ import annotations

import builtins
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import csv
import errno
import fcntl
import getpass
import hashlib
import importlib.abc
import io
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases.module_loader import load_script
from test_cases.initial_setup_jump_fixture import legacy_jump_sessions_factory

ROOT = Path(__file__).resolve().parents[1]
INITIAL = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
APP = load_script("initial_setup_operator_reexec_direct", INITIAL)
# The package modules _import_tools hands to initial-setup in this repository (O5): the same objects.
IDENTITY = APP._import_tools("tools.operator_identity")
CONTRACT = APP._import_tools("tools.project_contract")
RESOLVE = IDENTITY.resolve_operator
ACTIVE = CONTRACT.active_project_dir
MARKER = IDENTITY.ROOT_PARENT_MARKER
FACTORY_ENV = "NVOS_FACTORY_DEFAULT_ADMIN_PASSWORD"

ME = pwd.getpwuid(os.getuid())


def passwd_entry(name: str, uid: int, home: str) -> pwd.struct_passwd:
    return pwd.struct_passwd((name, "x", uid, ME.pw_gid, "fixture", home, "/bin/sh"))


U = passwd_entry("opuser", ME.pw_uid + 1, "/nonexistent/fixture-home/opuser")
V = passwd_entry("vuser", ME.pw_uid + 2, "/nonexistent/fixture-home/vuser")


def secret(label: str) -> str:
    # Assembled at run time so no credential literal appears in the source (public audit).
    return "-".join(("PUBLIC", "wp9", label, str(os.getpid()), "Zq7"))


def play(*, euid: int, owner: pwd.struct_passwd, sudo: pwd.struct_passwd | None = None):
    """operator_identity.resolve_operator on injected inputs: how these tests play root (guide 2.2 #5)."""
    entries = {entry.pw_uid: entry for entry in (U, V)}
    names = {entry.pw_name: entry for entry in (U, V)}
    projects = []

    def getpwuid(uid):
        if uid not in entries:
            raise KeyError(uid)
        return entries[uid]

    def getpwnam(name):
        if name not in names:
            raise KeyError(name)
        return names[name]

    environ = {} if sudo is None else {"SUDO_USER": sudo.pw_name, "SUDO_UID": str(sudo.pw_uid)}

    def resolve(project_dir):
        projects.append(project_dir)
        return RESOLVE(project_dir, euid=euid, environ=environ, getpwuid=getpwuid, getpwnam=getpwnam,
                       stat=lambda _path: SimpleNamespace(st_uid=owner.pw_uid))

    return mock.patch.object(IDENTITY, "resolve_operator", resolve), projects


class _Child:
    """The wait form's process start (operator_identity.run_as_operator's subprocess.Popen)."""

    def __init__(self, code: int) -> None:
        self.code = code
        self.started = []

    def popen(self, command, pass_fds=()):
        self.started.append({"command": list(command), "pass_fds": tuple(pass_fds)})
        return SimpleNamespace(wait=lambda: self.code, send_signal=lambda _number: None)


class InitialSetupOperatorReexecTests(unittest.TestCase):
    def test_operator_receipt_is_local_to_one_unchanged_main_call(self):
        ticket = (17, "ab" * 16)
        for stop in (False, True):
            seen = []

            def public_main(*, method_cycle=None):
                self.assertIsNone(method_cycle)
                seen.append(APP._H4_CHILD_RECEIPT.get())
                if stop:
                    raise KeyboardInterrupt
                return 2

            with self.subTest(stop=stop), mock.patch.object(APP, "main", public_main), \
                    mock.patch.object(APP, "REPORT_HANDLE", None):
                if stop:
                    with self.assertRaises(KeyboardInterrupt):
                        APP._standalone_main_with_report_cleanup(h4_receipt=ticket)
                else:
                    self.assertEqual(2, APP._standalone_main_with_report_cleanup(h4_receipt=ticket))
                self.assertEqual([ticket], seen)
                self.assertIsNone(APP._H4_CHILD_RECEIPT.get())

    def test_fresh_deep_operator_child_resolves_h4_from_repository_without_pythonpath(self):
        # runuser uses env -i. Execute the real deep script first; then exercise
        # its positive guarded dispatch in another pristine interpreter with only
        # the *post-receipt* host lock, identity transition and device body replaced.
        own = Path(os.environ["HTTP_TEST_OWNED_ROOT"])
        probe = r'''
import contextlib, os, runpy, sys
from pathlib import Path
script=Path(sys.argv[1]); writer=int(sys.argv[2]); nonce="ab"*16
root=script.parents[3]
assert "PYTHONPATH" not in os.environ and "tools" not in sys.modules
sys.path.insert(0,str(script.parent))
assert all(Path(item or ".").resolve()!=root for item in sys.path)
g=runpy.run_path(str(script),run_name="_h4_public_child")["_guarded_main"].__globals__
assert "tools" not in sys.modules
def body(*,h4_receipt):
    assert h4_receipt==(writer,nonce) and not os.get_inheritable(writer)
    assert Path(sys.modules["tools.etc_hosts"].__file__).resolve()==root/"tools/etc_hosts.py"
    assert Path(sys.modules["tools.device_identity"].__file__).resolve()==root/"tools/device_identity.py"
    return 2
g["_run_as_operator_if_root"]=lambda help:None
g["_runtime_instance_guard"]=contextlib.nullcontext
g["_standalone_main_with_report_cleanup"]=body
sys.argv=[str(script),"--apply","--execution-mode","management","--_h4-receipt",f"{writer}:{nonce}"]
assert g["_guarded_main"]()==2
try:os.fstat(writer)
except OSError:pass
else:raise AssertionError("writer remains open")
print("H4_PUBLIC_FRESH_CHILD")
'''
        with tempfile.TemporaryDirectory(dir=own) as tmp:
            env = {"PATH":"/usr/bin:/bin", "HOME":tmp, "TMPDIR":tmp, "LC_ALL":"C"}
            base = [sys.executable, "-s", "-S", "-B"]
            for admitted in (False, True):
                with self.subTest(admitted=admitted):
                    r,w=os.pipe()
                    try:
                        os.set_blocking(w,False); os.set_blocking(r,False)
                        if admitted:
                            command=[*base,"-I","-c",probe,str(INITIAL),str(w)]
                            process_env=dict(env,HTTP_ZTP_ROOT_PARENT="1")
                        else:
                            command=[*base,str(INITIAL),"--apply","--execution-mode","management",
                                     "--_h4-receipt",f"{w}:{'ab'*16}"]
                            process_env=env
                        proc=subprocess.run(command,cwd=tmp,env=process_env,pass_fds=(w,),
                            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25)
                    finally:
                        os.close(w); os.close(r)
                    # No raw stderr in failures or reports, only the exact expected public contract.
                    self.assertEqual(proc.returncode,0 if admitted else 2)
                    self.assertEqual(proc.stdout,b"H4_PUBLIC_FRESH_CHILD\n" if admitted else b"")
                    self.assertTrue(proc.stderr==(b"" if admitted else b"ERROR: invalid H4 parent receipt\n"))

    def test_container_backend_or_marker_vetoes_role_before_fixed_role_read(self):
        # No real configuration probes: the two production container indicators
        # and the runtime selector are exercised only with public replacements.
        for backend, marker in (("supervisor", None), ("unknown", None),
                                ("systemd", "/.dockerenv"), ("systemd", "/run/.containerenv"),
                                ("systemd", "/run/systemd/container")):
            with self.subTest(backend=backend, marker=marker):
                def fake_stat(name):
                    if name==marker: return object()
                    raise FileNotFoundError(name)
                fake_os = SimpleNamespace(geteuid=lambda:0,
                    environ={"HTTP_ZTP_RUNTIME_BACKEND":backend}, lstat=fake_stat)
                from tools import h4_host_role
                with mock.patch.object(APP,"sys",SimpleNamespace(platform="linux", path=sys.path, modules=sys.modules)), \
                     mock.patch.object(APP,"os",fake_os), \
                     mock.patch.object(h4_host_role,"capture_administrator_native_management_declaration",
                                       side_effect=AssertionError("ineligible runtime reached role file")):
                    self.assertIsNone(APP._capture_native_init_role())

    def test_guarded_operator_entry_owns_the_h4_writer_until_the_real_body_returns(self):
        reader, writer = os.pipe()
        os.set_blocking(reader, False)
        os.set_blocking(writer, False)
        nonce = "cd" * 16
        try:
            def guarded_body(*, h4_receipt):
                self.assertEqual(h4_receipt, (writer, nonce))
                self.assertTrue(stat.S_ISFIFO(os.fstat(writer).st_mode))
                return 2
            with mock.patch.dict(os.environ, {MARKER: "1"}), \
                 mock.patch.object(sys, "argv", [str(INITIAL), "--apply", "--execution-mode", "management",
                                               "--_h4-receipt", f"{writer}:{nonce}"]), \
                 mock.patch.object(APP, "_run_as_operator_if_root", return_value=None), \
                 mock.patch.object(APP, "_runtime_instance_guard", return_value=ExitStack()), \
                 mock.patch.object(APP, "_standalone_main_with_report_cleanup", side_effect=guarded_body) as body:
                self.assertEqual(APP._guarded_main(), 2)
                body.assert_called_once()
            self.assertEqual(os.read(reader, 1), b"")
        finally:
            os.close(reader)
            try: os.close(writer)
            except OSError: pass

    def test_public_root_entry_passes_only_qualified_h4_writer_alongside_existing_d1(self):
        own=Path(os.environ["HTTP_TEST_OWNED_ROOT"])
        with tempfile.TemporaryDirectory(dir=own) as tmp:
            project=Path(tmp); d1, dw=os.pipe(); hr, hw=os.pipe()
            try:
                for admitted in (False, True):
                    with self.subTest(admitted=admitted):
                        role=object() if admitted else None
                        token=f"{hw}:{'a'*32}"
                        argv=["--project-dir",str(project),"--apply","--execution-mode","management",
                              "--credentials-fd",str(d1)]
                        def route(got,args,uid,proof,launch):
                            self.assertEqual((got,uid,proof),(project,U.pw_uid,role))
                            self.assertEqual(args.credentials_fd,d1)
                            return launch(token,(d1,hw))
                        with mock.patch.object(APP,"_capture_native_init_role",return_value=role), \
                                mock.patch.object(APP,"_run_current_h4_parent",side_effect=route) as entry, \
                                mock.patch.object(IDENTITY,"run_as_operator",return_value=2) as waited:
                            result=self.run_entry(argv,play_as=play(euid=0,owner=U,sudo=U)[0])
                        self.assertEqual(result.code,2)
                        self.assertEqual(entry.call_count,int(admitted))
                        self.assertEqual(waited.call_args.kwargs["pass_fds"],(d1,hw) if admitted else (d1,))
                        passed=waited.call_args.args[2]
                        self.assertEqual([a for a in passed if not a.startswith("--_h4-receipt=")],argv)
                        self.assertEqual(passed.count("--_h4-receipt="+token),int(admitted))
            finally:
                for fd in (d1,dw,hr,hw):os.close(fd)

    def test_native_parent_routes_real_wait_pipe_to_only_current_verified_rows(self):
        from tools import etc_hosts
        parent = Path(os.environ["HTTP_TEST_OWNED_ROOT"])
        inventory = b"hostname,eth0_ip\none.example.test,192.0.2.1/24\ntwo.example.test,192.0.2.2/24\n"
        subset = b"public subset\n"
        regular_cases = ((0,""), (2,""), (1,""), (75,""), (130,""), (0,"empty"), (0,"nonce"),
                         (0,"mode"), (0,"role"), (2,"master"), (0,"wrong-parent"))
        cases = [(rc, fault, None) for rc, fault in regular_cases]
        # Setup installs precisely this relative link for an unsplit project. A
        # different file with identical bytes is not the authoritative master.
        cases += [(2, "", "02-devices_config.csv"), (2, "", "alternate.csv")]
        for rc, fault, link in cases:
            with self.subTest(code=rc, fault=fault, link=link), tempfile.TemporaryDirectory(dir=parent) as tmp:
                base = Path(tmp); project=base/"PUBLIC"; project.mkdir(mode=0o700)
                (project/"02-devices_config.csv").write_bytes(inventory)
                if link is None:
                    (project/"ib.csv").write_bytes(subset)
                else:
                    if link == "alternate.csv":
                        (project/link).write_bytes(inventory)
                    (project/"ib.csv").symlink_to(link)
                bound = {
                    "status": "compared",
                    "subset_sha256": hashlib.sha256(subset if link is None else inventory).hexdigest(),
                    "master_sha256": hashlib.sha256(inventory).hexdigest(),
                }
                report=base/"report"; report.mkdir(mode=0o700)
                target=base/"hosts"; before=b"127.0.0.1 localhost\n"; target.write_bytes(before)
                calls=[]
                def run_child(token,fds):
                    fd, nonce=token.split(":"); writer=int(fd)
                    self.assertEqual((writer,),fds)
                    calls.append("wait")
                    if rc in (0,2) and fault!="empty":
                        loc=(base if fault=="wrong-parent" else report)/("devices-20261201-121212-aaaaaaaa-"+nonce)
                        loc.mkdir(mode=0o700); path=loc/"summary.json"
                        given = {"schema_version":APP.RESULT_SCHEMA_VERSION,"project":project.name,"mode":"APPLY",
                                 "result":"SUCCESS" if rc==0 else "INCOMPLETE",
                                 "records":{n:{"hostname":n,"verified_complete":i==0 or rc==0}
                                            for i,n in enumerate(("one.example.test","two.example.test"))}}
                        # Test child borrows a dup, as an actual separate process would.
                        child_fd=os.dup(writer)
                        with mock.patch.dict(os.environ,{MARKER:"1"}), APP._h4_operator_receipt(
                                f"{child_fd}:{'0'*32 if fault=='nonce' else nonce}",None) as ticket:
                            APP._write_current_setup_summary(path,given,ticket,bound)
                        if fault=="mode":path.chmod(0o644)
                        if fault=="master":(project/"02-devices_config.csv").write_bytes(inventory+b"extra.example.test,192.0.2.3\n")
                    return rc
                def only_owned(**kwargs):
                    calls.append("hosts")
                    return etc_hosts.update_managed_hosts_with_outcomes(target, **kwargs)
                args=SimpleNamespace(ib_csv=None,report=report/"init.log",credentials_fd=None,inventory_checked=False)
                binding=object()
                with mock.patch.object(APP,"_capture_native_init_role",return_value=None if fault=="role" else binding), \
                        mock.patch.object(etc_hosts,"update_native_hosts_with_outcomes",side_effect=only_owned), \
                        redirect_stderr(io.StringIO()):
                    result = APP._run_current_h4_parent(project,args,os.geteuid(),binding,run_child)
                if link == "alternate.csv":
                    self.assertIsNone(result, "leave the ordinary operator path in control")
                    self.assertEqual([], calls, "do not issue an H4 receipt or call the hosts writer")
                    self.assertEqual(before, target.read_bytes())
                    continue
                self.assertEqual(rc, result)
                if rc in (0,2) and not fault:
                    self.assertEqual(["wait","hosts"],calls)
                    self.assertIn(b"192.0.2.1",target.read_bytes())
                    self.assertEqual(rc==0,b"192.0.2.2" in target.read_bytes())
                else:
                    self.assertEqual(["wait"],calls)
                    self.assertEqual(before,target.read_bytes())

    def test_current_child_receipt_records_only_the_closed_verified_apply_summary(self):
        # WP-2 step 3: a fresh parent pipe delegates no hosts permission to the child.
        # Use the same closed-summary writer as real main; the existing receiver
        # must independently agree on run, project and both inventory digests.
        project = "PUBLIC-H4"
        inventory = {"status": "compared", "subset_sha256": "7" * 64, "master_sha256": "8" * 64}
        nonce = "ab" * 16
        own = Path(os.environ["HTTP_TEST_OWNED_ROOT"])
        for rc, state, verified, expected in (
                (0, "SUCCESS", True, True), (2, "INCOMPLETE", True, True),
                (1, "FAILED", True, False), (2, "INCOMPLETE", False, False)):
            with self.subTest(result=state, verified=verified), tempfile.TemporaryDirectory(dir=own) as tmp:
                path = Path(tmp) / "summary.json"
                r, w = os.pipe()
                os.set_blocking(r, False)
                os.set_blocking(w, False)
                evidence = {"schema_version": APP.RESULT_SCHEMA_VERSION, "project": project, "mode": "APPLY",
                            "result": state, "records": {"sample": {"hostname": "sample", "verified_complete": verified}}}
                try:
                    with mock.patch.dict(os.environ, {MARKER: "1"}):
                        with APP._h4_operator_receipt(f"{w}:{nonce}", None) as ticket:
                            self.assertFalse(os.get_inheritable(w))
                            APP._write_current_setup_summary(path, evidence, ticket, inventory)
                    with self.assertRaises(OSError):
                        os.fstat(w)
                    names = APP._read_owned_h4_summary(r, child_rc=rc, expected_path=path,
                        expected_uid=os.geteuid(), expected_project=project, expected_run_id=nonce,
                        expected_inventory=inventory)
                    self.assertEqual(frozenset({"sample"}) if expected else None, names)
                    self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
                finally:
                    os.close(r)
                    try: os.close(w)
                    except OSError: pass

    def test_current_child_receipt_rejects_alias_or_missing_parent_without_consuming_fd(self):
        r,w = os.pipe()
        alias = os.dup(w)
        os.set_blocking(w, False)
        try:
            for marker,other in (("", None), ("1", w), ("1", alias)):
                with self.subTest(parent=marker, other=other), mock.patch.dict(os.environ, {MARKER: marker}):
                    with self.assertRaises(APP.SetupError):
                        with APP._h4_operator_receipt(f"{w}:{'ab' * 16}", other):
                            self.fail("invalid descriptor accepted")
                    os.fstat(w)
        finally:
            os.close(alias)
            os.close(r)
            os.close(w)

    def test_h4_summary_notifies_direct_operator_without_changing_result(self):
        # WP-2 step 3: the operator's own APPLY cannot update hosts. A child
        # covered by a root parent must not announce the parent's outcome.
        notice = "注意：hosts 没有更新，用 sudo 运行或手工添加"
        cases = ((True, 501, {}, 1), (True, 501, {MARKER: "1"}, 0),
                 (True, 0, {}, 0), (False, 501, {}, 0))
        for apply, uid, environ, expected in cases:
            with self.subTest(apply=apply, uid=uid, marked=bool(environ)):
                messages = []
                with mock.patch.object(APP, "log", side_effect=messages.append), \
                     mock.patch.object(APP, "report_detail"), \
                     mock.patch.object(APP, "os", wraps=os) as process:
                    process.geteuid.return_value = uid
                    process.environ = environ
                    result = APP.print_initial_setup_summary(
                        "public-project", SimpleNamespace(apply=apply, report="public.log"),
                        [], 0, {}, {}, [], 1, "")
                self.assertEqual("INCOMPLETE", result)
                self.assertEqual(expected, sum(notice in line for line in messages))

    def run_entry(self, argv, *, child_code=0, guard=None, environ=None, play_as=None):
        """_guarded_main in this process; the guard and the guarded body are recorders."""
        events = []
        child = _Child(child_code)

        @contextmanager
        def recording_guard():
            events.append("guard")
            yield 99

        def body():
            events.append("main")
            return 0

        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", [str(INITIAL), *argv]))
            stack.enter_context(mock.patch.object(APP, "_runtime_instance_guard", guard or recording_guard))
            stack.enter_context(mock.patch.object(APP, "_standalone_main_with_report_cleanup", body))
            stack.enter_context(mock.patch.object(IDENTITY, "subprocess", SimpleNamespace(Popen=child.popen)))
            stack.enter_context(mock.patch.object(
                IDENTITY, "exec_as_operator", side_effect=AssertionError("only the wait form (guide :985)")))
            stack.enter_context(mock.patch.dict(os.environ))
            os.environ.pop(MARKER, None)
            os.environ.update(environ or {})
            if play_as is not None:
                stack.enter_context(play_as)
            out = stack.enter_context(redirect_stdout(io.StringIO()))
            err = stack.enter_context(redirect_stderr(io.StringIO()))
            try:
                code = APP._guarded_main()
            except SystemExit as exc:
                code = exc.code
        return SimpleNamespace(code=code, events=events, started=child.started,
                               out=out.getvalue(), err=err.getvalue())

    def test_root_on_user_project_uses_wait_mode_with_whitelist_and_fd(self):
        # Guide :985 (wait form; whitelist: the --ib-initial-password-env variable and, with
        # --factory-default-admin, NVOS_FACTORY_DEFAULT_ADMIN_PASSWORD; the --credentials-fd fd in
        # pass_fds); v3.1.2 guide :1423, :1427; v15 resolve_initial_ib_password :731-746.
        with tempfile.TemporaryDirectory(prefix="wp9-represent-") as folder:
            project = Path(folder).resolve()
            reader, writer = os.pipe()
            self.addCleanup(os.close, reader)
            os.write(writer, b'{"nvos_initial_password": "' + secret("fd").encode() + b'"}')
            os.close(writer)
            for extra, name in ((("--ib-initial-password-env", "PUBLIC_WP9_INITIAL"), "PUBLIC_WP9_INITIAL"),
                                (("--factory-default-admin",), FACTORY_ENV)):
                with self.subTest(source=name):
                    patch, projects = play(euid=0, owner=U, sudo=U)
                    argv = ["--project-dir", str(project), *extra, "--credentials-fd", str(reader)]
                    run = self.run_entry(argv, child_code=0, play_as=patch,
                                         environ={name: secret("environment")})
                    self.assertEqual(0, run.code, run.err)
                    self.assertEqual([], run.events, "the root parent takes no guard and runs no main")
                    self.assertEqual(1, len(run.started))
                    command, fds = run.started[0]["command"], run.started[0]["pass_fds"]
                    self.assertEqual(["runuser", "-u", U.pw_name, "--", "env", "-i"], command[:6])
                    # Q-060: the real child workflow proves arrival; argv carries no value.
                    self.assertNotIn(f"{name}={secret('environment')}", command)
                    self.assertFalse(any(secret("environment") in item for item in command))
                    self.assertIn(f"HOME={U.pw_dir}", command)
                    self.assertIn(f"{MARKER}=1", command)
                    self.assertEqual(str(INITIAL), command[-len(argv) - 1])
                    self.assertEqual(argv, command[-len(argv):])
                    self.assertIn(reader, fds)
                    self.assertEqual(1, len(projects))
            # The parent never reads the fd: the child's main does (guide :987).
            self.assertIn(secret("fd").encode(), os.read(reader, 4096))

    def test_h4_parent_owns_a_distinct_summary_pipe_and_does_not_use_an_old_report(self):
        import errno
        import fcntl
        import stat

        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import etc_hosts

        # H4/OD-8 (v3.1.10 WP-2 :376,382,395): an invocation pipe, not a
        # report-directory search. Exercise the existing parent boundary,
        # not real UID transitions, product operations or a future frame API.
        root = owned_test_root()
        original_needs_reexec = IDENTITY.needs_reexec
        marker = b"{}"

        def stamp(info):
            return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)

        def close_owned(fd, identity):
            try:
                current = stamp(os.fstat(fd))
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
            else:
                if current == identity:
                    os.close(fd)

        def never(*_args, **_kwargs):
            self.fail("mocked INIT parent crossed a process, device, shell, or hosts-write boundary")

        class ParentPlatform:
            platform = "linux"

            def __getattr__(self, name):
                return getattr(sys, name)

        for child_code in (0, 2, 1, 75, 130):
            with self.subTest(child_code=child_code), \
                    tempfile.TemporaryDirectory(prefix="init-h4-parent-", dir=root) as directory:
                project = Path(directory)
                self.assertEqual(project.parent, root)
                self.assertEqual(project.resolve(strict=True), project)
                info = project.lstat()
                self.assertTrue(stat.S_ISDIR(info.st_mode))
                self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode)), (os.geteuid(), 0o700))
                # The approved role and the two independently bound inventory
                # inputs are prerequisites for this existing positive pipe case.
                (project / "02-devices_config.csv").write_bytes(b"hostname,eth0_ip\nsample,192.0.2.1\n")
                (project / "ib.csv").write_bytes(b"hostname\nsample\n")
                report_dir = project / "devices-previous-synthetic-run"
                report_dir.mkdir(mode=0o700)
                prior_report = report_dir / "summary.json"
                prior = json.dumps({"schema_version": APP.RESULT_SCHEMA_VERSION, "project": project.name,
                                    "mode": "APPLY", "result": "SUCCESS", "records": {
                                        "synthetic-fixture": {"hostname": "synthetic-fixture.lab.example.test",
                                                              "verified_complete": True}
                                    }}).encode()
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(prior_report, flags, 0o600), "wb") as stream:
                    stream.write(prior)

                d1_reader, d1_writer = os.pipe()
                d1_identity = stamp(os.fstat(d1_reader))
                allotted, child_edges = [], []

                def pipe():
                    read_fd, write_fd = os.pipe()
                    allotted.append(((read_fd, stamp(os.fstat(read_fd))), (write_fd, stamp(os.fstat(write_fd)))))
                    return read_fd, write_fd

                class ParentOS:
                    def __getattr__(self, name):
                        if name == "pipe":
                            return pipe
                        if name in {"system", "popen", "fork", "forkpty"} or name.startswith(("exec", "spawn")):
                            return never
                        return getattr(os, name)

                def fake_wait(operator, script, args, *, keep, pass_fds):
                    self.assertEqual(operator.name, U.pw_name)
                    self.assertEqual(script, INITIAL)
                    self.assertIn("--apply", args)
                    position = args.index("--credentials-fd")
                    self.assertEqual(args[position + 1], str(d1_reader))
                    self.assertIn(d1_reader, pass_fds, "preserve the original D1 descriptor")
                    self.assertEqual(stamp(os.fstat(d1_reader)), d1_identity)
                    self.assertEqual(len(pass_fds), 2, "parent must hand this child a distinct H4 summary writer")
                    self.assertEqual(len(allotted), 1)
                    ((reader, reader_identity), (writer, writer_identity)), = allotted
                    self.assertEqual(set(pass_fds), {d1_reader, writer})
                    self.assertNotIn(reader, pass_fds)
                    self.assertEqual(stamp(os.fstat(writer)), writer_identity)
                    self.assertEqual(stamp(os.fstat(reader)), reader_identity)
                    self.assertTrue(stat.S_ISFIFO(os.fstat(writer).st_mode))
                    self.assertEqual(fcntl.fcntl(writer, fcntl.F_GETFL) & os.O_ACCMODE, os.O_WRONLY)
                    child_edges.append(True)
                    # The synthetic child does not hand back a path for 0/2
                    # or for other statuses. Only the parent owns its copy.
                    return child_code

                try:
                    with os.fdopen(d1_writer, "wb") as stream:
                        stream.write(marker)
                    argv = [str(INITIAL), "--project-dir", str(project), "--apply", "--execution-mode", "management",
                            "--credentials-fd", str(d1_reader)]
                    fixture_operator = passwd_entry(U.pw_name, info.st_uid, U.pw_dir)
                    with mock.patch(__name__ + ".U", fixture_operator):
                        pretend_root, resolutions = play(euid=0, owner=fixture_operator, sudo=fixture_operator)
                    with pretend_root, mock.patch.object(sys, "argv", argv), \
                            mock.patch.object(APP, "sys", ParentPlatform()), mock.patch.object(APP, "os", ParentOS()), \
                            mock.patch.object(APP, "_capture_native_init_role", return_value=object()), \
                            mock.patch.object(APP, "subprocess", SimpleNamespace(Popen=never, run=never)), \
                            mock.patch.object(IDENTITY, "needs_reexec", new=lambda value: original_needs_reexec(value, {})), \
                            mock.patch.object(IDENTITY, "run_as_operator", new=fake_wait), \
                            mock.patch.object(IDENTITY, "exec_as_operator", new=never), \
                            mock.patch.object(IDENTITY, "subprocess", SimpleNamespace(Popen=never)), \
                            mock.patch.object(etc_hosts, "update_managed_hosts", new=never), \
                            mock.patch.object(etc_hosts, "update_native_hosts_with_outcomes", new=never), \
                            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        returned = APP._run_as_operator_if_root(False)
                    self.assertEqual(returned, child_code, "hosts coordination must preserve the child's result")
                    self.assertEqual(resolutions, [project])
                    self.assertEqual(child_edges, [True])
                    for fd, _identity in allotted[0]:
                        with self.assertRaises(OSError) as closed:
                            os.fstat(fd)
                        self.assertEqual(closed.exception.errno, errno.EBADF)
                    self.assertEqual(stamp(os.fstat(d1_reader)), d1_identity)
                    self.assertTrue(os.read(d1_reader, len(marker) + 1) == marker,
                                    "the parent never consumes or replaces the child's D1 input")
                    self.assertEqual(prior_report.read_bytes(), prior)
                finally:
                    close_owned(d1_reader, d1_identity)
                    for pair in allotted:
                        for fd, identity in pair:
                            close_owned(fd, identity)

    def test_h4_parent_fixture_context_adds_only_the_owned_writer_to_d1(self):
        """An explicit synthetic custody context does not change legacy reexec."""
        from inspect import signature

        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import etc_hosts

        root = owned_test_root()
        entry = APP._run_as_operator_if_root
        accepts_context = "_h4_parent_context" in signature(entry).parameters
        real_needs_reexec = IDENTITY.needs_reexec

        def denied(*_args, **_kwargs):
            self.fail("synthetic H4 custody crossed an execution or hosts boundary")

        def stamp(fd):
            info = os.fstat(fd)
            return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)

        def close_if_held(fd, expected):
            try:
                current = stamp(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
            else:
                if current == expected:
                    os.close(fd)

        class SyntheticLinux:
            platform = "linux"

            def __getattr__(self, name):
                return getattr(sys, name)

        for opted_in in (False, True):
            with self.subTest(fixture_context=opted_in), ExitStack() as stack:
                owned = Path(stack.enter_context(tempfile.TemporaryDirectory(
                    prefix="h4-entry-custody-", dir=root)))
                self.assertEqual(owned.parent, root)
                self.assertEqual(owned.resolve(strict=True), owned)
                initial = owned.lstat()
                self.assertEqual((initial.st_uid, stat.S_IMODE(initial.st_mode)),
                                 (os.geteuid(), 0o700))
                project = owned / "synthetic-project"
                project.mkdir(mode=0o700)
                context = SimpleNamespace(
                    fixture_root=owned, project=project.name,
                    inventory={"status": "compared", "subset_sha256": "1" * 64,
                               "master_sha256": "2" * 64},
                    allowed_names=frozenset({"leaf-example.example.test"}),
                )
                d1_reader, d1_writer = os.pipe()
                d1_identity = stamp(d1_reader)
                stack.callback(close_if_held, d1_reader, d1_identity)
                with os.fdopen(d1_writer, "wb") as device_input:
                    device_input.write(b"{}")
                allocated = []
                calls = []

                def allocate_pipe():
                    pair = os.pipe()
                    allocated.append(pair)
                    for fd in pair:
                        stack.callback(close_if_held, fd, stamp(fd))
                    return pair

                class SyntheticOS:
                    def __getattr__(self, name):
                        if name == "pipe":
                            return allocate_pipe
                        if name in {"system", "popen", "fork", "forkpty"} or name.startswith(("exec", "spawn")):
                            return denied
                        return getattr(os, name)

                def wait_as_operator(operator, script, argv, *, keep, pass_fds):
                    calls.append(operator)
                    self.assertEqual(operator.name, U.pw_name)
                    self.assertEqual(script, INITIAL)
                    self.assertIn("--apply", argv)
                    self.assertEqual(argv[argv.index("--credentials-fd") + 1], str(d1_reader))
                    self.assertEqual(stamp(d1_reader), d1_identity)
                    if opted_in:
                        self.assertEqual(len(pass_fds), 2, "synthetic H4 writer was not passed beside D1")
                        self.assertEqual(len(allocated), 1)
                        reader, writer = allocated[0]
                        self.assertEqual(pass_fds, (d1_reader, writer))
                        self.assertNotIn(reader, pass_fds)
                        self.assertNotEqual(stamp(writer), d1_identity)
                        self.assertTrue(stat.S_ISFIFO(os.fstat(writer).st_mode))
                        self.assertEqual(fcntl.fcntl(writer, fcntl.F_GETFL) & os.O_ACCMODE, os.O_WRONLY)
                        self.assertFalse(os.get_blocking(reader))
                        self.assertFalse(os.get_blocking(writer))
                    else:
                        self.assertEqual(pass_fds, (d1_reader,))
                        self.assertEqual(allocated, [])
                    # A partial result without a frame cannot trigger publication.
                    return 2

                pretend_root, resolutions = play(euid=0, owner=U, sudo=U)
                argv = [str(INITIAL), "--project-dir", str(project), "--apply",
                        "--execution-mode", "management", "--credentials-fd", str(d1_reader)]
                stack.enter_context(pretend_root)
                stack.enter_context(mock.patch.object(sys, "argv", argv))
                stack.enter_context(mock.patch.object(APP, "sys", SyntheticLinux()))
                stack.enter_context(mock.patch.object(APP, "os", SyntheticOS()))
                for owner, name in (
                    (APP, "interactive_run"), (IDENTITY, "exec_as_operator"),
                    (etc_hosts, "update_managed_hosts"), (etc_hosts, "update_managed_hosts_with_outcomes"),
                ):
                    stack.enter_context(mock.patch.object(owner, name, new=denied))
                for owner in (APP, IDENTITY):
                    stack.enter_context(mock.patch.object(
                        owner, "subprocess", SimpleNamespace(Popen=denied, run=denied)))
                stack.enter_context(mock.patch.object(
                    IDENTITY, "needs_reexec", new=lambda value: real_needs_reexec(value, {})))
                stack.enter_context(mock.patch.object(IDENTITY, "run_as_operator", new=wait_as_operator))
                stack.enter_context(redirect_stderr(io.StringIO()))

                # On the existing signature, reach the real D1-only wait and
                # fail on missing custody, not on a missing keyword argument.
                kwargs = {"_h4_parent_context": context} if opted_in and accepts_context else {}
                self.assertEqual(entry(False, **kwargs), 2)
                self.assertEqual(resolutions, [project])
                self.assertEqual(len(calls), 1)
                for pair in allocated:
                    for fd in pair:
                        with self.assertRaises(OSError) as closed:
                            os.fstat(fd)
                        self.assertEqual(closed.exception.errno, errno.EBADF)
                self.assertEqual(stamp(d1_reader), d1_identity)
                self.assertEqual(os.read(d1_reader, 3), b"{}")

    def _exercise_h4_parent_context_boundary(
            self, *, platform, switches, mismatch=None, marker=False, launch_error=False):
        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import etc_hosts

        guarded_root = owned_test_root()
        real_needs_reexec = IDENTITY.needs_reexec
        failure = OSError("synthetic launcher exception")

        def denied(*_args, **_kwargs):
            self.fail("synthetic H4 case crossed an unapproved execution or hosts boundary")

        def stamp(fd):
            info = os.fstat(fd)
            return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)

        def close_if_held(fd, identity):
            try:
                observed = stamp(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
            else:
                if observed == identity:
                    os.close(fd)

        class SyntheticPlatform:
            def __init__(self, label):
                self.platform = label

            def __getattr__(self, name):
                return getattr(sys, name)

        with ExitStack() as stack:
            owned = Path(stack.enter_context(tempfile.TemporaryDirectory(
                prefix="h4-entry-context-negative-", dir=guarded_root)))
            info = owned.lstat()
            self.assertEqual(owned.parent, guarded_root)
            self.assertEqual(owned.resolve(strict=True), owned)
            self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode)), (os.geteuid(), 0o700))
            anchored = owned / "authorized-context"
            anchored.mkdir(mode=0o700)
            (anchored / "selected-project").mkdir(mode=0o700)
            if mismatch == "name":
                project = anchored / "another-project"
                project.mkdir(mode=0o700)
            elif mismatch == "directory":
                project = owned / "another-context" / "selected-project"
                project.mkdir(parents=True, mode=0o700)
            else:
                project = anchored / "selected-project"
            expected_children = set(anchored.iterdir())
            context = SimpleNamespace(
                fixture_root=anchored, project="selected-project",
                inventory={"status": "compared", "subset_sha256": "3" * 64,
                           "master_sha256": "4" * 64},
                allowed_names=frozenset({"leaf-example.example.test"}),
            )
            d1_reader, d1_writer = os.pipe()
            original_d1 = stamp(d1_reader)
            stack.callback(close_if_held, d1_reader, original_d1)
            with os.fdopen(d1_writer, "wb") as stream:
                stream.write(b"{}")
            allocated, launches = [], []

            def allocate():
                if not launch_error:
                    self.fail("ineligible context allocated an H4 pipe")
                pair = os.pipe()
                for fd in pair:
                    stack.callback(close_if_held, fd, stamp(fd))
                allocated.append(pair)
                return pair

            class SyntheticOS:
                def __getattr__(self, name):
                    if name == "pipe":
                        return allocate
                    if name in {"system", "popen", "fork", "forkpty"} or name.startswith(("exec", "spawn")):
                        return denied
                    return getattr(os, name)

            def wait_as_operator(operator, script, arguments, *, keep, pass_fds):
                self.assertFalse(marker, "existing root-parent marker must prevent recursion")
                self.assertEqual((operator.name, script), (U.pw_name, INITIAL))
                self.assertEqual(arguments, argv[1:])
                self.assertEqual(stamp(d1_reader), original_d1)
                launches.append(tuple(pass_fds))
                if launch_error:
                    self.assertEqual(len(allocated), 1)
                    reader, writer = allocated[0]
                    self.assertEqual(pass_fds, (d1_reader, writer))
                    self.assertNotIn(reader, pass_fds)
                    raise failure
                self.assertEqual(pass_fds, (d1_reader,))
                return 75

            argv = [str(INITIAL), "--project-dir", str(project), *switches,
                    "--credentials-fd", str(d1_reader)]
            identity, resolutions = play(euid=0, owner=U, sudo=U)
            stack.enter_context(identity)
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(mock.patch.object(APP, "sys", SyntheticPlatform(platform)))
            stack.enter_context(mock.patch.object(APP, "os", SyntheticOS()))
            stack.enter_context(mock.patch.object(
                IDENTITY, "needs_reexec",
                new=lambda value: real_needs_reexec(value, {MARKER: "1"} if marker else {})))
            stack.enter_context(mock.patch.object(IDENTITY, "run_as_operator", new=wait_as_operator))
            for owner, member in (
                (APP, "interactive_run"), (IDENTITY, "exec_as_operator"),
                (etc_hosts, "update_managed_hosts"), (etc_hosts, "update_managed_hosts_with_outcomes"),
            ):
                stack.enter_context(mock.patch.object(owner, member, new=denied))
            for owner in (APP, IDENTITY):
                stack.enter_context(mock.patch.object(
                    owner, "subprocess", SimpleNamespace(Popen=denied, run=denied)))
            stack.enter_context(redirect_stderr(io.StringIO()))

            if launch_error:
                with self.assertRaises(OSError) as logged:
                    APP._run_as_operator_if_root(False, _h4_parent_context=context)
                self.assertIs(logged.exception, failure)
                self.assertEqual(len(allocated), 1)
                for fd in allocated[0]:
                    with self.assertRaises(OSError) as closed:
                        os.fstat(fd)
                    self.assertEqual(closed.exception.errno, errno.EBADF)
            else:
                stack.enter_context(mock.patch.object(APP, "_run_owned_h4_handoff", new=denied))
                status = APP._run_as_operator_if_root(False, _h4_parent_context=context)
                self.assertEqual(status, None if marker else 75)
                self.assertEqual(allocated, [])
                self.assertEqual(set(anchored.iterdir()), expected_children)
            self.assertEqual(resolutions, [project])
            self.assertEqual(len(launches), 0 if marker else 1)
            self.assertEqual(stamp(d1_reader), original_d1)
            self.assertEqual(os.read(d1_reader, 3), b"{}")

    def test_h4_parent_context_preserves_legacy_when_invocation_is_ineligible(self):
        """No fixture authority bypasses real script platform/mode/project gates."""
        management = ("--apply", "--execution-mode", "management")
        for case, platform, switches, mismatch, marker in (
            ("darwin", "darwin", management, None, False),
            ("plan", "linux", ("--plan", "--execution-mode", "management"), None, False),
            ("ethernet-execution", "linux", ("--apply", "--execution-mode", "ethernet"), None, False),
            ("different-project", "linux", management, "name", False),
            ("different-parent", "linux", management, "directory", False),
            ("already-descendant", "linux", management, None, True),
        ):
            with self.subTest(case=case):
                self._exercise_h4_parent_context_boundary(
                    platform=platform, switches=switches, mismatch=mismatch, marker=marker)

    def test_h4_parent_context_closes_only_h4_descriptors_on_mock_launch_exception(self):
        """Do not lose the caller's D1 capability when launching a synthetic child fails."""
        self._exercise_h4_parent_context_boundary(
            platform="linux", switches=("--apply", "--execution-mode", "management"),
            launch_error=True)

    def _probe_h4_summary_emitter(self, *, mode="APPLY", result="SUCCESS",
                                  verified=True, current="exact", expected=False):
        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import etc_hosts

        def refuse(*_args, **_kwargs):
            self.fail("synthetic H4 emitter crossed a process, device, or hosts-write boundary")

        def stamp(info):
            return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)

        def close_owned(fd, original):
            try:
                actual = stamp(os.fstat(fd))
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
            else:
                if actual == original:
                    os.close(fd)

        def write_closed(path, raw, permissions=0o600):
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
                os.fchmod(stream.fileno(), permissions)
                stream.write(raw)
            self.assertTrue(stream.closed)
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode), info.st_nlink),
                             (os.geteuid(), permissions, 1))

        root = owned_test_root()
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="init-h4-emitter-", dir=root)))
            self.assertEqual(folder.parent, root)
            self.assertEqual(folder.resolve(strict=True), folder)
            root_item = folder.lstat()
            self.assertTrue(stat.S_ISDIR(root_item.st_mode))
            self.assertEqual((root_item.st_uid, stat.S_IMODE(root_item.st_mode)), (os.geteuid(), 0o700))
            now, previous = folder / "devices-current", folder / "devices-prior"
            now.mkdir(mode=0o700)
            previous.mkdir(mode=0o700)
            summary, old = now / "summary.json", previous / "summary.json"
            evidence = {"schema_version": APP.RESULT_SCHEMA_VERSION, "project": "fixture-h4-project",
                        "mode": mode, "result": result, "records": {
                            "example-ib01": {"hostname": "example-ib01.example.test",
                                             "verified_complete": verified},
                            "example-ib02": {"hostname": "example-ib02.example.test",
                                             "verified_complete": False}}}
            raw = (json.dumps(evidence, indent=2) + "\n").encode("utf-8")
            # A perfectly valid old receipt is still not a fallback. In the
            # absent-current case even the prior file's bytes match exactly.
            old_evidence = {**evidence, "mode": "APPLY", "result": "SUCCESS", "records": {
                **evidence["records"], "example-ib01": {
                    **evidence["records"]["example-ib01"], "verified_complete": True}}}
            old_raw = (json.dumps(old_evidence, indent=2) + "\n").encode("utf-8")
            write_closed(old, old_raw)
            if current == "symlink":
                summary.symlink_to(old)
            elif current == "wrong-bytes":
                other = raw.replace(b"fixture-h4-project", b"fixture-h5-project", 1)
                self.assertEqual(len(other), len(raw))
                self.assertNotEqual(other, raw)
                write_closed(summary, other)
            elif current != "missing":
                write_closed(summary, raw, 0o644 if current == "wrong-mode" else 0o600)
            if current == "missing":
                self.assertEqual(old_raw, raw)

            reader, writer = os.pipe()
            for fd in (reader, writer):
                stack.callback(close_owned, fd, stamp(os.fstat(fd)))
                os.set_blocking(fd, False)

            def pipe_controls(fd):
                # Darwin adds a kernel status bit after a plain write(2).
                # Assert identity, configured access/nonblocking and CLOEXEC,
                # not a private kernel bit unrelated to caller custody.
                flags = fcntl.fcntl(fd, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_NONBLOCK)
                return stamp(os.fstat(fd)), flags, fcntl.fcntl(fd, fcntl.F_GETFD)

            saved_pipe = tuple(pipe_controls(fd) for fd in (reader, writer))
            # Only the proposed slice is missing on the base. Report the
            # missing behavior at the actual pipe/return-value oracle.
            emit = getattr(APP, "_emit_owned_h4_apply_summary", lambda *_args, **_kwargs: False)
            with mock.patch.object(APP, "subprocess", SimpleNamespace(Popen=refuse, run=refuse)), \
                    mock.patch.object(APP, "interactive_run", new=refuse), \
                    mock.patch.object(IDENTITY, "run_as_operator", new=refuse), \
                    mock.patch.object(IDENTITY, "exec_as_operator", new=refuse), \
                    mock.patch.object(etc_hosts, "update_managed_hosts", new=refuse):
                observed = emit(summary, evidence=evidence, writer_fd=writer)

            self.assertEqual(tuple(pipe_controls(fd) for fd in (reader, writer)), saved_pipe,
                             "the caller still owns both nonblocking endpoints")
            self.assertEqual(old.read_bytes(), old_raw)
            if expected:
                try:
                    frame = os.read(reader, 4096)
                except BlockingIOError:
                    self.fail("the eligible closed current APPLY summary emitted no frame")
                self.assertEqual(frame, os.fsencode(summary) + b"\n")
                self.assertEqual(summary.read_bytes(), raw)
            with self.assertRaises(BlockingIOError):
                os.read(reader, 4096)
            self.assertIs(observed, expected)

    def test_h4_emitter_offers_only_the_closed_current_apply_summary_path(self):
        # H4 / OD-8, v3.1.10 WP-2 steps 3 and test rows 382–383. A
        # qualified partial has one verified row, not all selected rows.
        for result in ("SUCCESS", "INCOMPLETE"):
            with self.subTest(result=result):
                self._probe_h4_summary_emitter(result=result, expected=True)

    def test_h4_emitter_does_not_displace_main_jump_session_lifetime(self):
        import ast

        tree = ast.parse(INITIAL.read_bytes())
        entries = {entry.name: entry for entry in tree.body if isinstance(entry, ast.FunctionDef)}
        lifetime = lambda node: (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                                 and node.func.id == "_jump_session_lifetime"
                                 and not node.args and not node.keywords)
        self.assertEqual(1, sum(lifetime(node) for node in entries["main"].decorator_list),
                         "the existing INIT main must retain jump-session lifetime cleanup")
        self.assertFalse(any(lifetime(node) for node in entries["_emit_owned_h4_apply_summary"].decorator_list),
                         "the private receipt emitter neither creates nor scopes jump sessions")

    def test_h4_emitter_refuses_plan_failure_or_unbound_current_summary(self):
        for details in ({"mode": "CHECK_ONLY"}, {"result": "FAILED"},
                        {"result": "INCOMPLETE", "verified": False},
                        {"verified": 1}, {"verified": "true"},
                        {"current": "missing"}, {"current": "wrong-bytes"},
                        {"current": "wrong-mode"}, {"current": "symlink"}):
            with self.subTest(**details):
                self._probe_h4_summary_emitter(**details)

    def _probe_h4_received_summary(self, *, child_rc=0, result="SUCCESS",
                                   case="current", qualified=None):
        import hashlib

        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import etc_hosts

        root = owned_test_root()
        project, run_id = "fixture-h4-project", "0123456789abcdef" * 2
        inventory = {"status": "compared",
                     "subset_sha256": hashlib.sha256(b"synthetic subset for this run").hexdigest(),
                     "master_sha256": hashlib.sha256(b"synthetic master for this run").hexdigest()}
        receiver_uid = os.geteuid()
        first, second = "example-ib01.example.test", "example-ib02.example.test"
        evidence = {"schema_version": APP.RESULT_SCHEMA_VERSION, "project": project,
                    "run_id": run_id, "inventory_check": dict(inventory), "mode": "APPLY", "result": result,
                    "records": {"example-ib01": {"hostname": first, "verified_complete": True},
                                "example-ib02": {"hostname": second, "verified_complete": result == "SUCCESS"}}}
        if case == "foreign-project":
            evidence["project"] = "fixture-h4-another-project"
        elif case == "stale-run":
            evidence["run_id"] = "fedcba9876543210" * 2
        elif case in ("master_sha256", "subset_sha256"):
            evidence["inventory_check"][case] = "f" * 64
        elif case == "inventory-not-compared":
            evidence["inventory_check"]["status"] = "not_compared"
        elif case == "plan":
            evidence["mode"] = "CHECK_ONLY"
        elif case == "boolean-schema":
            evidence["schema_version"] = True
        elif case == "truthy-only":
            evidence["records"]["example-ib01"]["verified_complete"] = 1
            evidence["records"]["example-ib02"]["verified_complete"] = "true"
        elif case == "wrong-uid":
            receiver_uid += 1
        raw = (json.dumps(evidence, indent=2) + "\n").encode("utf-8")
        if case == "duplicate-project":
            tag = b'"project": '
            self.assertEqual(raw.count(tag), 1)
            raw = raw.replace(tag, b'"project": "fixture-h4-ignored",\n  "project": ', 1)
        elif case == "duplicate-record-field":
            tag = b'"verified_complete": true'
            self.assertIn(tag, raw)
            raw = raw.replace(tag, b'"verified_complete": false, "verified_complete": true', 1)

        def refused_boundary(*_args, **_kwargs):
            self.fail("the private H4 receiver crossed a forbidden read or operation boundary")

        def pipe_state(fd):
            info = os.fstat(fd)
            return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
                    fcntl.fcntl(fd, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_NONBLOCK),
                    fcntl.fcntl(fd, fcntl.F_GETFD))

        def close_if_still_held(fd, original):
            try:
                current = pipe_state(fd)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
            else:
                if current[:3] == original[:3]:
                    os.close(fd)

        with ExitStack() as stack:
            base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="init-h4-receiver-", dir=root)))
            self.assertEqual((base.parent, base.resolve(strict=True)), (root, base))
            info = base.lstat()
            self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode)), (os.geteuid(), 0o700))
            current, previous = (base / item / "summary.json" for item in ("devices-current", "devices-prior"))
            for path in (current, previous):
                path.parent.mkdir(mode=0o700)
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(raw)
                self.assertTrue(stream.closed)
                meta = path.lstat()
                self.assertTrue(stat.S_ISREG(meta.st_mode))
                self.assertEqual((meta.st_uid, stat.S_IMODE(meta.st_mode), meta.st_nlink), (os.geteuid(), 0o600, 1))
            self.assertEqual(current.read_bytes(), previous.read_bytes())
            self.assertNotEqual(current.lstat().st_ino, previous.lstat().st_ino)

            def pipe():
                reader, writer = os.pipe()
                for fd in (reader, writer):
                    os.set_blocking(fd, False)
                    stack.callback(close_if_still_held, fd, pipe_state(fd))
                return reader, writer

            reader, writer = pipe()
            d1_reader, d1_writer = pipe()
            self.assertEqual(os.write(d1_writer, b"{}"), 2)
            frame = os.fsencode(previous if case == "old-locator" else current) + b"\n"
            self.assertEqual(os.write(writer, frame), len(frame))
            os.close(writer)
            held = (reader, d1_reader, d1_writer)
            states = tuple(pipe_state(fd) for fd in held)

            receive = getattr(APP, "_read_owned_h4_summary", lambda *_args, **_kwargs: None)
            actual_read, actual_fdopen = os.read, os.fdopen

            def require_pipe(fd):
                if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                    refused_boundary()

            def pipe_read(fd, amount):
                require_pipe(fd)
                return actual_read(fd, amount)

            def pipe_fdopen(fd, *args, **kwargs):
                require_pipe(fd)
                return actual_fdopen(fd, *args, **kwargs)

            with ExitStack() as fences:
                for owner, member in ((APP, "interactive_run"), (IDENTITY, "run_as_operator"),
                                      (IDENTITY, "exec_as_operator"), (etc_hosts, "update_managed_hosts"),
                                      (etc_hosts, "update_managed_hosts_with_outcomes")):
                    fences.enter_context(mock.patch.object(owner, member, new=refused_boundary))
                fences.enter_context(mock.patch.object(
                    APP, "subprocess", SimpleNamespace(Popen=refused_boundary, run=refused_boundary)))
                if case in ("old-locator", "wrong-uid"):
                    # An old locator cannot open any payload; wrong UID may
                    # inspect fstat but must not read the first payload byte.
                    for owner, member in ((builtins, "open"), (io, "open")):
                        fences.enter_context(mock.patch.object(owner, member, new=refused_boundary))
                    fences.enter_context(mock.patch.object(os, "read", new=pipe_read))
                    fences.enter_context(mock.patch.object(os, "fdopen", new=pipe_fdopen))
                    if case == "old-locator":
                        fences.enter_context(mock.patch.object(os, "open", new=refused_boundary))
                observed = receive(reader, child_rc=child_rc, expected_path=current,
                                   expected_uid=receiver_uid, expected_project=project,
                                   expected_run_id=run_id, expected_inventory=inventory)

            self.assertEqual(tuple(pipe_state(fd) for fd in held), states)
            self.assertEqual(os.read(d1_reader, 2), b"{}", "H4 must never consume the separate D1 pipe")
            self.assertEqual(current.read_bytes(), raw)
            self.assertEqual(previous.read_bytes(), raw)
            if qualified is None:
                self.assertIsNone(observed)
            else:
                self.assertIs(type(observed), frozenset, "current receipt did not qualify")
                self.assertEqual(observed, frozenset((first, second) if qualified == "both" else (first,)))
                self.assertEqual(os.read(reader, 1), b"", "consume exactly one path-only frame")

    def test_h4_receiver_binds_current_independent_inputs_and_qualified_completion(self):
        # H4/OD-8 WP-2 :376–383. This tests only the private descriptor
        # reader, not how a real parent obtains its immutable expectations.
        for child_rc, result, qualified in ((0, "SUCCESS", "both"), (2, "INCOMPLETE", "verified-only")):
            with self.subTest(child_rc=child_rc):
                self._probe_h4_received_summary(child_rc=child_rc, result=result, qualified=qualified)

    def test_h4_receiver_refuses_replay_drift_and_unqualified_status(self):
        for case in ("old-locator", "wrong-uid", "foreign-project", "stale-run",
                     "master_sha256", "subset_sha256", "inventory-not-compared", "plan",
                     "boolean-schema", "duplicate-project", "duplicate-record-field", "truthy-only"):
            with self.subTest(case=case):
                self._probe_h4_received_summary(case=case)
        for child_rc, result in ((0, "INCOMPLETE"), (2, "SUCCESS"),
                                 (1, "SUCCESS"), (75, "SUCCESS"), (130, "SUCCESS")):
            with self.subTest(child_rc=child_rc, result=result):
                self._probe_h4_received_summary(child_rc=child_rc, result=result)

    def test_h4_private_handoff_owns_current_path_pipe_and_intersects_verified_names(self):
        import hashlib

        from test_cases.native_cpld_physical_io import owned_test_root
        from tools import etc_hosts

        inventory = {
            "status": "compared",
            "subset_sha256": hashlib.sha256(b"owned subset witness").hexdigest(),
            "master_sha256": hashlib.sha256(b"owned master witness").hexdigest(),
        }
        project = "synthetic-h4-owned"
        approved, outside = "leaf-current.example.test", "outside-selection.example.test"
        invoke = getattr(APP, "_run_owned_h4_handoff", lambda *_args, **_kwargs: (0, None))
        terminal = []

        def denied(*_args, **_kwargs):
            self.fail("owned H4 handoff attempted an outside process, device, or hosts publication")

        def fd_identity(fd):
            info = os.fstat(fd)
            return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)

        for case in ("current", "partial", "old-path", "rebound-dir", "child-denied", "launch-error"):
            with self.subTest(case=case), tempfile.TemporaryDirectory(
                    prefix="h4-owned-parent-", dir=owned_test_root()) as temp, ExitStack() as scopes:
                root = Path(temp)
                self.assertEqual(root.resolve(strict=True), root)
                old_parent = root / "earlier"
                old_parent.mkdir(mode=0o700)
                d1_reader, d1_writer = os.pipe()
                for fd in (d1_reader, d1_writer):
                    scopes.callback(os.close, fd)
                marker = b"{}"
                self.assertEqual(os.write(d1_writer, marker), len(marker))
                d1_stamp = fd_identity(d1_reader)
                launch_calls = []

                def launch(*, summary_path, run_id, summary_fd, pass_fds):
                    launch_calls.append((summary_path, run_id, summary_fd))
                    self.assertEqual(summary_path.parent.parent, root)
                    self.assertEqual(summary_path.name, "summary.json")
                    self.assertFalse(summary_path.exists())
                    parent = summary_path.parent.lstat()
                    self.assertEqual((parent.st_uid, stat.S_IMODE(parent.st_mode)),
                                     (os.geteuid(), 0o700))
                    self.assertEqual(pass_fds, (d1_reader, summary_fd))
                    self.assertNotEqual(fd_identity(summary_fd), d1_stamp)
                    self.assertEqual(fcntl.fcntl(summary_fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_WRONLY)
                    self.assertFalse(os.get_blocking(summary_fd))
                    self.assertRegex(run_id, r"^[0-9a-f]{32}$")
                    if case == "launch-error":
                        raise OSError("synthetic handoff launch error")
                    evidence = {
                        "schema_version": APP.RESULT_SCHEMA_VERSION, "project": project,
                        "mode": "APPLY", "result": "INCOMPLETE" if case == "partial" else "SUCCESS",
                        "run_id": run_id, "inventory_check": dict(inventory),
                        "records": {
                            "approved": {"hostname": approved, "verified_complete": True},
                            "unselected": {"hostname": outside, "verified_complete": True},
                        },
                    }
                    receipt = old_parent / "summary.json" if case == "old-path" else summary_path
                    if case == "rebound-dir":
                        summary_path.parent.rename(root / "displaced")
                        summary_path.parent.mkdir(mode=0o700)
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                    with os.fdopen(os.open(receipt, flags, 0o600), "wb") as body:
                        body.write((json.dumps(evidence, indent=2) + "\n").encode())
                    self.assertTrue(APP._emit_owned_h4_apply_summary(
                        receipt, evidence=evidence, writer_fd=summary_fd))
                    return {"partial": 2, "child-denied": 75}.get(case, 0)

                for target, name in ((APP, "interactive_run"), (IDENTITY, "run_as_operator"),
                                     (IDENTITY, "exec_as_operator"), (etc_hosts, "update_managed_hosts")):
                    scopes.enter_context(mock.patch.object(target, name, new=denied))
                created = []
                real_pipe = os.pipe

                def record_pipe():
                    endpoints = real_pipe()
                    created.append(endpoints)
                    return endpoints

                scopes.enter_context(mock.patch.object(APP.os, "pipe", side_effect=record_pipe))
                opts = dict(project=project, inventory=inventory, allowed_names=frozenset({approved}),
                            credentials_fd=d1_reader, launch=launch)
                if case == "launch-error":
                    with self.assertRaisesRegex(OSError, "synthetic handoff launch error"):
                        invoke(root, **opts)
                else:
                    result = invoke(root, **opts)
                    if case in {"current", "partial"}:
                        self.assertEqual((0 if case == "current" else 2, frozenset({approved})), result)
                    else:
                        self.assertEqual((75 if case == "child-denied" else 0, None), result)
                self.assertEqual(len(launch_calls), 1)
                receipt, run_id, writer = launch_calls[0]
                terminal.append((receipt, run_id))
                self.assertEqual(len(created), 1)
                self.assertEqual(created[0][1], writer)
                self.assertNotIn(created[0][0], (writer, d1_reader, d1_writer))
                for endpoint in created[0]:
                    with self.assertRaises(OSError) as closed:
                        os.fstat(endpoint)
                    self.assertEqual(closed.exception.errno, errno.EBADF)
                self.assertEqual(d1_stamp, fd_identity(d1_reader))
                self.assertEqual(os.read(d1_reader, 2), marker)
        self.assertEqual(len({run_id for _path, run_id in terminal}), 6)
        self.assertEqual(len({path for path, _id in terminal}), 6)

    def test_help_version_and_verify_worker_skip_identity(self):
        # Guide :982 step 1 and v3.1.2 guide WP-4 (:487 ff.): help and version never compute an
        # identity; O5 / guide :988: tools modules are not imported for them, nor by the -I -S worker.
        trace = []

        def no_tools(name):
            trace.append(name)
            raise AssertionError("tools import for help/version: " + name)

        with mock.patch.object(APP, "_import_tools", no_tools):
            for argv in (["-h"], ["--help"], ["--version"], ["-h", "--apply"], ["--he", "--apply"]):
                with self.subTest(argv=argv):
                    run = self.run_entry(argv, play_as=mock.patch.object(IDENTITY, "resolve_operator",
                                                                         side_effect=AssertionError("identity"))
                                         )
                    self.assertEqual([], run.started)
                    self.assertNotIn("Traceback", run.err)
                    if "--apply" in argv:
                        # Mixed help skips the pre-lock parse and goes straight into the guard (:982).
                        self.assertEqual(["guard", "main"], run.events)
        self.assertEqual([], trace)
        # Separate processes, recorded by the interpreter's own import trace (-X importtime).
        with tempfile.TemporaryDirectory(prefix="wp9-skip-") as folder:
            environment = {"PATH": os.defpath, "LC_ALL": "C", "LANG": "C", "HOME": folder,
                           "TMPDIR": os.environ["HTTP_TEST_OWNED_ROOT"],
                           "HTTP_TEST_OWNED_ROOT": os.environ["HTTP_TEST_OWNED_ROOT"]}
            for options, stdin in ((["-I", "-S"], ["--_verify-password"]), ([], ["--help"]),
                                   ([], ["-h"]), ([], ["--version"])):
                with self.subTest(argv=stdin):
                    done = subprocess.run([sys.executable, *options, "-B", "-X", "importtime", str(INITIAL),
                                           *stdin], input=b"", capture_output=True, cwd=folder,
                                          env=environment, timeout=120, check=False)
                    imported = [line.rsplit("|", 1)[-1].strip() for line in
                                done.stderr.decode("utf-8", "replace").splitlines() if "|" in line]
                    self.assertTrue(imported, "the import trace was recorded")
                    self.assertFalse([name for name in imported if name.split(".")[0] in ("tools", "yaml")
                                      or name in ("operator_identity", "project_contract")])
                    self.assertEqual(2 if stdin == ["--_verify-password"] else 0, done.returncode)
            self.assertEqual([], list(Path(folder).iterdir()))

    def test_no_project_runs_unchanged(self):
        # Guide :983 step 2; v3.1.2 guide :515 (project None: no check, unchanged); v3.1.1 guide :700-707.
        calls = []
        patch, projects = play(euid=0, owner=U, sudo=U)
        with mock.patch.object(CONTRACT, "active_project_dir",
                               lambda root: calls.append(Path(root).resolve()) or None):
            run = self.run_entry(["--plan"], play_as=patch)
        self.assertEqual(0, run.code, run.err)
        self.assertEqual([ROOT], calls, "the repository root's pointer is read once")
        self.assertEqual([], projects, "no project: no identity")
        self.assertEqual([], run.started)
        self.assertEqual(["guard", "main"], run.events)
        # A Leaf directory or a desktop copy is not the repository layout: no pointer, no identity.
        for layout in ("leaf", "desktop"):
            with self.subTest(layout=layout), tempfile.TemporaryDirectory(prefix="wp9-" + layout + "-") as folder:
                copy = Path(folder).resolve() / "initial-setup.py"
                copy.write_bytes(INITIAL.read_bytes())
                if layout == "leaf":
                    (copy.parent / "tools").mkdir()
                app = load_script(f"initial_setup_operator_reexec_{layout}_{os.getpid()}", copy)
                trace = []
                events = []

                @contextmanager
                def guard():
                    events.append("guard")
                    yield 99

                with mock.patch.object(sys, "argv", [str(copy), "--plan"]), \
                     mock.patch.object(app, "_import_tools", lambda name: trace.append(name)), \
                     mock.patch.object(app, "_runtime_instance_guard", guard), \
                     mock.patch.object(app, "_standalone_main_with_report_cleanup",
                                       lambda: events.append("main") or 0), \
                     redirect_stderr(io.StringIO()):
                    self.assertEqual(0, app._guarded_main())
                self.assertEqual([], trace)
                self.assertEqual(["guard", "main"], events)

    def invalid_pointers(self, day0: Path):
        """The three ways a pointer exists but selects no project (v3.1.2 guide :516)."""
        pointer = day0 / "activate-project"
        yield "not a link", lambda: pointer.write_text("site-a\n")
        yield "not a plain name", lambda: os.symlink("template", pointer)
        yield "no such directory", lambda: os.symlink("site-missing", pointer)

    def test_invalid_pointer_exits_2_without_fallback(self):
        # Guide :983 step 2 and :987 (wrapped as SetupError with the original text, exit 2 before the
        # guard); v3.1.2 guide :516 (http dev: an invalid pointer is never let through as None);
        # tools/project_contract.py::active_project_dir :1556-1591@v3.1.1 docstring.
        with tempfile.TemporaryDirectory(prefix="wp9-pointer-") as folder:
            tree = Path(folder).resolve()
            day0 = tree / "DAY0-Prepare"
            day0.mkdir()
            for reason, make in self.invalid_pointers(day0):
                with self.subTest(reason=reason):
                    pointer = day0 / "activate-project"
                    if os.path.lexists(pointer):
                        pointer.unlink()
                    make()
                    with self.assertRaises(CONTRACT.ActiveProjectPointerError) as expected:
                        ACTIVE(tree)
                    calls = []
                    patch, projects = play(euid=0, owner=U, sudo=U)
                    with mock.patch.object(CONTRACT, "active_project_dir",
                                           lambda root: calls.append(Path(root).resolve()) or ACTIVE(tree)):
                        run = self.run_entry(["--plan"], play_as=patch)
                    self.assertEqual(2, run.code)
                    self.assertIn(str(expected.exception), run.err)
                    self.assertEqual([ROOT], calls)
                    self.assertEqual([], run.events, "no guard, no main: not run as 'no project'")
                    self.assertEqual([], run.started)
                    self.assertEqual([], projects)

    def test_explicit_project_dir_never_reads_pointer(self):
        # v3.1.2 guide :516 「显式传项目的调用方不经指针」; guide :983 step 2.
        with tempfile.TemporaryDirectory(prefix="wp9-explicit-") as folder:
            project = Path(folder).resolve()
            patch, projects = play(euid=U.pw_uid, owner=U)
            with mock.patch.object(CONTRACT, "active_project_dir",
                                   side_effect=AssertionError("pointer read although --project-dir was given")):
                run = self.run_entry(["--project-dir", str(project), "--plan"], play_as=patch)
            self.assertEqual(0, run.code, run.err)
            self.assertEqual([project], [Path(item).resolve() for item in projects])
            self.assertEqual(["guard", "main"], run.events, "U on U's project runs here")
            self.assertEqual([], run.started)

    def test_root_parent_marker_never_reexecs(self):
        # v3.1.2 已定 2 (落地记录.md:1614; v3.1.2 guide :529-530): a process that sees the marker never re-runs.
        with tempfile.TemporaryDirectory(prefix="wp9-marker-") as folder:
            project = Path(folder).resolve()
            patch, projects = play(euid=0, owner=U)
            run = self.run_entry(["--project-dir", str(project), "--plan"], play_as=patch,
                                 environ={MARKER: "1"})
        self.assertEqual(0, run.code, run.err)
        self.assertEqual(1, len(projects), "the identity is still computed")
        self.assertIn("操作员：" + U.pw_name, run.err, "the identity line (guide :1049)")
        self.assertEqual([], run.started)
        self.assertEqual(["guard", "main"], run.events)

    def test_parent_never_takes_runtime_guard(self):
        # v3.1.2 guide :1427 (the parent does not take the runtime guard); guide :987.
        with tempfile.TemporaryDirectory(prefix="wp9-guard-") as folder:
            project = Path(folder).resolve()
            for sudo in (U, None):
                with self.subTest(sudo=bool(sudo)):
                    patch, _projects = play(euid=0, owner=U, sudo=sudo)
                    run = self.run_entry(["--project-dir", str(project), "--plan"], play_as=patch,
                                         guard=mock.Mock(side_effect=AssertionError("parent took the guard")))
                    self.assertEqual(0, run.code, run.err)
                    self.assertEqual(1, len(run.started))
                    self.assertEqual([], run.events)

    def test_refusal_names_owner_current_and_fix_and_exits_2(self):
        # 问题文档 :351 (owner 10-27 「身份一致」); v3.1.2 guide :510-511 (V directly, V + sudo: refuse);
        # guide :984 (the message names the owner, the current user and the ways out), :987 (exit 2
        # before the runtime guard; the __main__ block is unchanged).
        with tempfile.TemporaryDirectory(prefix="wp9-refuse-") as folder:
            project = Path(folder).resolve()
            for euid, sudo in ((V.pw_uid, None), (0, V)):
                with self.subTest(sudo=bool(sudo)):
                    patch, _projects = play(euid=euid, owner=U, sudo=sudo)
                    run = self.run_entry(["--project-dir", str(project), "--plan"], play_as=patch)
                    self.assertEqual(2, run.code)
                    self.assertIn(U.pw_name, run.err)
                    self.assertIn(V.pw_name, run.err)
                    self.assertIn(f"请以 {U.pw_name} 运行" if sudo is None else f"请切换到 {U.pw_name} 运行", run.err)
                    self.assertEqual([], run.events)
                    self.assertEqual([], run.started)

    def test_keyboard_interrupt_at_password_prompt_exits_2(self):
        # Table 6-1 row 11 (O4 adopts v15's mapping: Ctrl-C at a password prompt becomes a SetupError
        # "...cancelled", v15 :389-390, and the run ends 2).  Both hidden prompts of the IB target.
        with tempfile.TemporaryDirectory(prefix="wp9-prompt-") as folder:
            root = Path(folder).resolve()
            (root / "01-global.yaml").write_text(_global_text(), encoding="utf-8")
            for interrupted in (1, 2):
                with self.subTest(prompt=interrupted):
                    answers = iter([secret("target")] * (interrupted - 1))

                    def prompt(_text=""):
                        try:
                            return next(answers)
                        except StopIteration:
                            raise KeyboardInterrupt from None

                    cancelled = None
                    with mock.patch.object(getpass, "getpass", side_effect=prompt), \
                         redirect_stdout(io.StringIO()):
                        policy = APP.ProjectPasswordPolicy(root / "01-global.yaml", "admin")
                        try:
                            policy.password()
                        except APP.SetupError as error:
                            cancelled = error
                        except KeyboardInterrupt:
                            self.fail("Ctrl-C at the prompt escaped as KeyboardInterrupt")
                    self.assertIsNotNone(cancelled)
                    self.assertRegex(str(cancelled), r"cancelled$")
            # I039 now obtains the project candidate before trying the initial credential.
            # Ctrl-C at that real --apply prompt must still write nothing and end 2.
            world = _MainWorld(self, root, expired=True)
            prompts = []

            def interrupted_prompt(text=""):
                prompts.append(text)
                raise KeyboardInterrupt

            code = world.run_guarded(["--apply", "--yes"], getpass_side_effect=interrupted_prompt)
            self.assertEqual(2, code, world.err)
            self.assertEqual(1, len(prompts), "the target prompt was reached and interrupted once")
            self.assertEqual([], world.reads, "cancelled project-first admission must not try the IB")
            self.assertEqual([], world.writes)
            self.assertEqual(["guard"], world.guard_events)

    def test_parent_exit_code_follows_child(self):
        # Development plan §3 H4; v3.1.2 guide :528 (M6: the child's exit code, 128 + n on signal n);
        # v15 main :5875 (0 SUCCESS, 1 FAILED, 2 INCOMPLETE or entry error); 75 the guard is busy.
        with tempfile.TemporaryDirectory(prefix="wp9-codes-") as folder:
            project = Path(folder).resolve()
            for child_code, expected in ((0, 0), (1, 1), (2, 2), (75, 75), (-15, 143)):
                with self.subTest(child=child_code):
                    patch, _projects = play(euid=0, owner=U, sudo=U)
                    run = self.run_entry(["--project-dir", str(project), "--plan"], play_as=patch,
                                         child_code=child_code)
                    self.assertEqual(expected, run.code)
                    self.assertEqual(1, len(run.started))
                    self.assertEqual([], run.events)


def _global_text() -> str:
    target_hash = "$" + "6$PUBLICsalt$" + "A" * 86
    return ("schema_version: 2\ncommon:\n  switch:\n    system:\n"
            "      config:\n        auto-save:\n          state: enabled\n"
            "switches:\n- ib:\n    system:\n      aaa:\n        user:\n"
            "          admin:\n            password: {}\n").format(json.dumps(target_hash))


JUMP = "example-oob-leaf01"
IB = "example-ib001"
FACTORY = secret("factory")
AUTH_RE = re.compile(r"__HTTP_IB_AUTH_([0-9a-f]{32})_(auth-probe-readonly|password-change|post-change-read)__=BEGIN")
FRAME_RE = re.compile(r"__HTTP_IB_BEGIN_([0-9a-f]{32})__")
EXPIRY = "\nYou are required to change your password immediately.\n"
CONFIGURED = ("nv set system config auto-save state enabled\nnv set system ztp config-save enabled\n"
              "nv set interface eth0 ipv4 address 192.0.2.10/24\nnv set interface eth0-1 ipv4 gateway 192.0.2.1\n"
              "nv set interface eth0-1 link state up\nnv set interface eth0-1 type eth\n"
              f"nv set system hostname {IB}\nnv set system dns server 192.0.2.53\n"
              "nv set system ntp server 192.0.2.123 state enabled\nnv set system date-time timezone Etc/UTC\n")


class _MainWorld:
    """One IB behind one OOB Leaf for a real main(); only SSH, the clock and the prompts are replaced.

    Modelled on test_initial_setup_offline_main.py (not imported): the fake Leaf answers the v15
    snapshot reads; the fake IB answers the strict authentication read as a DEV phase session
    through the real responder, or a v15 password-only framed read.  Any other device command is a
    write and is recorded.
    """

    def __init__(self, test, root: Path, *, app=APP, script=INITIAL, expired=False) -> None:
        self.test, self.root, self.app, self.script, self.expired = test, root, app, script, expired
        self.writes, self.guard_events, self.reads = [], [], []
        self.err = ""
        # WP-8 table 8-1 (guide :923): --project-dir reads the project's own neutral defaults here.
        neutral = root / "infiniband/bringup/xdr-initial-setup/infra-neutral.conf"
        neutral.parent.mkdir(parents=True, exist_ok=True)
        neutral.write_text("DNS=192.0.2.53\nNTP=192.0.2.123\nTIMEZONE=Etc/UTC\n")
        with (root / "ib.csv").open("w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["hostname", "type", "eth0_ip", "netmask", "eth0_gw", "eth0_mac"])
            writer.writerow([IB, "ib", "192.0.2.10", "24", "192.0.2.1", "02:00:00:00:00:0a"])
            writer.writerow([JUMP, "eth_jump", "198.51.100.10", "", "", ""])
        if script == INITIAL:
            (root / "02-devices_config.csv").write_bytes((root / "ib.csv").read_bytes())
        (root / "p2p.dot").write_text(f'"{IB}":"eth0" -- "{JUMP}":"swp1"\n')

    def argv(self, *extra):
        root = self.root
        mode = [] if "--execution-mode" in extra else ["--execution-mode", "management"]
        return [str(self.script), "--project-dir", str(root), "--ib-csv", str(root / "ib.csv"),
                "--p2p", str(root / "p2p.dot"), "--target-cache", str(root / "tasks.json"),
                "--report", str(root / "report.log"), "--snapshot-dir", str(root / "snapshots"),
                *mode, *extra]

    @staticmethod
    def ethernet(_device, _user, _password, command, _timeout, **_kwargs):
        command = tuple(command)
        answers = {
            ("hostname",): JUMP + "\n",
            ("nv", "show", "interface"): "swp1 up up\n",
            ("ip", "-d", "link", "show"): (
                "1: swp1: <UP> mtu 1500 master br_default\n40: br_default: <UP> mtu 1500\n"
                "    bridge forward_delay 1500 vlan_filtering 1\n"
                "41: ib-mgmt1000@br_default: <UP> mtu 1500 master oob\n"
                "    vlan protocol 802.1Q id 1000 <REORDER_HDR>\n"),
            ("bridge", "fdb", "show"): "02:00:00:00:00:0a dev swp1 vlan 1000 master br_default\n",
            ("bridge", "vlan", "show"): "port vlan-id\nswp1 1000 PVID Egress Untagged\n",
            ("ip", "neighbor"): "fe80::ff:fe00:a dev ib-mgmt1000 lladdr 02:00:00:00:00:0a REACHABLE\n",
            ("ip", "-j", "address", "show"): json.dumps([{
                "ifname": "ib-mgmt1000", "flags": ["BROADCAST", "MULTICAST", "UP"], "operstate": "UP",
                "addr_info": [{"family": "inet", "local": "192.0.2.1", "prefixlen": 24, "scope": "global"},
                              {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]}]),
            ("ifquery", "ib-mgmt1000"): "iface ib-mgmt1000\n    vrf oob\n",
        }
        if command not in answers:
            raise AssertionError("Unexpected OOB command: " + repr(command))
        return answers[command]

    def session(self, responder):
        app = self.app
        phase = getattr(responder, "_phase", None)
        reader, writer = os.pipe()
        state = {"output": ""}

        def feed(text):
            state["output"] += text
            if phase is not None:
                phase.observe(state["output"])
            reply = responder(app.strip_ansi(state["output"]))
            if getattr(responder, "password_change_blocked", False):
                if phase is not None:
                    phase.cancel_requested = True
                return "\x03"
            if reply is not None and phase is not None:
                phase.write_reply(writer, reply, responder, time.monotonic() + 60)
                os.read(reader, 65536)
            return reply

        def result(code):
            os.close(reader)
            os.close(writer)
            return app.SessionResult(app.strip_ansi(state["output"]), code, password_change_required=bool(
                getattr(responder, "password_change_blocked", False)))

        return feed, result

    def transport(self, argv, responder, _timeout, **_kwargs):
        text = " ".join(argv)
        auth, frame = AUTH_RE.search(text), FRAME_RE.search(text)
        peer = re.search(r"admin@\[?(fe80::[0-9a-f:]+)", text)
        if peer is None:
            self.writes.append(text)
            raise AssertionError("Unexpected SSH destination: " + text)
        self.test.assertEqual("fe80::ff:fe00:a", peer.group(1), "only the PUBLIC CSV-derived LL is modelled")
        feed, result = self.session(responder)
        if auth is not None:
            nonce, operation = auth.groups()
            end = f"__HTTP_IB_AUTH_{nonce}_{operation}__=EXIT:"
            if operation != "auth-probe-readonly":
                result(255)
                self.writes.append(operation)
                raise AssertionError("Unexpected IB phase: " + operation)
            self.reads.append(operation)
            feed(f"\n__HTTP_IB_AUTH_{nonce}_{operation}__=BEGIN\n")
            if feed(f"admin@{peer.group(1)}'s password: ") != FACTORY:
                feed(f"\nadmin@{peer.group(1)}: Permission denied (password).\n{end}255\n")
                return result(255)
            if self.expired:
                feed(EXPIRY)
                feed("(current) UNIX password: ")
                return result(1)
            feed(f"\n__HTTP_IB_BEGIN_{nonce}__\n{CONFIGURED}__HTTP_IB_END_{nonce}__=0\n{end}0\n")
            return result(0)
        identity_payload = None
        if frame is not None:
            nonce = frame.group(1)
            for command, payload in (
                ("ip addr show eth0", "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
                 "    link/ether 02:00:00:00:00:0a brd ff:ff:ff:ff:ff:ff\n"
                 "    inet 192.0.2.10/24 scope global eth0\n"),
                ("ip route", "default via 192.0.2.1 dev eth0\n"),
                # U4 (v3.1.6 D1d, guide 8.11): the closed Linux hostname read after the NVUE
                # hostname is verified; this healthy device's Linux name is its NVUE hostname.
                ("hostname", IB + "\n"),
            ):
                program = ('printf "\\n__HTTP_IB_BEGIN_' + nonce + '__\\n"; ' + command
                           + '; task_rc=$?; printf "\\n__HTTP_IB_END_' + nonce
                           + '__=%s\\n" "$task_rc"; exit "$task_rc"')
                if program in text:
                    identity_payload = payload
        if frame is None or not (identity_payload is not None or "nv show system ztp" in text
                                 or "nv config show -o commands" in text):
            result(255)
            self.writes.append(text)
            raise AssertionError("Unexpected IB command: " + text)
        self.reads.append(text)
        if responder(f"admin@{peer.group(1)}'s password: ") != FACTORY:
            raise AssertionError("the IB read must answer with the selected IB credential")
        payload = (identity_payload if identity_payload is not None else
                   "service disabled\nstatus aborted\nconfig-save enabled enabled\n"
                   if "nv show system ztp" in text else CONFIGURED)
        nonce = frame.group(1)
        result(0)
        return self.app.SessionResult(f"__HTTP_IB_BEGIN_{nonce}__\n{payload}__HTTP_IB_END_{nonce}__=0\n", 0)

    def run_guarded(self, extra, *, getpass_side_effect=None, more=()):
        """The real _guarded_main and main(); the runtime guard is a private recorder."""
        app = self.app
        home = self.root / "home"
        home.mkdir(exist_ok=True)

        @contextmanager
        def guard():
            self.guard_events.append("guard")
            yield 99

        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", self.argv(*extra)))
            stack.enter_context(mock.patch.object(app, "REPORT_HANDLE", None))
            stack.enter_context(mock.patch.object(app, "_runtime_instance_guard", guard))
            stack.enter_context(mock.patch.dict(os.environ, {"HOME": str(home)}))
            os.environ.pop(MARKER, None)
            stack.enter_context(mock.patch.object(Path, "home", return_value=home))
            stack.enter_context(mock.patch.object(app, "probe_ethernet_key", return_value="key"))
            stack.enter_context(mock.patch.object(app, "_new_jump_sessions", legacy_jump_sessions_factory(app)))
            stack.enter_context(mock.patch.object(app, "run_on_ethernet", side_effect=self.ethernet))
            stack.enter_context(mock.patch.object(app, "interactive_run", side_effect=self.transport))
            stack.enter_context(mock.patch.object(app.subprocess, "run",
                                                  side_effect=AssertionError("External commands forbidden")))
            stack.enter_context(mock.patch.object(app.time, "sleep", return_value=None))   # guide :173
            stack.enter_context(mock.patch.object(app, "resolve_initial_ib_password", return_value=FACTORY))
            stack.enter_context(mock.patch.object(
                getpass, "getpass",
                side_effect=getpass_side_effect or AssertionError("No password prompt expected")))
            stack.enter_context(mock.patch.object(builtins, "input",
                                                  side_effect=AssertionError("No authorization prompt expected")))
            for patch in more:
                stack.enter_context(patch)
            out = stack.enter_context(redirect_stdout(io.StringIO()))
            err = stack.enter_context(redirect_stderr(io.StringIO()))
            try:
                code = app._guarded_main()
            except SystemExit as exc:
                code = exc.code
            except KeyboardInterrupt:
                code = "KeyboardInterrupt escaped the entry"
            finally:
                if app.REPORT_HANDLE is not None:
                    app.REPORT_HANDLE.close()
            self.err = err.getvalue() + out.getvalue()
        return code


class _ImportRecorder(importlib.abc.MetaPathFinder):
    """Fails and records any import of the names a Leaf directory must never need (O5, DEV README :275)."""

    FORBIDDEN = ("yaml", "tools.project_contract", "tools.operator_identity", "tools.inventory_subset",
                 "tools.etc_hosts", "tools.h4_host_role", "tools.ztp_service_runtime")

    def __init__(self) -> None:
        self.hits = []

    def find_spec(self, fullname, path=None, target=None):
        if fullname in self.FORBIDDEN or fullname.startswith("yaml."):
            self.hits.append(fullname)
            raise ImportError("forbidden on a Leaf directory: " + fullname)
        return None


class LeafLayoutImportTests(unittest.TestCase):
    """O5's two fixed layouts at run time (guide :258, WP-5 :656-674)."""

    @contextmanager
    def fresh_tools(self):
        """Forget every loaded tools/yaml module for one block, so each import really happens."""
        with mock.patch.dict(sys.modules):
            for name in [name for name in sys.modules
                         if name == "tools" or name.startswith(("tools.", "yaml"))
                         or name in ("operator_identity", "project_contract")]:
                del sys.modules[name]
            yield

    def leaf(self, folder: Path, *, modules=("device_identity", "credentials_fd", "login_path", "hostname_ranges")):
        script = folder / "initial-setup.py"
        script.write_bytes(INITIAL.read_bytes())
        (folder / "tools").mkdir()
        for name in modules:
            (folder / "tools" / (name + ".py")).write_bytes((ROOT / "tools" / (name + ".py")).read_bytes())
        return script

    def test_leaf_layout_never_imports_project_contract_or_yaml(self):
        # DEV README :275 (an OOB Leaf's P2 needs no local YAML or PyYAML); O5 (operator_identity and
        # project_contract only from the repository; a direct run already has the script directory as
        # sys.path[0], so nothing is added).
        with tempfile.TemporaryDirectory(prefix="wp9-leaf-") as raw:
            folder = Path(raw).resolve()
            script = self.leaf(folder)
            app = load_script(f"initial_setup_operator_reexec_leaf_import_{os.getpid()}", script)
            world = _MainWorld(self, folder, app=app, script=script)
            # A real management-layout P1, not the Leaf copy, performs M4 and mints v6.
            management = _MainWorld(self, folder)
            self.assertEqual(0, management.run_guarded(("--generate-json",)), management.err)
            cache = json.loads((folder / "tasks.json").read_text())
            self.assertEqual(6, cache["version"])
            self.assertEqual("compared", cache["inventory_check"]["status"])
            self.assertEqual({"status", "subset_sha256", "master_sha256"}, set(cache["inventory_check"]))
            (folder / "02-devices_config.csv").unlink()
            self.assertFalse((folder / "tools" / "inventory_subset.py").exists())
            leaf_mode = ("--execution-mode", "ethernet", "--local-ethernet-hostname", JUMP)
            host = (mock.patch.object(app.socket, "gethostname", return_value=JUMP),
                    mock.patch.object(app.socket, "getfqdn", return_value=JUMP))
            reader, writer = os.pipe()
            os.write(writer, json.dumps({"jump_passwords": {JUMP: secret("leaf")},
                                         "nvos_initial_password": FACTORY}).encode())
            os.close(writer)
            # The Leaf reads the management server's qualified cache without a local master.
            self.assertFalse((folder / "02-devices_config.csv").exists())
            runs = (("help", ("--help",)), ("check-only", leaf_mode),
                    ("credentials-fd", (*leaf_mode, "--credentials-fd", str(reader))))
            for label, extra in runs:
                with self.subTest(run=label), self.fresh_tools():
                    recorder = _ImportRecorder()
                    before = list(sys.path)
                    with mock.patch.object(sys, "path", [str(folder), *before]), \
                         mock.patch.object(sys, "meta_path", [recorder, *sys.meta_path]), \
                         mock.patch.object(app, "_TOOLS_ROOT", None):
                        code = world.run_guarded(extra, more=host)
                        path_after = list(sys.path)
                        identity_file = getattr(sys.modules.get("tools.device_identity"), "__file__", None)
                    self.assertEqual([], recorder.hits)
                    self.assertEqual([str(folder), *before], path_after, "sys.path gained nothing")
                    if label == "help":
                        self.assertEqual(0, code)
                    else:
                        self.assertIn(code, (0, 2), world.err)
                        self.assertTrue(world.reads, "the read-only check reached the IB read\n" + world.err)
                        self.assertEqual([], world.writes)
                    if label == "credentials-fd":
                        self.assertIsNotNone(identity_file)
                        self.assertEqual(folder / "tools", Path(identity_file).resolve().parent)

    def test_repository_layout_inserts_root_once_and_uses_package_names(self):
        # O5 steps 1-5: the repository root goes on sys.path once (not when already there); package
        # names only; one module object per process; only the white list; reserved names import.
        app = load_script(f"initial_setup_operator_reexec_repository_{os.getpid()}", INITIAL)
        for present in (True, False):
            with self.subTest(root_already_on_path=present), self.fresh_tools():
                stripped = [entry for entry in sys.path if Path(entry or ".").resolve() != ROOT]
                start = [str(ROOT), *stripped] if present else stripped
                with mock.patch.object(sys, "path", list(start)), \
                     mock.patch.object(app, "_TOOLS_ROOT", None):
                    preloaded = __import__("tools.device_identity", fromlist=["short_key"]) if present else None
                    first = app._import_tools("tools.device_identity")
                    second = app._import_tools("tools.device_identity")
                    reserved = [app._import_tools(name) for name in ("tools.inventory_subset",
                                                                      "tools.hostname_ranges")]
                    roots = [entry for entry in sys.path if Path(entry or ".").resolve() == ROOT]
                    with self.assertRaises(app.SetupError):
                        app._import_tools("tools.sync-code")
                self.assertEqual(1, len(roots))
                self.assertIs(first, second)
                if preloaded is not None:
                    self.assertIs(preloaded, first)
                self.assertEqual("tools.device_identity", first.__name__)
                self.assertEqual(ROOT / "tools", Path(first.__file__).resolve().parent)
                self.assertEqual(["tools.inventory_subset", "tools.hostname_ranges"],
                                 [module.__name__ for module in reserved])

    def test_h4_tools_accept_exact_repository_sources_and_reject_each_on_leaf(self):
        names = ("etc_hosts", "h4_host_role", "ztp_service_runtime")
        with self.fresh_tools():
            repo = load_script("h4_repo_tool_origins", INITIAL)
            for name in names:
                with self.subTest(layout="repository", name=name):
                    module = repo._import_tools("tools." + name)
                    self.assertEqual(ROOT / "tools" / (name + ".py"), Path(module.__file__).resolve())
                    with mock.patch.object(module, "__file__", str(ROOT / "tools" / "device_identity.py")):
                        with self.assertRaisesRegex(repo.SetupError, "not loaded from"):
                            repo._import_tools("tools." + name)
        with tempfile.TemporaryDirectory(prefix="h4-leaf-tools-") as raw, self.fresh_tools():
            leaf = Path(raw).resolve()
            app = load_script("h4_leaf_tool_refusals", self.leaf(leaf, modules=names))
            recorder = _ImportRecorder()
            with mock.patch.object(sys, "meta_path", [recorder, *sys.meta_path]):
                for name in names:
                    with self.subTest(layout="leaf", name=name):
                        with self.assertRaisesRegex(app.SetupError, "not used from a Leaf"):
                            app._import_tools("tools." + name)
                        self.assertNotIn("tools." + name, sys.modules)
            self.assertEqual([], recorder.hits)

    def test_ambiguous_or_foreign_layout_refused_only_when_needed(self):
        # O5 step 1 (exactly one layout, never guessed) and step 3 (__file__ must be under the chosen
        # root); a run that needs no tools module is unaffected.
        with tempfile.TemporaryDirectory(prefix="wp9-ambiguous-") as raw:
            base = Path(raw).resolve()
            both = base / "both" / "infiniband" / "bringup" / "xdr-initial-setup"
            both.mkdir(parents=True)
            (base / "both" / "tools").mkdir()
            (base / "both" / "tools" / "device_identity.py").write_bytes(
                (ROOT / "tools" / "device_identity.py").read_bytes())
            neither = base / "neither"
            neither.mkdir()
            for label, folder in (("both", both), ("neither", neither)):
                with self.subTest(layout=label):
                    script = folder / "initial-setup.py"
                    script.write_bytes(INITIAL.read_bytes())
                    if label == "both":
                        self.leaf(folder, modules=("device_identity",))
                        script.write_bytes(INITIAL.read_bytes())
                    app = load_script(f"initial_setup_operator_reexec_{label}_{os.getpid()}", script)
                    with self.fresh_tools(), mock.patch.object(app, "_TOOLS_ROOT", None):
                        with self.assertRaises(app.SetupError):
                            app._import_tools("tools.device_identity")
                    with mock.patch.object(sys, "argv", [str(script), "--help"]), \
                         redirect_stdout(io.StringIO()) as out, \
                         mock.patch.object(app, "_runtime_instance_guard",
                                           side_effect=AssertionError("help takes no guard")):
                        with self.assertRaises(SystemExit) as stopped:
                            app._guarded_main()
                    self.assertEqual(0, stopped.exception.code)
                    self.assertIn("usage:", out.getvalue())
            # A plain package "tools" earlier on sys.path shadows the namespace package: refused.
            leaf_folder = base / "leaf"
            leaf_folder.mkdir()
            script = self.leaf(leaf_folder, modules=("device_identity",))
            app = load_script(f"initial_setup_operator_reexec_foreign_{os.getpid()}", script)
            foreign = base / "foreign"
            (foreign / "tools").mkdir(parents=True)
            (foreign / "tools" / "__init__.py").write_text("")
            (foreign / "tools" / "device_identity.py").write_text("FOREIGN = True\n")
            with self.fresh_tools(), mock.patch.object(sys, "path", [str(foreign), *sys.path]), \
                 mock.patch.object(app, "_TOOLS_ROOT", None):
                with self.assertRaises(app.SetupError):
                    app._import_tools("tools.device_identity")


if __name__ == "__main__":
    unittest.main()
