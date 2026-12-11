"""WP-A2 entry/runtime contract: independent literal expectations from r511 a–m.

No switch transport, runtime guard file, real operator exec or private input is used.
"""
from __future__ import annotations

import contextlib
import errno
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"
sys.path.insert(0, str(ROOT / "tools"))


def load_entry():
    spec = importlib.util.spec_from_file_location("a2_entry_contract", ENTRY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class EntryRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.entry = load_entry()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.project = Path(self.tmp.name) / "project"
        self.project.mkdir()

    def invoke(self, argv):
        out = io.StringIO()
        with mock.patch.object(self.entry, "_ask", side_effect=AssertionError("unexpected password")), \
                mock.patch("subprocess.run", side_effect=AssertionError("unexpected subprocess")):
            try:
                code = self.entry.run(argv, out=out)
            except Exception as error:
                self.fail("input rejection must return 2, not " + type(error).__name__)
        return code, out.getvalue()

    def without_yaml_child(self, mode, argv):
        # This is a real interpreter with site disabled, not a fake entry/parser.
        # The import hook makes absent PyYAML deterministic on any developer host.
        launcher = '''import importlib.util,runpy,sys
class NoYaml:
    def find_spec(self,fullname,path=None,target=None):
        if fullname.split('.')[0]=='yaml':
            raise ModuleNotFoundError('PyYAML intentionally unavailable',name=fullname)
sys.meta_path.insert(0,NoYaml())
def deny_external_effect(event,args):
    if event in ('subprocess.Popen','socket.connect','os.exec','os.system'):
        raise AssertionError('unexpected child external effect: '+event)
sys.addaudithook(deny_external_effect)
entry,mode,*arguments=sys.argv[1:]
sys.argv=[entry,*arguments]
if mode=='main':
    runpy.run_path(entry,run_name='__main__')
else:
    spec=importlib.util.spec_from_file_location('owned_no_yaml_entry',entry)
    app=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    raise SystemExit(app.run(arguments))
'''
        work = self.project / ('child-' + mode + '-' + str(len(list(self.project.iterdir()))))
        work.mkdir()
        home = work / 'home'
        home.mkdir()
        environment = {name: os.environ[name] for name in ('TMPDIR', 'HTTP_TEST_OWNED_ROOT')}
        environment.update(HOME=str(home), PATH='/usr/bin:/bin:/usr/sbin:/sbin', LANG='en_US.UTF-8')
        return subprocess.run([sys.executable, '-S', '-B', '-c', launcher, str(ENTRY), mode, *argv],
                              cwd=work, env=environment, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=15)

    def test_help_and_short_help_need_no_yaml_before_argparse(self):
        for mode in ('main', 'run'):
            for option in ('--help', '-h'):
                with self.subTest(mode=mode, option=option):
                    done = self.without_yaml_child(mode, [option])
                    self.assertEqual(done.returncode, 0, done.stderr)
                    for literal in ('usage: upgrade.py', '--project', '--plan', '--upgrade'):
                        self.assertTrue(literal in done.stdout, 'missing literal help field: ' + literal)
                    self.assertNotIn('Traceback', done.stderr)

    def test_version_needs_no_yaml_before_argparse(self):
        for mode in ('main', 'run'):
            with self.subTest(mode=mode):
                done = self.without_yaml_child(mode, ['--version'])
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(done.stdout, 'ibsw-upgrade 2026-10-23\n')   # v3.1.9 A6 (O6): no version in the name
                self.assertEqual(done.stderr, '')

    def test_direct_argument_validation_needs_no_yaml_or_project(self):
        # main's old default-pointer bootstrap is RV99-B, not changed here.
        done = self.without_yaml_child('run', ['--upgrade'])
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn('ERROR: --upgrade needs --yes', done.stderr)
        self.assertNotIn('Traceback', done.stderr)

    def test_real_invalid_pointer_stays_a_friendly_input_error(self):
        repository = self.project / 'repository'
        day0 = repository / 'DAY0-Prepare'
        day0.mkdir(parents=True)
        (day0 / 'activate-project').write_text('not a symlink\n')
        with mock.patch.object(self.entry, 'REPOSITORY', repository):
            code, text = self.invoke([])
        self.assertEqual(code, 2)
        self.assertIn('ERROR: DAY0-Prepare/activate-project is not a link:', text)
        self.assertNotIn('Traceback', text)
        self.assertEqual(sorted(path.name for path in day0.iterdir()), ['activate-project'])

    def test_no_active_project_fails_before_inputs(self):
        # O-A2-2/e: direct run(), not only main(), resolves the active pointer.
        import project_contract
        with mock.patch.object(project_contract, "active_project_dir", return_value=None) as active:
            code, text = self.invoke([])
        self.assertEqual(code, 2)
        self.assertIn("no active project", text.lower())
        active.assert_called_once_with(self.entry.REPOSITORY)
        self.assertEqual(list(self.project.iterdir()), [])

    def test_bad_pointer_is_a_friendly_input_error(self):
        import project_contract
        with mock.patch.object(project_contract, "active_project_dir",
                               side_effect=project_contract.ActiveProjectPointerError("pointer is invalid")):
            code, text = self.invoke([])
        self.assertEqual(code, 2)
        self.assertIn("ERROR:", text)
        self.assertIn("pointer is invalid", text)
        self.assertNotIn("Traceback", text)

    def test_missing_project_inputs_are_friendly_before_password(self):
        code, text = self.invoke(["--project", str(self.project), "--upgrade", "-y"])
        self.assertEqual(code, 2)
        self.assertIn("ERROR:", text)
        self.assertIn(str(self.project), text)
        self.assertNotIn("Traceback", text)
        self.assertFalse((self.project / "99-output-ib_nvl").exists())

    def test_argument_validation_precedes_project_lookup(self):
        import project_contract
        with mock.patch.object(project_contract, "active_project_dir",
                               side_effect=AssertionError("validation order")):
            code, text = self.invoke(["--upgrade"])
        self.assertEqual(code, 2)
        self.assertIn("--upgrade needs --yes", text)

    def _l1_own_reader(self, fd):
        opened = os.fstat(fd)

        def identity(info):
            return info.st_dev, info.st_ino, info.st_mode

        def close_owned():
            try:
                current = os.fstat(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
                return
            if identity(current) == identity(opened):
                os.close(fd)

        self.addCleanup(close_owned)

    def test_l1_credentials_fd_parser_accepts_owned_descriptor(self):
        # v3.1.10 WP-1 and R-012 §8.3: the flag carries a descriptor, never the input.
        reader, writer = os.pipe()
        self._l1_own_reader(reader)
        self.addCleanup(os.close, writer)
        text = io.StringIO()
        with mock.patch.object(Path, "home", return_value=self.project):
            try:
                parser = self.entry.parser(text)
                args = parser.parse_args(["--plan", "--credentials-fd", str(reader)])
            except SystemExit:
                self.fail("the real upgrade parser must accept --credentials-fd N")
        self.assertIs(type(args.credentials_fd), int)
        self.assertEqual(args.credentials_fd, reader)
        self.assertTrue(args.plan)
        self.assertEqual(text.getvalue(), "")
        action = next(option for option in parser._actions if "--credentials-fd" in option.option_strings)
        self.assertIn("--upgrade --yes --push", action.help, "FD help must list the explicitly confirmed push mode")

    def test_l1_malformed_credentials_fd_is_read_once_closed_and_refused(self):
        # A real caller-owned pipe and the real reader: argument refusal alone also
        # exits 2, but must not count as validation of a supplied document.
        marker = "public-" + "invalid-fd-json"
        raw = ('{"jump_passwords":["' + marker + '"]').encode("ascii")  # missing object terminator
        self._l1_assert_held_pipe(raw, marker, "credential input is not one JSON value")

    def test_l1_valid_credentials_fd_is_read_once_closed_and_held(self):
        marker = "public-" + "held-fd-value"
        raw = ('{"jump_passwords":{"example-jump-a":"' + marker + '"}}').encode("ascii")
        self._l1_assert_held_pipe(raw, marker,
                                  "--credentials-fd is held until key-first routing and descriptor custody are verified",
                                  mode=("--plan","--password"))

    def _l1_assert_held_pipe(self, raw, marker, diagnostic, *, mode=("--plan",)):
        import fleet_ssh
        from tools import credentials_fd

        reader, writer = os.pipe()
        self._l1_own_reader(reader)
        try:
            self.assertEqual(os.write(writer, raw), len(raw))
        finally:
            os.close(writer)

        def forbidden(*_args, **_kwargs):
            self.fail("held L1 credentials reached a file, prompt or external effect")

        out = io.StringIO()
        with contextlib.ExitStack() as scope:
            scope.enter_context(mock.patch.object(Path, "home", return_value=self.project))
            read = scope.enter_context(mock.patch.object(
                credentials_fd, "read_credentials", wraps=credentials_fd.read_credentials))
            for target, names in (
                (self.entry, ("_ask", "_key_pair", "_pin_unknown_host_keys", "_refresh_host_key",
                              "_move_canary_routes", "_run_directory")),
                (fleet_ssh, ("connect", "connect_presented", "load_private_key")),
                (fleet_ssh.HostPins, ("load",)),
                (Path, ("open", "read_bytes", "read_text", "write_bytes", "write_text", "mkdir")),
                (os, ("execve", "execvp", "system")),
                (subprocess, ("Popen",)),
            ):
                for name in names:
                    scope.enter_context(mock.patch.object(target, name, side_effect=forbidden))
            scope.enter_context(mock.patch("socket.socket", side_effect=forbidden))
            code = self.entry.run(
                [*mode, "--push", "--project", str(self.project),
                 "--known-hosts", str(self.project / "synthetic_known_hosts"), "--credentials-fd", str(reader)],
                out=out, password_reader=forbidden, ops_factory=forbidden, link_run=forbidden,
                presented_connector=forbidden, home=self.project,
            )
            self.assertEqual(read.call_count, 1, "must invoke the real reader, not only refuse an unknown flag")
            args, kwargs = read.call_args
            self.assertEqual(args[0] if args else kwargs.get("fd"), reader)
            with self.assertRaises(OSError) as closed:
                os.fstat(reader)
            self.assertEqual(closed.exception.errno, errno.EBADF)

        self.assertEqual(code, 2)
        self.assertIn(diagnostic, out.getvalue())
        self.assertFalse(marker in out.getvalue(), "credential input must not enter diagnostics")
        self.assertEqual(list(self.project.iterdir()), [])

    def test_l1_cli_holds_fd_untouched_before_operator_or_runtime_reexec(self):
        import operator_identity
        from tools import credentials_fd

        reader, writer = os.pipe()
        self._l1_own_reader(reader)
        os.close(writer)
        opened = os.fstat(reader)

        def forbidden(*_args, **_kwargs):
            self.fail("FD CLI hold must precede identity, runtime and direct FD reading")

        for mode, arguments in ((["--upgrade","--push"], ["--credentials-fd", str(reader)]),
                                (["--upgrade","--yes","--plan","--push"], ["--credentials-fd", str(reader)]),
                                (["--plan","--push","--pin-unknown-host-keys"], [f"--credentials-fd={reader}"]),
                                (["--refresh-host-key","sw01"], ["--credentials-fd",str(reader)])):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()) as out, \
                    mock.patch.object(sys, "argv", [str(ENTRY), *mode, *arguments]), \
                    mock.patch.object(operator_identity, "skips_identity", side_effect=forbidden), \
                    mock.patch.object(self.entry, "_reexec_in_runtime_venv", side_effect=forbidden), \
                    mock.patch.object(self.entry, "run", side_effect=forbidden), \
                    mock.patch.object(credentials_fd, "read_credentials", side_effect=forbidden):
                self.assertEqual(self.entry.main(), 2)
            self.assertIn("CLI is held until inherited descriptor custody is verified", out.getvalue())
            self.assertEqual(os.fstat(reader), opened)

    def test_admitted_batch_refuses_actual_operator_or_runtime_reexec_before_pipe_read(self):
        from tools import credentials_fd
        import operator_identity
        r, w = os.pipe()
        self._l1_own_reader(r)
        os.close(w)
        opened = os.fstat(r)
        argv = [str(ENTRY), "--project", str(self.project), "--devices", "sw01,sw02", "--credentials-fd", str(r)]
        for reexec, diagnostic in [(True, "as the project operator"), (False, "in the pinned runtime")]:
            with self.subTest(reexec=reexec), contextlib.ExitStack() as scope:
                scope.enter_context(mock.patch.object(sys, "argv", argv))
                out = scope.enter_context(contextlib.redirect_stderr(io.StringIO()))
                resolved = scope.enter_context(mock.patch.object(operator_identity, "resolve_operator",
                                               return_value=SimpleNamespace(action="represent" if reexec else "self", operator=None,
                                                                            refusal=None, banner="fixture")))
                scope.enter_context(mock.patch.object(operator_identity, "needs_reexec", return_value=reexec))
                scope.enter_context(mock.patch.object(self.entry, "_runtime_problems", return_value=["fixture"]))
                scope.enter_context(mock.patch.object(self.entry, "_runtime_venv_candidates",
                                                      return_value=(self.project / "no-qualified-venv",)))
                for module, name in ((operator_identity, "exec_as_operator"), (self.entry, "_reexec_in_runtime_venv"),
                                     (credentials_fd, "read_credentials"), (self.entry, "run")):
                    scope.enter_context(mock.patch.object(module, name, side_effect=AssertionError("must not dispatch")))
                self.assertEqual(self.entry.main(), 2)
                self.assertIn(diagnostic, out.getvalue())
                resolved.assert_called_once_with(str(self.project))
                self.assertTrue(os.path.samestat(os.fstat(r), opened))

    def test_root_parent_marker_is_not_project_operator_identity_for_an_fd(self):
        import operator_identity as oi
        import ib_bringup_runtime_guard as guard
        from tools import credentials_fd
        reader, writer = os.pipe()
        self._l1_own_reader(reader)
        os.close(writer)
        opened = os.fstat(reader)
        owner = oi.Operator("fixture-op", os.getuid(), os.getgid(), str(self.project))
        identity = oi.Resolution("represent", owner, "fixture", None)
        with mock.patch.object(sys, "argv", [str(ENTRY), "--project", str(self.project), "--plan",
                                           "--credentials-fd", str(reader)]), \
                mock.patch.dict(os.environ, {oi.ROOT_PARENT_MARKER: oi.ROOT_PARENT_MARKER_VALUE}), \
                mock.patch.object(oi, "resolve_operator", return_value=identity), \
                mock.patch.object(guard, "_RUNTIME_GUARD_PATH", self.project / "guard"), \
                mock.patch.object(self.entry, "_runtime_problems", return_value=[]), \
                mock.patch.object(self.entry, "run", side_effect=AssertionError("wrong identity dispatched")), \
                mock.patch.object(credentials_fd, "read_credentials", side_effect=AssertionError("wrong reader")), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.entry.main(), 2)
        self.assertTrue(os.path.samestat(opened, os.fstat(reader)))

    def test_fd_operator_handoff_without_trusted_system_python_does_not_spawn_or_consume(self):
        import operator_identity as oi
        reader, writer = os.pipe()
        self._l1_own_reader(reader)
        with os.fdopen(writer, "wb") as stream:
            stream.write(b"public-pipe-control")
        owner = oi.Operator("fixture-op", os.getuid(), os.getgid(), str(self.project))
        with mock.patch.object(sys, "argv", [str(ENTRY), "--project", str(self.project),
                                           "--plan", "--credentials-fd", str(reader)]), \
                mock.patch.object(oi, "resolve_operator", return_value=oi.Resolution("represent", owner, "", None)), \
                mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(self.entry, "_fd_operator_bootstrap", return_value=None, create=True), \
                mock.patch.object(oi, "run_as_operator", side_effect=AssertionError("untrusted bootstrap")), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.entry.main(), 2)
        self.assertEqual(os.read(reader, 64), b"public-pipe-control")

    def test_operator_runtime_handoff_pins_the_resolved_active_project(self):
        import operator_identity as oi, project_pointer
        reader, writer = os.pipe()
        self._l1_own_reader(reader)
        os.close(writer)
        raw = ["--plan", "--credentials-fd", str(reader)]
        owner = oi.Operator("fixture-op", os.getuid(), os.getgid(), str(self.project))
        with mock.patch.object(sys, "argv", [str(ENTRY), *raw]), \
                mock.patch.object(project_pointer, "active_project_dir", return_value=self.project), \
                mock.patch.object(oi, "resolve_operator", return_value=oi.Resolution("self", owner, "", None)), \
                mock.patch.object(self.entry, "_runtime_problems", return_value=["paramiko"]), \
                mock.patch.object(self.entry, "_run_fd_in_operator_venv", return_value=23) as launch, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.entry.main(), 23)
        launch.assert_called_once_with(["--project", str(self.project), *raw], reader)

    def test_single_fd_target_without_active_or_explicit_project_refuses_before_dispatch(self):
        from tools import credentials_fd
        reader, writer = os.pipe()
        self._l1_own_reader(reader)
        os.close(writer)
        opened = os.fstat(reader)
        argv = [str(ENTRY), "--devices", "sw01", "--credentials-fd", str(reader)]
        with mock.patch.object(self.entry, "REPOSITORY", self.project), \
                mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()) as out, \
                mock.patch.object(self.entry, "run", side_effect=AssertionError("no project may be dispatched")), \
                mock.patch.object(credentials_fd, "read_credentials", side_effect=AssertionError("FD consumed")):
            self.assertEqual(self.entry.main(), 2)
        self.assertIn("no active project; run setup or use --project", out.getvalue())
        self.assertTrue(os.path.samestat(opened, os.fstat(reader)))

    def test_confirmed_fd_scp_upgrade_requires_both_accounts_before_inputs_or_login(self):
        import json
        for present, missing in (("switch_password", "scp_password"), ("scp_password", "switch_password")):
            with self.subTest(missing=missing):
                r, w = os.pipe()
                self._l1_own_reader(r)
                with os.fdopen(w, "wb") as stream:
                    stream.write(json.dumps({present: "fixture-answer-not-for-output"}).encode())
                args = ["--upgrade", "--yes", "--devices", "sw01", "--project", str(self.project),
                        "--method", "scp", "--mgmt-server", "192.0.2.10", "--mgmt-user", "package-user",
                        "--scp-known-hosts", str(self.project / "unused"), "--credentials-fd", str(r)]
                code, text = self.invoke(args)
                self.assertEqual(code, 2)
                self.assertIn("credential key " + missing + " is required", text)
                self.assertNotIn("fixture-answer-not-for-output", text)
                self.assertEqual(list(self.project.iterdir()), [])

    def test_guard_failure_is_not_busy(self):
        # O-A2-8(a)/l: preserve original text and distinguish the two codes.
        import operator_identity
        import ib_bringup_runtime_guard as guard
        for reason, expected in (("INSTANCE_GUARD_UNAVAILABLE", 2), ("ALREADY_RUNNING", 75)):
            @contextlib.contextmanager
            def refused():
                raise guard._InstanceGuardError(reason, "synthetic guard refusal")
                yield
            with self.subTest(reason=reason), \
                    mock.patch.object(operator_identity, "skips_identity", return_value=True), \
                    mock.patch.object(guard, "_runtime_instance_guard", refused), \
                    mock.patch.object(sys, "argv", [str(ENTRY), "--project", str(self.project)]), \
                    mock.patch.dict(self.entry.__dict__, {"_reexec_in_runtime_venv": lambda *a, **k: None}), \
                    contextlib.redirect_stderr(io.StringIO()) as out:
                self.assertEqual(self.entry.main(), expected)
                self.assertIn("ERROR [" + reason + "] synthetic guard refusal", out.getvalue())

    def test_inventory_mismatch_precedes_input_parsing_and_contact(self):
        # R-016/g: real comparator, independently specified line format.
        (self.project / "02-devices_config.csv").write_text("hostname,type\nexample-ib01,ib\n")
        (self.project / "ib.csv").write_text("hostname,type\nexample-ib01,eth_jump\n")
        code, text = self.invoke(["--project", str(self.project)])
        self.assertEqual(code, 2)
        self.assertIn("INVENTORY MISMATCH: example-ib01; type; ib.csv=eth_jump; 02=ib; type-not-allowed", text)
        self.assertNotIn("global", text.lower())
        self.assertNotIn("--inventory-checked", self.entry.parser().format_help())

    def test_pointer_project_rejects_foreign_explicit_inputs(self):
        import project_contract
        foreign = self.project.parent / "foreign.csv"
        foreign.write_text("hostname,type\nexample-ib01,ib\n")
        for option in ("--ib-csv", "--global"):
            with self.subTest(option=option), mock.patch.object(project_contract, "active_project_dir",
                                                               return_value=self.project):
                code, text = self.invoke([option, str(foreign)])
                self.assertEqual(code, 2)
                self.assertIn("explicit project input cannot silently use foreign source", text)

    def test_runtime_switch_preserves_argv_and_inheritable_fd(self):
        switch = getattr(self.entry, "_reexec_in_runtime_venv", None)
        self.assertTrue(callable(switch), "WP-A2 a requires its own audited runtime switch")
        import fleet_ssh
        from importlib import metadata
        argv = ["--project", str(self.project), "--devices", "example-ib*"]
        class Switched(BaseException):
            pass
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        os.set_inheritable(reader, True)
        captured = []
        def execve(path, command, environment):
            captured.append((path, command, environment, os.get_inheritable(reader)))
            raise Switched()
        def version(name):
            return "wrong" if name == "paramiko" else dict(fleet_ssh.SSH_RUNTIME_PINS).get(name, "6.0")
        with mock.patch.object(metadata, "version", side_effect=version), \
                mock.patch.object(self.entry, "_runtime_venv_candidates", return_value=(self.project / "venv",)), \
                mock.patch.object(self.entry, "_audited_runtime_venv", return_value=("/synthetic/bin/python3", "usable")), \
                mock.patch.object(os, "execve", side_effect=execve), \
                mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(sys, "argv", [str(ENTRY)]):
            with self.assertRaises(Switched):
                switch(argv)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0][0], "/synthetic/bin/python3")
        self.assertEqual(captured[0][1][-len(argv):], argv)
        self.assertTrue(captured[0][3])
        self.assertEqual(captured[0][2]["IBSW_UPGRADE_VENV_REEXEC"], "1")

    def test_runtime_help_current_and_missing_candidate(self):
        switch = getattr(self.entry, "_reexec_in_runtime_venv", None)
        self.assertTrue(callable(switch), "WP-A2 a requires a v2 runtime switch")
        import fleet_ssh
        from importlib import metadata
        pins = dict(fleet_ssh.SSH_RUNTIME_PINS)
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(metadata, "version", side_effect=lambda name: pins.get(name, "6.0")), \
                mock.patch.object(os, "execve", side_effect=AssertionError("must stay in process")):
            self.assertEqual(switch([]), "NOT_NEEDED")
            self.assertEqual(switch(["--help"]), "NOT_NEEDED")
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(metadata, "version", side_effect=metadata.PackageNotFoundError), \
                mock.patch.object(self.entry, "_runtime_venv_candidates", return_value=(self.project / "venv",)), \
                mock.patch.object(self.entry, "_audited_runtime_venv", return_value=(None, "missing")), \
                contextlib.redirect_stderr(io.StringIO()) as out:
            self.assertEqual(switch([]), "NO_CANDIDATE")
        self.assertIn("fixed venv", out.getvalue())
        self.assertNotIn("requirements.txt", out.getvalue())

    def test_runtime_record_selection_is_shared_and_metadata_only(self):
        helper = getattr(self.entry, "_runtime_locked_files", None)
        self.assertTrue(callable(helper), "WP-A2 k selects the same runtime distributions as a")
        from importlib import metadata
        import fleet_engine as engine
        normal, missing = self.project / "runtime.py", self.project / "absent.py"
        normal.write_bytes(b"runtime fixture")
        asked = []
        expected_names = ["paramiko", "bcrypt", "cryptography", "invoke", "PyNaCl", "cffi",
                          "pycparser", "typing-extensions", "PyYAML"]
        def distribution(name):
            asked.append(name)
            if name == "PyYAML":
                return SimpleNamespace(files=None)
            return SimpleNamespace(files=[Path("runtime.py"), Path("__pycache__/runtime.pyc"), Path("absent.py")],
                                   locate_file=lambda item: self.project / item)
        out = io.StringIO()
        with mock.patch.object(metadata, "distribution", side_effect=distribution):
            locked = helper(engine.LockedFile, out)
        self.assertEqual(asked, expected_names)
        self.assertEqual({item.path for item in locked}, {str(normal)})
        self.assertEqual(len(locked), 8)
        self.assertEqual(out.getvalue(), "[LOCK] WARN PyYAML: no RECORD; its files are not locked\n")

    def test_runtime_identity_precedes_venv_and_guard(self):
        import operator_identity
        import ib_bringup_runtime_guard as guard
        calls = []
        identity = SimpleNamespace(refusal=None, banner="synthetic operator", operator=object())
        @contextlib.contextmanager
        def runtime_guard():
            calls.append("guard")
            yield
        def runtime(_argv):
            calls.append("venv")
            return "NOT_NEEDED"
        with mock.patch.object(operator_identity, "skips_identity", return_value=False), \
                mock.patch.object(operator_identity, "resolve_operator", side_effect=lambda p: (calls.append("identity") or identity)), \
                mock.patch.object(operator_identity, "needs_reexec", return_value=False), \
                mock.patch.object(guard, "_runtime_instance_guard", runtime_guard), \
                mock.patch.dict(self.entry.__dict__, {"_reexec_in_runtime_venv": runtime}), \
                mock.patch.object(self.entry, "run", return_value=0), \
                mock.patch.object(sys, "argv", [str(ENTRY), "--project", str(self.project)]), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.entry.main(), 0)
        self.assertEqual(calls, ["identity", "venv", "guard"])

    def test_fixed_venv_audit_uses_own_pins_and_rejects_unsafe_layout(self):
        # O-A2-5/a: real metadata audit, not the v1 sibling requirements file.
        home = self.project / "operator-home"
        venv = home / ".venvs/http/ibsw-upgrade"
        site = venv / "lib/python3.9/site-packages"
        site.mkdir(parents=True)
        (venv / "bin").mkdir()
        (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
        python = venv / "bin/python3"
        python.write_text("#!/bin/sh\nexit 0\n")
        python.chmod(0o755)
        versions = (("paramiko", "5.0.0"), ("bcrypt", "5.0.0"), ("cryptography", "50.0.1"),
                    ("invoke", "2.2.1"), ("PyNaCl", "1.6.2"), ("cffi", "2.0.0"),
                    ("pycparser", "2.23"), ("typing-extensions", "4.16.0"), ("PyYAML", "6.0.2"))
        for name, version in versions:
            info = site / (name.replace("-", "_") + "-" + version + ".dist-info")
            info.mkdir()
            (info / "METADATA").write_text("Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n")
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            self.assertEqual(self.entry._audited_runtime_venv(venv), (str(python), "usable"))
            site.chmod(0o777)
            self.assertIsNone(self.entry._audited_runtime_venv(venv)[0])
            site.chmod(0o755)
            config = venv / "pyvenv.cfg"
            config.unlink()
            config.symlink_to(home / "missing-config")
            self.assertIsNone(self.entry._audited_runtime_venv(venv)[0])
            config.unlink()
            config.write_text("home = /usr/bin\n")
            metadata_file = site / "paramiko-5.0.0.dist-info/METADATA"
            metadata_file.write_text("Metadata-Version: 2.1\nName: paramiko\nVersion: 4.0.0\n")
            self.assertIsNone(self.entry._audited_runtime_venv(venv)[0])

    def test_missing_runtime_stops_main_before_guard(self):
        import operator_identity
        import ib_bringup_runtime_guard as guard
        with mock.patch.object(operator_identity, "skips_identity", return_value=True), \
                mock.patch.object(self.entry, "_reexec_in_runtime_venv", return_value="NO_CANDIDATE"), \
                mock.patch.object(guard, "_runtime_instance_guard", side_effect=AssertionError("guard before runtime")), \
                mock.patch.object(self.entry, "run", side_effect=AssertionError("business before runtime")), \
                mock.patch.object(sys, "argv", [str(ENTRY), "--project", str(self.project)]):
            self.assertEqual(self.entry.main(), 2)

    def test_runtime_record_unstatable_entry_is_skipped_not_batch_error(self):
        from importlib import metadata
        import fleet_engine as engine
        good, unreadable = self.project / "runtime.py", self.project / "forbidden.py"
        good.write_bytes(b"owned runtime")
        unreadable.write_bytes(b"owned runtime metadata-only")
        real_stat = os.stat
        def stat(path, *args, **kwargs):
            if Path(path) == unreadable:
                raise PermissionError(13, "Permission denied", str(unreadable))
            return real_stat(path, *args, **kwargs)
        def distribution(name):
            return SimpleNamespace(files=[Path("runtime.py"), Path("forbidden.py")] if name == "paramiko" else [],
                                   locate_file=lambda item: self.project / item)
        with mock.patch.object(metadata, "distribution", side_effect=distribution), mock.patch.object(os, "stat", stat):
            try:
                locked = self.entry._runtime_locked_files(engine.LockedFile, io.StringIO())
            except OSError:
                self.fail("unstatable runtime RECORD entry is omitted by the approved k contract")
        self.assertEqual([item.path for item in locked], [str(good)])


class EngineRuntimeTests(unittest.TestCase):
    def world(self, **kwargs):
        from test_cases import test_fleet_engine as fixture
        return fixture.World(self, ["canary", "other"], selected=("os",),
                             needs={host: {"os": [["os-2.bin"]]} for host in ("canary", "other")}, **kwargs)

    def test_optional_package_failure_is_not_whole_batch_hold(self):
        import fleet_engine as engine
        world = self.world()
        missing = world.family.by_name["os-3.bin"].path
        Path(missing).unlink()
        world.family.optional_package_paths = lambda selected: frozenset([missing])
        try:
            world.engine._load_packages()
        except engine.Hold:
            self.fail("an unreadable optional OS alternative must not hold the whole batch")
        self.assertNotIn(missing, world.engine.packages)
        self.assertIn(world.family.by_name["os-2.bin"].path, world.engine.packages)

    def test_initial_mandatory_package_hold_is_reported(self):
        import fleet_engine as engine
        world = self.world()
        Path(world.family.by_name["fw.bin"].path).unlink()
        try:
            report = world.engine.run()
        except engine.Hold:
            self.fail("initial package Hold must become a durable report and exit 2")
        self.assertIn("package unreadable:", report["hold"])
        self.assertEqual(engine.exit_code(report), 2)
        self.assertTrue((world.engine.evidence.root / "run-report.json").is_file())

    def test_canary_already_at_target_does_not_pass(self):
        world = self.world()
        original = world.ops.dispatch
        def dispatch(device, step, **kwargs):
            if device.hostname == "canary":
                return {"state": "AT_TARGET"}
            return original(device, step, **kwargs)
        world.ops.dispatch = dispatch
        results = world.run()
        self.assertEqual(results["other"][0], "BLOCKED")
        self.assertEqual(results["other"][1], "CANARY_FAILED")
        self.assertFalse(world.events("dispatch"))
        self.assertIn("CANARY_NOT_PERFORMED_AND_VERIFIED", world.out.getvalue())

    def test_locked_file_identity_change_holds_without_content(self):
        import fleet_engine as engine
        locked_type = getattr(engine, "LockedFile", None)
        self.assertTrue(callable(locked_type), "WP-A2 k requires a generic metadata-only LockedFile")
        for operation in ("replace", "touch", "chmod"):
            with self.subTest(operation=operation):
                world = self.world()
                path = world.engine.evidence.root.parent / "management.pub"
                path.write_bytes(b"synthetic-public-value-never-printed")
                world.engine.locked_inputs = (locked_type.read("management public key", path),)
                original = world.ops.dispatch
                def dispatch(device, step, **kwargs):
                    result = original(device, step, **kwargs)
                    if device.hostname == "canary":
                        if operation == "replace":
                            replacement = path.with_suffix(".new")
                            replacement.write_bytes(path.read_bytes())
                            os.replace(replacement, path)
                        elif operation == "touch":
                            info = path.stat()
                            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 1000000))
                        else:
                            path.chmod(0o600)
                    return result
                world.ops.dispatch = dispatch
                results = world.run()
                self.assertEqual(results["canary"][0], "UPGRADED")
                self.assertEqual(results["other"][0], "NOT_EXECUTED")
                self.assertTrue(results["other"][1].startswith("INPUT_CHANGED: " + str(path)))
                self.assertEqual(engine.exit_code(world.report), 2)
                self.assertNotIn("synthetic-public-value", world.out.getvalue())
                self.assertNotIn("synthetic-public-value", (world.engine.evidence.root / "run-report.json").read_text())

    def test_known_hosts_watch_is_one_line_even_with_hold(self):
        import fleet_engine as engine
        locked_type = getattr(engine, "LockedFile", None)
        self.assertTrue(callable(locked_type), "WP-A2 m reuses LockedFile identity, never reads host-key bytes")
        world = self.world()
        watched = world.engine.evidence.root.parent / "known_hosts"
        watched.write_bytes(b"synthetic-public-host-key")
        world.engine.watched_inputs = (locked_type.read("known hosts", watched),)
        original = world.ops.dispatch
        def dispatch(device, step, **kwargs):
            result = original(device, step, **kwargs)
            watched.write_bytes(watched.read_bytes() + b"\n")
            return result
        world.ops.dispatch = dispatch
        results = world.run()
        self.assertEqual({value[0] for value in results.values()}, {"UPGRADED"})
        self.assertIsNone(world.report["hold"])
        expected = "[KNOWN_HOSTS] " + str(watched) + ": modified during the run; this run keeps the snapshot taken at start"
        self.assertEqual(world.out.getvalue().splitlines().count(expected), 1)
        self.assertEqual(engine.exit_code(world.report), 0)

    def test_watch_still_warns_when_locked_input_also_changes(self):
        import fleet_engine as engine
        world = self.world()
        paths = [world.engine.evidence.root.parent / name for name in ("runtime.py", "known_hosts")]
        for path in paths:
            path.write_bytes(b"synthetic")
        world.engine.locked_inputs = (engine.LockedFile.read("runtime", paths[0]),)
        world.engine.watched_inputs = (engine.LockedFile.read("known hosts", paths[1]),)
        original = world.ops.dispatch
        def dispatch(device, step, **kwargs):
            result = original(device, step, **kwargs)
            for path in paths:
                path.write_bytes(b"changed synthetic")
            return result
        world.ops.dispatch = dispatch
        world.run()
        self.assertEqual(world.report["hold"], "INPUT_CHANGED: " + str(paths[0]))
        self.assertEqual(world.out.getvalue().count("[KNOWN_HOSTS] " + str(paths[1])), 1)

    def test_multihop_canary_requires_every_hop_real_verification(self):
        from test_cases import test_fleet_engine as fixture
        for at_target in ("os-0", "os-1"):
            with self.subTest(at_target=at_target):
                world = fixture.World(self, ["canary", "other"], selected=("os",),
                                      needs={host: {"os": [["os-2.bin"], ["os-3.bin"]]}
                                             for host in ("canary", "other")})
                original = world.ops.dispatch
                def dispatch(device, step, **kwargs):
                    if device.hostname == "canary" and step.stage == at_target:
                        return {"state": "AT_TARGET"}
                    return original(device, step, **kwargs)
                world.ops.dispatch = dispatch
                results = world.run()
                self.assertEqual(results["other"][0], "BLOCKED")
                self.assertFalse(any(host == "other" for _t, host, _step in world.events("dispatch")))

    def test_previous_component_proof_does_not_release_next_component(self):
        from test_cases import test_fleet_engine as fixture
        world = fixture.World(self, ["canary", "other"])
        original = world.ops.dispatch
        def dispatch(device, step, **kwargs):
            if device.hostname == "canary" and step.component == "fw":
                return {"state": "AT_TARGET"}
            return original(device, step, **kwargs)
        world.ops.dispatch = dispatch
        results = world.run()
        self.assertEqual(results["other"][0], "BLOCKED")
        self.assertTrue(any(host == "canary" and step == "os-0" for _t, host, step in world.events("verify")))
        self.assertFalse(any(host == "other" and step == "fw-0" for _t, host, step in world.events("dispatch")))

    def test_os_available_routes_distinguish_missing_stage_and_unapproved_current(self):
        import ibsw_device as ib
        from ibsw_upgrade_contract import Package, UpgradePolicy
        packages = tuple(Package(name, version, "/synthetic/" + name) for name, version in
                         (("old.bin", "25.02.6077"), ("first.bin", "25.02.7002"),
                          ("alternative.bin", "25.02.7003"), ("final.bin", "25.02.8008")))
        policy = UpgradePolicy("/synthetic", "25.02.8008", packages, os_stages=((0,), (1, 2), (3,)))
        available = frozenset(["/synthetic/alternative.bin", "/synthetic/final.bin"])
        plan = ib.plan_device(policy, ("os",), SimpleNamespace(os_version="25.02.6077", firmware_record=None),
                              available=available)
        self.assertEqual([item.file for item in plan.os_path], ["alternative.bin", "final.bin"])
        self.assertEqual(plan.issues, ())
        for version, expected in (("25.02.6077", "OS_PACKAGE_ROUTE_UNAVAILABLE"),
                                  ("25.02.9999", "OS_UPGRADE_PATH_REJECTED")):
            plan = ib.plan_device(policy, ("os",), SimpleNamespace(os_version=version, firmware_record=None),
                                  available=frozenset(["/synthetic/final.bin"]))
            self.assertEqual(plan.issues, (("os", expected),))
        plan = ib.plan_device(policy, ("os",), SimpleNamespace(os_version="25.02.8008", firmware_record=None),
                              available=frozenset())
        self.assertEqual((plan.issues, plan.os_path), ((), ()))

    def test_liveops_precheck_and_dispatch_share_actual_available_set(self):
        import ibsw_device as ib
        from ibsw_upgrade_contract import Package, UpgradePolicy
        packages = tuple(Package(name, version, "/synthetic/" + name) for name, version in
                         (("old.bin", "25.02.6077"), ("first.bin", "25.02.8007"), ("alternative.bin", "25.02.8008")))
        policy = UpgradePolicy("/synthetic", "25.02.8008", packages, os_stages=((0,), (1, 2)))
        ops = ib.LiveOps(pins=object(), credentials=SimpleNamespace(password=None), policy=policy,
                         selected=("os",), run_id="owned-test")
        available = frozenset(["/synthetic/alternative.bin"])
        ops.bind_available_packages(available)
        facts = SimpleNamespace(os_version="25.02.6077", firmware_record=None,
                                guard=lambda: (None, None), health_record=None, health_complete=True,
                                before_commands=None)
        device = SimpleNamespace(hostname="example-ib01")
        with mock.patch.object(ops, "_connect", side_effect=lambda *a, **k: (contextlib.nullcontext(object()), False)), \
                mock.patch.object(ib, "run_check", return_value={}), \
                mock.patch.object(ib, "facts_from", return_value=facts), \
                mock.patch.object(ib, "health_state", return_value=("PASS", None, True)), \
                mock.patch.object(ib, "plan_device", wraps=ib.plan_device) as plan:
            result = ops.precheck(device, upgrade=False, journal=lambda *a: None)
            self.assertEqual([p.file for p in result["plan"].os_path], ["alternative.bin"])
            result = ops.dispatch(device, SimpleNamespace(component="os", target_version="25.02.8008"),
                                  backup=None, staged={}, journal=lambda *a: None)
            self.assertEqual(result, {"state": "FAILED", "reason": "CONFIG_BACKUP_QUERY_FAILED"})
        self.assertEqual(plan.call_count, 2)
        self.assertTrue(all(call.kwargs["available"] is available for call in plan.call_args_list))

    def test_ib_optional_classification_keeps_selected_firmware_mandatory(self):
        from dataclasses import replace
        import fleet_engine as engine
        import ibsw_device as ib
        from ibsw_upgrade_contract import Package, UpgradePolicy
        world = self.world()
        base = world.engine.evidence.root.parent
        os_package = Package("os.bin", "25.02.8008", str(base / "os.bin"))
        Path(os_package.path).write_bytes(b"owned package")
        bios = Package("bios.bin", "7", str(base / "missing-bios.bin"))
        burn = Package("burn.bin", None, str(base / "missing-burn.bin"))
        refresh = Package("refresh.bin", None, str(base / "missing-refresh.bin"))
        world.engine.family = ib.IbFamily(UpgradePolicy(str(base), "25.02.8008", (os_package,), bios, burn, refresh))
        world.engine._load_packages()
        self.assertEqual(set(world.engine.packages), {str(base / "os.bin")})
        for component in ("bios", "cpld"):
            world.engine.options = replace(world.engine.options, selected=(component,))
            with self.subTest(component=component), self.assertRaises(engine.Hold):
                world.engine._load_packages()

    def test_runtime_lock_single_pass_stat_cost_is_recorded(self):
        import fleet_engine as engine
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            files = []
            for index in range(370):
                path = base / ("runtime-" + str(index) + ".py")
                path.write_bytes(b"owned runtime fixture")
                files.append(engine.LockedFile.read("runtime", path))
            started = time.perf_counter()
            unchanged = [item.unchanged() for item in files]
            elapsed = time.perf_counter() - started
            print("WP-A2 LOCK-BENCH files=370 elapsed_ms=%.6f threshold_ms=5" % (elapsed * 1000))
            self.assertEqual(unchanged, [True] * 370)

    def test_lock_snapshot_never_reads_file_contents(self):
        import fleet_engine as engine
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic-key"
            path.write_bytes(b"synthetic-value-not-for-lock-reader")
            info = path.stat()
            with mock.patch.object(Path, "open", side_effect=AssertionError("metadata lock read contents")):
                locked = engine.LockedFile.read("synthetic key", path)
                self.assertTrue(locked.unchanged())
            self.assertEqual(locked.identity, (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))

    def test_hold_follows_two_inflight_devices_and_stops_unstarted_devices(self):
        from dataclasses import replace
        from test_cases import test_fleet_engine as fixture
        import fleet_engine as engine
        hosts = ["example-ib01", "example-ib02", "example-ib03", "example-ib04"]
        world = fixture.World(self, hosts, selected=("os",), in_flight=2,
                              needs={host: {"os": [["os-2.bin"]]} for host in hosts})
        world.engine.options = replace(world.engine.options, skip_canary=True)
        path = world.engine.evidence.root.parent / "management.pub"
        path.write_bytes(b"synthetic-original")
        world.engine.locked_inputs = (engine.LockedFile.read("management public key", path),)
        barrier = threading.Barrier(2, action=lambda: path.write_bytes(b"synthetic-replaced"))
        original = world.ops.dispatch
        def dispatch(device, step, **kwargs):
            result = original(device, step, **kwargs)
            barrier.wait(timeout=3)
            return result
        world.ops.dispatch = dispatch
        outcomes = world.run()
        started = [host for _t, host, _stage in world.events("dispatch")]
        self.assertEqual(len(started), 2)
        self.assertEqual([outcomes[host][0] for host in started], ["UPGRADED", "UPGRADED"])
        self.assertEqual([outcomes[host][0] for host in hosts if host not in started], ["NOT_EXECUTED", "NOT_EXECUTED"])
        self.assertEqual(world.report["hold"], "INPUT_CHANGED: " + str(path))
        self.assertEqual(engine.exit_code(world.report), 2)

    def test_skip_canary_keeps_ordinary_at_target_behavior(self):
        from dataclasses import replace
        world = self.world()
        world.engine.options = replace(world.engine.options, skip_canary=True)
        world.ops.dispatch = lambda *args, **kwargs: {"state": "AT_TARGET"}
        results = world.run()
        self.assertEqual({value[0] for value in results.values()}, {"AT_TARGET"})
        self.assertFalse(world.engine.phase_blocked)

    def test_existing_package_change_still_uses_original_hold_contract(self):
        import fleet_engine as engine
        world = self.world()
        package = Path(world.family.by_name["os-2.bin"].path)
        original = world.ops.dispatch
        def dispatch(device, step, **kwargs):
            result = original(device, step, **kwargs)
            package.write_bytes(b"changed owned package")
            return result
        world.ops.dispatch = dispatch
        outcomes = world.run()
        self.assertEqual(world.report["hold"], "PACKAGE_CHANGED: " + str(package))
        self.assertEqual(outcomes["canary"][0], "UPGRADED")
        self.assertEqual(outcomes["other"][0], "NOT_EXECUTED")
        self.assertTrue(outcomes["other"][1].startswith("PACKAGE_CHANGED: " + str(package)))
        self.assertEqual(engine.exit_code(world.report), 2)


# v3.1.7 H10 WP-8 (R-003): upgrade v2 --devices is the shared selector of tools/hostname_ranges.py.  Real entry,
# real contract, the owned fake-I/O fixture; --plan only, no switch is contacted.
_SELECTOR_ROWS = (("example-ib01", "192.0.2.41", "02:00:00:00:00:29"), ("example-ib02", "192.0.2.42", "02:00:00:00:00:2a"),
                  ("example-ib03", "192.0.2.43", None),     # no eth0_mac: an input-blocked row (contract)
                  ("ew-leaf001", "192.0.2.51", "02:00:00:00:00:51"), ("ew-leaf002", "192.0.2.52", "02:00:00:00:00:52"),
                  ("ew-leaf003", "192.0.2.53", "02:00:00:00:00:53"), ("ew-leaf004", "192.0.2.54", "02:00:00:00:00:54"),
                  ("ib-poda-leaf01", "192.0.2.61", "02:00:00:00:00:61"), ("ib-podb-leaf01", "192.0.2.62", "02:00:00:00:00:62"),
                  ("ib-podc-leaf01", "192.0.2.63", "02:00:00:00:00:63"),
                  ("example-ib09.site07.example.test", "192.0.2.49", "02:00:00:00:00:49"))


class DevicesSelectorEntryTests(unittest.TestCase):
    def fixture(self, rows=_SELECTOR_ROWS):
        from ibsw_upgrade_contract import InventoryDevice
        from test_cases.ibsw_upgrade_runtime_fixture import HEADER, OwnedWorkflow
        fixture = OwnedWorkflow(self)
        fixture.devices = [InventoryDevice(name, address, mac) for name, address, mac in rows if mac]
        lines = [",".join([name, "ib", "nvos", address, "24", "192.0.2.1", mac or "na"] + ["na"] * 12)
                 for name, address, mac in rows]
        (fixture.project / "02-devices_config.csv").write_text(HEADER + "\n" + "\n".join(lines) + "\n")
        return fixture

    @staticmethod
    def selection(fixture):
        """(selected devices, selected input-blocked rows) as plan.json of the run records them."""
        import json
        [plan] = (fixture.project / "99-output-ib_nvl/bringup/xdr-upgrade-logs").glob("*/plan.json")
        document = json.loads(plan.read_text())
        return ([row["hostname"] for row in document["devices"]],
                [row["hostname"] for row in document["blocked_inputs"]])

    def test_devices_accepts_a_list_ranges_and_star(self):
        # 需求文档 :119-123「模式由三种成分自由组合」; P3b :107-124 (a comma list, inventory order, an item
        # without "." by the short name); 核对 B, B-L12: one selection over the usable and the blocked rows
        cases = {
            "example-ib02,example-ib01": (["example-ib01", "example-ib02"], []),
            "*leaf*": (["ew-leaf001", "ew-leaf002", "ew-leaf003", "ew-leaf004", "ib-poda-leaf01", "ib-podb-leaf01",
                        "ib-podc-leaf01"], []),
            "ew-leaf[001-003]": (["ew-leaf001", "ew-leaf002", "ew-leaf003"], []),
            "ib-pod[a-b]-leaf01": (["ib-poda-leaf01", "ib-podb-leaf01"], []),
            "example-ib09.site07.example.test": (["example-ib09.site07.example.test"], []),
            "ew-leaf004, ib-podc-leaf01": (["ew-leaf004", "ib-podc-leaf01"], []),
            "example-ib01,example-ib03": (["example-ib01"], ["example-ib03"]),
        }
        for value, expected in cases.items():
            with self.subTest(devices=value):
                fixture = self.fixture()
                code = fixture.run(["--plan", "--devices", value])
                self.assertEqual(code, 3, fixture.out.getvalue())
                self.assertEqual(self.selection(fixture), expected)

    def test_devices_short_name_selects_a_full_name_row(self):
        # P3b :120: an item without "." is compared with the short name, so a full-name CSV row is selected
        for value in ("example-ib09", "EXAMPLE-IB09", "example-ib0[8-9]"):
            with self.subTest(devices=value):
                fixture = self.fixture()
                self.assertEqual(fixture.run(["--plan", "--devices", value]), 3, fixture.out.getvalue())
                self.assertEqual(self.selection(fixture), (["example-ib09.site07.example.test"], []))

    def test_cancelled_glob_forms_exit_2_before_any_device(self):
        # 需求文档 :125-132「数字范围两端必须位数相同（owner」, 「现有的其他 glob 写法不再支持…报参数错误，并提示可用
        # 的三种写法」; the --devices check comes before the project lookup (v3.1.4 guide :1041, guide WP-8 step 2)
        import project_contract
        for value in ("example-ib0?", "example-ib0[12]", "example-ib0[!3]", "example-ib0[1-12]", "ib-pod[a-D]-leaf01"):
            with self.subTest(devices=value):
                fixture = self.fixture()
                code = fixture.run(["--plan", "--devices", value])
                output = fixture.out.getvalue()
                self.assertEqual(code, 2, output)
                self.assertIn("ERROR:", output)
                self.assertIn("--devices", output)
                for form in ("ew-leaf*", "[001-039]", "[a-d]"):   # the three forms of 需求文档 :119-121
                    self.assertIn(form, output)
                self.assertNotIn("Traceback", output)
                self.assertIsNone(fixture.ops, "no switch was contacted")
                self.assertEqual(fixture.reports(), [])
        fixture = self.fixture()
        with mock.patch.object(project_contract, "active_project_dir", side_effect=AssertionError("validation order")):
            self.assertEqual(fixture.run(["--plan", "--devices", "example-ib0?"]), 2)
        self.assertIn("--devices", fixture.out.getvalue())

    def test_unmatched_items_are_listed_together(self):
        # P3b :123: the items that match no device are named together, one error, exit 2 (H10b-O2 (a) as for UFM)
        fixture = self.fixture()
        code = fixture.run(["--plan", "--devices", "example-ib01,absent-a,ew-leaf[005-009]"])
        output = fixture.out.getvalue()
        self.assertEqual(code, 2, output)
        lines = [line for line in output.splitlines() if "absent-a" in line]
        self.assertEqual(len(lines), 1, output)
        line = lines[0]
        self.assertTrue(line.startswith("ERROR: "), line)
        self.assertIn("--devices", line)
        self.assertIn("ew-leaf[005-009]", line)
        self.assertNotIn("Traceback", output)
        self.assertIsNone(fixture.ops, "no switch was contacted")
        self.assertEqual(fixture.reports(), [])

    def test_empty_devices_is_an_error_not_every_switch(self):
        # DEV-4 (independent review S1): an empty --devices is a written-wrong value (exit 2, no switch), as the base
        # contract refused an empty pattern; never "select every switch" (tools/hostname_ranges.py: an empty item is an error)
        fixture = self.fixture()
        code = fixture.run(["--plan", "--devices", ""])
        output = fixture.out.getvalue()
        self.assertEqual(code, 2, output)
        self.assertIn("--devices", output)
        self.assertIn("empty", output)
        self.assertIsNone(fixture.ops, "no switch was contacted")
        self.assertEqual(fixture.reports(), [])

    def test_duplicate_short_names_are_reported_before_the_selection(self):
        # guide WP-8 step 3 (:1420) "先 snapshot_inventory(...)（WP-4 的短名唯一检查紧跟其后），再…调一次 select"
        # (independent review S2): two rows with one short name and an unmatched item report the duplicate
        fixture = self.fixture(_SELECTOR_ROWS[:2] + (("example-ib01.site08.example.test", "192.0.2.44", "02:00:00:00:00:2c"),))
        code = fixture.run(["--plan", "--devices", "absent-a"])
        output = fixture.out.getvalue()
        self.assertEqual(code, 2, output)
        self.assertIn("ERROR: duplicate short host names: example-ib01:", output)
        self.assertNotIn("no device matches", output)
        self.assertIsNone(fixture.ops, "no switch was contacted")

    def test_blocked_devices_can_still_be_selected(self):
        # 原则 8 (owner 2026-11-04, guide 1.2 item 10): an input-blocked row stays a candidate, as with the old glob
        # (tools/ibsw_upgrade_contract.py::select_inventory_devices :522-524@ab54e0c)
        for value in ("example-ib0*", "example-ib0[1-3]"):
            with self.subTest(devices=value):
                fixture = self.fixture()
                self.assertEqual(fixture.run(["--plan", "--devices", value]), 3, fixture.out.getvalue())
                self.assertEqual(self.selection(fixture),
                                 (["example-ib01", "example-ib02", "example-ib09.site07.example.test"]
                                  if value.endswith("*") else ["example-ib01", "example-ib02"], ["example-ib03"]))

    def test_help_names_the_list_and_the_three_forms(self):
        # guide WP-8 step 1 (the help takes the forms of tools/hostname_ranges.py); 需求文档 :137「帮助文本和用户手册
        # 同步更新」; P3b :120 (an item without "." is a short name)
        entry = load_entry()
        option = next(action for action in entry.parser()._actions if "--devices" in action.option_strings)
        text = " ".join(option.help.split())
        for literal in ("comma list", "ew-leaf*", "ew-leaf[001-039]", "ib-pod[a-d]", "short host name"):
            self.assertIn(literal, text)
        self.assertNotIn("glob", text)
