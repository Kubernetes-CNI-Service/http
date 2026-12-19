"""Real managed initializer success and failure cleanup under the outer guard.

Uses existing public synthetic REQ10B inputs; blank project public-key
placeholders intentionally cause the real cycle's complete-profile rejection
AFTER pending is published. No main/cycle/guard/results are substituted.
Success uses real local synthetic keys and explicitly simulated device IO;
it is not proof of a real device installation.
"""
from contextlib import ExitStack, redirect_stdout, redirect_stderr
import base64
import hashlib
import importlib
import inspect
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from test_cases.module_loader import load_script
from test_cases.initial_setup_jump_fixture import legacy_jump_sessions_factory
from test_cases.native_cpld_physical_io import owned_test_root
from test_cases import test_req10b_services_keys_workflow as req10b_fixtures

ROOT = Path(__file__).resolve().parents[1]
INITIAL = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
_REAL_TEMPORARY_DIRECTORY = tempfile.TemporaryDirectory

_MANAGED_SUCCESS_STATE = (
    "nv set interface eth0 ipv4 address 203.0.113.2/24\n"
    "nv set interface eth0-1 ipv4 gateway 203.0.113.1\n"
    "nv set system hostname EXAMPLE-IB01\n"
    "nv set system dns server 203.0.113.53\n"
    "nv set system ntp server ntp.ubuntu.com iburst enabled\n"
    "nv set system ntp server ntp.ubuntu.com state enabled\n"
    "nv set system ntp server time.ib.example.test iburst enabled\n"
    "nv set system ntp server time.ib.example.test state enabled\n"
    "nv set system date-time timezone Asia/Taipei\n"
)

class ManagedInitialOuterGuardWorkflowTests(unittest.TestCase):
    def _checked_fixture_directory(self, *, prefix, dir):
        declared_root = owned_test_root()
        self.assertEqual(declared_root, Path(dir),
                         "managed outer fixture must use the runner-owned root")
        return _REAL_TEMPORARY_DIRECTORY(prefix=prefix, dir=dir)

    def test_fixture_directory_consumes_two_independently_declared_roots(self):
        runner_root = owned_test_root()
        previous_root = os.environ.get("HTTP_TEST_OWNED_ROOT")
        previous_tmpdir = os.environ.get("TMPDIR")
        created = []
        with ExitStack() as owners:
            declared = [Path(owners.enter_context(_REAL_TEMPORARY_DIRECTORY(
                prefix=prefix, dir=runner_root))).resolve() for prefix in (
                    "managed root with spaces ", "managed long root " + "long-" * 20)]
            self.assertNotEqual(declared[0], declared[1])
            for root in declared:
                root_info = root.lstat()
                with self.subTest(root=root.name), mock.patch.dict(
                        os.environ, {"HTTP_TEST_OWNED_ROOT": str(root)}):
                    self.assertEqual(owned_test_root(), root)
                    self.assertEqual(os.environ.get("TMPDIR"), previous_tmpdir)
                    for prefix in ("ibsw-managed-real-cleanup-", "ibsw-managed-success-"):
                        with self.subTest(prefix=prefix):
                            with self._checked_fixture_directory(prefix=prefix, dir=root) as raw:
                                child = Path(raw)
                                created.append(child)
                                info = child.lstat()
                                self.assertEqual(child.resolve().parent, root)
                                self.assertTrue(child.name.startswith(prefix))
                                self.assertFalse(child.is_symlink())
                                self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777),
                                                 (os.geteuid(), root_info.st_gid, 0o700))
                            self.assertFalse(child.exists())
                    expected = RuntimeError("PUBLIC controlled body failure")
                    with self.assertRaises(RuntimeError) as caught:
                        with self._checked_fixture_directory(
                                prefix="ibsw-managed-success-", dir=root) as raw:
                            failed_child = Path(raw)
                            raise expected
                    self.assertIs(caught.exception, expected)
                    self.assertFalse(failed_child.exists())
                    denied = PermissionError("PUBLIC controlled factory refusal")
                    with mock.patch.object(sys.modules[__name__], "_REAL_TEMPORARY_DIRECTORY",
                                           side_effect=denied) as delegate:
                        with self.assertRaises(PermissionError) as caught:
                            self._checked_fixture_directory(prefix="ibsw-managed-success-", dir=root)
                        self.assertIs(caught.exception, denied)
                        delegate.assert_called_once_with(prefix="ibsw-managed-success-", dir=root)
            self.assertEqual(len(created), len(set(created)))
        self.assertTrue(all(not root.exists() for root in declared))
        self.assertEqual(os.environ.get("HTTP_TEST_OWNED_ROOT"), previous_root)
        self.assertEqual(os.environ.get("TMPDIR"), previous_tmpdir)

    def test_fixture_directory_refuses_invalid_roots_before_real_factory(self):
        runner_root = owned_test_root()
        previous_root = os.environ.get("HTTP_TEST_OWNED_ROOT")
        previous_tmpdir = os.environ.get("TMPDIR")
        sentinel = "PUBLIC unsafe real fixture factory reached"
        with _REAL_TEMPORARY_DIRECTORY(prefix="managed root refusals ", dir=runner_root) as raw:
            world = Path(raw).resolve()
            valid = world / "valid"
            other = world / "other"
            wrong_mode = world / "wrong-mode"
            wrong_uid = world / "wrong-uid"
            for root in (valid, other, wrong_mode, wrong_uid):
                root.mkdir(mode=0o700)
            regular = world / "regular-file"
            regular.write_text("PUBLIC non-directory", encoding="ascii")
            link = world / "root-link"
            link.symlink_to(valid, target_is_directory=True)
            real_lstat = Path.lstat
            wrong_uid_info = wrong_uid.lstat()
            changed_uid = list(wrong_uid_info)
            changed_uid[4] = wrong_uid_info.st_uid + 1
            forged_uid_info = os.stat_result(changed_uid)

            def controlled_lstat(path, *args, **kwargs):
                if path == wrong_uid:
                    return forged_uid_info
                return real_lstat(path, *args, **kwargs)

            cases = (("missing", None), ("relative", "."), ("file", str(regular)),
                     ("link", str(link)), ("mode", str(wrong_mode)),
                     ("uid", str(wrong_uid)), ("parent-mismatch", str(valid)))
            for label, value in cases:
                with self.subTest(case=label), ExitStack() as scope:
                    scope.enter_context(mock.patch.dict(os.environ))
                    if value is None:
                        os.environ.pop("HTTP_TEST_OWNED_ROOT", None)
                    else:
                        os.environ["HTTP_TEST_OWNED_ROOT"] = value
                    if label == "mode":
                        wrong_mode.chmod(0o755)
                        scope.callback(wrong_mode.chmod, 0o700)
                    if label == "uid":
                        scope.enter_context(mock.patch.object(Path, "lstat", controlled_lstat))
                    delegate = scope.enter_context(mock.patch.object(
                        sys.modules[__name__], "_REAL_TEMPORARY_DIRECTORY",
                        side_effect=AssertionError(sentinel)))
                    requested = other if label == "parent-mismatch" else valid
                    with self.assertRaises(AssertionError) as caught:
                        self._checked_fixture_directory(prefix="ibsw-managed-real-cleanup-", dir=requested)
                    if label == "parent-mismatch":
                        self.assertIn("managed outer fixture must use the runner-owned root",
                                      str(caught.exception))
                    else:
                        self.assertEqual(str(caught.exception), "explicit owned test root refused")
                    self.assertNotIn(sentinel, str(caught.exception))
                    delegate.assert_not_called()
                    self.assertEqual(os.environ.get("TMPDIR"), previous_tmpdir)
            self.assertEqual(wrong_mode.stat().st_mode & 0o777, 0o700)
        self.assertFalse(world.exists())
        self.assertEqual(os.environ.get("HTTP_TEST_OWNED_ROOT"), previous_root)
        self.assertEqual(os.environ.get("TMPDIR"), previous_tmpdir)

    def test_real_pending_failure_report_and_deployment_cleanup_remain_guarded(self):
        authority = load_script("ibsw_true_managed_outer_guard", ROOT / "ztp/tools/config_sync_authority.py")
        guard = importlib.import_module("tools.ib_bringup_runtime_guard")
        deployment = importlib.import_module("tools.deployment_lock")
        real_begin = authority.begin_method
        real_cycle_close = authority.ManagedInitialMethodCycle.close
        real_release = deployment.release_lock_descriptor
        previous_profile = sys.getprofile()
        self.assertIsNone(previous_profile, "Cannot replace an unrelated profiling owner")
        previous_module = sys.modules.get("_http_managed_initial_setup")
        previous_argv = sys.argv
        events, cycle_objects, real_main_globals, reports = [], [], [], []
        with self._checked_fixture_directory(prefix="ibsw-managed-real-cleanup-", dir=owned_test_root()) as raw:
            base = Path(raw).resolve()
            project = base / "project"
            root, tool, global_file, csv_path, p2p, pubdir, cache, _, _ = (
                req10b_fixtures.Req10BServicesKeysWorkflowTests().fixture(str(project)))
            csv_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,02:00:00:00:00:01,,,,initial-setup\n"
                "EXAMPLE-JUMP01,eth_jump,192.0.2.10,,,,,,,\n", encoding="utf-8")
            master_csv = (
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,02:00:00:00:00:01,,,,initial-setup\n"
                "EXAMPLE-JUMP01,eth_jump,192.0.2.10,,,,,,,\n"
            )
            (root / "02-devices_config.csv").write_text(master_csv, encoding="utf-8")
            (root / "infiniband/02-devices_config.csv").write_text(master_csv, encoding="utf-8")
            # Actual empty placeholders bypass ssh-keygen without forging a key.
            (pubdir / "laptop.pub").write_text("", encoding="ascii")
            (pubdir / "mgmt-server.pub").write_text("", encoding="ascii")
            home = base / "home"
            home.mkdir(mode=0o700)
            report_path = project / "out/report.log"
            lock_path = base / "private-runtime.lock"
            storage = project / "99-output-ztp/configuration-methods"

            def host_busy():
                try:
                    with guard._runtime_instance_guard():
                        return False
                except guard._InstanceGuardError as exc:
                    return exc.code == "ALREADY_RUNNING"

            def begin_and_observe(*args, **kwargs):
                ticket = real_begin(*args, **kwargs)
                current = authority.read_method_current(storage, "EXAMPLE-IB01")
                self.assertEqual((current["generation"], current["state"], current["veto"]),
                                 (1, "pending", True))
                self.assertEqual(current, ticket)
                events.append(("real_pending_published", host_busy()))
                return ticket

            def close_real_cycle(cycle):
                cycle_objects.append(cycle)
                events.append(("cycle_close_before", host_busy()))
                result = real_cycle_close(cycle)
                events.append(("cycle_close_after", host_busy()))
                return result

            def release_real_deployment(descriptor):
                events.append(("deployment_release_before", host_busy()))
                result = real_release(descriptor)
                events.append(("deployment_release_after", host_busy()))
                return result

            def observe_original_main_and_report(frame, event, argument):
                # Fixed real main Code/globals, and the actual TextIOWrapper's
                # built-in close events only. No profile callback grants IO.
                if event == "call" and frame.f_code.co_filename == str(INITIAL) and frame.f_code.co_name == "main":
                    function = inspect.unwrap(frame.f_globals.get("main"))
                    if function is not None and function.__code__ is frame.f_code and function.__globals__ is frame.f_globals:
                        real_main_globals.append(frame.f_globals)
                        cycle_objects.append(frame.f_locals.get("method_cycle"))
                        events.append(("real_main_enter", host_busy()))
                if event in ("c_call", "c_return") and real_main_globals:
                    report = real_main_globals[0].get("REPORT_HANDLE")
                    if report is not None and getattr(argument, "__self__", None) is report and getattr(argument, "__name__", None) == "close":
                        reports.append(report)
                        phase = "report_close_before" if event == "c_call" else "report_close_after"
                        events.append((phase, host_busy()))
                return observe_original_main_and_report

            argv = ["--project", str(project), "--", "--ib-csv", str(csv_path),
                    "--p2p", str(p2p), "--target-cache", str(cache),
                    "--report", str(report_path), "--snapshot-dir", str(project / "snapshots"),
                    "--apply", "--yes", "--execution-mode", "management"]
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(authority, "_HTTP_ROOT", base), \
                 mock.patch.object(guard, "_RUNTIME_GUARD_PATH", lock_path), \
                 mock.patch.object(Path, "home", return_value=home), \
                 mock.patch.dict("os.environ", {"NVOS_INITIAL_PASSWORD": "PRIVATE_SYNTHETIC_ONLY"}, clear=True), \
                 mock.patch.object(authority, "begin_method", side_effect=begin_and_observe), \
                 mock.patch.object(authority.ManagedInitialMethodCycle, "close", close_real_cycle), \
                 mock.patch.object(deployment, "release_lock_descriptor", side_effect=release_real_deployment), \
                 mock.patch.object(socket, "socket", side_effect=AssertionError("No network")) as network, \
                 mock.patch.object(subprocess, "Popen", side_effect=AssertionError("No child")) as child, \
                 mock.patch.object(threading.Thread, "start", side_effect=AssertionError("No worker")) as worker, \
                 mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
                try:
                    sys.setprofile(observe_original_main_and_report)
                    code = authority.managed_initial_main(argv)
                finally:
                    sys.setprofile(previous_profile)
                self.assertEqual(code, 2)
                self.assertEqual(err.getvalue(), "managed initial-setup rejected: AuthorityError\n")
                self.assertEqual(len(real_main_globals), 1)
                self.assertEqual(len(cycle_objects), 3)  # actual main object + two actual close calls
                self.assertIs(cycle_objects[0], cycle_objects[1])
                self.assertIs(cycle_objects[1], cycle_objects[2])
                self.assertIsInstance(cycle_objects[0], authority.ManagedInitialMethodCycle)
                self.assertEqual([name for name, _ in events], [
                    "real_main_enter", "real_pending_published",
                    "cycle_close_before", "cycle_close_after",
                    "cycle_close_before", "cycle_close_after",
                    "report_close_before", "report_close_after",
                    "deployment_release_before", "deployment_release_after"])
                self.assertTrue(all(held for _, held in events))
                self.assertEqual(len(reports), 2)
                self.assertIs(reports[0], reports[1])
                self.assertIs(type(reports[0]), io.TextIOWrapper)
                self.assertTrue(reports[0].closed)
                current = authority.read_method_current(storage, "EXAMPLE-IB01")
                self.assertEqual((current["generation"], current["state"], current["veto"]),
                                 (1, "failed", True))
                self.assertIsNone(authority.read_method_receipt(storage, "EXAMPLE-IB01"))
                self.assertEqual(json.loads(cache.read_text())["public_keys"], [])
                self.assertIn("Execution location: management server", report_path.read_text())
                self.assertNotIn("PRIVATE_SYNTHETIC_ONLY", out.getvalue() + err.getvalue() + report_path.read_text())
                self.assertIs(sys.argv, previous_argv)
                self.assertIs(sys.modules.get("_http_managed_initial_setup"), previous_module)
                with guard._runtime_instance_guard():
                    pass  # reacquisition succeeds only after all real cleanup
                network.assert_not_called()
                child.assert_not_called()
                worker.assert_not_called()
        self.assertIs(sys.getprofile(), previous_profile)

    def test_real_managed_success_receipt_and_cleanup_remain_guarded(self):
        self._managed_success_case()

    def _managed_success_case(self, after_success=None):
        authority = load_script("ibsw_managed_success", ROOT / "ztp/tools/config_sync_authority.py")
        guard = importlib.import_module("tools.ib_bringup_runtime_guard")
        deployment = importlib.import_module("tools.deployment_lock")
        real_run, real_popen, real_init = subprocess.run, subprocess.Popen, authority.ManagedInitialMethodCycle.__init__
        original_thread_start = threading.Thread.start
        real_begin, real_finish = authority.begin_method, authority.finish_method
        real_close, real_release = authority.ManagedInitialMethodCycle.close, deployment.release_lock_descriptor
        previous_profile, previous_argv = sys.getprofile(), sys.argv
        previous_module = sys.modules.get("_http_managed_initial_setup")
        self.assertIsNone(previous_profile)
        events, crypto, transports, cycles, main_globals, reports = [], [], [], [], [], []
        # I18: the project file carries the public workflow's IB target hash;
        # the real verifier still runs before the environment is cleared.
        kat = req10b_fixtures.strict_kat(load_script("ibsw_managed_success_kat", INITIAL))
        worker_argv = [sys.executable, "-I", "-S", "-B", str(INITIAL.resolve()), "--_verify-password"]
        witnesses = []
        with self._checked_fixture_directory(prefix="ibsw-managed-success-", dir=owned_test_root()) as raw, ExitStack() as patches:
            base = Path(raw).resolve()
            project = base / "project"
            _, tool, global_path, csv_path, p2p, pubdir, cache, laptop, _ = req10b_fixtures.Req10BServicesKeysWorkflowTests().fixture(
                str(project), global_text=req10b_fixtures.strict_global_text(kat))
            csv_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,02:00:00:00:00:01,,,,initial-setup\n"
                "EXAMPLE-JUMP01,eth_jump,192.0.2.10,,,,,,,\n", encoding="utf-8")
            master_csv = (
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,02:00:00:00:00:01,,,,initial-setup\n"
                "EXAMPLE-JUMP01,eth_jump,192.0.2.10,,,,,,,\n"
            )
            (project / "02-devices_config.csv").write_text(master_csv, encoding="utf-8")
            (project / "infiniband/02-devices_config.csv").write_text(master_csv, encoding="utf-8")
            home = base / "home"
            (home / ".ssh").mkdir(parents=True, mode=0o700)
            private = home / ".ssh/id_ed25519"
            self.assertFalse(private.exists())
            # Exactly one owned local key generation, never a user key.
            generated = real_run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private)],
                                 stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, check=False,
                                 env={"PATH": "/usr/bin:/bin", "HOME": str(home)})
            self.assertEqual(generated.returncode, 0)
            crypto.append("generate")
            management = private.with_suffix(".pub").read_text().strip()
            (pubdir / "mgmt-server.pub").write_text(management + "\n", encoding="ascii")
            expected_lines = [laptop.strip(), management]
            wire = ("__HTTP_INITIAL_METHOD_V1_IDENTITY_BEGIN__\nEXAMPLE-IB01\n02:00:00:00:00:01\n"
                    "__HTTP_INITIAL_METHOD_V1_IDENTITY_END__\n__HTTP_INITIAL_METHOD_V1_CONFIG_BEGIN__\n" + _MANAGED_SUCCESS_STATE +
                    "__HTTP_INITIAL_METHOD_V1_CONFIG_END__=0\n__HTTP_INITIAL_METHOD_V1_KEYS_BEGIN__\n" +
                    "\n".join(expected_lines) + "\n__HTTP_INITIAL_METHOD_V1_KEYS_END__=0\n")
            storage = project / "99-output-ztp/configuration-methods"
            report_path = project / "out/report.log"

            def held(name):
                with self.assertRaises(guard._InstanceGuardError) as caught:
                    with guard._runtime_instance_guard():
                        self.fail("outer guard was released")
                self.assertEqual(caught.exception.code, "ALREADY_RUNNING")
                events.append(name)

            def local_or_simulated_transport(argv, **kwargs):
                argv = list(argv)
                if argv == worker_argv:
                    # The leaf's own native hash verifier: real child, never a stub.
                    return real_run(argv, **kwargs)
                if argv[0] == "ssh" and "-i" in argv:
                    # v15's possession probe is `ssh -4 -i <key> ...` (DEV `ssh -i <key> ...`).
                    self.assertEqual(argv[argv.index("-i") + 1], str(private))
                    self.assertEqual(argv[-2:], ["admin@203.0.113.2", "true"])
                    self.assertIn("PasswordAuthentication=no", argv)
                    held("simulated_possession_transport")
                    transports.append("possession")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if argv[0] == "ssh" and "PreferredAuthentications=publickey" in argv:
                    # v15 tries the OOB public key first (table 6-1 row 5, guide :748); the
                    # simulated OOB Leaf refuses it, so the fd OOB password is used.
                    self.assertEqual(argv[-2], "cumulus@192.0.2.10")
                    self.assertIn("BatchMode=yes", argv)
                    transports.append("oob_key_probe")
                    return subprocess.CompletedProcess(argv, 255, "", "cumulus@192.0.2.10: Permission denied (publickey).\n")
                self.assertIn(argv[0], ("ssh-keygen", "/usr/bin/ssh-keygen"))
                if argv[1:] == ["-y", "-f", str(private)]:
                    self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
                    crypto.append("derive")
                    return real_run(["/usr/bin/ssh-keygen", *argv[1:]], **{**kwargs, "timeout": 5})
                self.assertEqual(argv[1:], ["-l", "-E", "sha256", "-f", "/dev/stdin"])
                line = kwargs["input"].strip()
                self.assertIn(line, expected_lines)
                public = pubdir / ("laptop.pub" if line == expected_lines[0] else "mgmt-server.pub")
                self.assertEqual(public.read_text().strip(), line)
                crypto.append("fingerprint:" + public.name)
                self.assertEqual(kwargs["input"], line + "\n")
                self.assertEqual(kwargs["timeout"], 10)
                return real_run(argv, **kwargs)  # Exact original argv/input/timeout.

            def local_crypto_child(argv, *args, **kwargs):
                # subprocess.run's real context/wait/pipe cleanup remains intact.
                if list(argv) == worker_argv:
                    return real_popen(argv, *args, **kwargs)
                self.assertEqual(argv[0], "/usr/bin/ssh-keygen")
                self.assertIn(tuple(argv[1:]), (("-y", "-f", str(private)),
                    ("-l", "-E", "sha256", "-f", "/dev/stdin")))
                return real_popen(argv, *args, **kwargs)

            def bind_actual_cycle(cycle, *args, **kwargs):
                real_init(cycle, *args, **kwargs)
                cycles.append(cycle)
                initial = cycle.initial
                patches.enter_context(mock.patch.object(
                    initial, "_new_jump_sessions", legacy_jump_sessions_factory(initial)))
                ethernet = {
                    ("hostname",): "EXAMPLE-JUMP01\n",
                    ("nv", "show", "interface"): "Interface Admin Oper\nswp7 up up\n",
                    # swp7 has no bridge master: preserve the original physical-port path.
                    ("ip", "-d", "link", "show"): ("7: swp7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216\n"
                                                   "8: vlan1@bridge: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9216\n"
                                                   "    vlan protocol 802.1Q id 1 <REORDER_HDR>\n"),
                    ("bridge", "fdb", "show"): "02:00:00:00:00:01 dev swp7 vlan 1 master bridge\n",
                    ("bridge", "vlan", "show"): "port vlan-id\nswp7 1 PVID Egress Untagged\n",
                    ("ip", "neighbor"): "fe80::1 dev swp7 lladdr 02:00:00:00:00:01 REACHABLE\n",
                    ("ifquery", "swp7"): "",
                    ("ip", "-j", "address", "show"): json.dumps([{
                        "ifname": "vlan1", "flags": ["UP"], "operstate": "UP",
                        "addr_info": [{"family": "inet", "local": "192.0.2.10", "prefixlen": 24}]}]),
                }
                def eth_transport(*args, **kwargs):
                    command = tuple(args[3])
                    self.assertIn(command, ethernet)
                    transports.append(command)
                    return ethernet[command]
                def ib_transport(*args, **kwargs):
                    command = list(args[7])
                    if command == ["nv", "config", "show", "-o", "commands"]:
                        transports.append("config")
                        return initial.SessionResult(_MANAGED_SUCCESS_STATE, 0)
                    if command == ["nv", "config", "diff", "-o", "commands"]:
                        # Strict path's read-only pending probe: nothing uncommitted.
                        transports.append("pending_diff")
                        return initial.SessionResult("", 0)
                    if command == ["ip", "addr", "show", "eth0"]:
                        return initial.SessionResult(
                            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
                            "    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff\n", 0)
                    if command == ["hostname"]:
                        # U4 (v3.1.6 D1d, guide 8.11): a healthy device's Linux name is its CSV name.
                        return initial.SessionResult("EXAMPLE-IB01\n", 0)
                    self.assertEqual(command[:4], ["sh", "-c", initial._KEY_INSTALL_SCRIPT, "--"])
                    self.assertEqual(len(command), 5)
                    self.assertEqual(base64.b64decode(command[4]).decode(), "\n".join(expected_lines) + "\n")
                    transports.append("install_keys")
                    # The key stage verifies the device's closed install receipt.
                    return initial.SessionResult("IBSW_PUBLIC_KEYS_UPDATED\n", 0)
                def observation_transport(command, timeout, *, pass_fds=()):
                    self.assertEqual(len(pass_fds), 1)
                    self.assertEqual(command[2], "/dev/fd/" + str(pass_fds[0]))
                    self.assertEqual(os.fstat(pass_fds[0]).st_ino, private.stat().st_ino)
                    self.assertEqual(command[-2], "admin@203.0.113.2")
                    held("real_observer_transport")
                    transports.append("observation")
                    return subprocess.CompletedProcess(command, 0, wire, "")
                def ipv4_transport(*args, **kwargs):
                    # v15 checks IPv4 SSH readiness on every --apply (owner Q-035 (a)); the
                    # simulated device answers ready.
                    transports.append("ipv4")
                def direct_transport(device, interface, user, password, timeout, *,
                                     apply=False, read_device_fingerprint=None,
                                     operator_forced=False, host_key_records=None):
                    self.assertIs(apply, True)
                    self.assertTrue(callable(read_device_fingerprint))
                    self.assertIs(operator_forced, False)
                    self.assertIs(type(host_key_records), list)
                    self.assertEqual(host_key_records, [])
                    # v15's final management-server -> IB direct read (CURRENT-CONTRACT.md
                    # 「最终测试由管理服务器直连 IB eth0」, guide :754 P4): the simulated device
                    # answers on eth0 with its applied configuration and the project target.
                    self.assertEqual((device.hostname, interface, user), ("EXAMPLE-IB01", "eth0", "admin"))
                    self.assertTrue(password == kat["PASSWORD"], "direct check uses the verified project target")
                    initial.verify_state(device, initial.parse_nvue_state(_MANAGED_SUCCESS_STATE))
                    transports.append("direct_ssh")
                for name, callback in (("run_on_ethernet", eth_transport), ("run_on_ib", ib_transport),
                                       ("_run_initial_observation", observation_transport),
                                       ("verify_ipv4_login", ipv4_transport),
                                       ("verify_management_direct_ssh", direct_transport)):
                    patches.enter_context(mock.patch.object(initial, name, side_effect=callback))
                patches.enter_context(mock.patch.object(initial, "interactive_run", side_effect=AssertionError("No interactive device transport")))
                # Present-global strict path: PUBLIC adapter for the fresh leaf's private phase
                # transport only; policy, helper and stage consumers stay real (TEST d876330).
                witnesses.append(patches.enter_context(req10b_fixtures.strict_management_boundary(self, initial, kat=kat)))

            def begin(*args, **kwargs):
                result = real_begin(*args, **kwargs)
                self.assertEqual((result["state"], result["veto"]), ("pending", True))
                held("pending")
                return result
            def finish(*args, **kwargs):
                held("finish_before")
                result = real_finish(*args, **kwargs)
                held("finish_after")
                return result
            def close(cycle):
                held("cycle_close_before")
                result = real_close(cycle)
                held("cycle_close_after")
                return result
            def release(fd):
                held("deployment_before")
                result = real_release(fd)
                held("deployment_after")
                return result
            def observe(frame, event, argument):
                if event == "call" and frame.f_code.co_filename == str(ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py") and frame.f_code.co_name == "main":
                    function = inspect.unwrap(frame.f_globals["main"])
                    self.assertIs(function.__code__, frame.f_code)
                    self.assertIs(function.__globals__, frame.f_globals)
                    main_globals.append(frame.f_globals)
                    self.assertIs(frame.f_locals["method_cycle"], cycles[0])
                    held("main")
                if event in ("c_call", "c_return") and main_globals:
                    report = main_globals[0].get("REPORT_HANDLE")
                    if report is not None and getattr(argument, "__self__", None) is report and getattr(argument, "__name__", None) == "close":
                        reports.append(report)
                        held("report_before" if event == "c_call" else "report_after")

            for target, name, replacement in ((authority, "_HTTP_ROOT", base), (guard, "_RUNTIME_GUARD_PATH", base / "private-runtime.lock"),
                    (authority.ManagedInitialMethodCycle, "__init__", bind_actual_cycle), (authority, "begin_method", begin),
                    (authority, "finish_method", finish), (authority.ManagedInitialMethodCycle, "close", close),
                    (deployment, "release_lock_descriptor", release), (subprocess, "run", local_or_simulated_transport),
                    (subprocess, "Popen", local_crypto_child)):
                patches.enter_context(mock.patch.object(target, name, replacement))
            patches.enter_context(mock.patch.object(Path, "home", return_value=home))
            patches.enter_context(mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin", "HOME": str(home), "NVOS_INITIAL_PASSWORD": "SYNTHETIC_ONLY"}, clear=True))
            patches.enter_context(mock.patch.object(socket, "socket", side_effect=AssertionError("No network")))
            patches.enter_context(mock.patch.object(threading.Thread, "start", side_effect=AssertionError("No worker")))
            out, err = io.StringIO(), io.StringIO()
            # Table 6-1 row 4 (guide :747): passwords come through --credentials-fd (WP-5), not
            # argv; the simulated device already uses the project target (initial == target).
            fd_argv = patches.enter_context(req10b_fixtures.credentials_fd(
                {**req10b_fixtures.strict_fd_payload(kat), "jump_passwords": {"EXAMPLE-JUMP01": "SYNTHETIC_ONLY"}}))
            argv = ["--project", str(project), "--", "--ib-csv", str(csv_path), "--p2p", str(p2p),
                    "--target-cache", str(cache), "--report", str(report_path), "--snapshot-dir", str(project / "snapshots"),
                    "--apply", "--yes", "--execution-mode", "management", *fd_argv]
            with redirect_stdout(out), redirect_stderr(err):
                try:
                    sys.setprofile(observe)
                    code = authority.managed_initial_main(argv)
                finally:
                    sys.setprofile(previous_profile)
            self.assertEqual(code, 0, out.getvalue() + err.getvalue())
            self.assertEqual(err.getvalue(), "")
            self.assertEqual(1, len(witnesses))
            req10b_fixtures.assert_strict_management_path(self, witnesses[0], global_path=global_path,
                                                         devices=("EXAMPLE-IB01",),
                                                         # --credentials-fd: a non-interactive policy (WP-5).
                                                         interactive=False)
            self.assertEqual(len(main_globals), 1)
            self.assertEqual(crypto, ["generate", "fingerprint:laptop.pub", "fingerprint:mgmt-server.pub", "derive"])
            self.assertEqual(events.count("pending"), 1)
            self.assertEqual(events.count("cycle_close_before"), 2)
            self.assertEqual(events[-4:], ["report_before", "report_after", "deployment_before", "deployment_after"])
            self.assertEqual(len(reports), 2)
            self.assertIs(reports[0], reports[1])
            self.assertTrue(reports[0].closed)
            current = authority.read_method_current(storage, "EXAMPLE-IB01")
            receipt = authority.read_method_receipt(storage, "EXAMPLE-IB01")
            self.assertEqual((current["generation"], current["state"], current["veto"]), (1, "success", False))
            self.assertEqual((receipt["hostname"], receipt["config_method"], receipt["state"], receipt["config_verified"], receipt["batch_identity_verified"]),
                             ("EXAMPLE-IB01", "initial-setup", "success", True, True))
            self.assertEqual(receipt["source_receipt_sha256"], hashlib.sha256(wire.encode()).hexdigest())
            self.assertEqual(receipt["live_state_sha256"], hashlib.sha256(_MANAGED_SUCCESS_STATE.encode()).hexdigest())
            expected_input = {
                "schema_version": 1, "type": "ib", "config_method": "initial-setup", "hostname": "EXAMPLE-IB01",
                "eth0": "203.0.113.2/24", "eth0_gateway": "203.0.113.1", "eth1": "", "eth1_gateway": "",
                "eth0_mac": "02:00:00:00:00:01", "dns": ["203.0.113.53"],
                "ntp": ["ntp.ubuntu.com", "time.ib.example.test"], "timezone": "Asia/Taipei",
                "key_fingerprints": sorted({req10b_fixtures.fingerprint(line) for line in expected_lines}),
            }
            self.assertEqual(receipt["input_sha256"], hashlib.sha256(json.dumps(
                expected_input, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest())
            self.assertEqual(cycles[0].finished, {"example-ib01"})
            self.assertIn("install_keys", transports)
            self.assertIn("observation", transports)
            self.assertNotIn("SYNTHETIC_ONLY", out.getvalue() + err.getvalue() + report_path.read_text())
            self.assertIs(sys.argv, previous_argv)
            self.assertIs(sys.modules.get("_http_managed_initial_setup"), previous_module)
            with guard._runtime_instance_guard():
                pass
            if after_success is not None:
                after_success({"project": project, "tool": tool, "csv": csv_path, "p2p": p2p,
                    "cache": cache, "private": private, "storage": storage, "wire": wire,
                    "management": management, "receipt": receipt, "current": current,
                    "thread_start": original_thread_start})
        self.assertIs(sys.getprofile(), previous_profile)

    def test_real_managed_writer_receipt_is_consumed_by_next_monitor_and_drift_withdraws_only_its_era(self):
        for fault in ("key", "profile", "new-writer"):
            with self.subTest(fault=fault):
                self._managed_success_case(
                    lambda context: self._monitor_real_managed_receipt(context, fault))

    def _monitor_real_managed_receipt(self, context, fault):
        """Same-project producer -> real monitor cycle; only transports are fake."""
        from importlib.machinery import SourceFileLoader
        monitor = load_script("f02_real_managed_receipt_monitor", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        html = load_script("f02_real_managed_receipt_html", ROOT / "monitor/generate-monitor-html.py")
        project, storage = context["project"], context["storage"]
        receipt_path = storage / ".authority/example-ib01.method.json"
        original_receipt = receipt_path.read_bytes()
        # Independent input to the existing release parser, not a mocked parser
        # or a claim that this test exercises the production release publisher.
        global_bytes = (b"schema_version: 2\ncommon:\n  mgmt:\n"
                        b"    dhcp-server:\n      status: disabled\n")
        (project / "01-global.yaml").write_bytes(global_bytes)
        basis = {"project": project.name, "deployment_scope": "all", "switch_scope": "all",
                 "inputs": {"global": hashlib.sha256(global_bytes).hexdigest()},
                 "input_sources": {}, "components": {}, "inventory": {},
                 "dhcp_status": "disabled"}
        release = {"schema_version": 2, **basis, "validation": "passed",
                   "generated_at": "2026-10-19T00:00:00+00:00",
                   "release_id": hashlib.sha256(json.dumps(
                       basis, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()[:20]}
        (project / "99-output-ztp/current-release.json").write_text(json.dumps(release))
        apache, air = project / "apache.log", project / "air.json"
        apache.write_text("")
        air.write_text('{"nodes": {}}')
        args = monitor.parser().parse_args([str(project), "--output-dir", str(project / "monitor-reports"),
            "--apache-log", str(apache), "--identity", str(context["private"]), "--connect-timeout", "5",
            "--known-hosts", str(context["private"].parent / "known_hosts"),
            "--initial-tool-inputs", str(context["tool"]), "--initial-target-cache", str(context["cache"]),
            "--initial-device-csv", str(context["csv"]), "--initial-p2p", str(context["p2p"])])
        original_exec = SourceFileLoader.exec_module
        phase = "positive"
        executor_objects, observed_frames, transport_calls, next_tickets = [], [], [], []

        def observation_transport(command, timeout, *, pass_fds=()):
            self.assertIn("BatchMode=yes", command)
            self.assertIn("PasswordAuthentication=no", command)
            self.assertEqual(command[-2], "admin@203.0.113.2")
            self.assertEqual(timeout, 30)
            self.assertEqual(len(pass_fds), 1)
            self.assertEqual(command[2], "/dev/fd/" + str(pass_fds[0]))
            self.assertEqual(os.fstat(pass_fds[0]).st_ino, context["private"].stat().st_ino)
            # The existing consumer must have captured generation 1 before
            # this original observer's independent transport boundary.
            current = monitor.config_sync_authority.read_method_current(storage, "EXAMPLE-IB01")
            self.assertEqual((1, "success", False),
                             (current["generation"], current["state"], current["veto"]))
            transport_calls.append(phase)
            reply = context["wire"]
            if phase == "fault":
                if fault == "profile":
                    profile = context["tool"] / "01-global.yaml"
                    before = profile.read_text()
                    self.assertIn("Asia/Taipei", before)
                    profile.write_text(before.replace("Asia/Taipei", "Etc/UTC"))
                else:
                    # This is remote installed-key drift, not a changed local
                    # key profile and not a substituted observer result.
                    self.assertIn(context["management"] + "\n", reply)
                    reply = reply.replace(context["management"] + "\n", "")
                if fault == "new-writer":
                    ticket = monitor.config_sync_authority.begin_method(
                        storage, "EXAMPLE-IB01", "independent-new-writer",
                        "independent-new-writer-IB01", "initial_setup_managed")
                    self.assertEqual((2, "pending", True),
                                     (ticket["generation"], ticket["state"], ticket["veto"]))
                    next_tickets.append(ticket)
            return subprocess.CompletedProcess(command, 0, reply, "")

        def external_command(command, **kwargs):
            if command[0] == "systemctl":
                self.assertEqual(command[1:], ["is-active", "apache2"] if command[1] == "is-active"
                                 else ["is-enabled", "apache2"])
                return {"returncode": 0, "stdout": "active\n" if command[1] == "is-active" else "enabled\n", "stderr": ""}
            self.assertEqual(command[0], "ssh")
            self.assertIn("BatchMode=yes", command)
            self.assertEqual(command[-2], "admin@203.0.113.2")
            return {"returncode": 1, "stdout": "", "stderr": "independent collector unavailable"}

        def bind_external_transport(loader, module):
            original_exec(loader, module)
            if module.__name__ == "_http_initial_monitor_executor":
                self.assertEqual(Path(module.__file__), INITIAL)
                executor_objects.append(module)
                # No main/cycle/parser/observer/proof replacement: only the
                # lowest external read-only command transport is substituted.
                bindings.enter_context(mock.patch.object(
                    module, "_run_initial_observation", side_effect=observation_transport))

        def original_observer_frames(frame, event, argument):
            if event == "call":
                for executor in executor_objects:
                    original = executor.observe_managed_initial_configuration
                    if frame.f_code is original.__code__:
                        self.assertIs(frame.f_globals, original.__globals__)
                        self.assertEqual(frame.f_locals["target"].ib.hostname, "EXAMPLE-IB01")
                        self.assertEqual(frame.f_locals["private_key"], context["private"])
                        observed_frames.append(phase)
                        break

        previous_profile = sys.getprofile()
        self.assertIsNone(previous_profile)
        with ExitStack() as bindings:
            bindings.enter_context(mock.patch.object(SourceFileLoader, "exec_module", bind_external_transport))
            bindings.enter_context(mock.patch.object(monitor, "run_command", side_effect=external_command))
            bindings.enter_context(mock.patch.object(monitor, "ACTIVE_AIR_JSON", air))
            # The producer's unrelated worker prohibition stays intact outside
            # this scope. Only the real pool for the controlled collector runs.
            bindings.enter_context(mock.patch.object(threading.Thread, "start", context["thread_start"]))
            try:
                sys.setprofile(original_observer_frames)
                for phase in ("positive", "fault"):
                    output = monitor.monitor_once(args, project)
                    report = json.loads((output / "report.json").read_text())
                    matches = [row for row in report["devices"] if row["hostname"] == "EXAMPLE-IB01"]
                    self.assertEqual(len(matches), 1)
                    device = matches[0]
                    current = monitor.config_sync_authority.read_method_current(storage, "EXAMPLE-IB01")
                    self.assertEqual("success" if phase == "positive" else "warning",
                                     device["stages"]["config_apply"]["status"])
                    self.assertNotEqual(device["overall"], "success")
                    self.assertFalse(monitor.completion_handoff_device_complete(device))
                    self.assertFalse(html.ztp_completed(device))
                    if phase == "positive":
                        self.assertEqual((1, "success", False),
                                         (current["generation"], current["state"], current["veto"]))
                        self.assertEqual(context["receipt"], device["configuration_method_authority"])
                    elif fault == "new-writer":
                        self.assertEqual(next_tickets, [current], "the old observation must not revoke a new era")
                        self.assertEqual((2, "pending", True),
                                         (current["generation"], current["state"], current["veto"]))
                    else:
                        self.assertEqual((1, "failed", True),
                                         (current["generation"], current["state"], current["veto"]))
                    self.assertEqual(original_receipt, receipt_path.read_bytes())
            finally:
                sys.setprofile(previous_profile)
        self.assertEqual(transport_calls, ["positive", "fault"])
        self.assertEqual(observed_frames, ["positive", "fault"])
        self.assertEqual(len(executor_objects), 2)
