"""PF1–4: selection-aware capability gates, before children or approvals.

Loopback capability gates, private child bytecode namespaces, and read-only CLI
contracts are exercised against a disposable repository without remote, sshd,
production deployment, or operator input.
"""

import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "pf_runner", ROOT / "test_cases/run_related_tests.py",
)
RUNNER = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = RUNNER
spec.loader.exec_module(RUNNER)
GIT = shutil.which("git", path=os.confstr("CS_PATH") or "/usr/bin:/bin")
F = "test_cases.test_public_project_fixture_workflow"
Z = "test_cases.test_ztp_release_core_review"
R = "test_cases.test_runner_preflight"
D = "test_cases.test_dummy"


def module_path(root, name):
    return root / (name.replace(".", "/") + ".py")


class ExactSourceExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="proof-source-cache-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        (self.root / "test_cases").mkdir()
        (self.root / "test_cases/__init__.py").write_text("", encoding="utf-8")
        self.cache = self.root / "operator-cache"
        self.cache.mkdir()

    def stale_bytecode(self, path, before, after):
        self.assertEqual(len(before), len(after))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(before)
        original = path.stat()
        with mock.patch.object(sys, "pycache_prefix", str(self.cache)):
            py_compile.compile(str(path), doraise=True)
        path.write_bytes(after)
        os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
        self.assertEqual(original.st_size, path.stat().st_size)
        self.assertEqual(original.st_mtime_ns, path.stat().st_mtime_ns)

    def real_child(self, selection):
        real_run = subprocess.run
        with mock.patch.dict(os.environ, {"PYTHONPYCACHEPREFIX": str(self.cache)}), \
                mock.patch.object(RUNNER.subprocess, "run", side_effect=lambda command, **kwargs: real_run(
                    command, capture_output=True, text=True, **kwargs,
                )):
            return RUNNER.run_selection(self.root, selection, False)

    def test_canonical_discovery_cannot_pass_using_stale_test_bytecode(self):
        path = self.root / "test_cases/test_literal.py"
        before = (
            b"import unittest\nclass Literal(unittest.TestCase):\n"
            b"    def test_current_source(self):\n        self.assertEqual(1, 1)\n"
        )
        self.stale_bytecode(path, before, before.replace(b"(1, 1)", b"(1, 2)"))
        for full in (False, True):
            with self.subTest(full=full):
                self.assertEqual(1, self.real_child(RUNNER.Selection(
                    tests={"test_cases.test_literal"}, full_suite=full,
                )))

    def test_current_test_cannot_import_stale_production_dependency(self):
        self.stale_bytecode(self.root / "fixture_source.py", b"VALUE = 1\n", b"VALUE = 2\n")
        (self.root / "test_cases/test_literal.py").write_text(
            "import unittest, fixture_source\nclass Literal(unittest.TestCase):\n"
            "    def test_current_source(self):\n        self.assertEqual(2, fixture_source.VALUE)\n",
            encoding="utf-8",
        )
        for full in (False, True):
            with self.subTest(full=full):
                self.assertEqual(0, self.real_child(RUNNER.Selection(
                    tests={"test_cases.test_literal"}, full_suite=full,
                )))

    def test_selector_reads_current_bytes_not_timestamp_cache(self):
        path = self.root / "tools/selector.py"
        self.stale_bytecode(path, b"VALUE = 1\n", b"VALUE = 2\n")
        with mock.patch.object(sys, "pycache_prefix", str(self.cache)):
            selector = RUNNER._load_deployment_selector(self.root, "tools/selector.py", "literal_source_selector")
        self.assertEqual(2, selector.VALUE)

    def test_selector_dependency_reads_current_source_in_private_cache_namespace(self):
        self.stale_bytecode(self.root / "tools/fixture_dependency.py", b"VALUE = 1\n", b"VALUE = 2\n")
        (self.root / "tools/selector.py").write_text(
            "from fixture_dependency import VALUE\n", encoding="utf-8",
        )
        self.addCleanup(sys.modules.pop, "fixture_dependency", None)
        with mock.patch.object(sys, "pycache_prefix", str(self.cache)):
            selector = RUNNER._load_deployment_selector(
                self.root, "tools/selector.py", "literal_dependency_selector",
            )
            self.assertEqual(str(self.cache), sys.pycache_prefix)
        self.assertEqual(2, selector.VALUE)

    def test_runner_bootstrap_contract_reads_current_source_not_operator_bytecode(self):
        path = self.root / "test_cases/run_related_tests.py"
        path.write_bytes((ROOT / "test_cases/run_related_tests.py").read_bytes())
        self.stale_bytecode(
            self.root / "tools/project_contract.py",
            b"def path_disposition(path): return 1\n",
            b"def path_disposition(path): return 2\n",
        )
        command = [
            sys.executable, "-B", "-c",
            "import test_cases.run_related_tests as r; print(r.path_disposition('literal'))",
        ]
        environment = os.environ.copy()
        environment["PYTHONPYCACHEPREFIX"] = str(self.cache)
        child = subprocess.run(command, cwd=self.root, env=environment,
                               capture_output=True, text=True, check=False)
        self.assertEqual(0, child.returncode, child.stderr)
        self.assertEqual("2\n", child.stdout)

    def test_private_child_cache_is_removed_when_subprocess_raises(self):
        seen = []

        def child(command, **kwargs):
            seen.append(Path(kwargs["env"]["PYTHONPYCACHEPREFIX"]))
            raise OSError("literal child creation failure")

        with mock.patch.object(RUNNER.subprocess, "run", side_effect=child):
            with self.assertRaisesRegex(OSError, "literal child creation failure"):
                RUNNER.run_selection(self.root, RUNNER.Selection(tests={D}), False)
        self.assertEqual(1, len(seen))
        self.assertFalse(seen[0].exists())

    def test_each_child_cache_is_private_unique_cleaned_and_does_not_touch_operator_cache(self):
        sentinel = self.cache / "operator-sentinel"
        sentinel.write_bytes(b"literal operator cache")
        seen = []

        def child(command, **kwargs):
            cache = Path(kwargs["env"]["PYTHONPYCACHEPREFIX"])
            self.assertNotEqual(self.cache, cache)
            self.assertTrue(cache.is_dir())
            self.assertEqual(0o700, cache.stat().st_mode & 0o777)
            self.assertEqual([], list(cache.iterdir()))
            seen.append(cache)
            return subprocess.CompletedProcess(command, 1)

        with mock.patch.dict(os.environ, {"PYTHONPYCACHEPREFIX": str(self.cache)}), \
                mock.patch.object(RUNNER.subprocess, "run", side_effect=child):
            for _ in range(2):
                self.assertEqual(1, RUNNER.run_selection(self.root, RUNNER.Selection(tests={D}), False))
            self.assertEqual(1, RUNNER.run_validation_selection(self.root, RUNNER.Selection(full_suite=True), False))
            self.assertEqual(str(self.cache), os.environ["PYTHONPYCACHEPREFIX"])
        self.assertEqual(3, len(set(seen)))
        self.assertTrue(all(not path.exists() for path in seen))
        self.assertEqual(b"literal operator cache", sentinel.read_bytes())


class PreflightFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="http-pf-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "repository"
        self.root.mkdir()
        self.marker = self.base / "child-started"
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith("GIT_")}
        self.env.update({"GIT_CONFIG_NOSYSTEM": "1",
                         "GIT_CONFIG_GLOBAL": os.devnull,
                         "PYTHONPYCACHEPREFIX": str(self.base / "pycache"),
                         "PF_CHILD_MARKER": str(self.marker)})
        self.write("test_cases/__init__.py", "")
        for relative in ("tools/project_contract.py", "test_cases/run_related_tests.py",
                         "requirements-container-top-level.lock", "tools/project_pointer.py"):
            self.write(relative, (ROOT / relative).read_bytes())
        marker_test = (
            "import os, unittest\nfrom pathlib import Path\n"
            "class Marker(unittest.TestCase):\n"
            "    def test_child(self):\n"
            "        Path(os.environ['PF_CHILD_MARKER']).write_text('executed')\n"
        )
        for name in (F, Z, R, D):
            self.write(name.replace(".", "/") + ".py", marker_test)
        # Finite selector fixtures: the real runner still imports and validates
        # each selector and their source/direct/workflow mappings.
        self.write("tools/sync-code.py", "ROOT_CODE_PATTERNS = ()\n"
                   "def matching_files(root, patterns): return ()\n")
        self.write("infra/docker/activate.py",
                   "def image_source_paths(root): return ()\n")
        self.write("tools/_package_common.py",
                   "def deployment_archive_source_paths(root): return ()\n")
        scripts = {p: p for p in ("tools/project_contract.py", "tools/sync-code.py",
                                  "infra/docker/activate.py", "tools/_package_common.py", "tools/project_pointer.py")}
        manifest = {
            "schema_version": 1, "baseline_tests": [D], "scripts": scripts,
            "test_suites": [
                {"id": key, "description": key, "tests": [name]}
                for key, name in (("fixture", F), ("socket", Z), ("preflight", R), ("direct", D))
            ],
            "test_rules": [{"id": "fixture-direct", "paths": list(scripts), "tests": [D]}],
            "workflows": [{"id": "fixture-workflow", "members": list(scripts), "tests": [D]}],
            "tracked_support": ["test_cases/run_related_tests.py", "requirements-container-top-level.lock"],
            "path_rules": [{"paths": ["test_cases/run_related_tests.py", "requirements-container-top-level.lock"],
                            "full_suite": True}],
        }
        self.write("test_cases/script_test_manifest.json", json.dumps(manifest))
        self.ledger = self.root / "test_cases/script_test_approved_hashes.json"
        # Only the normal runner writer establishes this throwaway fixture's
        # approval state. It is not an attestation for the development checkout.
        checked = RUNNER.load_and_validate_manifest(
            self.root, self.root / "test_cases/script_test_manifest.json",
        )
        snapshot = RUNNER.make_snapshot(
            self.root, self.root / "test_cases/script_test_manifest.json", checked,
        )
        RUNNER.atomic_write_approvals(self.ledger, snapshot)
        self.git("init", "--quiet")
        self.git("config", "user.name", "PF Fixture")
        self.git("config", "user.email", "pf-fixture@example.invalid")
        self.git("config", "core.hooksPath", str(self.base / "no-hooks"))
        self.git("config", "commit.gpgsign", "false")
        self.git("add", ".")
        self.git("commit", "--quiet", "-m", "independent PF fixture")

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else value.encode())

    def git(self, *args, root=None):
        result = subprocess.run([GIT, *args], cwd=root or self.root, env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))
        return result.stdout

    def selection(self, *names, full=False):
        return RUNNER.Selection(tests=set(names), full_suite=full)

    def cli(self, *args, deny_bind=False, watch=False, audit_checks=False):
        command = [sys.executable, "-B", "test_cases/run_related_tests.py", *args]
        if deny_bind or audit_checks:
            audit = (
                "import runpy, sys\n"
                "def audit(event, args):\n"
                "    if event == 'socket.bind':\n"
                f"        with open({str(self.base / 'probe-events')!r}, 'a') as trace: trace.write(event + '\\n')\n"
                f"    if event == 'socket.bind' and {deny_bind!r}: raise PermissionError('PF fixture bind denied')\n"
                "sys.addaudithook(audit)\n"
                "sys.argv = ['test_cases/run_related_tests.py'] + sys.argv[1:]\n"
                "runpy.run_path(sys.argv[0], run_name='__main__')\n"
            )
            command = [sys.executable, "-B", "-c", audit, *args]
        if watch:
            with subprocess.Popen(command, cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    deadline = time.monotonic() + 10
                    natural_exit = False
                    missing_ready = False
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            missing_ready = True
                            break
                        try:
                            out, err = child.communicate(timeout=min(0.1, remaining))
                        except subprocess.TimeoutExpired as exc:
                            if any(
                                line.startswith(b"preflight failed; approved hashes were not changed: EFF E-")
                                and line.endswith(b"\n")
                                for line in (exc.stderr or b"").splitlines(keepends=True)
                            ):
                                break
                        else:
                            natural_exit = True
                            break
                    if not natural_exit and not missing_ready:
                        try:
                            out, err = child.communicate(timeout=2)
                        except subprocess.TimeoutExpired:
                            pass
                        else:
                            natural_exit = True
                    if natural_exit:
                        self.fail("watch exited unexpectedly: " + (out + err).decode(errors="replace"))
                finally:
                    if child.poll() is None:
                        child.terminate()
                        try:
                            out, err = child.communicate(timeout=10)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.communicate(timeout=10)
                            raise
                    elif missing_ready:
                        out, err = child.communicate(timeout=10)
                if missing_ready:
                    self.fail("watch did not reach EFF refusal within 10 seconds: "
                              + (out + err).decode(errors="replace"))
            return subprocess.CompletedProcess(command, child.returncode, out.decode(), err.decode())
        return subprocess.run(command, cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              check=False, timeout=30)

    def assert_no_child_or_approval(self, before, result, tag):
        self.assertNotEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn(tag, result.stderr)
        self.assertFalse(self.marker.exists(), result.stdout + result.stderr)
        self.assertEqual(before, self.ledger.read_bytes())


class WatchCaptureObservationTests(unittest.TestCase):
    def test_capture_waits_for_real_refusal_then_observes_or_fails_closed(self):
        """Drive only the existing capture helper, never a real CLI or child."""
        for mode in ("ready-after-six", "never-ready", "early-exit"):
            with self.subTest(mode=mode):
                clock = {"now": 0.0}

                class OwnedChild:
                    def __init__(self):
                        self.returncode = None
                        self.ready = False
                        self.requests = []
                        self.actions = []

                    def __enter__(self):
                        return self

                    def __exit__(self, *exc):
                        return False

                    def poll(self):
                        return self.returncode

                    def terminate(self):
                        self.actions.append("terminate")
                        self.returncode = -15

                    def kill(self):
                        self.actions.append("kill")
                        self.returncode = -9

                    def communicate(self, timeout):
                        self.requests.append(timeout)
                        diagnostic = (b"preflight failed; approved hashes were not changed: "
                                      b"EFF E-1: loopback bind denied\n")
                        err = diagnostic if self.ready else b"startup only\n"
                        if self.returncode is not None:
                            return b"", err
                        if mode == "early-exit":
                            self.returncode = 0
                            return b"ordinary exit\n", b""
                        if mode == "ready-after-six" and len(self.requests) == 2:
                            self.ready = True
                            err = diagnostic
                        if not self.ready:
                            clock["now"] += 6.0
                        raise subprocess.TimeoutExpired([], timeout, output=b"", stderr=err)

                child = OwnedChild()
                observer = mock.Mock(root=ROOT, env={})
                observer.fail = self.fail
                with mock.patch.object(subprocess, "Popen", return_value=child) as launch, \
                        mock.patch(__name__ + ".time", mock.Mock(monotonic=lambda: clock["now"])):
                    if mode == "ready-after-six":
                        result = PreflightFixture.cli(observer, "--watch", watch=True)
                        self.assertTrue(child.ready, "capture must reach the real refusal")
                        self.assertIn("EFF E-1", result.stderr)
                        self.assertEqual(-15, result.returncode)
                        self.assertEqual(2, child.requests[-2], "observe a full two seconds after readiness")
                        self.assertEqual(10, child.requests[-1], "preserve the original drain bound")
                    elif mode == "never-ready":
                        with self.assertRaisesRegex(AssertionError, "watch did not reach EFF refusal") as missing:
                            PreflightFixture.cli(observer, "--watch", watch=True)
                        self.assertIn("startup only", str(missing.exception))
                        self.assertFalse(child.ready)
                    else:
                        with self.assertRaisesRegex(AssertionError, "watch exited unexpectedly"):
                            PreflightFixture.cli(observer, "--watch", watch=True)
                    self.assertEqual(1, launch.call_count)
                    self.assertEqual(subprocess.DEVNULL, launch.call_args.kwargs["stdin"])
                    self.assertIsNotNone(child.returncode, "always finish the owned child before leaving capture")
                    self.assertNotIn("kill", child.actions, "ordinary TERM cleanup must not escalate")


class PreflightDirectTests(PreflightFixture):
    def test_finite_inet_module_predicates_and_retired_historical_hooks_removed(self):
        self.assertEqual({Z, R}, RUNNER.PREFLIGHT_INET_TESTS)
        self.assertFalse(hasattr(RUNNER, "PREFLIGHT_HISTORICAL_TESTS"))
        self.assertFalse(hasattr(RUNNER, "_load_preflight_authority"))
        self.assertFalse(hasattr(RUNNER, "_worktree_differs_from_index"))
        self.assertFalse(hasattr(RUNNER, "_preflight_clean_candidate"))

    def test_loopback_exact_selection_bind_close_and_no_connect_or_listen(self):
        for name in (Z, R):
            for failure in (None, PermissionError("denied")):
                fake = mock.Mock()
                fake.bind.side_effect = failure
                with self.subTest(module=name, failure=failure), \
                        mock.patch.object(RUNNER.socket, "socket", return_value=fake) as factory:
                    if failure:
                        with self.assertRaisesRegex(RUNNER.ImpactError, "EFF E-1.*scoped"):
                            RUNNER.preflight_selection(self.root, self.selection(name))
                    else:
                        RUNNER.preflight_selection(self.root, self.selection(name))
                factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
                self.assertEqual([mock.call.bind(("127.0.0.1", 0)), mock.call.close()], fake.mock_calls)
        with mock.patch.object(RUNNER.socket, "socket", side_effect=OSError("socket unavailable")), \
                self.assertRaisesRegex(RUNNER.ImpactError, "EFF E-1"):
            RUNNER.preflight_selection(self.root, self.selection(Z))

    def test_unrelated_and_unix_socket_modules_do_not_probe_inet(self):
        for name in (D, F, "test_cases.test_docker_management_ssh_key", "test_cases.test_monitor_stack_review"):
            with self.subTest(module=name), mock.patch.object(RUNNER.socket, "socket") as bind:
                RUNNER.preflight_selection(self.base, self.selection(name))
                bind.assert_not_called()

    def test_full_selection_expands_discovery_not_only_baseline(self):
        with mock.patch.object(RUNNER, "_preflight_loopback_bind") as bind:
            RUNNER.preflight_selection(self.root, self.selection(D, full=False))
            bind.assert_not_called()
            RUNNER.preflight_selection(self.root, self.selection(D, full=True))
            bind.assert_called_once_with()


class PreflightRunnerWorkflowTests(PreflightFixture):
    def test_clean_full_fixture_lists_without_a_child_or_an_approval_change(self):
        before = self.ledger.read_bytes()
        result = self.cli("--all", "--list", deny_bind=True)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(before, self.ledger.read_bytes())

    def test_successful_real_loopback_preflight_does_not_start_test_child(self):
        before = self.ledger.read_bytes()
        result = self.cli("--suite", "socket", "--preflight", audit_checks=True)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual("socket.bind\n", (self.base / "probe-events").read_text())
        self.assertFalse(self.marker.exists())
        self.assertEqual(before, self.ledger.read_bytes())

    def test_clean_suite_executes_real_child_without_changing_approvals(self):
        before = self.ledger.read_bytes()
        result = self.cli("--suite", "fixture")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual("executed", self.marker.read_text())
        self.assertEqual(before, self.ledger.read_bytes())

    def test_nongit_direct_suite_still_runs(self):
        (self.root / ".git").rename(self.base / "fixture-git")
        result = self.cli("--suite", "direct", deny_bind=True)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertTrue(self.marker.exists())

    def test_bind_denial_and_explicit_preflight_are_read_only(self):
        before = self.ledger.read_bytes()
        for args in (("--suite", "socket"), ("--suite", "socket", "--preflight")):
            with self.subTest(args=args):
                self.assert_no_child_or_approval(before, self.cli(*args, deny_bind=True), "EFF E-1")
        result = self.cli("--suite", "fixture", "--preflight")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("Git/capability preflight passed", result.stdout)
        self.assertFalse(self.marker.exists())
        self.assertEqual(before, self.ledger.read_bytes())

    def test_read_only_modes_never_bind_even_when_dirty(self):
        self.write("untracked.txt", "dirty")
        before = self.ledger.read_bytes()
        for args, code in ((("--all", "--list"), 0), (("--list-suites",), 0),
                           (("--check", "--require-full"), 5)):
            with self.subTest(args=args):
                result = self.cli(*args, deny_bind=True)
                self.assertEqual(code, result.returncode, result.stdout + result.stderr)
                self.assertNotIn("EFF E-", result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertEqual(before, self.ledger.read_bytes())

    def test_all_and_broad_fallback_fail_before_any_discovery_child(self):
        before = self.ledger.read_bytes()
        for args in (("--all",), ("--changed", "unknown-authority.txt"),
                     ("--all", "--preflight")):
            with self.subTest(args=args):
                self.assert_no_child_or_approval(before, self.cli(*args, deny_bind=True), "EFF E-1")

    def test_clean_all_explicit_preflight_qualifies_what_was_not_checked(self):
        before = self.ledger.read_bytes()
        result = self.cli("--all", "--preflight")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("Git/capability preflight passed", result.stdout)
        self.assertIn("full-suite runtime environment not checked", result.stdout)
        self.assertFalse(self.marker.exists())
        self.assertEqual(before, self.ledger.read_bytes())

    def test_watch_applies_gate_to_pending_selection(self):
        module_path(self.root, Z).write_bytes(module_path(self.root, Z).read_bytes() + b"\n")
        before = self.ledger.read_bytes()
        result = self.cli("--watch", "--interval", "0.2", deny_bind=True, watch=True, audit_checks=True)
        self.assert_no_child_or_approval(before, result, "EFF E-1")
        self.assertEqual("socket.bind\n", (self.base / "probe-events").read_text(),
                         "an unchanged failed watch selection must not be attempted repeatedly")
        self.assertEqual(-15, result.returncode)

    def test_explicit_preflight_checks_no_change_selection_and_rejects_mode_conflicts(self):
        before = self.ledger.read_bytes()
        result = self.cli("--preflight", audit_checks=True)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("Git/capability preflight passed", result.stdout)
        self.assertFalse((self.base / "probe-events").exists())
        for other in ("--watch", "--list", "--check", "--list-suites"):
            result = self.cli("--preflight", other)
            self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(before, self.ledger.read_bytes())


if __name__ == "__main__":
    unittest.main()
