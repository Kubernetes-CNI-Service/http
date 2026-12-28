#!/usr/bin/env python3
"""Direct and cross-script workflow contracts for v3.1.21 micro-kernel MK-21A1.

Covers:
1. tools/fs_atomic.py (<120 lines stdlib atomic write + exclusive_flock primitives)
2. ztp/tools/nvue_normalizer.py (parse_nvue_table + existing selector normalizer compatibility)
3. tools/operator_identity.py (resolve_http_root, tree_owner_uid_gid, resolve_tree_operator,
   SYSTEM_DEPLOYMENT_LOCK_PATH, resolve_deployment_lock_path + 100% legacy compatibility)
4. tools/control_auth.py + tools/control-auth.py (thin CLI forwarding shell, admin read-only /
   nvis read-write authorization matrix, legacy cumulus web user rejection & migration)
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
for _entry in (str(ROOT), str(TOOLS)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)


def _load_from_path(module_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _synthetic_bcrypt_line(user: str, marker: str) -> bytes:
    body = (marker * 53)[:53]
    return f"{user}:$2y$12${body}\n".encode("ascii")


class FsAtomicDirectTests(unittest.TestCase):
    """Direct contracts for tools/fs_atomic.py."""

    @classmethod
    def setUpClass(cls):
        from tools import fs_atomic

        cls.fs_atomic = fs_atomic
        cls.source_path = ROOT / "tools/fs_atomic.py"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workdir = Path(self.temp.name)

    def test_module_stays_under_120_lines_and_pure_stdlib(self):
        source = self.source_path.read_text(encoding="utf-8")
        lines = source.splitlines()
        self.assertLess(len(lines), 120, f"fs_atomic.py has {len(lines)} lines (must be < 120)")
        tree = ast.parse(source)
        self.assertTrue(ast.get_docstring(tree))
        self.assertNotIn("argparse", source)
        self.assertNotIn("__main__", source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        stdlib_allowed = {
            "__future__", "contextlib", "errno", "fcntl", "json",
            "os", "pathlib", "stat", "tempfile", "typing",
        }
        self.assertLessEqual(imported, stdlib_allowed)

    def test_atomic_write_bytes_fsyncs_sets_mode_and_replaces_cleanly(self):
        target = self.workdir / "state.bin"
        fsync_calls = []
        real_fsync = os.fsync

        def record_fsync(fd: int):
            fsync_calls.append(fd)
            return real_fsync(fd)

        with mock.patch.object(self.fs_atomic.os, "fsync", side_effect=record_fsync):
            returned = self.fs_atomic.atomic_write_bytes(target, b"alpha\x00beta\n", mode=0o640)

        self.assertEqual(target, returned)
        self.assertEqual(b"alpha\x00beta\n", target.read_bytes())
        self.assertEqual(0o640, stat.S_IMODE(target.stat().st_mode))
        self.assertGreaterEqual(len(fsync_calls), 1)
        self.assertEqual([target.name], [item.name for item in self.workdir.iterdir()])

    def test_atomic_write_bytes_cleans_temp_and_preserves_target_on_failure(self):
        target = self.workdir / "existing.txt"
        target.write_bytes(b"original-bytes\n")
        before_ino = target.stat().st_ino

        with mock.patch.object(self.fs_atomic.os, "replace", side_effect=OSError("replace boom")):
            with self.assertRaisesRegex(OSError, "replace boom"):
                self.fs_atomic.atomic_write_bytes(target, b"new-bytes\n", mode=0o600)

        self.assertEqual(b"original-bytes\n", target.read_bytes())
        self.assertEqual(before_ino, target.stat().st_ino)
        self.assertEqual(["existing.txt"], [item.name for item in self.workdir.iterdir()])

        with mock.patch.object(self.fs_atomic.os, "fsync", side_effect=OSError("fsync boom")):
            with self.assertRaisesRegex(OSError, "fsync boom"):
                self.fs_atomic.atomic_write_bytes(target, b"new-bytes-2\n")

        self.assertEqual(b"original-bytes\n", target.read_bytes())
        self.assertEqual(["existing.txt"], [item.name for item in self.workdir.iterdir()])

        with self.assertRaises(TypeError):
            self.fs_atomic.atomic_write_bytes(target, "not-bytes")  # type: ignore[arg-type]

    def test_atomic_write_text_and_json_roundtrip_and_reject_unserializable(self):
        text_target = self.workdir / "note.txt"
        self.fs_atomic.atomic_write_text(text_target, "状态：正常\n", mode=0o600)
        self.assertEqual("状态：正常\n", text_target.read_text(encoding="utf-8"))
        self.assertEqual(0o600, stat.S_IMODE(text_target.stat().st_mode))

        json_target = self.workdir / "data.json"
        self.fs_atomic.atomic_write_json(
            json_target, {"b": 2, "a": "ok"}, mode=0o644, indent=2, sort_keys=True
        )
        raw = json_target.read_text(encoding="utf-8")
        self.assertTrue(raw.endswith("\n"))
        self.assertLess(raw.index('"a"'), raw.index('"b"'))
        self.assertEqual({"a": "ok", "b": 2}, json.loads(raw))

        with self.assertRaises(TypeError):
            self.fs_atomic.atomic_write_json(json_target, {"bad": object()})
        self.assertEqual({"a": "ok", "b": 2}, json.loads(json_target.read_text(encoding="utf-8")))
        self.assertEqual(
            sorted(["note.txt", "data.json"]),
            sorted(item.name for item in self.workdir.iterdir()),
        )

    def test_exclusive_flock_enforces_cross_process_mutual_exclusion(self):
        lock_file = self.workdir / "runtime.lock"
        ready_file = self.workdir / "holder.ready"
        release_file = self.workdir / "holder.release"
        holder_code = (
            "import sys, time\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from tools.fs_atomic import exclusive_flock\n"
            "lock_path, ready_path, release_path = map(Path, sys.argv[1:4])\n"
            "with exclusive_flock(lock_path, nonblocking=True):\n"
            "    ready_path.write_text('held', encoding='ascii')\n"
            "    deadline = time.monotonic() + 10.0\n"
            "    while not release_path.exists() and time.monotonic() < deadline:\n"
            "        time.sleep(0.02)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-B", "-c", holder_code, str(lock_file), str(ready_file), str(release_file)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            import time

            deadline = time.monotonic() + 5.0
            while not ready_file.exists() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready_file.exists(), "holder child did not acquire lock")

            with self.assertRaises(BlockingIOError):
                with self.fs_atomic.exclusive_flock(lock_file, nonblocking=True):
                    self.fail("nonblocking flock must fail while child holds LOCK_EX")

            release_file.write_text("go", encoding="ascii")
            out, err = proc.communicate(timeout=5)
            self.assertEqual(0, proc.returncode, err.decode("utf-8", errors="replace"))
            self.assertEqual(b"", out)

            with self.fs_atomic.exclusive_flock(lock_file, nonblocking=True) as fd:
                self.assertGreaterEqual(fd, 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)


class NvueTableParserDirectTests(unittest.TestCase):
    """Direct contracts for ztp/tools/nvue_normalizer.py::parse_nvue_table."""

    @classmethod
    def setUpClass(cls):
        from ztp.tools import nvue_normalizer

        cls.mod = nvue_normalizer

    def test_existing_selector_exports_remain_compatible(self):
        self.assertEqual(["swp1s0", "swp1s1"], self.mod.expand_nvue_selector("swp1s0-1"))
        merged = self.mod.normalize_nvue_selectors(
            {"swp1-2": {"mtu": 9216}, "swp1": {"description": "uplink"}}
        )
        self.assertEqual({"mtu": 9216, "description": "uplink"}, merged["swp1"])
        self.assertEqual({"mtu": 9216}, merged["swp2"])

    def test_parses_interface_table_with_sparse_cells_and_wrapped_summary(self):
        sample = (
            "Interface       Admin Status  Oper Status  Speed  MTU   Type  Remote Host   Remote Port  Summary\n"
            "--------------  ------------  -----------  -----  ----  ----  ------------  -----------  -------\n"
            "eth0            up            up           1G     1500  eth   oob-leaf01    swp1         ip.address: 192.0.2.10/24\n"
            "                                                                                         ip.address: fe80::200:ff:fe00:1/64\n"
            "swp1            up            down                      swp                              \n"
            "swp2            up            up           400G   9216  swp   ib-spine01    sw1p1        link-up\n"
        )
        rows = self.mod.parse_nvue_table(
            sample,
            required_headers=("Interface", "Admin Status", "Oper Status", "Remote Host", "Summary"),
        )
        self.assertEqual(3, len(rows))
        self.assertEqual("eth0", rows[0]["Interface"])
        self.assertEqual("oob-leaf01", rows[0]["Remote Host"])
        self.assertIn("192.0.2.10/24", rows[0]["Summary"])
        self.assertIn("fe80::200:ff:fe00:1/64", rows[0]["Summary"])
        self.assertEqual("", rows[1]["Speed"])
        self.assertEqual("", rows[1]["Remote Host"])
        self.assertEqual("down", rows[1]["Oper Status"])
        self.assertEqual("sw1p1", rows[2]["Remote Port"])

    def test_selects_matching_table_across_multi_command_sections_and_stops_at_marker(self):
        bundle = (
            "# nv show platform\n"
            "operational    applied\n"
            "-------------  -------\n"
            "system-type    QM9790\n"
            "\n"
            "# nv show platform firmware\n"
            "Name   Actual FW     Part Number         FW Source\n"
            "-----  ------------  ------------------  ---------\n"
            "BIOS   0ACT_01.03    N/A                 default\n"
            "CPLD1  CPLD000380    N/A                 default\n"
            "SSD    22021160      MTFDDAK480TDS       default\n"
            "# trailing section\n"
            "ignored trailing text\n"
        )
        firmware = self.mod.parse_nvue_table(
            bundle, required_headers=("Name", "Actual FW", "FW Source")
        )
        self.assertEqual(
            [
                {"Name": "BIOS", "Actual FW": "0ACT_01.03", "Part Number": "N/A", "FW Source": "default"},
                {"Name": "CPLD1", "Actual FW": "CPLD000380", "Part Number": "N/A", "FW Source": "default"},
                {"Name": "SSD", "Actual FW": "22021160", "Part Number": "MTFDDAK480TDS", "FW Source": "default"},
            ],
            firmware,
        )

    def test_empty_rows_return_empty_list_and_missing_headers_raise_value_error(self):
        empty_table = (
            "Neighbor        Remote AS  State\n"
            "--------------  ---------  -----\n"
        )
        self.assertEqual(
            [],
            self.mod.parse_nvue_table(empty_table, required_headers=("Neighbor", "State")),
        )
        with self.assertRaises(ValueError):
            self.mod.parse_nvue_table("no nvue table here\n", required_headers=("Interface",))
        with self.assertRaises(ValueError):
            self.mod.parse_nvue_table(empty_table, required_headers=("Neighbor", "NonExistentColumn"))


class OperatorIdentityTreeAndLockDirectTests(unittest.TestCase):
    """Direct contracts for new tree-owner and system-lock helpers in tools/operator_identity.py."""

    @classmethod
    def setUpClass(cls):
        import operator_identity as oi

        cls.oi = oi

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()

    def test_system_deployment_lock_constants_and_local_fallback_resolution(self):
        self.assertEqual(Path("/run/http-ztp/deployment.lock"), self.oi.SYSTEM_DEPLOYMENT_LOCK_PATH)
        self.assertEqual(Path("/run/http-ztp"), self.oi.SYSTEM_DEPLOYMENT_LOCK_DIR)

        fake_tree = self.base / "home/opuser/http"
        (fake_tree / "DAY0-Prepare").mkdir(parents=True)
        (fake_tree / "tools").mkdir(parents=True)

        # Explicit environment override wins cleanly for isolated test harnesses.
        override = self.base / "custom/deployment.lock"
        self.assertEqual(
            override,
            self.oi.resolve_deployment_lock_path(
                fake_tree, environ={"HTTP_ZTP_DEPLOYMENT_LOCK": str(override)}
            ),
        )

        # Linux root or provisioned /run/http-ztp uses the single system lock.
        sim_sys_lock = self.base / "run/http-ztp/deployment.lock"
        self.assertEqual(
            sim_sys_lock,
            self.oi.resolve_deployment_lock_path(
                fake_tree,
                platform_name="linux",
                euid=0,
                environ={},
                system_lock_path=sim_sys_lock,
            ),
        )
        sim_sys_lock.parent.mkdir(parents=True)
        self.assertEqual(
            sim_sys_lock,
            self.oi.resolve_deployment_lock_path(
                fake_tree,
                platform_name="linux",
                euid=1001,
                environ={},
                system_lock_path=sim_sys_lock,
            ),
        )

        # macOS or unprivileged local dev without /run/http-ztp falls back to <http_root>/.deployment.lock.
        absent_sys_lock = self.base / "absent-run/http-ztp/deployment.lock"
        self.assertEqual(
            fake_tree / ".deployment.lock",
            self.oi.resolve_deployment_lock_path(
                fake_tree,
                platform_name="darwin",
                euid=501,
                environ={},
                system_lock_path=absent_sys_lock,
            ),
        )
        # Strict mode (allow_local_fallback=False) never falls back to the tree lock
        # and ignores HTTP_ZTP_DEPLOYMENT_LOCK environment overrides (W4-lock).
        self.assertEqual(
            absent_sys_lock,
            self.oi.resolve_deployment_lock_path(
                fake_tree,
                allow_local_fallback=False,
                platform_name="linux",
                euid=1001,
                environ={},
                system_lock_path=absent_sys_lock,
            ),
        )
        for ignored_env in ("example.lock", str(self.base / "override.lock")):
            self.assertEqual(
                absent_sys_lock,
                self.oi.resolve_deployment_lock_path(
                    fake_tree,
                    allow_local_fallback=False,
                    platform_name="linux",
                    euid=0,
                    environ={"HTTP_ZTP_DEPLOYMENT_LOCK": ignored_env},
                    system_lock_path=absent_sys_lock,
                ),
            )
        # Fallback mode rejects relative HTTP_ZTP_DEPLOYMENT_LOCK paths.
        with self.assertRaises(ValueError):
            self.oi.resolve_deployment_lock_path(
                fake_tree,
                allow_local_fallback=True,
                environ={"HTTP_ZTP_DEPLOYMENT_LOCK": "example.lock"},
            )

    def test_resolve_http_root_deduces_from_anchor_without_var_www_html(self):
        self.assertEqual(ROOT, self.oi.resolve_http_root())
        self.assertEqual(ROOT, self.oi.resolve_http_root(ROOT / "DAY0-Prepare/11-load.py"))
        self.assertEqual(
            ROOT,
            self.oi.resolve_http_root(ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"),
        )

        relocated = self.base / "srv/http-ztp"
        (relocated / "DAY0-Prepare").mkdir(parents=True)
        nested = relocated / "monitor/switch-collection-worker.py"
        nested.parent.mkdir(parents=True)
        nested.write_text("# worker\n", encoding="utf-8")
        self.assertEqual(relocated, self.oi.resolve_http_root(nested))

        outside = self.base / "unrelated/script.py"
        outside.parent.mkdir(parents=True)
        outside.write_text("# outside\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.oi.resolve_http_root(outside)

    def test_tree_owner_uid_gid_and_resolve_tree_operator(self):
        self.assertEqual(
            (self.base.stat().st_uid, self.base.stat().st_gid),
            self.oi.tree_owner_uid_gid(self.base),
        )

        accounts = (
            pwd.struct_passwd(("root", "x", 0, 0, "root", "/root", "/bin/bash")),
            pwd.struct_passwd(("opuser", "x", 1001, 2001, "op", "/home/opuser", "/bin/bash")),
            pwd.struct_passwd(("other", "x", 1002, 2002, "other", "/home/other", "/bin/bash")),
        )

        def fake_pwuid(uid: int):
            for acc in accounts:
                if acc.pw_uid == uid:
                    return acc
            raise KeyError(uid)

        def fake_pwnam(name: str):
            for acc in accounts:
                if acc.pw_name == name:
                    return acc
            raise KeyError(name)

        def fake_stat(path):
            if str(path) == "/home/opuser/http":
                return os.stat_result((0o40755, 1, 1, 2, 1001, 2001, 4096, 0, 0, 0))
            if str(path) == "/srv/http-ztp":
                return os.stat_result((0o40755, 1, 1, 2, 0, 0, 4096, 0, 0, 0))
            raise FileNotFoundError(str(path))

        self.assertEqual((1001, 2001), self.oi.tree_owner_uid_gid("/home/opuser/http", stat=fake_stat))

        res_self = self.oi.resolve_tree_operator(
            "/home/opuser/http", euid=1001, environ={}, getpwuid=fake_pwuid, getpwnam=fake_pwnam, stat=fake_stat
        )
        self.assertEqual("self", res_self.action)
        self.assertEqual(("opuser", 1001, 2001, "/home/opuser"), tuple(res_self.operator))

        res_rep = self.oi.resolve_tree_operator(
            "/home/opuser/http",
            euid=0,
            environ={"SUDO_USER": "opuser", "SUDO_UID": "1001"},
            getpwuid=fake_pwuid,
            getpwnam=fake_pwnam,
            stat=fake_stat,
        )
        self.assertEqual("represent", res_rep.action)
        self.assertTrue(self.oi.needs_reexec(res_rep, {}))

        res_refuse = self.oi.resolve_tree_operator(
            "/home/opuser/http", euid=1002, environ={}, getpwuid=fake_pwuid, getpwnam=fake_pwnam, stat=fake_stat
        )
        self.assertEqual("refuse", res_refuse.action)
        self.assertIn("opuser", res_refuse.refusal)

        res_missing = self.oi.resolve_tree_operator(
            "/home/missing/http", euid=0, environ={}, getpwuid=fake_pwuid, getpwnam=fake_pwnam, stat=fake_stat
        )
        self.assertEqual("refuse", res_missing.action)


class ControlAuthRoleMatrixDirectTests(unittest.TestCase):
    """Direct contracts for tools/control_auth.py role matrix and tools/control-auth.py shell."""

    @classmethod
    def setUpClass(cls):
        from tools import control_auth

        cls.auth = control_auth
        cls.shell_path = ROOT / "tools/control-auth.py"

    def test_cli_shell_is_slim_forwarding_wrapper(self):
        shell_lines = self.shell_path.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(shell_lines), 12)
        self.assertLessEqual(len(shell_lines), 28)

    def test_users_and_role_classification_replace_cumulus_with_readonly_admin(self):
        self.assertEqual(("nvis", "admin"), self.auth.USERS)
        self.assertEqual("readwrite", self.auth.user_role("nvis"))
        self.assertEqual("readonly", self.auth.user_role("admin"))
        self.assertIsNone(self.auth.user_role("cumulus"))
        self.assertIsNone(self.auth.user_role("root"))
        self.assertIsNone(self.auth.user_role(None))
        self.assertTrue(self.auth.is_legacy_web_user("cumulus"))
        self.assertFalse(self.auth.is_legacy_web_user("admin"))
        self.assertFalse(self.auth.is_legacy_web_user("nvis"))

    def test_admin_readonly_allows_get_head_and_rejects_post_everywhere(self):
        read_uris = (
            "/monitor/monitor.html",
            "/monitor/",
            "/monitor/control/ztp-monitor",
            "/cgi-bin/ztp-monitor-control",
            "/monitor/control/switch-collection",
            "/cgi-bin/switch-collection-control",
            "/monitor/control/manual-ztp",
            "/cgi-bin/manual-ztp-control",
        )
        for uri in read_uris:
            for method in ("GET", "HEAD"):
                with self.subTest(uri=uri, method=method):
                    decision = self.auth.authorize_request(
                        remote_user="admin", method=method, uri=uri
                    )
                    self.assertTrue(decision.allowed, decision)
                    self.assertEqual(200, decision.http_status)
                    self.assertEqual("readonly", decision.role)

        for uri in read_uris:
            for method in ("POST", "PUT", "DELETE", "PATCH"):
                with self.subTest(uri=uri, method=method):
                    decision = self.auth.authorize_request(
                        remote_user="admin", method=method, uri=uri
                    )
                    self.assertFalse(decision.allowed, decision)
                    self.assertEqual(403, decision.http_status)
                    self.assertIn("read-only", decision.reason)

    def test_nvis_allows_control_cgi_post_and_get_while_rejecting_unsafe_routes(self):
        for route in self.auth.CONTROL_CGI_ROUTES:
            for method in ("GET", "HEAD", "POST"):
                with self.subTest(route=route, method=method):
                    decision = self.auth.authorize_request(
                        remote_user="nvis", method=method, uri=route
                    )
                    self.assertTrue(decision.allowed, decision)
                    self.assertEqual(200, decision.http_status)
                    self.assertEqual("readwrite", decision.role)

        # Static page allows GET/HEAD for nvis, rejects POST with 405.
        static_post = self.auth.authorize_request(
            remote_user="nvis", method="POST", uri="/monitor/monitor.html"
        )
        self.assertFalse(static_post.allowed)
        self.assertEqual(405, static_post.http_status)

        # Unsupported HTTP method on CGI returns 405 for nvis.
        bad_verb = self.auth.authorize_request(
            remote_user="nvis", method="DELETE", uri="/monitor/control/ztp-monitor"
        )
        self.assertFalse(bad_verb.allowed)
        self.assertEqual(405, bad_verb.http_status)

    def test_legacy_cumulus_and_untrusted_requests_fail_closed(self):
        legacy_get = self.auth.authorize_request(
            remote_user="cumulus", method="GET", uri="/monitor/monitor.html"
        )
        self.assertFalse(legacy_get.allowed)
        self.assertEqual(403, legacy_get.http_status)
        self.assertIn("cumulus", legacy_get.reason)

        forbidden_uris = (
            "/DAY0-Prepare/01-global.yaml",
            "/monitor/status/switch-collection.status.json",
            "/monitor/ztp-status/state.json",
            "/monitor/99-output-monitor/state.json",
            "/infiniband/bringup/99-output-bringup/device-state.json",
            "/monitor/../DAY0-Prepare/02-devices_config.csv",
            "/monitor/%2e%2e/tools/control_auth.py",
        )
        for uri in forbidden_uris:
            for user in ("nvis", "admin"):
                with self.subTest(uri=uri, user=user):
                    decision = self.auth.authorize_request(
                        remote_user=user, method="GET", uri=uri
                    )
                    self.assertFalse(decision.allowed, decision)
                    self.assertEqual(403, decision.http_status)

        # Missing upstream Apache enforcement flags fail closed.
        self.assertFalse(
            self.auth.authorize_request(
                remote_user="nvis",
                method="GET",
                uri="/monitor/control/ztp-monitor",
                require_auth_flag="0",
            ).allowed
        )
        self.assertEqual(
            401,
            self.auth.authorize_request(
                remote_user="nvis",
                method="GET",
                uri="/monitor/control/ztp-monitor",
                auth_type="Digest",
            ).http_status,
        )
        self.assertEqual(
            403,
            self.auth.authorize_request(
                remote_user="nvis",
                method="GET",
                uri="/monitor/control/ztp-monitor",
                path_info="/extra",
            ).http_status,
        )

    def test_migrate_legacy_auth_file_preserves_rotated_verifiers_and_flags_factory_users(self):
        factory_lines = self.auth.FACTORY_RECORDS.splitlines(keepends=True)
        factory_nvis_line = factory_lines[0]
        factory_admin_hash = factory_lines[1].decode("ascii").strip().split(":", 1)[1]
        factory_nvis_hash = factory_nvis_line.decode("ascii").strip().split(":", 1)[1]
        factory_cumulus_as_admin = f"cumulus:{factory_admin_hash}\n".encode("ascii")

        rotated_nvis = _synthetic_bcrypt_line("nvis", "R")
        rotated_nvis_hash = rotated_nvis.decode("ascii").strip().split(":", 1)[1]
        rotated_cumulus = _synthetic_bcrypt_line("cumulus", "L")
        rotated_cumulus_hash = rotated_cumulus.decode("ascii").strip().split(":", 1)[1]

        cases = (
            (
                "both-rotated",
                rotated_nvis + rotated_cumulus,
                rotated_nvis_hash,
                rotated_cumulus_hash,
                False,
                [],
            ),
            (
                "nvis-rotated-cumulus-factory",
                rotated_nvis + factory_cumulus_as_admin,
                rotated_nvis_hash,
                factory_admin_hash,
                True,
                ["admin"],
            ),
            (
                "cumulus-rotated-nvis-factory",
                factory_nvis_line + rotated_cumulus,
                factory_nvis_hash,
                rotated_cumulus_hash,
                True,
                ["nvis"],
            ),
            (
                "all-factory",
                factory_nvis_line + factory_cumulus_as_admin,
                factory_nvis_hash,
                factory_admin_hash,
                True,
                ["nvis", "admin"],
            ),
        )

        for label, legacy_bytes, exp_nvis, exp_admin, exp_factory_active, exp_factory_users in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                auth_dir = Path(tmp) / "etc-http-ztp"
                auth_dir.mkdir(mode=0o750)
                auth_dir.chmod(0o750)
                self.assertEqual(0o750, stat.S_IMODE(auth_dir.stat().st_mode))
                auth_file = auth_dir / "control-users.htpasswd"
                uid, gid = os.getuid(), os.getgid()
                auth_file.write_bytes(legacy_bytes)
                auth_file.chmod(0o640)

                with self.assertRaisesRegex(self.auth.ControlAuthError, "cumulus|users"):
                    self.auth.validate_auth_file(auth_file, required_uid=uid, required_gid=gid)

                import io
                from contextlib import redirect_stderr, redirect_stdout

                out_buf = io.StringIO()
                err_buf = io.StringIO()
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc = self.auth.main(
                        ["migrate"], auth_path=auth_file, required_uid=uid, required_gid=gid
                    )
                self.assertEqual(0, rc)
                migrated = json.loads(out_buf.getvalue())
                self.assertEqual(
                    {
                        "migrated": True,
                        "valid": True,
                        "factory_records_active": exp_factory_active,
                        "factory_users": exp_factory_users,
                    },
                    migrated,
                )
                if exp_factory_active:
                    self.assertIn("WARNING:", err_buf.getvalue())
                    for uname in exp_factory_users:
                        self.assertIn(uname, err_buf.getvalue())
                else:
                    self.assertEqual("", err_buf.getvalue())

                snapshot = self.auth.validate_auth_file(
                    auth_file, required_uid=uid, required_gid=gid
                )
                self.assertEqual(set(self.auth.USERS), set(snapshot.records))
                self.assertEqual(exp_nvis, snapshot.records["nvis"])
                self.assertEqual(exp_admin, snapshot.records["admin"])

                # Idempotent second call preserves exact bytes, inodes, and factory_users report.
                before_stat = auth_file.stat()
                second = self.auth.migrate_legacy_auth_file(
                    auth_file, required_uid=uid, required_gid=gid
                )
                after_stat = auth_file.stat()
                self.assertEqual(
                    {
                        "migrated": False,
                        "valid": True,
                        "factory_records_active": exp_factory_active,
                        "factory_users": exp_factory_users,
                    },
                    second,
                )
                self.assertEqual(before_stat.st_ino, after_stat.st_ino)

                # FB7 B1: immediately after migrate, status_auth_file AND CLI status MUST agree
                # with migrate's factory_records_active, and stay True until ALL factory users rotate!
                self.assertEqual(
                    {"valid": True, "factory_records_active": exp_factory_active},
                    self.auth.status_auth_file(auth_file, required_uid=uid, required_gid=gid),
                )
                status_out = io.StringIO()
                with redirect_stdout(status_out), redirect_stderr(io.StringIO()):
                    rc_status = self.auth.main(
                        ["status"], auth_path=auth_file, required_uid=uid, required_gid=gid
                    )
                self.assertEqual(0, rc_status)
                self.assertEqual(
                    {"valid": True, "factory_records_active": exp_factory_active},
                    json.loads(status_out.getvalue()),
                )

                # Step-by-step rotation until the last factory verifier disappears:
                remaining_expected = list(exp_factory_users)
                for idx, target_user in enumerate(list(exp_factory_users)):
                    new_line = _synthetic_bcrypt_line(target_user, "X" if idx == 0 else "Y")
                    remaining_expected.remove(target_user)
                    still_active = bool(remaining_expected)
                    rot_res = self.auth.rotate_auth_file(
                        auth_file,
                        user=target_user,
                        required_uid=uid,
                        required_gid=gid,
                        password_reader=lambda _p: "Valid-Rotation!12",
                        runner=lambda *_a, _line=new_line, **_kw: type(
                            "C", (), {"returncode": 0, "stdout": _line, "stderr": b""}
                        )(),
                        htpasswd_program="/safe/htpasswd",
                    )
                    self.assertEqual(
                        {
                            "valid": True,
                            "factory_records_active": still_active,
                            "factory_users": remaining_expected,
                        },
                        rot_res,
                    )
                    self.assertEqual(
                        {"valid": True, "factory_records_active": still_active},
                        self.auth.status_auth_file(auth_file, required_uid=uid, required_gid=gid),
                    )

    def test_recover_monitor_authority_precheck_preserves_unknown_files_and_hardlinked_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            boundary = Path(tmp).resolve() / "auth-boundary"
            parent = boundary / "var/lib"
            parent.mkdir(parents=True)
            boundary.chmod(0o700)
            (boundary / "var").chmod(0o755)
            parent.chmod(0o755)
            authority = parent / "http-ztp-monitor-auth"
            uid, gid = os.getuid(), os.getgid()
            opts = {
                "authority_boundary": boundary,
                "required_root_uid": uid,
                "required_root_gid": gid,
                "required_web_uid": uid,
                "required_web_gid": gid,
            }

            with mock.patch.object(self.auth.os, "geteuid", return_value=uid):
                self.auth.provision_monitor_authority(authority, **opts)
                lock_path = authority / "status.lock"
                cache_dir = authority / "monitor-auth"
                cache_file = cache_dir / "factory-status.json"

                # Scenario 1 (F1): unknown operator-note.txt inside monitor-auth/ alongside corrupt state.
                lock_path.write_bytes(b"bad-lock\n")
                cache_file.write_bytes(b"bad-cache")
                cache_file.chmod(0o600)
                note = cache_dir / "operator-note.txt"
                note.write_bytes(b"keep-note")
                note.chmod(0o600)

                with self.assertRaises(self.auth.ControlAuthError):
                    self.auth.attest_monitor_authority(authority, **opts)
                with self.assertRaisesRegex(self.auth.ControlAuthError, "unknown entry"):
                    self.auth.recover_monitor_authority(authority, **opts)

                self.assertTrue(note.is_file(), "recover_monitor_authority must not delete unknown file")
                self.assertEqual(b"keep-note", note.read_bytes())
                self.assertEqual(b"bad-lock\n", lock_path.read_bytes())
                self.assertEqual(b"bad-cache", cache_file.read_bytes())
                note.unlink()

                # Scenario 2 (F1): hardlinked status.lock (st_nlink > 1) with alias outside authority root.
                external_alias = Path(tmp).resolve() / "external-lock-hardlink"
                os.link(lock_path, external_alias)
                self.assertEqual(2, lock_path.lstat().st_nlink)

                with self.assertRaises(self.auth.ControlAuthError):
                    self.auth.attest_monitor_authority(authority, **opts)
                with self.assertRaisesRegex(self.auth.ControlAuthError, "lock metadata"):
                    self.auth.recover_monitor_authority(authority, **opts)

                self.assertEqual(b"bad-lock\n", external_alias.read_bytes())
                self.assertEqual(9, external_alias.lstat().st_size)
                self.assertEqual(b"bad-cache", cache_file.read_bytes())
                external_alias.unlink()

                # Scenario 3 (F1): once structural anomaly is cleared, interrupted repair retries cleanly.
                real_unlink = os.unlink

                def fail_first_unlink(target_path, *args, **kwargs):
                    raise OSError("simulated unlink interruption")

                import io
                from contextlib import redirect_stderr

                with mock.patch.object(self.auth.os, "unlink", side_effect=fail_first_unlink):
                    with redirect_stderr(io.StringIO()), self.assertRaises(self.auth.ControlAuthError):
                        self.auth.recover_monitor_authority(authority, **opts)
                self.assertIs(self.auth.os.unlink, real_unlink)
                with self.assertRaises(self.auth.ControlAuthError):
                    self.auth.attest_monitor_authority(authority, **opts)

                with redirect_stderr(io.StringIO()):
                    recovered = self.auth.recover_monitor_authority(authority, **opts)
                self.assertEqual(
                    {"cleanup": "complete", "recovery_committed": True, "restart_allowed": True},
                    recovered,
                )
                self.assertEqual(b"", lock_path.read_bytes())
                self.assertFalse(cache_file.exists())
                self.auth.attest_monitor_authority(authority, **opts)


class MicroKernelCrossScriptWorkflowTests(unittest.TestCase):
    """Cross-script workflow contracts spanning CLI wrapper, importlib callers, and atomic/lock/nvue stack."""

    def test_control_auth_cli_shell_and_importlib_forwarding_workflow(self):
        from tools import control_auth

        shell_path = ROOT / "tools/control-auth.py"
        loaded_shell = _load_from_path("mk21a1_control_auth_shell_under_test", shell_path)

        required_symbols = (
            "USERS",
            "FACTORY_RECORDS",
            "ensure_auth_file",
            "validate_auth_file",
            "status_auth_file",
            "rotate_auth_file",
            "authorize_request",
            "authorize_cgi_environ",
            "cgi_request_guard",
            "provision_monitor_authority",
            "attest_monitor_authority",
            "recover_monitor_authority",
            "monitor_authority_recovery_decision",
            "parse_monitor_authority_breaker",
            "parse_monitor_authority_cache",
            "parse_monitor_authority_recovery_marker",
            "build_monitor_authority_breaker",
            "build_monitor_authority_cache",
        )
        for symbol in required_symbols:
            self.assertIs(
                getattr(control_auth, symbol),
                getattr(loaded_shell, symbol),
                f"forwarding shell drifted on {symbol}",
            )

        # Real CLI subprocess execution without PYTHONPATH containing ROOT.
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C",
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        help_run = subprocess.run(
            [sys.executable, "-B", str(shell_path), "--help"],
            env=clean_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, help_run.returncode, help_run.stderr)
        self.assertIn("usage:", help_run.stdout.casefold())

        rotate_help = subprocess.run(
            [sys.executable, "-B", str(shell_path), "rotate", "--help"],
            env=clean_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(0, rotate_help.returncode, rotate_help.stderr)
        self.assertIn("{nvis,admin}", rotate_help.stdout)
        self.assertNotIn("cumulus", rotate_help.stdout)

        # Simulated CGI environment handoff across admin (GET ok, POST 403) and nvis (POST ok).
        base_cgi_env = {
            "CONTROL_REQUIRE_AUTH": "1",
            "AUTH_TYPE": "Basic",
            "PATH_INFO": "",
            "SCRIPT_NAME": "/monitor/control/switch-collection",
        }
        ok_admin_get, _, code_admin_get = loaded_shell.cgi_request_guard(
            {**base_cgi_env, "REMOTE_USER": "admin", "REQUEST_METHOD": "GET"},
            allowed_script_names=("/monitor/control/switch-collection",),
        )
        self.assertTrue(ok_admin_get)
        self.assertEqual(200, code_admin_get)

        ok_admin_post, reason_admin_post, code_admin_post = loaded_shell.cgi_request_guard(
            {**base_cgi_env, "REMOTE_USER": "admin", "REQUEST_METHOD": "POST"},
            allowed_script_names=("/monitor/control/switch-collection",),
        )
        self.assertFalse(ok_admin_post)
        self.assertEqual(403, code_admin_post)
        self.assertIn("read-only", reason_admin_post)

        ok_nvis_post, _, code_nvis_post = loaded_shell.cgi_request_guard(
            {**base_cgi_env, "REMOTE_USER": "nvis", "REQUEST_METHOD": "POST"},
            allowed_script_names=("/monitor/control/switch-collection",),
        )
        self.assertTrue(ok_nvis_post)
        self.assertEqual(200, code_nvis_post)

        # Real CLI workflow for Monitor authority recovery precheck (F1):
        with tempfile.TemporaryDirectory() as auth_tmp:
            boundary = Path(auth_tmp).resolve() / "cli-boundary"
            parent = boundary / "var/lib"
            parent.mkdir(parents=True)
            boundary.chmod(0o700)
            (boundary / "var").chmod(0o755)
            parent.chmod(0o755)
            authority = parent / "http-ztp-monitor-auth"
            uid, gid = os.getuid(), os.getgid()
            real_recover = control_auth.recover_monitor_authority
            with mock.patch.object(control_auth.os, "geteuid", return_value=uid), mock.patch.object(
                control_auth,
                "recover_monitor_authority",
                side_effect=lambda: real_recover(
                    authority,
                    authority_boundary=boundary,
                    required_root_uid=uid,
                    required_root_gid=gid,
                    required_web_uid=uid,
                    required_web_gid=gid,
                ),
            ):
                control_auth.provision_monitor_authority(
                    authority,
                    authority_boundary=boundary,
                    required_root_uid=uid,
                    required_root_gid=gid,
                    required_web_uid=uid,
                    required_web_gid=gid,
                )
                note = authority / "monitor-auth/operator-note.txt"
                note.write_bytes(b"9-byte-nt")
                note.chmod(0o600)
                import io
                from contextlib import redirect_stderr, redirect_stdout

                out_s, err_s = io.StringIO(), io.StringIO()
                with redirect_stdout(out_s), redirect_stderr(err_s):
                    rc_rec = loaded_shell.main(["monitor-authority-recover"])
                self.assertEqual(1, rc_rec)
                self.assertEqual("", out_s.getvalue())
                self.assertEqual(b"9-byte-nt", note.read_bytes())

    def test_operator_tree_lock_atomic_and_nvue_table_end_to_end_workflow(self):
        import operator_identity
        from tools import fs_atomic
        from ztp.tools import nvue_normalizer

        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp).resolve() / "home/opuser/http"
            (tree / "DAY0-Prepare").mkdir(parents=True)
            (tree / "tools").mkdir(parents=True)
            worker_script = tree / "monitor/worker.py"
            worker_script.parent.mkdir(parents=True)
            worker_script.write_text("# synthetic worker\n", encoding="utf-8")

            resolved_root = operator_identity.resolve_http_root(worker_script)
            self.assertEqual(tree, resolved_root)
            uid, gid = operator_identity.tree_owner_uid_gid(resolved_root)
            self.assertEqual((os.getuid(), os.getgid()), (uid, gid))

            lock_path = operator_identity.resolve_deployment_lock_path(
                resolved_root,
                platform_name="darwin",
                euid=uid,
                environ={},
                system_lock_path=Path(tmp) / "nonexistent-run/http-ztp/deployment.lock",
            )
            self.assertEqual(tree / ".deployment.lock", lock_path)

            nvue_output = (
                "Partition  Image                  Current  Next\n"
                "---------  ---------------------  -------  ----\n"
                "1          nvos-25.02.7002        yes      yes\n"
                "2          nvos-25.02.6001        no       no\n"
            )
            state_out = tree / "monitor/parsed-images.json"
            with fs_atomic.exclusive_flock(lock_path, nonblocking=True):
                parsed = nvue_normalizer.parse_nvue_table(
                    nvue_output, required_headers=("Partition", "Image", "Current", "Next")
                )
                fs_atomic.atomic_write_json(
                    state_out,
                    {"http_root": str(resolved_root), "images": parsed},
                    mode=0o640,
                )

            persisted = json.loads(state_out.read_text(encoding="utf-8"))
            self.assertEqual(str(tree), persisted["http_root"])
            self.assertEqual(2, len(persisted["images"]))
            self.assertEqual("yes", persisted["images"][0]["Current"])
            self.assertEqual("no", persisted["images"][1]["Current"])

    def test_r26_09_directory_fsync_propagates_eio_enospc_erofs_and_tolerates_einval(self) -> None:
        """R26-09: Directory `os.fsync(dir_fd)` must surface real storage faults (`EIO/ENOSPC/EROFS`) while tolerating `EINVAL/ENOTSUP`."""
        import errno
        from unittest import mock
        from tools import fs_atomic

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_fsync = os.fsync

            for fatal_err in (errno.EIO, errno.ENOSPC, errno.EROFS):
                def _fail_dir(fd: int, code: int = fatal_err) -> None:
                    if stat.S_ISDIR(os.fstat(fd).st_mode):
                        raise OSError(code, f"simulated dir fsync errno={code}")
                    real_fsync(fd)

                with self.subTest(errno_code=fatal_err):
                    with mock.patch("os.fsync", side_effect=_fail_dir):
                        with self.assertRaises(OSError) as ctx:
                            fs_atomic.atomic_write_bytes(base / f"err-{fatal_err}.json", b'{"ok":true}')
                    self.assertEqual(fatal_err, ctx.exception.errno)

            for benign_err in (errno.EINVAL, errno.ENOTSUP):
                def _unsup_dir(fd: int, code: int = benign_err) -> None:
                    if stat.S_ISDIR(os.fstat(fd).st_mode):
                        raise OSError(code, "filesystem does not support directory fsync")
                    real_fsync(fd)

                with self.subTest(benign_errno=benign_err):
                    out_p = base / f"ok-{benign_err}.json"
                    with mock.patch("os.fsync", side_effect=_unsup_dir):
                        fs_atomic.atomic_write_bytes(out_p, b'{"ok":true}')
                    self.assertEqual(b'{"ok":true}', out_p.read_bytes())


if __name__ == "__main__":
    unittest.main()
