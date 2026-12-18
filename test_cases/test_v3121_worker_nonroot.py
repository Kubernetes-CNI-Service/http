#!/usr/bin/env python3
"""Direct and workflow tests for WT-21-1C:
- Dynamic <HTTP_ROOT> (zero hardcoded /var/www/html) and non-root tree-owner support
  across 12-ztp-monitor.py, monitor/*-worker.py, monitor/*.cgi, and tools/sync-code.py
- W4: monitor/*-control.cgi fail-closed 503 when tools.control_auth is unavailable
  (no silent inline fallback) and MK-21A1 control-auth.py + control_auth.py digest pair
- W3: BU1.5 switch-collection-worker IB-slot type filtering (ib + applicable server_ufm)
  and fail-safe slot deferral when device-state.json is corrupt while .bringup.lock is held
- FB4-R1: 12-ztp-monitor --devices strict read-only isolation on 99-output-ztp/* across
  consistent, drifted, SSH failure, no-SSH, missing official dirs, and symlink-back _diag_state
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import bringup_state
from tools import hostname_ranges
from ztp.tools import config_sync_authority


def _load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def _tree_snapshot(directory: Path) -> dict[str, tuple[str, object]]:
    """Capture exact relative entry types, target/content digests, and modes under directory."""
    if not os.path.lexists(directory):
        return {}
    snap: dict[str, tuple[str, object]] = {}
    for current_root, dirnames, filenames in os.walk(directory, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(current_root)
        rel_dir = base.relative_to(directory).as_posix()
        st_dir = base.lstat()
        snap[f"D:{rel_dir}"] = ("dir", stat.S_IMODE(st_dir.st_mode))
        for name in dirnames + filenames:
            item = base / name
            rel = item.relative_to(directory).as_posix()
            st = item.lstat()
            if stat.S_ISLNK(st.st_mode):
                snap[f"L:{rel}"] = ("symlink", os.readlink(item))
            elif stat.S_ISREG(st.st_mode):
                snap[f"F:{rel}"] = (
                    "file",
                     (stat.S_IMODE(st.st_mode), hashlib.sha256(item.read_bytes()).hexdigest()),
                )
    return snap


class ControlCgiRoleRootAndW4Tests(unittest.TestCase):
    CGI_CASES = (
        ("ztp_monitor_cgi", ROOT / "monitor/ztp-monitor-control.cgi", "/monitor/control/ztp-monitor"),
        ("switch_collection_cgi", ROOT / "monitor/switch-collection-control.cgi", "/monitor/control/switch-collection"),
        ("manual_ztp_cgi", ROOT / "monitor/manual-ztp-control.cgi", "/monitor/control/manual-ztp"),
    )

    def _base_env(self, script_name: str, user: str, method: str, *, http_root: Path = ROOT) -> dict[str, str]:
        return {
            "CONTROL_REQUIRE_AUTH": "1",
            "AUTH_TYPE": "Basic",
            "REMOTE_USER": user,
            "PATH_INFO": "",
            "SCRIPT_NAME": script_name,
            "REQUEST_METHOD": method,
            "HTTP_ROOT": str(http_root),
        }

    @staticmethod
    def _run_cgi_main(mod, environ: dict[str, str]) -> tuple[str, dict[str, object]]:
        buf = io.BytesIO()
        captured_text = io.StringIO()
        with (
            mock.patch.dict(os.environ, environ, clear=True),
            mock.patch.object(sys, "stdout", captured_text),
            mock.patch.object(sys, "stderr", io.StringIO()),
        ):
            captured_text.buffer = buf  # type: ignore[attr-defined]
            mod.main()
        headers = captured_text.getvalue()
        payload = json.loads(buf.getvalue().decode("utf-8"))
        return headers, payload

    def test_no_hardcoded_var_www_html_in_monitor_workers_cgis_or_12_ztp_monitor(self):
        targets = (
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
            ROOT / "monitor/switch-collection-worker.py",
            ROOT / "monitor/manual-ztp-worker.py",
            ROOT / "monitor/ztp-monitor-control.cgi",
            ROOT / "monitor/switch-collection-control.cgi",
            ROOT / "monitor/manual-ztp-control.cgi",
        )
        for path in targets:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertNotIn("/var/www/html", path.read_text(encoding="utf-8"))

    def test_admin_post_rejected_403_and_get_allowed(self):
        for mod_name, cgi_path, route in self.CGI_CASES:
            mod = _load_script_module(f"_test_{mod_name}", cgi_path)
            with self.subTest(cgi=cgi_path.name):
                with mock.patch.dict(os.environ, self._base_env(route, "admin", "GET"), clear=True):
                    allowed, reason = mod.control_request_guard()
                    self.assertTrue(allowed, reason)

                with mock.patch.dict(os.environ, self._base_env(route, "admin", "POST"), clear=True):
                    allowed, reason = mod.control_request_guard()
                    self.assertFalse(allowed)
                    self.assertIn("read-only", reason)

                with mock.patch.dict(os.environ, self._base_env(route, "cumulus", "GET"), clear=True):
                    allowed, reason = mod.control_request_guard()
                    self.assertFalse(allowed)
                    self.assertIn("cumulus", reason)

                with mock.patch.dict(os.environ, self._base_env(route, "nvis", "POST"), clear=True):
                    allowed, reason = mod.control_request_guard()
                    self.assertTrue(allowed, reason)

                with mock.patch.dict(os.environ, self._base_env(route, "nvis", "PUT"), clear=True):
                    allowed, reason = mod.control_request_guard()
                    self.assertFalse(allowed)
                    self.assertEqual(reason, "method not allowed")

    def test_cgi_main_emits_403_for_admin_post(self):
        for mod_name, cgi_path, route in self.CGI_CASES:
            mod = _load_script_module(f"_test_main_{mod_name}", cgi_path)
            with self.subTest(cgi=cgi_path.name):
                headers, payload = self._run_cgi_main(mod, self._base_env(route, "admin", "POST"))
                self.assertIn("Status: 403 Forbidden", headers)
                self.assertIn("read-only", str(payload.get("error", "")))

    def test_w4_missing_control_auth_fails_closed_503_without_inline_fallback(self):
        with tempfile.TemporaryDirectory(prefix="wt21-1c-w4-missing-") as tmp:
            broken_root = Path(tmp) / "broken-http-root"
            broken_root.mkdir(parents=True)
            for mod_name, cgi_path, route in self.CGI_CASES:
                mod = _load_script_module(f"_test_w4_missing_{mod_name}", cgi_path)
                with self.subTest(cgi=cgi_path.name):
                    cleaned_path = [
                        entry for entry in sys.path
                        if Path(entry).resolve() not in {ROOT.resolve(), (ROOT / "tools").resolve()}
                    ]
                    with (
                        mock.patch.object(sys, "path", cleaned_path),
                        mock.patch.dict(
                            sys.modules,
                            {"tools": None, "tools.control_auth": None},
                        ),
                    ):
                        headers, payload = self._run_cgi_main(
                            mod, self._base_env(route, "nvis", "GET", http_root=broken_root),
                        )
                    self.assertIn("Status: 503 Service Unavailable", headers)
                    self.assertIn("unavailable", str(payload.get("error", "")))

    def test_w4_ztp_cgi_verifies_mk21a1_shell_and_core_digest_pair(self):
        ztp_cgi = _load_script_module(
            "_test_w4_ztp_cgi_pair", ROOT / "monitor/ztp-monitor-control.cgi",
        )
        shell_bytes = (ROOT / "tools/control-auth.py").read_bytes()
        core_bytes = (ROOT / "tools/control_auth.py").read_bytes()
        expected_shell_sha = hashlib.sha256(shell_bytes).hexdigest()
        expected_core_sha = hashlib.sha256(core_bytes).hexdigest()
        self.assertEqual(expected_shell_sha, ztp_cgi.CONTROL_AUTH_HELPER_SHA256)
        self.assertEqual(expected_core_sha, ztp_cgi.CONTROL_AUTH_CORE_SHA256)

        uid, gid = os.geteuid(), os.getegid()
        with tempfile.TemporaryDirectory(prefix="wt21-1c-w4-pair-") as tmp:
            authority = Path(tmp).resolve() / "authority"
            helper_dir = authority / "usr/local/lib/http-ztp"
            helper_dir.mkdir(parents=True)
            for ancestor in (
                authority,
                authority / "usr",
                authority / "usr/local",
                authority / "usr/local/lib",
                helper_dir,
            ):
                ancestor.chmod(0o755)
            installed_shell = helper_dir / "control-auth.py"
            installed_core = helper_dir / "control_auth.py"
            installed_shell.write_bytes(shell_bytes)
            installed_shell.chmod(0o755)
            installed_core.write_bytes(core_bytes)
            installed_core.chmod(0o644)

            # 1. Valid shell + core pair loads semantic API from held descriptors.
            semantic = ztp_cgi._load_control_auth_semantic_api(
                helper_path=installed_shell,
                authority_root=authority,
                required_uid=uid,
                required_gid=gid,
            )
            built = semantic.build_monitor_authority_cache(
                True, expected_helper_sha256=ztp_cgi.CONTROL_AUTH_HELPER_SHA256,
            )
            self.assertTrue(
                semantic.parse_monitor_authority_cache(
                    built, expected_helper_sha256=ztp_cgi.CONTROL_AUTH_HELPER_SHA256,
                )
            )

            # 2. Tampered core bytes fail closed with helper-digest for both in-process & subprocess paths.
            installed_core.write_bytes(core_bytes + b"# tampered\n")
            for fn in (ztp_cgi._load_control_auth_semantic_api, ztp_cgi._refresh_control_auth_status):
                with self.assertRaises(ztp_cgi.ControlAuthStatusError) as ctx:
                    fn(
                        helper_path=installed_shell,
                        authority_root=authority,
                        required_uid=uid,
                        required_gid=gid,
                    )
                self.assertEqual("helper-digest", ctx.exception.category)

            # 3. Missing core file fails closed with helper-authority.
            installed_core.unlink()
            for fn in (ztp_cgi._load_control_auth_semantic_api, ztp_cgi._refresh_control_auth_status):
                with self.assertRaises(ztp_cgi.ControlAuthStatusError) as ctx:
                    fn(
                        helper_path=installed_shell,
                        authority_root=authority,
                        required_uid=uid,
                        required_gid=gid,
                    )
                self.assertEqual("helper-authority", ctx.exception.category)

    def test_dynamic_http_root_resolves_status_and_pid_across_custom_tree(self):
        with tempfile.TemporaryDirectory(prefix="wt21-1c-dynroot-") as tmp:
            custom_root = Path(tmp).resolve() / "home/opuser/http"
            (custom_root / "tools").mkdir(parents=True)
            shutil.copy2(ROOT / "tools/control_auth.py", custom_root / "tools/control_auth.py")
            (custom_root / "monitor/status").mkdir(parents=True)
            (custom_root / "monitor/status/switch-collection.pid").write_text(
                f"{os.getpid()}\n", encoding="utf-8",
            )
            (custom_root / "monitor/status/switch-collection.status.json").write_text(
                json.dumps({"state": "idle", "scope": "prod"}) + "\n", encoding="utf-8",
            )

            switch_cgi = _load_script_module(
                "_test_dyn_switch_cgi", ROOT / "monitor/switch-collection-control.cgi",
            )
            headers, payload = self._run_cgi_main(
                switch_cgi,
                self._base_env(
                    "/monitor/control/switch-collection", "admin", "GET",
                    http_root=custom_root,
                ),
            )
            self.assertIn("Status: 200 OK", headers)
            self.assertEqual("idle", payload.get("state"))
            self.assertTrue(payload.get("process_alive"))


class NonRootTreeOwnerSupportTests(unittest.TestCase):
    def test_switch_worker_open_memory_socket_supports_nonroot_on_linux(self):
        worker = _load_script_module(
            "_test_nonroot_switch_worker", ROOT / "monitor/switch-collection-worker.py",
        )
        with tempfile.TemporaryDirectory(prefix="wt21-sock-") as tmp:
            sock_path = Path(tmp) / "yb.sock"
            fake_grp = SimpleNamespace(gr_gid=33)
            real_chown = os.chown
            chown_attempts: list[tuple[int, int]] = []

            def deny_chgrp(target, uid, gid):
                chown_attempts.append((uid, gid))
                if uid == -1 and gid == 33:
                    raise PermissionError("non-root cannot chgrp to www-data without membership")
                return real_chown(target, uid, gid)

            class FakeUnixSocket:
                def __init__(self):
                    self.blocking = True
                    self.closed = False

                def bind(self, raw_path: str):
                    Path(raw_path).write_bytes(b"")

                def setblocking(self, flag: bool):
                    self.blocking = flag

                def close(self):
                    self.closed = True

            fake_endpoint = FakeUnixSocket()
            with (
                mock.patch.object(worker.sys, "platform", "linux"),
                mock.patch.object(worker.os, "geteuid", return_value=os.getuid() or 1001),
                mock.patch.object(worker.grp, "getgrnam", return_value=fake_grp),
                mock.patch.object(worker.os, "chown", side_effect=deny_chgrp),
                mock.patch.object(worker.socket, "socket", return_value=fake_endpoint),
                mock.patch.object(worker.stat, "S_ISSOCK", return_value=True),
            ):
                endpoint, identity = worker.open_memory_socket(sock_path)
                try:
                    self.assertIs(fake_endpoint, endpoint)
                    self.assertFalse(fake_endpoint.blocking)
                    self.assertEqual([(-1, 33)], chown_attempts)
                    st = sock_path.lstat()
                    self.assertEqual(0o660, stat.S_IMODE(st.st_mode))
                    self.assertEqual((st.st_dev, st.st_ino), identity)
                finally:
                    worker.close_memory_socket(endpoint, identity, sock_path)
            self.assertTrue(fake_endpoint.closed)
            self.assertFalse(sock_path.exists())

    def test_ztp_monitor_completion_handoff_omits_root_parent_marker_when_nonroot(self):
        monitor = _load_script_module(
            "_test_nonroot_12_monitor", ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )
        with tempfile.TemporaryDirectory(prefix="wt21-1c-handoff-") as tmp:
            fake_cron = Path(tmp) / "cron.sh"
            fake_cron.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_cron.chmod(0o755)
            captured_envs: list[dict[str, str]] = []

            def fake_run(cmd, timeout=60, env=None):
                captured_envs.append(dict(env or {}))
                return {"returncode": 0, "stdout": "", "stderr": ""}

            report = {"scope": "prod", "handoff_group": "ETH"}
            clean_env = {k: v for k, v in os.environ.items() if k != "HTTP_ZTP_ROOT_PARENT"}
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.object(monitor, "completion_collection_commands", return_value=[["bash", str(fake_cron)]]),
                mock.patch.object(monitor, "append_collector_log"),
                mock.patch.object(monitor, "generate_monitor_html", return_value=True),
                mock.patch.object(monitor, "run_command", side_effect=fake_run),
            ):
                with mock.patch.object(monitor.os, "geteuid", return_value=1001):
                    self.assertTrue(monitor.run_completion_handoff(report, Path(tmp) / "gen.py", 60))
                with mock.patch.object(monitor.os, "geteuid", return_value=0):
                    self.assertTrue(monitor.run_completion_handoff(report, Path(tmp) / "gen.py", 60))

            self.assertNotIn("HTTP_ZTP_ROOT_PARENT", captured_envs[0])
            self.assertEqual("1", captured_envs[1].get("HTTP_ZTP_ROOT_PARENT"))

    def test_sync_code_supports_dynamic_nonroot_remote_root_and_cas_global_commit(self):
        sync_mod = _load_script_module("_test_nonroot_sync_code", ROOT / "tools/sync-code.py")
        args = sync_mod.parse_args([
            "-p", "customer",
            "--host", "opuser@mgmt.example",
            "--remote-root", "/home/opuser/http",
            "--no-sudo",
            "--runtime", "native",
        ])
        self.assertEqual("/home/opuser/http", args.remote_root)
        self.assertFalse(args.sudo)

        with tempfile.TemporaryDirectory(prefix="wt21-1c-sync-") as tmp:
            proj_dir = Path(tmp) / "home/opuser/http/DAY0-Prepare/customer"
            proj_dir.mkdir(parents=True)
            global_path = proj_dir / "01-global.yaml"
            prior_bytes = b"timezone: UTC\n"
            prior_sha = hashlib.sha256(prior_bytes).hexdigest()
            global_path.write_bytes(prior_bytes)
            global_path.chmod(0o640)

            candidate_bytes = b"timezone: Asia/Shanghai\n"
            candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()
            completed = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    sync_mod._REMOTE_GLOBAL_COMMIT,
                    str(global_path),
                    prior_sha,
                    candidate_sha,
                ],
                input=candidate_bytes,
                capture_output=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(0, completed.returncode, completed.stderr.decode("utf-8", errors="replace"))
            self.assertEqual(candidate_sha, completed.stdout.decode("ascii").strip())
            self.assertEqual(candidate_bytes, global_path.read_bytes())
            self.assertEqual(0o640, stat.S_IMODE(global_path.stat().st_mode))


class SwitchCollectionWorkerBU15AndW3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.worker = _load_script_module(
            "_test_switch_collection_worker",
            ROOT / "monitor/switch-collection-worker.py",
        )

    def test_bu15_avoidance_when_lock_not_held_vs_held(self):
        inventory = (
            "hostname,type,eth0_ip\n"
            "ib-sw01,ib,10.0.0.1\n"
            "ib-sw02,ib,10.0.0.2\n"
            "ib-sw03,ib,10.0.0.3\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "proj"
            project.mkdir()

            # 1. Lock not held -> no filtering
            skip, override = self.worker.resolve_bringup_ib_slot_devices(project, inventory)
            self.assertFalse(skip)
            self.assertIsNone(override)

            # 2. Lock held when device-state.json is missing (FB6-F3 fail-safe) -> defer IB slot
            warnings_missing: list[str] = []
            with bringup_state.acquire_bringup_lock(project):
                skip, override = self.worker.resolve_bringup_ib_slot_devices(
                    project, inventory, on_warning=warnings_missing.append,
                )
                self.assertTrue(skip)
                self.assertEqual(override, [])
                self.assertTrue(warnings_missing)

            # Create bringup state: ib-sw01 in-progress, ib-sw02 finished, ib-sw03 out of scope
            doc = bringup_state.create_initial_device_state(
                ib_devices=["ib-sw01", "ib-sw02"],
                now="2026-12-18T10:00:00Z",
            )
            for stage in bringup_state.IB_STAGES:
                doc = bringup_state.update_stage_state(
                    doc, "ib-sw02", stage, bringup_state.STATE_FINISHED,
                    now="2026-12-18T10:01:00Z",
                )
            bringup_state.write_device_state(project, doc)

            # 3. Lock held with partial completion -> subset override
            with bringup_state.acquire_bringup_lock(project):
                skip, override = self.worker.resolve_bringup_ib_slot_devices(project, inventory)
                self.assertFalse(skip)
                self.assertEqual(override, ["ib-sw02", "ib-sw03"])

            # 4. Lock held with zero collectable devices -> skip slot (no_devices)
            inventory_only_busy = b"hostname,type,eth0_ip\nib-sw01,ib,10.0.0.1\n"
            with bringup_state.acquire_bringup_lock(project):
                skip, override = self.worker.resolve_bringup_ib_slot_devices(
                    project, inventory_only_busy,
                )
                self.assertTrue(skip)
                self.assertEqual(override, [])

    def test_w3_mixed_inventory_filters_only_ib_and_applicable_server_ufm(self):
        mixed_csv = (
            "hostname,type,eth0_ip\n"
            "eth-leaf01,eth,10.0.1.1\n"
            "eth-spx01,eth_spx,10.0.1.2\n"
            "ib-sw01,ib,10.0.2.1\n"
            "ib-sw02,ib,10.0.2.2\n"
            "ib-sw03,ib,10.0.2.3\n"
            "nvl-sw01,nvl,10.0.3.1\n"
            "ufm-01,server_ufm,10.0.4.1\n"
            "ufm-02,server_ufm,10.0.4.2\n"
            "ufm-unconfigured,server_ufm,NA\n"
            "mgmt-01,server_mgmt,10.0.5.1\n"
        ).encode("utf-8")
        # Target list as infiniband/monitor/cron.sh populates $IB + $UFM:
        cron_ib_slot_targets = ["ib-sw01", "ib-sw02", "ib-sw03", "ufm-01", "ufm-02"]

        with tempfile.TemporaryDirectory(prefix="wt21-1c-w3-mixed-") as tmp:
            project = Path(tmp) / "proj"
            project.mkdir()

            # Case A: Partial IB/UFM completion -> override contains ONLY collectable ib + server_ufm
            doc = bringup_state.create_initial_device_state(
                ib_devices=["ib-sw01", "ib-sw02"],
                ufm_devices=[("ufm-01", "primary"), ("ufm-02", "secondary")],
                now="2026-12-18T11:00:00Z",
            )
            for stage in bringup_state.IB_STAGES:
                doc = bringup_state.update_stage_state(
                    doc, "ib-sw02", stage, bringup_state.STATE_FINISHED,
                    now="2026-12-18T11:01:00Z",
                )
            # Complete both UFMs through config/upgrade/ha, then finish collect only on ufm-01
            for ufm_host in ("ufm-01", "ufm-02"):
                doc = bringup_state.update_stage_state(
                    doc, ufm_host, "config", bringup_state.STATE_FINISHED,
                    now="2026-12-18T11:02:00Z",
                )
                doc = bringup_state.update_stage_state(
                    doc, ufm_host, "upgrade", bringup_state.STATE_FINISHED,
                    now="2026-12-18T11:03:00Z",
                )
            for ufm_host in ("ufm-01", "ufm-02"):
                doc = bringup_state.update_stage_state(
                    doc, ufm_host, "ha", bringup_state.STATE_FINISHED,
                    now="2026-12-18T11:04:00Z",
                )
            doc = bringup_state.update_stage_state(
                doc, "ufm-01", "collect", bringup_state.STATE_FINISHED,
                now="2026-12-18T11:05:00Z",
            )
            bringup_state.write_device_state(project, doc)

            with bringup_state.acquire_bringup_lock(project):
                skip, override = self.worker.resolve_bringup_ib_slot_devices(project, mixed_csv)
                self.assertFalse(skip)
                # ib-sw02 (finished), ib-sw03 (not in bringup scope), ufm-01 (finished);
                # eth-leaf01, eth-spx01, nvl-sw01, mgmt-01, and ufm-unconfigured (eth0_ip=NA) MUST NOT appear!
                self.assertEqual(["ib-sw02", "ib-sw03", "ufm-01"], override)
                selected = hostname_ranges.select(
                    hostname_ranges.parse_selector(",".join(override), option="--devices"),
                    cron_ib_slot_targets,
                )
                self.assertEqual(["ib-sw02", "ib-sw03", "ufm-01"], selected)

            # Case B: All IB + UFM devices in mixed CSV are busy in bringup -> skip slot (True, []),
            # even though eth-leaf01 / nvl-sw01 are present in the same CSV!
            doc_all_busy = bringup_state.create_initial_device_state(
                ib_devices=["ib-sw01", "ib-sw02", "ib-sw03"],
                ufm_devices=[("ufm-01", "primary"), ("ufm-02", "secondary")],
                now="2026-12-18T11:10:00Z",
            )
            bringup_state.write_device_state(project, doc_all_busy)
            with bringup_state.acquire_bringup_lock(project):
                skip, override = self.worker.resolve_bringup_ib_slot_devices(project, mixed_csv)
                self.assertTrue(skip)
                self.assertEqual([], override)

            # Case C: All IB + applicable UFM devices finished on mixed CSV -> full slot (False, None)
            doc_all_done = doc_all_busy
            for ib_host in ("ib-sw01", "ib-sw02", "ib-sw03"):
                for stage in bringup_state.IB_STAGES:
                    doc_all_done = bringup_state.update_stage_state(
                        doc_all_done, ib_host, stage, bringup_state.STATE_FINISHED,
                        now="2026-12-18T11:15:00Z",
                    )
            for stage in ("config", "upgrade"):
                for ufm_host in ("ufm-01", "ufm-02"):
                    doc_all_done = bringup_state.update_stage_state(
                        doc_all_done, ufm_host, stage, bringup_state.STATE_FINISHED,
                        now="2026-12-18T11:16:00Z",
                    )
            for stage in ("ha", "collect"):
                for ufm_host in ("ufm-01", "ufm-02"):
                    doc_all_done = bringup_state.update_stage_state(
                        doc_all_done, ufm_host, stage, bringup_state.STATE_FINISHED,
                        now="2026-12-18T11:17:00Z",
                    )
            bringup_state.write_device_state(project, doc_all_done)
            with bringup_state.acquire_bringup_lock(project):
                skip, override = self.worker.resolve_bringup_ib_slot_devices(project, mixed_csv)
                self.assertFalse(skip)
                self.assertIsNone(override)

    def test_w3_corrupt_or_symlink_state_while_locked_defers_ib_slot(self):
        mixed_csv = (
            "hostname,type,eth0_ip\n"
            "eth-leaf01,eth,10.0.1.1\n"
            "ib-sw01,ib,10.0.2.1\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory(prefix="wt21-1c-w3-corrupt-") as tmp:
            project = Path(tmp) / "proj"
            project.mkdir()
            state_file = bringup_state.device_state_path(project)

            with bringup_state.acquire_bringup_lock(project):
                # 1. Corrupt JSON while .bringup.lock is held -> skip slot + emit warning
                state_file.write_text("{broken json\n", encoding="utf-8")
                state_file.chmod(0o600)
                warnings: list[str] = []
                skip, override = self.worker.resolve_bringup_ib_slot_devices(
                    project, mixed_csv, on_warning=warnings.append,
                )
                self.assertTrue(skip)
                self.assertEqual([], override)
                self.assertEqual(1, len(warnings))
                self.assertIn("unreadable", warnings[0])

                # 2. Invalid schema while .bringup.lock is held -> skip slot + emit warning
                state_file.write_text('{"schema_version": 999}\n', encoding="utf-8")
                warnings.clear()
                skip, override = self.worker.resolve_bringup_ib_slot_devices(
                    project, mixed_csv, on_warning=warnings.append,
                )
                self.assertTrue(skip)
                self.assertEqual([], override)
                self.assertEqual(1, len(warnings))

                # 3. Symlink state file while .bringup.lock is held -> skip slot + emit warning
                state_file.unlink()
                other = Path(tmp) / "external.json"
                other.write_text("{}\n", encoding="utf-8")
                state_file.symlink_to(other)
                warnings.clear()
                skip, override = self.worker.resolve_bringup_ib_slot_devices(
                    project, mixed_csv, on_warning=warnings.append,
                )
                self.assertTrue(skip)
                self.assertEqual([], override)
                self.assertEqual(1, len(warnings))


class ZtpMonitorFB4R1IsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.monitor = _load_script_module(
            "_test_12_ztp_monitor",
            ROOT / "DAY0-Prepare/12-ztp-monitor.py",
        )

    def test_validate_monitor_mode_rejects_all_diag_state_symlink_back_variants(self):
        with tempfile.TemporaryDirectory(prefix="wt21-1c-symlink-") as tmp:
            base = Path(tmp).resolve()
            project = base / "proj"
            live_out = project / "99-output-ztp"
            (live_out / "configuration-methods").mkdir(parents=True)
            external_dir = base / "external-dir"
            external_dir.mkdir()

            def make_args(out_dir: Path) -> argparse.Namespace:
                return argparse.Namespace(
                    collect_on_complete=False,
                    request_collection_on_complete=False,
                    devices="sw01",
                    watch=None,
                    generate_html=False,
                    output_dir=out_dir,
                    offline=True,
                    no_ssh=True,
                    apache_log=base / "access.log",
                    air_json=base / "air.json",
                    dhcp_log=base / "dhcp.log",
                    dhcp_leases=base / "dhcpd.leases",
                )

            # 1. _diag_state symlink directly to live 99-output-ztp
            diag_1 = base / "diag-1"
            diag_1.mkdir()
            (diag_1 / "_diag_state").symlink_to(live_out)
            with self.assertRaises(ValueError):
                self.monitor.validate_monitor_mode(make_args(diag_1), project)

            # 2. _diag_state symlink to live ZTP_STATUS_DIR
            diag_2 = base / "diag-2"
            diag_2.mkdir()
            (diag_2 / "_diag_state").symlink_to(self.monitor.ZTP_STATUS_DIR)
            with self.assertRaises(ValueError):
                self.monitor.validate_monitor_mode(make_args(diag_2), project)

            # 3. _diag_state symlink to any external directory
            diag_3 = base / "diag-3"
            diag_3.mkdir()
            (diag_3 / "_diag_state").symlink_to(external_dir)
            with self.assertRaises(ValueError):
                self.monitor.validate_monitor_mode(make_args(diag_3), project)

            # 4. Nested _diag_state/configuration-methods symlink back to live 99-output-ztp/configuration-methods
            diag_4 = base / "diag-4"
            (diag_4 / "_diag_state").mkdir(parents=True)
            (diag_4 / "_diag_state/configuration-methods").symlink_to(
                live_out / "configuration-methods"
            )
            with self.assertRaises(ValueError):
                self.monitor.validate_monitor_mode(make_args(diag_4), project)

            # 5. output_dir itself symlink into live 99-output-ztp
            diag_5 = base / "diag-5-link"
            (live_out / "sub").mkdir()
            diag_5.symlink_to(live_out / "sub")
            with self.assertRaises(ValueError):
                self.monitor.validate_monitor_mode(make_args(diag_5), project)

    def test_read_only_config_sync_and_initial_method_never_revoke(self):
        with tempfile.TemporaryDirectory(prefix="wt21-1c-readonly-") as tmp:
            base = Path(tmp).resolve()
            sync_root = base / "manual-config-sync"
            method_root = base / "configuration-methods"

            # Mint real completed V1 manual-config-sync era + receipt on disk
            v1_ticket = config_sync_authority.begin(
                sync_root, "sw01", "op-sync-1", "sw01:op-sync-1", "manual_config_sync_cli",
            )
            v1_receipt = {
                "schema_version": 1,
                "hostname": "sw01",
                "type": "eth",
                "state": "triggered",
                "transport_ip": "192.0.2.10",
                "interface": "eth0",
                "action": config_sync_authority.RECEIPT_ACTION,
                "started_at": "2026-12-18T10:00:00+08:00",
                "command_started_at": "2026-12-18T10:00:01+08:00",
                "operation": "replace-config",
                "effective_operation": "replace-config",
                "requested_operation": "replace-config",
                "operation_id": v1_ticket["operation_id"],
                "trigger_source": v1_ticket["trigger_source"],
                "trigger_id": v1_ticket["trigger_id"],
                "command_ztp_log_sha256": "",
                "command_ztp_complete": False,
                "batch_identity_verified": True,
                "batch_identity_verified_at": "2026-12-18T10:00:02+08:00",
                "live_state_sha256": "a" * 64,
                "finished_at": "2026-12-18T10:00:03+08:00",
                "generation": v1_ticket["generation"],
                "source_identity": v1_ticket["source_identity"],
            }
            v1_expected = config_sync_authority.finish(sync_root, v1_ticket, v1_receipt)
            self.assertEqual("success", v1_expected["state"])
            self.assertFalse(v1_expected["veto"])

            # Mint real completed V2 initial_setup_managed era + receipt on disk
            v2_ticket = config_sync_authority.begin_method(
                method_root, "sw01", "op-init-1", "sw01:op-init-1", "initial_setup_managed",
            )
            v2_receipt = {
                "schema_version": 2,
                "record_type": "configuration_method",
                "hostname": "sw01",
                "type": "ib",
                "config_method": "initial-setup",
                "generation": v2_ticket["generation"],
                "source_identity": v2_ticket["source_identity"],
                "operation_id": v2_ticket["operation_id"],
                "trigger_id": v2_ticket["trigger_id"],
                "trigger_source": v2_ticket["trigger_source"],
                "state": "success",
                "reason": "",
                "batch_identity_verified": True,
                "config_verified": True,
                "interface": "eth0",
                "transport_ip": "192.0.2.20",
                "mac_plain": "020000000001",
                "live_state_sha256": "b" * 64,
                "input_sha256": "c" * 64,
                "source_receipt_sha256": "d" * 64,
            }
            v2_expected = config_sync_authority.finish_method(method_root, v2_ticket, v2_receipt)
            self.assertEqual("success", v2_expected["state"])
            self.assertFalse(v2_expected["veto"])

            def make_device() -> dict[str, object]:
                return {
                    "hostname": "sw01",
                    "type": "eth",
                    "observed_at": "2026-12-18T10:05:00+08:00",
                    "ztp_round": 1,
                    "stages": {
                        "config_apply": {"status": "pending", "detail": "", "timestamp": ""},
                        "complete": {"status": "pending", "detail": "", "timestamp": ""},
                    },
                    "issues": [],
                }

            # 1. read_only=True MUST NOT call revoke or revoke_method, and MUST leave on-disk state intact
            dev_ro = make_device()
            with (
                mock.patch.object(
                    self.monitor.config_sync_authority, "revoke",
                    wraps=config_sync_authority.revoke,
                ) as spy_revoke,
                mock.patch.object(
                    self.monitor.config_sync_authority, "revoke_method",
                    wraps=config_sync_authority.revoke_method,
                ) as spy_revoke_method,
            ):
                self.monitor.apply_current_config_sync_authority(
                    dev_ro,
                    {"kind": "ssh_failed", "stderr": "timeout"},
                    sync_root,
                    v1_expected,
                    read_only=True,
                )
                spy_revoke.assert_not_called()
                self.assertEqual("veto", dev_ro["configuration_authority"]["state"])
                self.assertEqual("warning", dev_ro["stages"]["complete"]["status"])
                self.assertEqual(v1_expected, config_sync_authority.read_current(sync_root, "sw01"))

                self.monitor.apply_current_initial_method_authority(
                    dev_ro,
                    method_root,
                    v2_expected,
                    {"reason": "drift"},
                    "deadbeef" * 8,
                    read_only=True,
                )
                spy_revoke_method.assert_not_called()
                self.assertEqual("veto", dev_ro["configuration_method_authority"]["state"])
                self.assertEqual(v2_expected, config_sync_authority.read_method_current(method_root, "sw01"))

            # 2. Positive contrast: read_only=False on the exact same inputs DOES revoke both eras
            dev_rw = make_device()
            self.monitor.apply_current_config_sync_authority(
                dev_rw,
                {"kind": "ssh_failed", "stderr": "timeout"},
                sync_root,
                v1_expected,
                read_only=False,
            )
            self.assertEqual("failed", config_sync_authority.read_current(sync_root, "sw01")["state"])
            self.monitor.apply_current_initial_method_authority(
                dev_rw,
                method_root,
                v2_expected,
                {"reason": "drift"},
                "deadbeef" * 8,
                read_only=False,
            )
            self.assertEqual("failed", config_sync_authority.read_method_current(method_root, "sw01")["state"])

    def test_devices_mode_preserves_99_output_ztp_across_consistent_drifted_ssh_fail_no_ssh_and_missing_dirs(self):
        from test_cases import test_load_release_transaction as release_fixture_mod
        from test_cases.test_manual_applied_config import MonitorMethodConfigurationTests, protocol

        owned_tmp = tempfile.TemporaryDirectory(prefix="wt21-1c-owned-")
        self.addCleanup(owned_tmp.cleanup)
        owned_root = Path(owned_tmp.name).resolve()
        owned_root.chmod(0o700)
        env_patch = (
            mock.patch.dict(os.environ, {"HTTP_TEST_OWNED_ROOT": str(owned_root)})
            if not os.environ.get("HTTP_TEST_OWNED_ROOT")
            else ExitStack()
        )
        with env_patch:
            fixture = release_fixture_mod.ReleaseTransactionTests(
                "test_writes_parent_release_after_all_components_match"
            )
            fixture.setUp()
        try:
            project = fixture.project.resolve()
            expected_yaml = MonitorMethodConfigurationTests.EXPECTED.replace("leaf1", "leaf01")
            config_path = project / "99-output-eth/20260830_120000_combine/leaf01.yaml"
            config_path.write_text(expected_yaml, encoding="utf-8")
            manifest_path = config_path.parent / "release-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["devices"][0]["config_sha256"] = hashlib.sha256(
                expected_yaml.encode("utf-8")
            ).hexdigest()
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            release_fixture_mod.LOAD.validate_and_publish_release(
                project, fixture.inputs, publish=True,
            )

            apache_log = project / "apache.log"
            dhcp_log = project / "dhcp.log"
            dhcp_leases = project / "dhcpd.leases"
            air_file = project / "99-output-p2p/p2p-air.json"
            air_file.parent.mkdir(exist_ok=True)
            air_file.write_text('{"nodes": {}}\n', encoding="utf-8")
            air_link = project / "air-link.json"
            air_link.symlink_to("99-output-p2p/p2p-air.json")
            apache_log.write_text("", encoding="utf-8")
            dhcp_log.write_text("", encoding="utf-8")
            dhcp_leases.write_text("", encoding="utf-8")

            live_ztp_dir = project / "99-output-ztp"
            sync_root = live_ztp_dir / "manual-config-sync"
            method_root = live_ztp_dir / "configuration-methods"

            def run_diag(diag_dir: Path, extra_argv: list[str], ssh_runner=None) -> dict[str, object]:
                argv = [
                    str(project),
                    "--devices", "leaf01",
                    "--output-dir", str(diag_dir),
                    *extra_argv,
                ]
                args = self.monitor.parser().parse_args(argv)
                with ExitStack() as stack:
                    stack.enter_context(
                        mock.patch.object(
                            self.monitor, "require_active_project", return_value=project,
                        )
                    )
                    stack.enter_context(
                        mock.patch.object(self.monitor, "ACTIVE_AIR_JSON", air_link)
                    )
                    stack.enter_context(
                        mock.patch.object(
                            self.monitor,
                            "service_runtime_backend",
                            return_value=SimpleNamespace(name="systemd"),
                        )
                    )
                    stack.enter_context(
                        mock.patch.object(
                            self.monitor,
                            "service_state",
                            return_value={"active": "active", "enabled": "enabled", "error": ""},
                        )
                    )
                    self.monitor.validate_monitor_mode(args, project)
                    if not args.offline:
                        args.apache_log = apache_log
                        args.dhcp_log = dhcp_log
                        args.dhcp_leases = dhcp_leases
                    if ssh_runner is not None:
                        stack.enter_context(
                            mock.patch.object(self.monitor, "run_command", side_effect=ssh_runner)
                        )
                    out_run = self.monitor.monitor_once(args, project)
                return json.loads((out_run / "report.json").read_text(encoding="utf-8"))

            with tempfile.TemporaryDirectory(prefix="wt21-1c-diag-cases-") as diag_parent:
                diag_base = Path(diag_parent).resolve()

                # --- Case 1: Missing official manual-config-sync & configuration-methods dirs ---
                self.assertFalse(sync_root.exists())
                self.assertFalse(method_root.exists())
                before_missing = _tree_snapshot(live_ztp_dir)
                report_missing_nossh = run_diag(diag_base / "case-missing-dirs-nossh", ["--no-ssh"])
                self.assertEqual(1, len(report_missing_nossh["devices"]))
                self.assertEqual(before_missing, _tree_snapshot(live_ztp_dir))
                self.assertFalse(sync_root.exists())
                self.assertFalse(method_root.exists())

                # Also run live SSH --devices while official manual-config-sync & configuration-methods do not exist:
                # method_write_root goes to _diag_state/configuration-methods, NEVER creating 99-output-ztp/* subdirs!
                consistent_stdout_early = (
                    "__HOSTNAME_BEGIN__\nleaf01\n__HOSTNAME_END__\n"
                    "__ETH0_MAC_BEGIN__\n02:00:00:00:00:01\n__ETH0_MAC_END__\n"
                    "__ETH1_MAC_BEGIN__\n\n__ETH1_MAC_END__\n"
                    "__HTTP_MONITOR_LIVE_V1_BEGIN__\n" + expected_yaml + "\n__HTTP_MONITOR_LIVE_V1_END__=0\n"
                    "__HTTP_MONITOR_APPLIED_V1_BEGIN__\n" + protocol(expected_yaml) + "\n__HTTP_MONITOR_APPLIED_V1_END__=0\n"
                )
                report_missing_ssh = run_diag(
                    diag_base / "case-missing-dirs-ssh",
                    [],
                    ssh_runner=lambda _cmd, **_kw: {
                        "returncode": 0, "stdout": consistent_stdout_early, "stderr": "",
                    },
                )
                self.assertEqual(
                    "success",
                    report_missing_ssh["devices"][0]["configuration_method_authority"]["state"],
                )
                self.assertFalse(sync_root.exists())
                self.assertFalse(method_root.exists())
                self.assertEqual(before_missing, _tree_snapshot(live_ztp_dir))

                # Also test missing entire 99-output-ztp: fails closed without creating 99-output-ztp
                backup_ztp = diag_base / "saved-99-output-ztp"
                os.rename(live_ztp_dir, backup_ztp)
                try:
                    self.assertFalse(live_ztp_dir.exists())
                    offline_air = diag_base / "offline-air.json"
                    offline_air.write_text('{"nodes": {}}\n', encoding="utf-8")
                    with self.assertRaises(ValueError):
                        run_diag(
                            diag_base / "case-missing-99",
                            [
                                "--offline",
                                "--no-ssh",
                                "--apache-log", str(apache_log),
                                "--dhcp-log", str(dhcp_log),
                                "--dhcp-leases", str(dhcp_leases),
                                "--air-json", str(offline_air),
                            ],
                        )
                    self.assertFalse(live_ztp_dir.exists())
                finally:
                    os.rename(backup_ztp, live_ztp_dir)

                consistent_stdout = consistent_stdout_early
                csv_rows = list(
                    line.strip().split(",")
                    for line in (project / "02-devices_config.csv").read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.strip().startswith("#")
                )
                csv_header = [cell.strip().lower() for cell in csv_rows[0]]
                leaf_row = next(
                    row for row in csv_rows[1:]
                    if row[csv_header.index("hostname")].strip() == "leaf01"
                )
                leaf_ip = leaf_row[csv_header.index("eth0_ip")].strip()
                live_sha = hashlib.sha256(expected_yaml.encode("utf-8")).hexdigest()
                live_obs = {"transport_ip": leaf_ip, "interface": "eth0"}

                # Populate official manual-config-sync (v1) + configuration-methods (v2) in 99-output-ztp
                v1_t = config_sync_authority.begin(
                    sync_root, "leaf01", "op-live-1", "leaf01:op-live-1", "manual_config_sync_cli",
                )
                v1_rec = {
                    "schema_version": 1,
                    "hostname": "leaf01",
                    "type": "eth",
                    "state": "triggered",
                    "transport_ip": live_obs["transport_ip"],
                    "interface": live_obs["interface"],
                    "action": config_sync_authority.RECEIPT_ACTION,
                    "started_at": "2026-12-18T12:00:00+08:00",
                    "command_started_at": "2026-12-18T12:00:01+08:00",
                    "operation": "replace-config",
                    "effective_operation": "replace-config",
                    "requested_operation": "replace-config",
                    "operation_id": v1_t["operation_id"],
                    "trigger_source": v1_t["trigger_source"],
                    "trigger_id": v1_t["trigger_id"],
                    "command_ztp_log_sha256": "",
                    "command_ztp_complete": False,
                    "batch_identity_verified": True,
                    "batch_identity_verified_at": "2026-12-18T12:00:02+08:00",
                    "live_state_sha256": live_sha,
                    "finished_at": "2026-12-18T12:00:03+08:00",
                    "generation": v1_t["generation"],
                    "source_identity": v1_t["source_identity"],
                }
                rec_dir = sync_root / "run-01/leaf01"
                rec_dir.mkdir(parents=True, mode=0o700)
                rec_file = rec_dir / "result.json"
                rec_file.write_bytes(config_sync_authority.wire(v1_rec))
                rec_file.chmod(0o600)
                v1_done = config_sync_authority.finish(sync_root, v1_t, v1_rec)
                self.assertEqual("success", v1_done["state"])

                v2_t = config_sync_authority.begin_method(
                    method_root, "leaf01", "op-m-1", "leaf01:op-m-1", "ztp_monitor_cycle",
                )
                v2_rec = {
                    "schema_version": 2,
                    "record_type": "configuration_method",
                    "hostname": "leaf01",
                    "type": "eth",
                    "config_method": "ztp",
                    "generation": v2_t["generation"],
                    "source_identity": v2_t["source_identity"],
                    "operation_id": v2_t["operation_id"],
                    "trigger_id": v2_t["trigger_id"],
                    "trigger_source": v2_t["trigger_source"],
                    "state": "success",
                    "reason": "",
                    "batch_identity_verified": True,
                    "config_verified": True,
                    "interface": live_obs["interface"],
                    "transport_ip": live_obs["transport_ip"],
                    "mac_plain": "020000000001",
                    "live_state_sha256": live_sha,
                    "input_sha256": hashlib.sha256(expected_yaml.encode("utf-8")).hexdigest(),
                    "source_receipt_sha256": "e" * 64,
                }
                v2_done = config_sync_authority.finish_method(method_root, v2_t, v2_rec)
                self.assertEqual("success", v2_done["state"])

                baseline_live_snapshot = _tree_snapshot(live_ztp_dir)

                # --- Case 2: Consistent live SSH observation ---
                report_ok = run_diag(
                    diag_base / "case-consistent",
                    [],
                    ssh_runner=lambda _cmd, **_kw: {
                        "returncode": 0, "stdout": consistent_stdout, "stderr": "",
                    },
                )
                dev_ok = report_ok["devices"][0]
                self.assertEqual("success", dev_ok["configuration_authority"]["state"])
                self.assertFalse(dev_ok["configuration_authority"]["veto"])
                self.assertEqual("success", dev_ok["configuration_method_authority"]["state"])
                self.assertTrue((diag_base / "case-consistent/_diag_state/configuration-methods").is_dir())
                self.assertEqual(baseline_live_snapshot, _tree_snapshot(live_ztp_dir))

                # --- Case 3: Drifted live SSH observation ---
                drifted_yaml = expected_yaml.replace("192.0.2.53", "192.0.2.99")
                drifted_stdout = consistent_stdout.replace(expected_yaml, drifted_yaml, 1)
                report_drift = run_diag(
                    diag_base / "case-drifted",
                    [],
                    ssh_runner=lambda _cmd, **_kw: {
                        "returncode": 0, "stdout": drifted_stdout, "stderr": "",
                    },
                )
                dev_drift = report_drift["devices"][0]
                self.assertEqual("veto", dev_drift["configuration_authority"]["state"])
                self.assertTrue(dev_drift["configuration_authority"]["veto"])
                self.assertEqual("failed", dev_drift["configuration_method_authority"]["state"])
                # Official 99-output-ztp MUST remain untouched & unrevoked!
                self.assertEqual(baseline_live_snapshot, _tree_snapshot(live_ztp_dir))
                self.assertEqual("success", config_sync_authority.read_current(sync_root, "leaf01")["state"])
                self.assertEqual("success", config_sync_authority.read_method_current(method_root, "leaf01")["state"])

                # --- Case 4: SSH failure during --devices ---
                report_ssh_fail = run_diag(
                    diag_base / "case-ssh-fail",
                    [],
                    ssh_runner=lambda _cmd, **_kw: {
                        "returncode": 255,
                        "stdout": "",
                        "stderr": "ssh: connect to host 192.0.2.11 port 22: Connection timed out",
                    },
                )
                dev_fail = report_ssh_fail["devices"][0]
                self.assertEqual("veto", dev_fail["configuration_authority"]["state"])
                self.assertEqual(baseline_live_snapshot, _tree_snapshot(live_ztp_dir))
                self.assertEqual("success", config_sync_authority.read_current(sync_root, "leaf01")["state"])
                self.assertEqual("success", config_sync_authority.read_method_current(method_root, "leaf01")["state"])

                # --- Case 5: No-SSH (--no-ssh) with existing official eras ---
                ssh_called = []
                report_nossh = run_diag(
                    diag_base / "case-no-ssh",
                    ["--no-ssh"],
                    ssh_runner=lambda _cmd, **_kw: ssh_called.append(True) or {
                        "returncode": 0, "stdout": "", "stderr": "",
                    },
                )
                self.assertEqual([], ssh_called)
                self.assertEqual("veto", report_nossh["devices"][0]["configuration_authority"]["state"])
                self.assertEqual(baseline_live_snapshot, _tree_snapshot(live_ztp_dir))
        finally:
            fixture.tearDown()


if __name__ == "__main__":
    unittest.main()
