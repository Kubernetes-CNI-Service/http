#!/usr/bin/env python3
"""v3.1.22 WT-22-1G direct & multi-script workflow tests.

Covers:
1. P5 / REQ5 `tools/hotfix.py`: CLI (`cli_args`, `allow_abbrev=False`, zero `-v/--verbose`,
   `FB3-06` positional file-only), Native-only, no-basename-guessing target resolution,
   read-only preflight before lock, in-lock SHA-256 drift guard, private backup + event.json,
   atomic swap + full-batch rollback on error, and 4-tier consumer handling (`Q17` + `R3-05`
   real request queue & `ACTIVE_REQUEST_STATES`, 4 states `已替换/等待重启/已重启/已验证`).
2. REQ13 `tools/http-doctor.py`: pure read-only global health inspector (`UNKNOWN` vs `OK`,
   active root/project, `11-load` drift, legacy `/var/www/html` & `finish-pending.json`,
   interrupted `hotfix-backup`, services/workers/queues, `stopped` continuous collection/backup
   highlight, live `deployment_lock` holder PID/cmdline/elapsed, managed Python venvs).
3. REQ22-B + REQ27 `tools/tar-for-download.py` & `tools/import-from-download.py`: 3-layer
   archive (`DAY0-Prepare/<project>/` with external input symlink materialization +
   `symlink-manifest.json` + credentials, `runtime-tree/`, `service-snapshot/` with non-root
   `collection-notes.json`), free-space check, `archive-manifest.json` round-trip & tamper
   rejection, and `FB7-C2` full-duration `deployment_lock` across `13-unload.py --stop-only`.
"""

from __future__ import annotations

from collections import namedtuple
from contextlib import redirect_stderr, redirect_stdout
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
for _p in (str(ROOT), str(TOOLS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import deployment_lock  # noqa: E402
import operator_identity  # noqa: E402

DiskUsage = namedtuple("usage", ["total", "used", "free"])


def _owned_temp_root() -> Path:
    base = Path(os.environ.get("HTTP_TEST_OWNED_ROOT") or tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_module(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_mini_tree(base: Path) -> tuple[Path, Path]:
    """Create a self-contained deployed HTTP tree with one active project."""
    http_root = base / "http"
    proj = http_root / "DAY0-Prepare/2099-example-site"
    for d in (
        proj / "p2p",
        proj / "fabricstudio",
        proj / "99-output-ztp/load-records",
        proj / "99-output-trace",
        http_root / "DAY0-Prepare/template",
        http_root / "tools",
        http_root / "monitor/status",
        http_root / "monitor/eth-status",
        http_root / "ethernet/monitor",
        http_root / "ztp/config/isc-dhcp-server",
        http_root / "ztp/config/cumulus/generated/r1",
        http_root / "ztp/config/nvos/generated",
        http_root / "ztp/status",
        http_root / "ztp/templates",
        http_root / "infra/logs",
    ):
        d.mkdir(parents=True, exist_ok=True)

    (http_root / "DAY0-Prepare/activate-project").symlink_to("2099-example-site")
    (proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
    (proj / "02-devices_config.csv").write_text("hostname,type\nleaf-01,eth\n", encoding="utf-8")
    (proj / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
    (proj / "p2p/site-p2p-v1.0.xlsx").write_bytes(b"PK\x03\x04minimal-xlsx")
    (proj / "p2p.xlsx").symlink_to("p2p/site-p2p-v1.0.xlsx")

    # Sample source scripts across Tiers 1, 2, 3
    (http_root / "ethernet/monitor/post-collect.py").write_text("#!/usr/bin/env python3\n# v1\n", encoding="utf-8")
    os.chmod(http_root / "ethernet/monitor/post-collect.py", 0o755)
    (http_root / "monitor/manual-ztp-worker.py").write_text("#!/usr/bin/env python3\n# worker-v1\n", encoding="utf-8")
    os.chmod(http_root / "monitor/manual-ztp-worker.py", 0o755)
    (http_root / "monitor/switch-collection-worker.py").write_text("#!/usr/bin/env python3\n# coll-v1\n", encoding="utf-8")
    os.chmod(http_root / "monitor/switch-collection-worker.py", 0o755)
    (http_root / "DAY0-Prepare/12-ztp-monitor.py").write_text("#!/usr/bin/env python3\n# mon-v1\n", encoding="utf-8")
    os.chmod(http_root / "DAY0-Prepare/12-ztp-monitor.py", 0o755)
    (http_root / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py").write_text("#!/usr/bin/env python3\n# dhcp-gen-v1\n", encoding="utf-8")
    os.chmod(http_root / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py", 0o755)
    shutil.copy2(ROOT / "infra/dependencies.json", http_root / "infra/dependencies.json")
    return http_root, proj


class HotfixDirectAndConsumerTierTests(unittest.TestCase):
    """P5 / REQ5 direct tests for `tools/hotfix.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt22-1g-hf-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http_root, self.proj = _make_mini_tree(self.base)
        self.state_root = self.base / "private-state"
        self.stage = self.base / "stage"
        self.stage.mkdir()
        self.hotfix = _load_module("v3122_hotfix_under_test", "tools/hotfix.py")

    def test_executable_mode_safe_help_strict_cli_and_fb3_06_positional_file_only(self) -> None:
        script_path = ROOT / "tools/hotfix.py"
        self.assertTrue(os.access(script_path, os.X_OK), "tools/hotfix.py must be chmod 755")
        self.assertEqual(0o755, stat.S_IMODE(script_path.stat().st_mode))

        help_proc = subprocess.run(
            [sys.executable, "-B", str(script_path), "--help"],
            cwd=self.base, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, help_proc.returncode, help_proc.stderr)
        self.assertIn("usage:", help_proc.stdout.casefold())
        self.assertNotIn("--verbose", help_proc.stdout)

        # Abbrev & -v/--verbose exit 2
        for bad in (["--proj", "x", "a:b"], ["-v", "a:b"], ["--verbose", "a:b"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                self.hotfix.parse_args(bad)
            self.assertEqual(2, ctx.exception.code)

        # FB3-06: positional arguments must NEVER accept a project name or directory!
        new_post = self.stage / "post-collect.py"
        new_post.write_text("#!/usr/bin/env python3\n# v2\n", encoding="utf-8")
        for bad_pos in (
            ["2099-example-site"],
            [str(self.proj)],
            ["2099-example-site", f"{new_post}:ethernet/monitor/post-collect.py"],
        ):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = self.hotfix.main(bad_pos, http_root=self.http_root, state_root=self.state_root)
            self.assertNotEqual(0, rc)
            self.assertIn("--project", out.getvalue() + err.getvalue())

    def test_rejects_docker_backend_basename_guessing_symlinks_and_escape(self) -> None:
        fix = self.stage / "post-collect.py"
        fix.write_text("#!/usr/bin/env python3\n# v2\n", encoding="utf-8")

        # 1) Supervisor / Docker mode rejected
        with mock.patch.dict(os.environ, {"HTTP_ZTP_RUNTIME_BACKEND": "supervisor"}), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(
                1,
                self.hotfix.main(
                    ["-y", f"{fix}:ethernet/monitor/post-collect.py"],
                    http_root=self.http_root, state_root=self.state_root,
                ),
            )

        # 2) Bare filename / basename guessing rejected!
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            rc = self.hotfix.main(["-y", str(fix)], http_root=self.http_root, state_root=self.state_root)
        self.assertEqual(1, rc)
        self.assertRegex(err.getvalue(), "猜测|相对目标路径|:")

        # 3) Symlink source, symlink target, and out-of-tree target all rejected!
        sym_src = self.stage / "sym.py"
        sym_src.symlink_to(fix)
        sym_target = self.http_root / "ethernet/monitor/link-target.py"
        sym_target.symlink_to("post-collect.py")

        for spec in (
            f"{sym_src}:ethernet/monitor/post-collect.py",
            f"{fix}:ethernet/monitor/link-target.py",
            f"{fix}:../escape.py",
        ):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    1,
                    self.hotfix.main(["-y", spec], http_root=self.http_root, state_root=self.state_root),
                )

    def test_preflight_before_lock_sha256_drift_guard_and_mid_batch_rollback(self) -> None:
        f1 = self.stage / "post-collect.py"
        f2 = self.stage / "c1-generate_dhcp.py"
        f1.write_text("#!/usr/bin/env python3\n# post-v2\n", encoding="utf-8")
        f2.write_text("#!/usr/bin/env python3\n# dhcp-v2\n", encoding="utf-8")
        orig_f1 = (self.http_root / "ethernet/monitor/post-collect.py").read_bytes()
        orig_f2 = (self.http_root / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py").read_bytes()

        # 1) Operator says "n" at preflight -> lock never created, zero backup, zero edits
        out = io.StringIO()
        with mock.patch("sys.stdin.isatty", return_value=True), redirect_stdout(out):
            rc = self.hotfix.main(
                [f"{f1}:ethernet/monitor/post-collect.py"],
                http_root=self.http_root,
                state_root=self.state_root,
                input_fn=lambda _prompt: "n",
            )
        self.assertEqual(0, rc)
        self.assertFalse((self.http_root / ".deployment.lock").exists())
        self.assertFalse(self.state_root.exists())
        self.assertEqual(orig_f1, (self.http_root / "ethernet/monitor/post-collect.py").read_bytes())

        # 2) Concurrent target SHA-256 drift between preflight and in-lock recheck -> fail closed!
        def drift_on_confirm(_prompt: str) -> str:
            (self.http_root / "ethernet/monitor/post-collect.py").write_text("# concurrent edit!\n", encoding="utf-8")
            return "y"

        err = io.StringIO()
        with mock.patch("sys.stdin.isatty", return_value=True), redirect_stdout(io.StringIO()), redirect_stderr(err):
            rc_drift = self.hotfix.main(
                [f"{f1}:ethernet/monitor/post-collect.py"],
                http_root=self.http_root,
                state_root=self.state_root,
                input_fn=drift_on_confirm,
            )
        self.assertEqual(1, rc_drift)
        self.assertIn("SHA-256", err.getvalue())
        self.assertEqual(b"# concurrent edit!\n", (self.http_root / "ethernet/monitor/post-collect.py").read_bytes())
        (self.http_root / "ethernet/monitor/post-collect.py").write_bytes(orig_f1)

        # 3) Mid-batch error after swapping file 1 -> restores file 1 from backup atomically!
        def fail_on_second(index: int, rel_target: str) -> None:
            if index == 1:
                raise OSError("simulated disk error on second file")

        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc_rb = self.hotfix.main(
                [
                    "-y",
                    f"{f1}:ethernet/monitor/post-collect.py",
                    f"{f2}:ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
                ],
                http_root=self.http_root,
                state_root=self.state_root,
                mid_swap_hook=fail_on_second,
            )
        self.assertEqual(1, rc_rb)
        self.assertEqual(orig_f1, (self.http_root / "ethernet/monitor/post-collect.py").read_bytes())
        self.assertEqual(orig_f2, (self.http_root / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py").read_bytes())
        self.assertEqual(0o755, stat.S_IMODE((self.http_root / "ethernet/monitor/post-collect.py").stat().st_mode))
        events = list((self.state_root / "hotfix-backup").glob("*/event.json"))
        self.assertEqual(1, len(events))
        ev_doc = json.loads(events[0].read_text(encoding="utf-8"))
        self.assertEqual("rolled_back", ev_doc["state"])

    def test_4_tiers_real_active_request_states_queue_preservation_and_4_states(self) -> None:
        status_dir = self.http_root / "monitor/status"
        req_file = status_dir / "manual-ztp.request.json"
        st_file = status_dir / "manual-ztp.status.json"

        # Case A: Tier 1 next-run script -> prints exact message
        f_tier1 = self.stage / "post-collect.py"
        f_tier1.write_text("#!/usr/bin/env python3\n# post-v3\n", encoding="utf-8")
        out1 = io.StringIO()
        with redirect_stdout(out1):
            self.assertEqual(
                0,
                self.hotfix.main(
                    ["-y", f"{f_tier1}:ethernet/monitor/post-collect.py"],
                    http_root=self.http_root, state_root=self.state_root,
                ),
            )
        self.assertIn("已替换，将在下一轮采集或下次运行时自动生效", out1.getvalue())

        # Case B: Tier 2 worker running with `config_sync_queued` (NO "running" substring!) -> MUST defer (`等待重启`)
        # and NEVER touch `manual-ztp.request.json`!
        f_worker = self.stage / "manual-ztp-worker.py"
        f_worker.write_text("#!/usr/bin/env python3\n# worker-v2\n", encoding="utf-8")
        queued_payload = b'{"requests":[{"hostname":"leaf-01","operation_id":"op-101","phase":"preview"}]}\n'
        req_file.write_bytes(queued_payload)
        st_file.write_text(
            json.dumps({
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "devices": {
                    "leaf-02": {"state": "config_sync_queued", "operation_id": "op-202"},
                },
            }),
            encoding="utf-8",
        )

        cmds: list[tuple[str, ...]] = []

        def fake_runner_busy(cmd, **_kw):
            cmds.append(tuple(cmd))
            if "is-active" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "active\n", "")
            raise AssertionError(f"must not restart busy worker without --force-restart: {cmd}")

        out_busy = io.StringIO()
        with redirect_stdout(out_busy):
            self.assertEqual(
                0,
                self.hotfix.main(
                    ["-y", f"{f_worker}:monitor/manual-ztp-worker.py"],
                    http_root=self.http_root,
                    state_root=self.state_root,
                    command_runner=fake_runner_busy,
                ),
            )
        txt_busy = out_busy.getvalue()
        self.assertIn("已替换", txt_busy)
        self.assertIn("等待重启", txt_busy)
        self.assertIn("op-101", txt_busy)
        self.assertIn("op-202", txt_busy)
        self.assertEqual(queued_payload, req_file.read_bytes())

        # Case C: Idle queue (`state="success"`, even if message contains word "running"!) -> restarts & verifies
        # reporting `已替换` -> `已重启` -> `已验证`, while keeping queue file untouched!
        f_worker_v3 = self.stage / "manual-ztp-worker-v3.py"
        f_worker_v3.write_text("#!/usr/bin/env python3\n# worker-v3\n", encoding="utf-8")
        idle_queue = b'{"requests":[]}\n'
        req_file.write_bytes(idle_queue)
        st_file.write_text(
            json.dumps({
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "devices": {
                    "leaf-01": {
                        "state": "success",
                        "message": "previous background job finished running cleanly",
                    },
                },
            }),
            encoding="utf-8",
        )
        restarted_units: list[str] = []

        def fake_runner_idle(cmd, **_kw):
            if "restart" in cmd:
                restarted_units.append(cmd[-1])
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if "is-active" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "active\n", "")
            return subprocess.CompletedProcess(cmd, 0, "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4321\n", "")

        out_idle = io.StringIO()
        with redirect_stdout(out_idle):
            self.assertEqual(
                0,
                self.hotfix.main(
                    ["-y", f"{f_worker_v3}:monitor/manual-ztp-worker.py"],
                    http_root=self.http_root,
                    state_root=self.state_root,
                    command_runner=fake_runner_idle,
                ),
            )
        txt_idle = out_idle.getvalue()
        self.assertTrue(restarted_units)
        for state_label in ("已替换", "已重启", "已验证"):
            self.assertIn(state_label, txt_idle)
        self.assertEqual(idle_queue, req_file.read_bytes())

        # Case D: Force restart logs affected request IDs in event.json without clearing queue
        f_worker_v4 = self.stage / "manual-ztp-worker-v4.py"
        f_worker_v4.write_text("#!/usr/bin/env python3\n# worker-v4\n", encoding="utf-8")
        req_file.write_bytes(queued_payload)
        out_force = io.StringIO()
        with mock.patch("sys.stdin.isatty", return_value=True), redirect_stdout(out_force):
            self.assertEqual(
                0,
                self.hotfix.main(
                    ["--force-restart", f"{f_worker_v4}:monitor/manual-ztp-worker.py"],
                    http_root=self.http_root,
                    state_root=self.state_root,
                    input_fn=lambda prompt: "FORCE" if "FORCE" in prompt else "y",
                    command_runner=fake_runner_idle,
                ),
            )
        self.assertEqual(queued_payload, req_file.read_bytes())
        latest_ev = sorted((self.state_root / "hotfix-backup").glob("*/event.json"))[-1]
        latest_doc = json.loads(latest_ev.read_text(encoding="utf-8"))
        self.assertIn("op-101", latest_doc["forced_restart_affected_requests"])


class HttpDoctorReadOnlyAndWorkflowTests(unittest.TestCase):
    """REQ13 direct & hotfix->doctor workflow tests for `tools/http-doctor.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt22-1g-doc-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http_root, self.proj = _make_mini_tree(self.base)
        self.state_root = self.base / "private-state"
        self.finish_root = self.base / "finish-state"
        self.legacy_www = self.base / "legacy-var-www-html"
        self.doctor = _load_module("v3122_doctor_under_test", "tools/http-doctor.py")

    def test_executable_mode_safe_help_readonly_and_unknown_never_fakes_ok(self) -> None:
        script_path = ROOT / "tools/http-doctor.py"
        self.assertTrue(os.access(script_path, os.X_OK), "tools/http-doctor.py must be chmod 755")
        self.assertEqual(0o755, stat.S_IMODE(script_path.stat().st_mode))

        help_proc = subprocess.run(
            [sys.executable, "-B", str(script_path), "--help"],
            cwd=self.base, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, help_proc.returncode)
        self.assertIn("--json", help_proc.stdout)
        self.assertIn("--project", help_proc.stdout)
        self.assertNotIn("--verbose", help_proc.stdout)

        # Missing systemctl + unreadable load-records MUST report UNKNOWN, never OK, and never create .deployment.lock!
        def no_systemctl(cmd, **_kw):
            raise FileNotFoundError("systemctl not installed")

        report = self.doctor.inspect_health(
            self.http_root,
            state_root=self.state_root,
            finish_state_root=self.finish_root,
            legacy_web_root=self.legacy_www,
            command_runner=no_systemctl,
        )
        self.assertFalse((self.http_root / ".deployment.lock").exists())
        self.assertEqual("UNKNOWN", report["services"]["apache2"]["status"])
        self.assertEqual("UNKNOWN", report["services"]["isc_dhcp_server"]["status"])

    def test_detects_input_drift_interrupted_hotfix_finish_pending_stopped_continuous_and_live_lock_holder(self) -> None:
        # 1) Write current-release.json with old global hash -> detects input drift!
        old_sha = hashlib.sha256(b"schema_version: 1\n").hexdigest()
        dev_sha = hashlib.sha256((self.proj / "02-devices_config.csv").read_bytes()).hexdigest()
        sub_sha = hashlib.sha256((self.proj / "02-dhcp-subnet_config.csv").read_bytes()).hexdigest()
        (self.proj / "99-output-ztp/current-release.json").write_text(
            json.dumps({
                "schema_version": 2,
                "project": "2099-example-site",
                "release_id": "a" * 20,
                "inputs": {"global": old_sha, "devices": dev_sha, "subnet": sub_sha},
            }),
            encoding="utf-8",
        )

        # 2) Interrupted hotfix batch (`state: "in_progress"`) + legacy `/var/www/html` + `finish-pending.json`
        hf_batch = self.state_root / "hotfix-backup/20261219_060000"
        hf_batch.mkdir(parents=True)
        (hf_batch / "event.json").write_text(
            json.dumps({"schema_version": 1, "batch_id": "20261219_060000", "state": "in_progress", "files": []}),
            encoding="utf-8",
        )
        (self.legacy_www / "ztp").mkdir(parents=True)
        (self.legacy_www / "ztp/ztp.json").write_text("{}\n", encoding="utf-8")
        self.finish_root.mkdir(parents=True)
        (self.finish_root / "finish-pending.json").write_text('{"project":"old"}\n', encoding="utf-8")

        # 3) Continuous collection & backup in `stopped` state pending resume
        status_dir = self.http_root / "monitor/status"
        (status_dir / "continuous-collection.status.json").write_text(
            json.dumps({"state": "stopped", "enabled": False, "reason": "sync-code restart"}),
            encoding="utf-8",
        )
        (status_dir / "continuous-backup.status.json").write_text(
            json.dumps({"state": "stopped", "enabled": False, "reason": "worker restarted"}),
            encoding="utf-8",
        )

        # 4) Spawn a real child process holding exclusive flock on `.deployment.lock`!
        lock_file = self.http_root / ".deployment.lock"
        holder_code = (
            "import fcntl, os, sys, time; "
            "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o644); "
            "fcntl.flock(fd, fcntl.LOCK_EX); "
            "sys.stdout.write('LOCKED\\n'); sys.stdout.flush(); "
            "time.sleep(30)"
        )
        holder = subprocess.Popen(
            [sys.executable, "-B", "-c", holder_code, str(lock_file)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual("LOCKED", holder.stdout.readline().strip())
            out_json = io.StringIO()
            with mock.patch.dict(os.environ, {operator_identity.DEPLOYMENT_LOCK_ENV: str(lock_file)}), \
                    redirect_stdout(out_json):
                rc = self.doctor.main(
                    ["--json"],
                    http_root=self.http_root,
                    state_root=self.state_root,
                    finish_state_root=self.finish_root,
                    legacy_web_root=self.legacy_www,
                )
            self.assertEqual(1, rc)  # ERROR because of interrupted hotfix batch
            doc = json.loads(out_json.getvalue())
            self.assertIn("global", doc["deployment"]["load_receipt"]["drifted_inputs"])
            self.assertEqual("ERROR", doc["deployment"]["interrupted_hotfix"]["status"])
            self.assertEqual("WARN", doc["deployment"]["legacy_var_www_html"]["status"])
            self.assertEqual("WARN", doc["deployment"]["finish_pending"]["status"])
            self.assertEqual("WARN", doc["services"]["continuous_modes"]["collection"]["status"])
            self.assertEqual("WARN", doc["services"]["continuous_modes"]["backup"]["status"])
            self.assertTrue(doc["deployment_lock"]["locked"])
            holder_pids = [h["pid"] for h in doc["deployment_lock"]["holders"]]
            self.assertIn(holder.pid, holder_pids)
            matched_holder = next(h for h in doc["deployment_lock"]["holders"] if h["pid"] == holder.pid)
            self.assertTrue(matched_holder["cmdline"])
            self.assertTrue(matched_holder["elapsed"])
        finally:
            holder.terminate()
            holder.wait(timeout=5)
            if holder.stdout is not None:
                holder.stdout.close()
            if holder.stderr is not None:
                holder.stderr.close()


class DownloadThreeLayerManifestAndStopServicesWorkflowTests(unittest.TestCase):
    """REQ22-B + REQ27 + FB3-05 + FB7-C2 workflow tests across tar-for-download, import-from-download & 13-unload."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt22-1g-dlwf-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http_root, self.proj = _make_mini_tree(self.base)
        self.download = _load_module("v3122_tar_download_under_test", "tools/tar-for-download.py")
        self.importer = _load_module("v3122_importer_under_test", "tools/import-from-download.py")

    def test_3layer_symlink_materialization_nonroot_notes_and_import_roundtrip_plus_tamper_reject(self) -> None:
        # Prepare external input files linked from project
        ext_dir = self.base / "external-shared"
        ext_dir.mkdir()
        ext_csv = ext_dir / "master-devices.csv"
        ext_csv.write_text("hostname,type\nleaf-99,eth\n", encoding="utf-8")
        ext_fs = ext_dir / "spx-plan.yaml"
        ext_fs.write_text("fabric: demo\n", encoding="utf-8")

        (self.proj / "02-devices_config.csv").unlink()
        (self.proj / "02-devices_config.csv").symlink_to(ext_csv)
        (self.proj / "ib.csv").symlink_to("02-devices_config.csv")
        (self.proj / "fabricstudio/spx.yaml").symlink_to(ext_fs)

        # Credentials & outputs
        cre_bytes = b'{"type":"service_account","project_id":"demo"}\n'
        key_bytes = ("-----BEGIN " + "PRIVATE KEY-----\nsynthetic-material\n-----END " + "PRIVATE KEY-----\n").encode("ascii")
        (self.proj / "cre.json").write_bytes(cre_bytes)
        (self.proj / "bcm-admin.key").write_bytes(key_bytes)
        (self.proj / "99-output-trace/run1.json").write_text('{"ok":true}\n', encoding="utf-8")
        (self.proj / "99-output-ztp/load-records/current_success.json").write_text('{"schema_version":1}\n', encoding="utf-8")

        # Runtime tree artifacts
        (self.http_root / "ztp/config/isc-dhcp-server/dhcpd.conf").write_text("# dhcpd\n", encoding="utf-8")
        (self.http_root / "ztp/config/isc-dhcp-server/dhcpd_eth.hosts").write_text("# hosts\n", encoding="utf-8")
        (self.http_root / "ztp/ztp.json").write_text('{"ztp":true}\n', encoding="utf-8")
        (self.http_root / "ztp/ztp-bootstrap_oob.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.http_root / "ztp/.setup_manifest").write_text("project=2099-example-site\n", encoding="utf-8")
        (self.http_root / "monitor/monitor.html").write_text("<html></html>\n", encoding="utf-8")
        (self.http_root / "monitor/eth-status/latest.json").write_text("{}\n", encoding="utf-8")
        (self.http_root / "ethernet/monitor/cronjob.log").write_text("ok\n", encoding="utf-8")
        (self.http_root / "infra/logs/setup.log").write_text("done\n", encoding="utf-8")

        # Simulated host service files including one unreadable 0000 file (non-root safety)
        host_etc = self.base / "host-files"
        host_etc.mkdir()
        leases = host_etc / "dhcpd.leases"
        leases.write_text("lease 192.0.2.50 {}\n", encoding="utf-8")
        secret_log = host_etc / "error.log"
        secret_log.write_text("secret apache error\n", encoding="utf-8")

        orig_open = os.open

        def deny_error_log(path, flags, *a, **kw):
            if Path(path) == secret_log:
                raise PermissionError(13, "Permission denied", str(path))
            return orig_open(path, flags, *a, **kw)

        archive_out = self.base / "site-download.tar.gz"
        out_buf = io.StringIO()
        with mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.http_root / "DAY0-Prepare",
        ), mock.patch("os.open", side_effect=deny_error_log), redirect_stdout(out_buf):
            self.download.create_day0_archive(
                self.download.parse_args(["2099-example-site", "-o", str(archive_out)]),
                http_root=self.http_root,
                service_snapshot_paths={
                    "var/lib/dhcp/dhcpd.leases": leases,
                    "var/log/apache2/error.log": secret_log,
                },
            )

        stdout_txt = out_buf.getvalue()
        self.assertIn("cre.json", stdout_txt)
        self.assertEqual(0o600, stat.S_IMODE(archive_out.stat().st_mode))

        with tarfile.open(archive_out, "r:gz") as tf:
            by_name = {m.name: m for m in tf.getmembers()}
            # Layer 1: external symlinks materialized + symlink-manifest.json + credentials + trace/load-records
            self.assertTrue(by_name["DAY0-Prepare/2099-example-site/02-devices_config.csv"].isfile())
            self.assertTrue(by_name["DAY0-Prepare/2099-example-site/fabricstudio/spx.yaml"].isfile())
            self.assertTrue(by_name["DAY0-Prepare/2099-example-site/ib.csv"].issym())
            sym_manifest = json.loads(
                tf.extractfile("DAY0-Prepare/2099-example-site/symlink-manifest.json").read().decode("utf-8")
            )
            mat_paths = [row["path"] for row in sym_manifest["materialized_symlinks"]]
            self.assertEqual(["02-devices_config.csv", "fabricstudio/spx.yaml"], mat_paths)
            self.assertIn("DAY0-Prepare/2099-example-site/cre.json", by_name)
            self.assertIn("DAY0-Prepare/2099-example-site/bcm-admin.key", by_name)
            self.assertIn("DAY0-Prepare/2099-example-site/99-output-trace/run1.json", by_name)
            self.assertIn("DAY0-Prepare/2099-example-site/99-output-ztp/load-records/current_success.json", by_name)
            # Layer 2: runtime-tree
            self.assertIn("runtime-tree/ztp/config/isc-dhcp-server/dhcpd.conf", by_name)
            self.assertIn("runtime-tree/monitor/monitor.html", by_name)
            # Layer 3: service-snapshot + collection-notes.json
            self.assertIn("service-snapshot/var/lib/dhcp/dhcpd.leases", by_name)
            self.assertIn("service-snapshot/host-summary.txt", by_name)
            notes = json.loads(tf.extractfile("service-snapshot/collection-notes.json").read().decode("utf-8"))
            self.assertTrue(any("error.log" in item["path"] for item in notes["unreadable_paths"]))

        # Round-trip import into clean local workspace (`FB3-05`: imports Layer 1 seamlessly, ignores Layers 2 & 3!)
        local_ws = self.base / "local-mac"
        (local_ws / "DAY0-Prepare").mkdir(parents=True)
        review_root = local_ws / "reviews"
        with mock.patch.multiple(self.importer, ROOT=local_ws, DAY0=local_ws / "DAY0-Prepare"), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc_imp = self.importer.main([str(archive_out), "--review-root", str(review_root)])
        self.assertEqual(0, rc_imp)
        imported_proj = local_ws / "DAY0-Prepare/2099-example-site"
        self.assertEqual(b"hostname,type\nleaf-99,eth\n", (imported_proj / "02-devices_config.csv").read_bytes())
        self.assertEqual(cre_bytes, (imported_proj / "cre.json").read_bytes())
        self.assertTrue((imported_proj / "symlink-manifest.json").is_file())
        self.assertFalse((local_ws / "runtime-tree").exists())
        self.assertFalse((local_ws / "service-snapshot").exists())

        # Tamper 1 byte inside a member while keeping tar structure valid -> importer MUST reject fail-closed!
        tampered = self.base / "tampered-download.tar.gz"
        with tarfile.open(archive_out, "r:gz") as src_tf, tarfile.open(tampered, "w:gz") as dst_tf:
            for member in src_tf.getmembers():
                if member.name == "DAY0-Prepare/2099-example-site/01-global.yaml":
                    bad = b"schema_version: 9\n"
                    ti = tarfile.TarInfo(member.name)
                    ti.mode = member.mode
                    ti.size = len(bad)
                    dst_tf.addfile(ti, io.BytesIO(bad))
                elif member.isfile():
                    dst_tf.addfile(member, src_tf.extractfile(member))
                else:
                    dst_tf.addfile(member)

        tamper_ws = self.base / "tamper-mac"
        (tamper_ws / "DAY0-Prepare").mkdir(parents=True)
        err_imp = io.StringIO()
        with mock.patch.multiple(self.importer, ROOT=tamper_ws, DAY0=tamper_ws / "DAY0-Prepare"), \
                redirect_stdout(io.StringIO()), redirect_stderr(err_imp):
            rc_bad = self.importer.main([str(tampered), "--review-root", str(tamper_ws / "reviews")])
        self.assertEqual(1, rc_bad)
        self.assertIn("archive-manifest.json", err_imp.getvalue())
        self.assertFalse((tamper_ws / "DAY0-Prepare/2099-example-site").exists())

    def test_fb7_c2_stop_services_holds_deployment_lock_continuously_across_unload_and_archive(self) -> None:
        lock_file = self.http_root / ".deployment.lock"
        unload_observed_locked = False
        unload_received_fd: str | None = None

        def real_lock_probe_unload_runner(cmd, **kwargs):
            nonlocal unload_observed_locked, unload_received_fd
            env = kwargs.get("env") or {}
            unload_received_fd = env.get(deployment_lock.LOCK_FD_ENV)
            self.assertIn("--stop-only", cmd)
            self.assertIn("--yes", cmd)
            self.assertIsNotNone(unload_received_fd)
            self.assertIn(int(unload_received_fd), kwargs.get("pass_fds", ()))
            # Prove parent ALREADY holds exclusive deployment_lock during 13-unload!
            with self.assertRaises(deployment_lock.DeploymentLockError):
                deployment_lock.acquire_lock_path_descriptor(lock_file)
            unload_observed_locked = True
            return subprocess.CompletedProcess(cmd, 0, "[OK] stopped\n", "")

        archive_observed_locked = False
        orig_tar_open = self.download.tarfile.open

        def spy_tar_open(*a, **kw):
            nonlocal archive_observed_locked
            # Prove parent STILL holds exclusive deployment_lock continuously during archive build & reopen!
            with self.assertRaises(deployment_lock.DeploymentLockError):
                deployment_lock.acquire_lock_path_descriptor(lock_file)
            archive_observed_locked = True
            return orig_tar_open(*a, **kw)

        stop_out = self.base / "stopped-download.tar.gz"
        with mock.patch.dict(os.environ, {
            operator_identity.DEPLOYMENT_LOCK_ENV: str(lock_file),
            "HTTP_ZTP_RUNTIME_BACKEND": "systemd",
        }), mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.http_root / "DAY0-Prepare",
        ), mock.patch("os.geteuid", return_value=0), \
                mock.patch.object(self.download.tarfile, "open", side_effect=spy_tar_open), \
                redirect_stdout(io.StringIO()):
            self.download.create_day0_archive(
                self.download.parse_args(["--stop-services", "--yes", "-o", str(stop_out)]),
                http_root=self.http_root,
                unload_runner=real_lock_probe_unload_runner,
            )

        self.assertTrue(unload_observed_locked)
        self.assertTrue(archive_observed_locked)
        # Lock must be cleanly released after atomic publish!
        fd_after = deployment_lock.acquire_lock_path_descriptor(lock_file)
        deployment_lock.release_lock_descriptor(fd_after)

        with tarfile.open(stop_out, "r:gz") as tf:
            manifest = json.loads(tf.extractfile("archive-manifest.json").read().decode("utf-8"))
            self.assertIs(True, manifest["services_stopped_before_archive"])

    def test_stop_services_guards_all_day0_runtime_and_missing_manifest_member_rejection(self) -> None:
        # 1) --stop-services rejects supervisor backend and non-active project
        other_proj = self.http_root / "DAY0-Prepare/2099-inactive-site"
        other_proj.mkdir(parents=True)
        (other_proj / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
        (other_proj / "02-devices_config.csv").write_text("hostname,type\n", encoding="utf-8")
        (other_proj / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")

        with mock.patch.dict(os.environ, {"HTTP_ZTP_RUNTIME_BACKEND": "supervisor"}), \
                mock.patch("os.geteuid", return_value=0), \
                mock.patch.multiple(self.download.package_core, ROOT=self.http_root, DAY0=self.http_root / "DAY0-Prepare"):
            with self.assertRaisesRegex(ValueError, "Native systemd"):
                self.download.create_day0_archive(
                    self.download.parse_args(["--stop-services", "--yes", "-o", str(self.base / "x.tar.gz")]),
                    http_root=self.http_root,
                )

        with mock.patch.dict(os.environ, {"HTTP_ZTP_RUNTIME_BACKEND": "systemd"}), \
                mock.patch("os.geteuid", return_value=0), \
                mock.patch.multiple(self.download.package_core, ROOT=self.http_root, DAY0=self.http_root / "DAY0-Prepare"):
            with self.assertRaisesRegex(ValueError, "当前激活项目"):
                self.download.create_day0_archive(
                    self.download.parse_args(["-p", "2099-inactive-site", "--stop-services", "--yes", "-o", str(self.base / "y.tar.gz")]),
                    http_root=self.http_root,
                )

        # 2) --all-day0 includes both DAY0 projects AND active project's runtime-tree
        (self.http_root / "ztp/ztp.json").write_text('{"active":true}\n', encoding="utf-8")
        all_out = self.base / "all-day0-3layer.tar.gz"
        with mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.http_root / "DAY0-Prepare",
        ), redirect_stdout(io.StringIO()):
            self.download.create_day0_archive(
                self.download.parse_args(["--all-day0", "-o", str(all_out)]),
                http_root=self.http_root,
            )
        with tarfile.open(all_out, "r:gz") as tf:
            all_names = set(tf.getnames())
            self.assertIn("DAY0-Prepare/2099-example-site/01-global.yaml", all_names)
            self.assertIn("DAY0-Prepare/2099-inactive-site/01-global.yaml", all_names)
            self.assertIn("runtime-tree/ztp/ztp.json", all_names)

        # 3) Removing a listed member from a single-project archive causes import-from-download.py to fail closed
        single_out = self.base / "single-ok.tar.gz"
        with mock.patch.multiple(
            self.download.package_core, ROOT=self.http_root, DAY0=self.http_root / "DAY0-Prepare",
        ), redirect_stdout(io.StringIO()):
            self.download.create_day0_archive(
                self.download.parse_args(["-p", "2099-example-site", "-o", str(single_out)]),
                http_root=self.http_root,
            )
        missing_member_tar = self.base / "missing-member.tar.gz"
        with tarfile.open(single_out, "r:gz") as src_tf, tarfile.open(missing_member_tar, "w:gz") as dst_tf:
            for m in src_tf.getmembers():
                if m.name == "DAY0-Prepare/2099-example-site/01-global.yaml":
                    continue
                if m.isfile():
                    dst_tf.addfile(m, src_tf.extractfile(m))
                else:
                    dst_tf.addfile(m)

        ws = self.base / "missing-ws"
        (ws / "DAY0-Prepare").mkdir(parents=True)
        err_buf = io.StringIO()
        with mock.patch.multiple(self.importer, ROOT=ws, DAY0=ws / "DAY0-Prepare"), \
                redirect_stdout(io.StringIO()), redirect_stderr(err_buf):
            self.assertEqual(1, self.importer.main([str(missing_member_tar), "--review-root", str(ws / "rev")]))
        self.assertIn("archive-manifest.json", err_buf.getvalue())


class CrossModuleHotfixDoctorEdgeWorkflowTests(unittest.TestCase):
    """Cross-module workflow & edge cases across hotfix.py and http-doctor.py."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_owned_temp_root(), prefix="wt22-1g-wf2-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.http_root, self.proj = _make_mini_tree(self.base)
        self.state_root = self.base / "private-state"
        self.hotfix = _load_module("v3122_hotfix_wf2", "tools/hotfix.py")
        self.doctor = _load_module("v3122_doctor_wf2", "tools/http-doctor.py")

    def test_hotfix_pre_restart_recheck_race_collection_worker_and_tier3_receipt(self) -> None:
        status_dir = self.http_root / "monitor/status"
        req_file = status_dir / "switch-collection.request"
        coll_st = status_dir / "switch-collection.status.json"
        bak_st = status_dir / "yaml-backup.status.json"
        req_file.write_text("idle\n", encoding="utf-8")
        coll_st.write_text('{"state":"idle"}\n', encoding="utf-8")
        bak_st.write_text('{"state":"idle"}\n', encoding="utf-8")

        stage = self.base / "stage"
        stage.mkdir()
        new_coll = stage / "switch-collection-worker.py"
        new_coll.write_text("#!/usr/bin/env python3\n# coll-v2\n", encoding="utf-8")

        # Race: idle at initial check, new "collect" request arrives while operator answers "y"
        def answer_and_enqueue(prompt: str) -> str:
            if "重启" in prompt:
                req_file.write_text("collect\n", encoding="utf-8")
            return "y"

        restart_called = False

        def runner_no_restart(cmd, **_kw):
            nonlocal restart_called
            if "restart" in cmd:
                restart_called = True
            return subprocess.CompletedProcess(cmd, 0, "active\n", "")

        out_race = io.StringIO()
        with mock.patch("sys.stdin.isatty", return_value=True), redirect_stdout(out_race):
            rc = self.hotfix.main(
                [f"{new_coll}:monitor/switch-collection-worker.py"],
                http_root=self.http_root,
                state_root=self.state_root,
                input_fn=answer_and_enqueue,
                command_runner=runner_no_restart,
            )
        self.assertEqual(0, rc)
        self.assertFalse(restart_called)
        self.assertIn("等待重启", out_race.getvalue())
        self.assertEqual("collect\n", req_file.read_text(encoding="utf-8"))

        # Completed hotfix batch -> http-doctor reports interrupted_hotfix == OK
        doc_rep = self.doctor.inspect_health(
            self.http_root,
            state_root=self.state_root,
            finish_state_root=self.base / "no-finish",
            legacy_web_root=self.base / "no-www",
        )
        self.assertEqual("OK", doc_rep["deployment"]["interrupted_hotfix"]["status"])

        # Tier 3 generator hotfix with valid matching load_record_store receipt replays 11-load.py when confirmed
        rel_bytes = json.dumps({
            "schema_version": 2,
            "project": "2099-example-site",
            "release_id": "b" * 20,
            "inputs": {
                "global": hashlib.sha256((self.proj / "01-global.yaml").read_bytes()).hexdigest(),
                "devices": hashlib.sha256((self.proj / "02-devices_config.csv").read_bytes()).hexdigest(),
                "subnet": hashlib.sha256((self.proj / "02-dhcp-subnet_config.csv").read_bytes()).hexdigest(),
            },
        }).encode("utf-8")
        (self.proj / "99-output-ztp/current-release.json").write_bytes(rel_bytes)
        (self.proj / "99-output-ztp/load-records/current_success.json").write_text(
            json.dumps({
                "schema_version": 1,
                "project": "2099-example-site",
                "result": "committed_serving",
                "release_manifest_sha256": hashlib.sha256(rel_bytes).hexdigest(),
                "invocation": {"argv": ["2099-example-site", "--deployment-scope", "prod"]},
            }),
            encoding="utf-8",
        )
        new_dhcp = stage / "c1-generate_dhcp.py"
        new_dhcp.write_text("#!/usr/bin/env python3\n# dhcp-v2\n", encoding="utf-8")
        replayed_cmds: list[list[str]] = []

        def capture_load(cmd, **_kw):
            replayed_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        out_t3 = io.StringIO()
        with mock.patch("sys.stdin.isatty", return_value=True), redirect_stdout(out_t3):
            self.assertEqual(
                0,
                self.hotfix.main(
                    [f"{new_dhcp}:ztp/config/isc-dhcp-server/c1-generate_dhcp.py"],
                    http_root=self.http_root,
                    state_root=self.state_root,
                    input_fn=lambda _p: "y",
                    command_runner=capture_load,
                ),
            )
        self.assertEqual(1, len(replayed_cmds))
        self.assertIn("2099-example-site", replayed_cmds[0])
        self.assertIn("--deployment-scope", replayed_cmds[0])

    def test_doctor_permission_denied_reports_unknown_never_ok(self) -> None:
        rel_bytes = json.dumps({
            "schema_version": 2,
            "project": "2099-example-site",
            "release_id": "c" * 20,
            "inputs": {
                "global": hashlib.sha256((self.proj / "01-global.yaml").read_bytes()).hexdigest(),
                "devices": hashlib.sha256((self.proj / "02-devices_config.csv").read_bytes()).hexdigest(),
                "subnet": hashlib.sha256((self.proj / "02-dhcp-subnet_config.csv").read_bytes()).hexdigest(),
            },
        }).encode("utf-8")
        (self.proj / "99-output-ztp/current-release.json").write_bytes(rel_bytes)
        secret_rec = self.proj / "99-output-ztp/load-records/current_success.json"
        secret_rec.write_text("{}\n", encoding="utf-8")
        lock_file = self.http_root / ".deployment.lock"
        lock_file.write_bytes(b"")

        orig_open = Path.open
        orig_os_open = os.open

        def deny_rec_open(self_path: Path, *a, **kw):
            if self_path == secret_rec:
                raise PermissionError(13, "Permission denied", str(self_path))
            return orig_open(self_path, *a, **kw)

        def deny_lock_os_open(path, flags, *a, **kw):
            if Path(path) == lock_file:
                raise PermissionError(13, "Permission denied", str(path))
            return orig_os_open(path, flags, *a, **kw)

        with mock.patch.dict(os.environ, {operator_identity.DEPLOYMENT_LOCK_ENV: str(lock_file)}), \
                mock.patch.object(Path, "open", deny_rec_open), \
                mock.patch("os.open", side_effect=deny_lock_os_open):
            rep = self.doctor.inspect_health(
                self.http_root,
                state_root=self.state_root,
                finish_state_root=self.base / "no-finish",
                legacy_web_root=self.base / "no-www",
                command_runner=lambda *a, **kw: (_ for _ in ()).throw(PermissionError("bus denied")),
            )
        self.assertEqual("UNKNOWN", rep["deployment"]["load_receipt"]["status"])
        self.assertEqual("UNKNOWN", rep["deployment_lock"]["status"])
        self.assertEqual("UNKNOWN", rep["services"]["apache2"]["status"])
        self.assertEqual("UNKNOWN", rep["services"]["isc_dhcp_server"]["status"])

        # Human output renders [UNKNOWN] badges cleanly
        out_txt = io.StringIO()
        with redirect_stdout(out_txt):
            self.doctor.main(
                [],
                http_root=self.http_root,
                state_root=self.state_root,
                finish_state_root=self.base / "no-finish",
                legacy_web_root=self.base / "no-www",
            )
        self.assertIn("HTTP-ZTP Doctor", out_txt.getvalue())


if __name__ == "__main__":
    unittest.main()
