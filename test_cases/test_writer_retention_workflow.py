#!/usr/bin/env python3
"""N11/N23 retention: manual-ztp run directories and the worker collection-cycle ledger.

Expectations come from the v3.1.10 guide WP-4 (tag guide-v3.1.10-approved-r1063,
lines 439-467) and OD-1 as executed by default under 04 Q-122 (guide :281,
:905): keep the newest 48 rounds per project/slot, and keep the current, the
last successful and the referenced groups forever; manual-ztp run directories
keep the newest 48 runs per operation directory.  N11-O1 (a) (guide :119): the
writer prunes once after it has created this round's directory, while it still
holds its original lock.  All data here is synthetic.
"""

from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import argparse
import fcntl
import hashlib
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from test_cases import test_collection_cycle_persistence as PERSISTENCE
from test_cases.test_collection_v2_emitter_contract import EMITTER
from tools.project_contract import summarize_collection_cycle_results


ROOT = Path(__file__).resolve().parents[1]
WORKER = PERSISTENCE.WORKER
SUMMARY_TIME = datetime(2026, 11, 1, 0, 0, tzinfo=timezone(timedelta(hours=8)))
SOURCES = {
    "manual-trigger": ("ztp", "manual_cli"),
    "manual-reset": ("reset", "manual_reset_cli"),
    "manual-config-sync": ("replace-config", "manual_config_sync_cli"),
}


def _load(name: str, path: Path, *, register: bool = False):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    if register:
        sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if register:
            sys.modules.pop(name, None)
    return module


MANUAL = _load("n11_retention_manual_ztp", ROOT / "ztp/manual-ztp.py")
MANUAL_WORKER = _load("n11_retention_manual_worker", ROOT / "monitor/manual-ztp-worker.py")
ZTP_MONITOR = _load(
    "n11_retention_ztp_monitor", ROOT / "DAY0-Prepare/12-ztp-monitor.py", register=True,
)


def worker_execute_timeout_default() -> int:
    """The --timeout monitor/manual-ztp-worker.py::execute runs with when no launcher passes one."""
    return MANUAL_WORKER.parser().parse_args(["--scope", "prod"]).timeout


def at(minute: int) -> str:
    return (SUMMARY_TIME + timedelta(minutes=minute)).isoformat(timespec="seconds")


def write_run(project: Path, operation_dir: str, name: str, *, host: str, state: str,
              minute: int, operation_id: str = "", project_name: str = "",
              mtime_minute: int | None = None) -> Path:
    """One manual-ztp run directory shaped like manual-ztp.py::main writes it."""
    operation, source = SOURCES[operation_dir]
    run = project / "99-output-ztp" / operation_dir / name
    (run / host).mkdir(parents=True)
    operation_id = operation_id or f"cli:{project.name}:{name}"
    trigger_id = f"{operation_id}:{host}"
    stamp = at(minute)
    result = {
        "hostname": host, "state": "triggered" if state == "triggered" else "failed",
        "operation_id": operation_id, "trigger_id": trigger_id,
        "trigger_source": source, "operation": operation,
        "effective_operation": operation, "started_at": stamp,
        "command_started_at": stamp, "finished_at": stamp,
    }
    summary = {
        "project": project_name or project.name, "selectors": [host],
        "requested_type": "", "trigger_source": source,
        "requested_operation": operation, "operation": operation,
        "effective_operation": operation, "operation_id": operation_id,
        "state": state, "requested_at": stamp, "generated_at": stamp,
        "targets": [{
            "hostname": host, "type": "eth", "trigger_id": trigger_id,
            "effective_operation": operation,
        }],
        "preflight": [],
        "results": [result] if state in {"triggered", "failed"} else [],
    }
    (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    if state == "triggered":
        (run / host / "result.json").write_text(json.dumps(result), encoding="utf-8")
    if mtime_minute is not None:
        # Directory names and mtimes deliberately disagree with the trusted terminal time.
        epoch = (SUMMARY_TIME + timedelta(minutes=mtime_minute)).timestamp()
        for path in (run / "summary.json", run):
            os.utime(path, (epoch, epoch))
    return run


def current_run(project: Path, operation_dir: str, host: str = "EXAMPLE-Leaf01") -> Path:
    return write_run(project, operation_dir, "current", host=host, state="preflight", minute=10_000)


class _ManualBase(unittest.TestCase):
    def api(self, name: str):
        self.assertTrue(
            hasattr(MANUAL, name),
            f"ztp/manual-ztp.py must define the WP-4 retention API {name}",
        )
        return getattr(MANUAL, name)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.project = Path(self.directory.name).resolve() / "proj-alpha"
        self.project.mkdir()
        self._own_lock = None

    def own_lock(self) -> tuple:
        # One held device lock per test, as one manual-ztp run holds it across its pass.
        if self._own_lock is None:
            self._own_lock = self.hold_own_lock()
        return self._own_lock

    def hold_own_lock(self, host: str = "EXAMPLE-Leaf01") -> tuple:
        descriptor = MANUAL.acquire_operation_lock(self.project / "99-output-ztp", host)
        self.addCleanup(os.close, descriptor)
        return descriptor, self.project / "99-output-ztp/.manual-operation-locks" / f"{host}.lock"

    def prune(self, operation_dir: str, current: Path, held_lock=None, now=None):
        prune = self.api("prune_operation_runs")
        if now is None:
            return prune(self.project, operation_dir, current, held_lock or self.own_lock())
        self.assertIn(
            "now", inspect.signature(prune).parameters,
            "prune_operation_runs must take the trash grace clock now= (review F1)",
        )
        return prune(self.project, operation_dir, current, held_lock or self.own_lock(),
                     now=now)

    def grace(self) -> int:
        return self.api("MANUAL_RUN_TRASH_GRACE_SECONDS")


class ManualRunRetentionTests(_ManualBase):
    def test_od1_value_is_48_runs_per_operation_directory(self):
        # guide :281 OD-1 default executed (04 Q-122): newest 48 per operation directory.
        self.assertEqual(48, self.api("MANUAL_RUN_RETENTION"))

    def test_threshold_two_sides_by_trusted_terminal_time_not_name_or_mtime(self):
        for count, removed in ((48, set()), (49, {"run-0999"})):
            with self.subTest(count=count):
                self.setUp()
                runs = {}
                for index in range(count):
                    # The oldest terminal time has the newest name and mtime.
                    name = f"run-{999 - index:04d}"
                    runs[name] = write_run(
                        self.project, "manual-trigger", name, host="EXAMPLE-Leaf03",
                        state="failed", minute=index, mtime_minute=5000 - index,
                    )
                current = current_run(self.project, "manual-trigger")
                self.prune("manual-trigger", current)
                gone = {name for name, path in runs.items() if not path.exists()}
                self.assertEqual(removed, gone)
                self.assertTrue((current / "summary.json").is_file())

    def test_same_terminal_time_at_the_boundary_keeps_every_tied_run(self):
        runs = [
            write_run(self.project, "manual-trigger", f"run-{index:04d}",
                      host="EXAMPLE-Leaf03", state="failed", minute=max(index, 1))
            for index in range(49)
        ]
        current = current_run(self.project, "manual-trigger")
        self.prune("manual-trigger", current)
        self.assertTrue(all(path.is_dir() for path in runs))

    def test_active_unknown_foreign_linked_current_and_last_success_are_kept(self):
        outside = Path(self.directory.name).resolve() / "outside-run"
        outside.mkdir()
        (outside / "summary.json").write_text("{}", encoding="utf-8")
        active = write_run(self.project, "manual-reset", "active", host="EXAMPLE-Leaf07",
                           state="running", minute=0)
        unreadable = write_run(self.project, "manual-reset", "unreadable",
                               host="EXAMPLE-Leaf07", state="failed", minute=1)
        (unreadable / "summary.json").write_text("{not json", encoding="utf-8")
        foreign = write_run(self.project, "manual-reset", "foreign", host="EXAMPLE-Leaf07",
                            state="failed", minute=2, project_name="proj-beta")
        last_success = write_run(self.project, "manual-reset", "leaf04-success",
                                 host="EXAMPLE-Leaf04", state="triggered", minute=3)
        leaf04_current = write_run(self.project, "manual-reset", "leaf04-latest",
                                   host="EXAMPLE-Leaf04", state="failed", minute=4)
        old_failed = write_run(self.project, "manual-reset", "leaf03-old",
                               host="EXAMPLE-Leaf03", state="failed", minute=5)
        link = self.project / "99-output-ztp/manual-reset/linked"
        link.symlink_to(outside, target_is_directory=True)
        # Review S7: Leaf07 also has a newer terminal run, so its old active, unreadable and
        # foreign runs are kept by their own rules, not as the device's newest run.
        write_run(self.project, "manual-reset", "leaf07-latest", host="EXAMPLE-Leaf07",
                  state="failed", minute=1000)
        for index in range(60):
            write_run(self.project, "manual-reset", f"fill-{index:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=100 + index)
        current = current_run(self.project, "manual-reset")
        self.prune("manual-reset", current)
        for kept in (active, unreadable, foreign, last_success, leaf04_current, current):
            self.assertTrue(kept.is_dir(), kept.name)
        self.assertTrue(link.is_symlink())
        self.assertTrue((outside / "summary.json").is_file())
        self.assertFalse(old_failed.exists())
        self.assertFalse((self.project / "99-output-ztp/manual-reset/fill-000").exists())
        self.assertFalse((self.project / "99-output-ztp/manual-reset/fill-012").exists())
        self.assertTrue((self.project / "99-output-ztp/manual-reset/fill-013").is_dir())

    def test_run_referenced_by_current_config_sync_authority_is_kept(self):
        root = self.project / "99-output-ztp/manual-config-sync"
        MANUAL.config_sync_authority.begin(
            root, "EXAMPLE-Leaf05", "op-referenced", "op-referenced:EXAMPLE-Leaf05",
            "manual_config_sync_cli",
        )
        referenced = write_run(self.project, "manual-config-sync", "referenced",
                               host="EXAMPLE-Leaf05", state="failed", minute=0,
                               operation_id="op-referenced")
        unreferenced = write_run(self.project, "manual-config-sync", "unreferenced",
                                 host="EXAMPLE-Leaf05", state="failed", minute=1)
        write_run(self.project, "manual-config-sync", "leaf05-preview", host="EXAMPLE-Leaf05",
                  state="preview_ready", minute=200)
        for index in range(60):
            write_run(self.project, "manual-config-sync", f"fill-{index:03d}",
                      host="EXAMPLE-Leaf03", state="failed", minute=100 + index)
        current = current_run(self.project, "manual-config-sync")
        self.prune("manual-config-sync", current)
        self.assertTrue((referenced / "summary.json").is_file())
        self.assertFalse(unreferenced.exists())
        self.assertTrue((root / ".authority").is_dir())

    def test_run_of_a_host_with_a_live_operation_lock_is_not_touched(self):
        old = write_run(self.project, "manual-trigger", "leaf06-old", host="EXAMPLE-Leaf06",
                        state="failed", minute=0)
        write_run(self.project, "manual-trigger", "leaf06-new", host="EXAMPLE-Leaf06",
                  state="failed", minute=500)
        for index in range(60):
            write_run(self.project, "manual-trigger", f"fill-{index:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=100 + index)
        current = current_run(self.project, "manual-trigger")
        own = self.hold_own_lock()
        other = os.open(
            self.project / "99-output-ztp/.manual-operation-locks/EXAMPLE-Leaf06.lock",
            os.O_RDWR | os.O_CREAT, 0o644,
        )
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.prune("manual-trigger", current, own)
            self.assertTrue(old.is_dir())
        finally:
            os.close(other)
        self.prune("manual-trigger", current, own)
        self.assertFalse(old.exists())

    def test_lost_lock_or_swapped_directory_deletes_nothing(self):
        for index in range(60):
            write_run(self.project, "manual-trigger", f"fill-{index:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=index)
        current = current_run(self.project, "manual-trigger")
        before = sorted(p.name for p in (self.project / "99-output-ztp/manual-trigger").iterdir())
        own = self.hold_own_lock()
        stranger = os.open(self.project / "stranger.lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, stranger)
        self.prune("manual-trigger", current, (stranger, own[1]))
        after = sorted(p.name for p in (self.project / "99-output-ztp/manual-trigger").iterdir())
        self.assertEqual(before, [name for name in after if not name.startswith(".")])

        select = self.api("select_operation_runs")
        remove = self.api("remove_operation_runs")
        selection = select(self.project, "manual-trigger", current)
        victim = self.project / "99-output-ztp/manual-trigger/fill-000"
        self.assertIn(victim, selection["remove"])
        victim.rename(self.project / "moved-away")
        victim.mkdir()
        (victim / "keep.txt").write_text("swapped in\n", encoding="utf-8")
        # A same-named replacement with its own summary: only the identity recheck saves it.
        (victim / "summary.json").write_bytes(
            (self.project / "moved-away/summary.json").read_bytes()
        )
        remove(self.project, "manual-trigger", selection, own)
        self.assertTrue((victim / "keep.txt").is_file())
        self.assertFalse((self.project / "99-output-ztp/manual-trigger/fill-001").exists())

    def test_partial_failure_is_recorded_and_the_next_prune_finishes(self):
        # Round 2 (review F1): a moved run is freed only after the trash grace; the failure
        # injected here is the final removal, retried by the next pass.
        for index in range(50):
            write_run(self.project, "manual-trigger", f"fill-{index:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=index)
        current = current_run(self.project, "manual-trigger")
        own = self.hold_own_lock()
        start = 1_800_000_000.0
        self.prune("manual-trigger", current, own, now=start)
        base = self.project / "99-output-ztp/manual-trigger"
        self.assertFalse((base / "fill-000").exists())
        real = MANUAL.shutil.rmtree
        calls = []

        def failing(path, *args, **kwargs):
            calls.append(path)
            if len(calls) == 1:
                raise OSError("injected rmtree failure")
            return real(path, *args, **kwargs)

        later = start + self.grace() + 1
        with mock.patch.object(MANUAL.shutil, "rmtree", side_effect=failing):
            report = self.prune("manual-trigger", current, own, now=later)
        self.assertTrue(report["errors"])
        report_file = base / ".retention-report.json"
        self.assertTrue(json.loads(report_file.read_text(encoding="utf-8"))["errors"])
        self.prune("manual-trigger", current, own, now=later)
        self.assertEqual([], sorted((base / ".retention-trash").iterdir()))


class ManualRetentionReviewTests(_ManualBase):
    """Independent review of N11 (review-3110-N11.txt): F1, S1, S2, S3, S5."""

    def snapshot_like_web_execute(self, base: Path) -> set:
        # monitor/manual-ztp-worker.py::execute takes exactly these identities before its child.
        paths = [*base.glob("*/*/result.json"), *base.glob("*/summary.json")]
        return {
            identity for path in paths
            if (identity := MANUAL_WORKER._config_sync_file_identity(path)) is not None
        }

    def allocated(self, base: Path) -> set:
        found = set()
        for directory, _dirs, files in os.walk(base):
            for name in files:
                info = os.lstat(os.path.join(directory, name))
                found.add((info.st_dev, info.st_ino))
        return found

    def test_f1_receipt_inodes_seen_by_a_web_execute_stay_allocated_through_the_grace(self):
        # Review F1: from the web execute snapshot until accepted_result has read, no inode in
        # that snapshot may be freed, or a new receipt could reuse it and be excluded.
        for index in range(60):
            write_run(self.project, "manual-config-sync", f"fill-{index:03d}",
                      host="EXAMPLE-Leaf03", state="triggered", minute=index)
        base = self.project / "99-output-ztp/manual-config-sync"
        snapshot = self.snapshot_like_web_execute(base)
        self.assertEqual(120, len(snapshot))
        current = current_run(self.project, "manual-config-sync")
        self.prune("manual-config-sync", current)
        self.assertFalse((base / "fill-000").exists())
        self.assertLessEqual(snapshot, self.allocated(base))
        self.assertEqual(set(), self.snapshot_like_web_execute(base) - snapshot - {
            MANUAL_WORKER._config_sync_file_identity(current / "summary.json")})

    def test_f1_moved_runs_are_freed_only_after_the_grace(self):
        for index in range(60):
            write_run(self.project, "manual-config-sync", f"fill-{index:03d}",
                      host="EXAMPLE-Leaf03", state="triggered", minute=index)
        base = self.project / "99-output-ztp/manual-config-sync"
        current = current_run(self.project, "manual-config-sync")
        start = 1_800_000_000.0
        self.prune("manual-config-sync", current, now=start)
        trash = base / ".retention-trash"
        self.assertTrue((trash / "fill-000").is_dir())
        # Review S-R2-3: the grace must exceed the web execute command timeout the worker runs with.
        self.assertGreaterEqual(self.grace(), 2 * worker_execute_timeout_default())
        self.prune("manual-config-sync", current, now=start + self.grace() - 1)
        self.assertTrue((trash / "fill-000").is_dir())
        self.prune("manual-config-sync", current, now=start + self.grace())
        self.assertFalse((trash / "fill-000").exists())

    def moved_once(self) -> tuple:
        for index in range(50):
            write_run(self.project, "manual-trigger", f"fill-{index:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=index)
        current = current_run(self.project, "manual-trigger")
        start = 1_800_000_000.0
        self.prune("manual-trigger", current, now=start)
        trash = self.project / "99-output-ztp/manual-trigger/.retention-trash"
        self.assertTrue((trash / "fill-000").is_dir())
        return current, trash, start + self.grace() + 1

    def test_s_r2_2_marker_whose_dev_ino_disagree_is_not_removed(self):
        current, trash, later = self.moved_once()
        marker = trash / "fill-000.retention.json"
        record = json.loads(marker.read_text(encoding="utf-8"))
        record["ino"] = record["ino"] + 1
        marker.write_text(json.dumps(record), encoding="utf-8")
        self.prune("manual-trigger", current, now=later)
        self.assertTrue((trash / "fill-000").is_dir())
        self.assertFalse((trash / "fill-001").exists())

    def test_s_r2_2_trash_that_is_not_0700_is_skipped_whole(self):
        current, trash, later = self.moved_once()
        os.chmod(trash, 0o755)
        report = self.prune("manual-trigger", current, now=later)
        self.assertTrue((trash / "fill-000").is_dir())
        self.assertTrue((trash / "fill-001").is_dir())
        self.assertTrue(report["errors"])

    def test_s_r2_3_launchers_run_the_worker_with_its_default_execute_timeout(self):
        # N11-13 premise: both Native (11-load.py) and Docker (docker/entrypoint.py) start manual-ztp-worker.py without --timeout.
        load = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        start = load.index('str(MANUAL_ZTP_WORKER), "--scope", scope]')
        command = load[load.rindex("\n", 0, start):load.index("\n", start)]
        self.assertIn("command = [sys.executable", command)
        self.assertNotIn("--timeout", command)
        entrypoint = (ROOT / "docker/entrypoint.py").read_text(encoding="utf-8")
        start = entrypoint.index('elif service_name == "manual-ztp":')
        spec = entrypoint[start:entrypoint.index("else:", start)]
        self.assertIn('"monitor/manual-ztp-worker.py"', spec)
        self.assertIn('"--scope", scope', spec)
        self.assertNotIn("--timeout", spec)
        self.assertLess(worker_execute_timeout_default(), self.grace())

    def test_s3_unrecognised_trash_entries_are_never_removed(self):
        base = self.project / "99-output-ztp/manual-trigger"
        trash = base / ".retention-trash"
        (trash / "planted").mkdir(parents=True)
        os.chmod(trash, 0o700)
        (trash / "planted/keep.txt").write_text("not ours\n", encoding="utf-8")
        for index in range(50):
            write_run(self.project, "manual-trigger", f"fill-{index:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=index)
        current = current_run(self.project, "manual-trigger")
        self.prune("manual-trigger", current)
        if "now" in inspect.signature(MANUAL.prune_operation_runs).parameters:
            self.prune("manual-trigger", current, now=4_000_000_000.0)
        self.assertTrue((trash / "planted/keep.txt").is_file())

    def test_s1_malformed_old_summary_fields_are_kept_without_raising(self):
        odd = write_run(self.project, "manual-trigger", "odd", host="EXAMPLE-Leaf03",
                        state="failed", minute=0)
        summary = json.loads((odd / "summary.json").read_text(encoding="utf-8"))
        summary["trigger_source"] = ["manual_cli"]
        summary["state"] = {"failed": True}
        (odd / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
        for index in range(60):
            write_run(self.project, "manual-trigger", f"fill-{index:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=100 + index)
        current = current_run(self.project, "manual-trigger")
        try:
            self.prune("manual-trigger", current)
        except TypeError as exc:
            self.fail(f"a malformed old summary must be kept, not raise: {exc}")
        self.assertTrue(odd.is_dir())

    def test_s2_unreadable_authority_keeps_every_run_of_that_device(self):
        root = self.project / "99-output-ztp/manual-config-sync"
        MANUAL.config_sync_authority.begin(
            root, "EXAMPLE-Leaf05", "op-current", "op-current:EXAMPLE-Leaf05",
            "manual_config_sync_cli",
        )
        old = [write_run(self.project, "manual-config-sync", f"leaf05-{index}",
                         host="EXAMPLE-Leaf05", state="failed", minute=index)
               for index in range(3)]
        for index in range(60):
            write_run(self.project, "manual-config-sync", f"fill-{index:03d}",
                      host="EXAMPLE-Leaf03", state="failed", minute=100 + index)
        current = current_run(self.project, "manual-config-sync")
        writer = os.open(root / ".authority/example-leaf05.lock", os.O_RDWR)
        self.addCleanup(os.close, writer)
        fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.prune("manual-config-sync", current)
        self.assertTrue(all(path.is_dir() for path in old))
        self.assertFalse((root / "fill-000").exists())

    def test_s5_a_backlog_is_moved_at_most_48_runs_per_pass(self):
        for index in range(150):
            write_run(self.project, "manual-trigger", f"fill-{index:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=index)
        current = current_run(self.project, "manual-trigger")
        base = self.project / "99-output-ztp/manual-trigger"
        self.prune("manual-trigger", current)
        self.assertFalse((base / "fill-047").exists())
        self.assertTrue((base / "fill-048").is_dir())
        self.prune("manual-trigger", current)
        self.assertFalse((base / "fill-095").exists())
        self.assertTrue((base / "fill-096").is_dir())


class ManualZtpRetentionWorkflowTests(_ManualBase):
    """manual-ztp main → new run → prune → worker and ZTP-monitor readers (WP-4 先写的测试)."""

    def run_main_preview(self, host: str = "EXAMPLE-Leaf01") -> int:
        device = {
            "hostname": host, "type": "eth", "ip": "192.0.2.11",
            "mac": "02:00:00:00:00:11", "mac_plain": "020000000011",
        }
        evidence = {"hostname": host, "transport_ip": "192.0.2.11", "interface": "eth0"}
        with ExitStack() as stack:
            for name, value in (
                ("apply_sudo_policy", lambda _args: None),
                ("resolve_project", lambda _value: self.project),
                ("acquire_deployment_lock", lambda: None),
                ("read_devices", lambda *_a, **_k: [device]),
                ("select_devices", lambda devices, *_a: devices),
                ("validate_host_key_refresh_policy", lambda *_a: None),
                ("dedicated_yaml_ready", lambda *_a, **_k: (True, "")),
                ("SshClient", mock.Mock()),
                ("preflight_one", lambda *_a, **_k: dict(evidence)),
                ("display_preflight_diff", lambda *_a: None),
            ):
                stack.enter_context(mock.patch.object(MANUAL, name, value))
            stack.enter_context(mock.patch("sys.stdout", io.StringIO()))
            return MANUAL.main([
                host, "--operation", "reset", "-p", str(self.project),
                "--non-interactive", "--yes", "--preflight-only",
            ])

    def readers(self) -> tuple:
        with mock.patch.object(MANUAL_WORKER, "active_project", return_value=self.project):
            operations = MANUAL_WORKER.latest_cli_operations()
        markers = ZTP_MONITOR.latest_manual_trigger_markers(self.project / "99-output-ztp")
        return operations, markers

    def test_new_run_prunes_and_readers_still_get_the_correct_latest_results(self):
        leaf02 = write_run(self.project, "manual-reset", "z-leaf02", host="EXAMPLE-Leaf02",
                           state="triggered", minute=0)
        leaf03_success = write_run(self.project, "manual-reset", "y-leaf03", host="EXAMPLE-Leaf03",
                                   state="triggered", minute=1)
        expired = write_run(self.project, "manual-reset", "x-leaf03", host="EXAMPLE-Leaf03",
                            state="failed", minute=2)
        for minute in range(3, 51):
            write_run(self.project, "manual-reset", f"fill-{minute:03d}", host="EXAMPLE-Leaf03",
                      state="failed", minute=minute)
        before_operations, before_markers = self.readers()
        self.assertEqual(0, self.run_main_preview())
        after_operations, after_markers = self.readers()
        self.assertFalse(expired.exists())
        self.assertTrue(leaf02.is_dir())
        self.assertTrue(leaf03_success.is_dir())
        for host in ("example-leaf02", "example-leaf03"):
            self.assertEqual(before_operations[host], after_operations[host])
        self.assertEqual(before_markers, after_markers)
        self.assertIn("example-leaf01", after_operations)


def cycle_store(stack: ExitStack, status_dir: Path, project: str = PERSISTENCE.PROJECT_IDENTITY):
    gate = stack.enter_context(WORKER.CollectionGate(
        project, PERSISTENCE.SCOPE, status_dir=status_dir,
        enforce_cooldown=False, lane="collection",
    ))
    return WORKER.CollectionCycleStore(gate=gate, source=PERSISTENCE.SOURCE)


def dead(_binding):
    return "dead"


def run_cycles(store, outcomes) -> list[dict]:
    """Allocate one round per outcome; 'success' completes, 'crash' is reconciled by the next."""
    starts = []
    for outcome in outcomes:
        start = store.allocate_start(process_inspector=dead)
        starts.append(start)
        artifact = store.status_dir / "artifacts" / f"{start['sequence']:020d}" / "inputs"
        artifact.mkdir(parents=True)
        (artifact / "ethernet-prod.csv").write_text("hostname\n", encoding="utf-8")
        store.publish_launch(
            start, pid=4321, boot_id="fixture-boot", process_start_time="9000",
            argv=["collector"], context={"scope": PERSISTENCE.SCOPE},
            credential_argv_positions=(), credential_context_names=(),
        )
        if outcome == "success":
            store.publish_completion(start, PERSISTENCE.successful_cycle_result(start))
    return starts


def publish_launch(store, start) -> None:
    store.publish_launch(
        start, pid=4321, boot_id="fixture-boot", process_start_time="9000",
        argv=["collector"], context={"scope": PERSISTENCE.SCOPE},
        credential_argv_positions=(), credential_context_names=(),
    )


def partial_cycle_result(start: dict) -> dict:
    """A successful but nonqualifying round: one slot partial (succeeded 1 of 2)."""
    result = PERSISTENCE.successful_cycle_result(start)
    children = [dict(item["child_result"]) for item in result["outcomes"]]
    children[0].update({
        "state": "partial", "planned": 2, "succeeded": 1, "failed_count": 1,
        "failed_devices": [{
            "hostname": "leaf02", "operations": ["collection"], "reason": "unreachable",
        }],
    })
    summary = summarize_collection_cycle_results(
        PERSISTENCE.cycle_identity(start), children,
        html_annotation={"attempted": True, "state": "success", "error_sha256": None},
    )
    assert summary["qualifying"] is False
    outcomes = [dict(item, child_result=child) for item, child in zip(result["outcomes"], children)]
    return {"identity": result["identity"], "outcomes": outcomes, "summary": summary}


def present(store, sequence: int) -> bool:
    record = store.records_dir / f"{sequence:020d}.start.json"
    artifact = store.status_dir / "artifacts" / f"{sequence:020d}"
    return record.exists() or artifact.exists()


class CollectionCycleRetentionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.status_dir = self.root / "monitor/status"

    def test_od1_value_is_48_rounds(self):
        self.assertEqual(48, getattr(WORKER, "COLLECTION_CYCLE_RETENTION_ROUNDS", None))

    def test_threshold_two_sides_by_round_sequence(self):
        store = cycle_store(self.stack, self.status_dir)
        run_cycles(store, ["success"] * 48 + ["current"])
        # 48 completed rounds and the current one: nothing to prune yet.
        self.assertTrue(present(store, 1))
        run_cycles(store, ["current"])
        self.assertFalse(present(store, 1))
        self.assertTrue(present(store, 2))
        self.assertTrue(present(store, 50))

    def test_last_success_survives_failures_and_failures_beyond_the_window_go(self):
        store = cycle_store(self.stack, self.status_dir)
        run_cycles(store, ["success"] + ["crash"] * 55)
        self.assertTrue(present(store, 1))
        for sequence in range(2, 8):
            self.assertFalse(present(store, sequence), sequence)
        for sequence in range(8, 57):
            self.assertTrue(present(store, sequence), sequence)
        # The chain still admits the next round after pruning.
        start = run_cycles(store, ["current"])[0]
        self.assertEqual(57, start["sequence"])

    def test_other_projects_are_never_touched(self):
        other_stack = ExitStack()
        self.addCleanup(other_stack.close)
        other = cycle_store(other_stack, self.status_dir, PERSISTENCE.OTHER_PROJECT_IDENTITY)
        run_cycles(other, ["success"] * 3)
        other_stack.close()
        before = PERSISTENCE.snapshot_tree(other.status_dir)
        store = cycle_store(self.stack, self.status_dir)
        run_cycles(store, ["crash"] * 60)
        self.assertFalse(present(store, 1))
        self.assertEqual(before, PERSISTENCE.snapshot_tree(other.status_dir))

    def test_lost_gate_deletes_nothing(self):
        stack = ExitStack()
        store = cycle_store(stack, self.status_dir)
        run_cycles(store, ["crash"] * 52)
        before = PERSISTENCE.snapshot_tree(store.status_dir)
        stack.close()
        self.assertTrue(hasattr(store, "prune_retained"), "worker must define prune_retained")
        with self.assertRaises(WORKER.CollectionCycleHoldError):
            store.prune_retained()
        self.assertEqual(before, PERSISTENCE.snapshot_tree(store.status_dir))

    def test_linked_artifact_is_not_followed_and_its_round_is_kept(self):
        store = cycle_store(self.stack, self.status_dir)
        run_cycles(store, ["crash"] * 10)
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("outside\n", encoding="utf-8")
        artifact = store.status_dir / "artifacts" / f"{1:020d}"
        shutil.rmtree(artifact)
        artifact.symlink_to(outside, target_is_directory=True)
        run_cycles(store, ["crash"] * 50)
        self.assertTrue((outside / "keep.txt").is_file())
        self.assertTrue((store.records_dir / f"{1:020d}.start.json").is_file())
        self.assertFalse(present(store, 2))

    def test_partial_failure_is_recorded_and_finished_by_the_next_round(self):
        store = cycle_store(self.stack, self.status_dir)
        run_cycles(store, ["crash"] * 49)
        self.assertTrue(hasattr(WORKER, "shutil"), "worker must remove artifacts with shutil")
        with mock.patch.object(WORKER.shutil, "rmtree", side_effect=OSError("injected")):
            run_cycles(store, ["current"])
        report = json.loads((store.status_dir / "retention-report.json").read_text())
        self.assertTrue(report["errors"])
        self.assertTrue((store.status_dir / "artifacts" / f"{1:020d}").exists())
        run_cycles(store, ["current"])
        self.assertFalse(present(store, 1))
        self.assertFalse(present(store, 2))
        self.assertTrue(present(store, 3))

    def test_s2_last_success_and_last_qualifying_are_kept_separately(self):
        store = cycle_store(self.stack, self.status_dir)
        qualifying = store.allocate_start(process_inspector=dead)
        publish_launch(store, qualifying)
        store.publish_completion(qualifying, PERSISTENCE.successful_cycle_result(qualifying))
        partial = store.allocate_start(process_inspector=dead)
        publish_launch(store, partial)
        store.publish_completion(partial, partial_cycle_result(partial))
        run_cycles(store, ["crash"] * 55)
        self.assertEqual([PERSISTENCE.successful_cycle_summary(qualifying)],
                         store.qualifying_completions())
        self.assertTrue(present(store, 1))
        self.assertTrue(present(store, 2))
        self.assertFalse(present(store, 3))

    def test_s5_a_backlog_is_removed_at_most_48_rounds_per_round(self):
        store = cycle_store(self.stack, self.status_dir)
        with mock.patch.object(WORKER.CollectionCycleStore, "prune_retained", return_value=None):
            run_cycles(store, ["crash"] * 150)
        run_cycles(store, ["current"])
        self.assertFalse(present(store, 48))
        self.assertTrue(present(store, 49))
        run_cycles(store, ["current"])
        self.assertFalse(present(store, 96))
        self.assertTrue(present(store, 97))

    def test_a_missing_record_above_the_floor_still_holds(self):
        store = cycle_store(self.stack, self.status_dir)
        run_cycles(store, ["crash"] * 52)
        (store.records_dir / f"{20:020d}.launch.json").unlink()
        with self.assertRaises(WORKER.CollectionCycleHoldError):
            store.allocate_start(process_inspector=dead)

    def test_cron_collection_v2_reader_round_after_pruning(self):
        project = "/fixture-air-project"
        gate = self.stack.enter_context(WORKER.CollectionGate(
            project, "air", status_dir=self.status_dir, enforce_cooldown=False, lane="collection",
        ))
        store = WORKER.CollectionCycleStore(gate=gate)
        for _ in range(50):
            start = store.allocate_start(process_inspector=dead)
            store.publish_launch(
                start, pid=4321, boot_id="fixture-boot", process_start_time="9000",
                argv=["collector"], context={"scope": "air"},
                credential_argv_positions=(), credential_context_names=(),
            )
        identity = store.allocate_start(process_inspector=dead)
        self.assertEqual(51, identity["sequence"])
        self.assertFalse(present(store, 1))
        store.publish_launch(
            identity, pid=4321, boot_id="fixture-boot", process_start_time="9000",
            argv=["collector"], context={"scope": "air"},
            credential_argv_positions=(), credential_context_names=(),
        )
        slot = "ethernet/air"
        leaf = store.status_dir / "artifacts" / f"{identity['sequence']:020d}"
        sidecar = leaf / "ethernet-air"
        inventory = leaf / "inputs/ethernet-air.csv"
        inventory.parent.mkdir(parents=True)
        frozen = b"hostname,type,eth0_ip\nleaf-air,air,192.0.2.11\n"
        inventory.write_bytes(frozen)
        context = {
            "identity": identity, "source_slot": slot,
            "artifacts": {
                "evidence": str(sidecar / "evidence-manifest.json"),
                "envelope": str(sidecar / "identity-envelope.json"),
                "input_inventory": str(inventory),
            },
            "input_inventory_sha256": hashlib.sha256(frozen).hexdigest(),
        }
        context_path = self.root / "context.json"
        context_path.write_bytes(EMITTER.canonical(context))
        planned = self.root / "planned.txt"
        planned.write_text("leaf-air\n", encoding="utf-8")
        legacy = self.root / "legacy.txt"
        legacy.write_text(EMITTER.PREFIX + json.dumps({
            "schema_version": 1, "task": "switch_collection", "state": "success",
            "planned": 1, "succeeded": 1, "failed_count": 0, "failed_devices": [],
        }) + "\n", encoding="utf-8")
        info = self.root / "ethernet/monitor/eth-info/20260925-0315.tar.gz"
        info.parent.mkdir(parents=True)
        info.write_bytes(b"archive")
        args = argparse.Namespace(
            context_file=context_path, legacy_result_file=legacy, planned_file=planned,
            info=info, link=None, csv=None,
        )
        with mock.patch.object(EMITTER, "ROOT", self.root):
            child, evidence, envelope, sidecar_dir = EMITTER.build_result(args)
            EMITTER.publish(sidecar_dir, evidence, envelope)
        summary = summarize_collection_cycle_results(
            identity, [child], html_annotation={
                "attempted": False, "state": "not_attempted", "error_sha256": None,
            },
        )
        empty = {"sha256": hashlib.sha256(b"").hexdigest(), "size_bytes": 0}
        store.publish_completion(identity, {
            "identity": identity,
            "outcomes": [{
                "source_slot": slot, "outcome": "accepted", "child_result": child,
                "evidence": {"stdout": empty, "stderr": empty, "returncode": 0},
            }],
            "summary": summary,
        })
        self.assertEqual([summary], store.qualifying_completions())
        following = store.allocate_start(process_inspector=dead)
        self.assertEqual(52, following["sequence"])
        self.assertTrue((sidecar / "identity-envelope.json").is_file())
        self.assertFalse(present(store, 3))


if __name__ == "__main__":
    unittest.main()
