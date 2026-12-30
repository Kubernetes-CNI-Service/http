#!/usr/bin/env python3
"""Direct contract for collection-cycle parsing and lifecycle wrappers."""

from __future__ import annotations

import contextlib
import copy
import gzip
import hashlib
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile
import threading
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
MONITOR = ROOT / "monitor"
TOOLS = ROOT / "tools"
# R-039: the worker's bare-name gate import now resolves in monitor/tools/; ROOT/monitor itself is not
# kept on sys.path (it would merge monitor/tools into the repository tools namespace).
for path in (str(MONITOR / "tools"), str(TOOLS)):
    if path not in sys.path:
        sys.path.insert(0, path)

from project_contract import (
    COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS,
    COLLECTION_CYCLE_MAX_FAILED_DEVICES,
    COLLECTION_CYCLE_MAX_FAILED_DEVICE_TEXT_BYTES,
    YAML_BACKUP_FAILED_DEVICE_OPERATIONS,
    pointer_link_target,
)


def load_worker():
    spec = importlib.util.spec_from_file_location(
        "collection_cycle_worker_contract_target",
        MONITOR / "switch-collection-worker.py",
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


WORKER = load_worker()
PREFIX = "[HTTP_ZTP_TASK_RESULT] "
COLLECTION_OPERATIONS = COLLECTION_CYCLE_FAILED_DEVICE_OPERATIONS
BACKUP_OPERATIONS = YAML_BACKUP_FAILED_DEVICE_OPERATIONS
IDENTITY = {
    "project_key": hashlib.sha256(b"/fixture-project").hexdigest(),
    "run_token": "12345678123442348123456789abcdef",
    "scope": "prod",
    "sequence": 7,
    "source": "switch_collection",
}
IDENTITY["cycle_id"] = hashlib.sha256(json.dumps(
    IDENTITY, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
).encode("utf-8")).hexdigest()


def marker(payload: dict) -> str:
    return PREFIX + json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ) + "\n"


def legacy(*, state: str = "success") -> dict:
    if state == "failed":
        return {
            "schema_version": 1,
            "task": "switch_collection",
            "state": "failed",
            "planned": 1,
            "succeeded": 0,
            "failed_count": 1,
            "failed_devices": [{
                "hostname": "leaf01",
                "operation": "collection,ssh_prepare",
                "reason": "界" * 1024,
            }],
        }
    return {
        "schema_version": 1,
        "task": "switch_collection",
        "state": "success",
        "planned": 0,
        "succeeded": 0,
        "failed_count": 0,
        "failed_devices": [],
    }


def v2(slot: str) -> dict:
    return {
        "schema_version": 2,
        "task": "switch_collection",
        **IDENTITY,
        "source_slot": slot,
        "state": "success",
        "planned": 0,
        "succeeded": 0,
        "failed_count": 0,
        "failed_devices": [],
        "evidence": {
            "sha256": hashlib.sha256(b"evidence").hexdigest(),
            "size_bytes": len(b"evidence"),
        },
        "envelope": {
            "sha256": hashlib.sha256(b"envelope").hexdigest(),
            "size_bytes": len(b"envelope"),
        },
        "input_inventory_sha256": hashlib.sha256(b"inventory").hexdigest(),
    }


class CollectionCycleWorkerContractTests(unittest.TestCase):
    def test_run_interruptible_scopes_public_reader_and_preserves_parent_fd_custody(self):
        import errno
        import signal
        import stat
        from types import SimpleNamespace

        from test_cases.native_cpld_physical_io import owned_test_root

        # Standalone worker-boundary diagnostic. No cron, privilege transition,
        # auth transport, or deployment is involved. The existing common
        # reader's public jump map works on this exact pre-schema parent.
        observer = """
import errno, hashlib, json, os, stat, sys

def stamp(info):
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode))

tools, number, other, expected, excluded, digest, marker, value = sys.argv[1:]
fd, sentinel = int(number), int(other)
if min(fd, sentinel) < 3 or fd == sentinel or os.environ.get(marker) != value:
    raise SystemExit(31)
if stamp(os.fstat(fd)) != tuple(json.loads(expected)):
    raise SystemExit(32)
try:
    if stamp(os.fstat(sentinel)) == tuple(json.loads(excluded)):
        raise SystemExit(33)
except OSError as error:
    if error.errno != errno.EBADF:
        raise
sys.path.insert(0, tools)
import credentials_fd
packet = credentials_fd.read_credentials(fd, required=('jump_passwords',), optional=())
if hashlib.sha256(json.dumps(packet, sort_keys=True).encode()).hexdigest() != digest:
    raise SystemExit(34)
try:
    os.fstat(fd)
except OSError as error:
    if error.errno != errno.EBADF:
        raise
else:
    raise SystemExit(35)
# A reused slot is not the old pipe. Reuse only this closed child-local slot.
replacement = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    if replacement != fd:
        os.dup2(replacement, fd, inheritable=False)
    if stamp(os.fstat(fd)) == tuple(json.loads(expected)) or not stat.S_ISDIR(os.fstat(fd).st_mode):
        raise SystemExit(36)
    if replacement != fd:
        os.close(fd)
finally:
    os.close(replacement)
print('owned-fd-custody-ok')
"""

        def stamp(info):
            return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)

        root = owned_test_root()
        with tempfile.TemporaryDirectory(prefix="l1-worker-fd-", dir=root) as directory:
            fixture = Path(directory)
            self.assertEqual(fixture.parent, root)
            self.assertEqual(fixture.resolve(strict=True), fixture)
            excluded_dir = fixture / "excluded-sentinel"
            excluded_dir.mkdir(mode=0o700)
            marker = "-".join(("public", "worker", "fd", "fixture"))
            payload = json.dumps({"jump_passwords": {"public-fixture": marker}}, sort_keys=True).encode()
            digest = hashlib.sha256(payload).hexdigest()
            read_fd, write_fd = os.pipe()
            source = stamp(os.fstat(read_fd))
            excluded_fd = os.open(excluded_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            excluded = stamp(os.fstat(excluded_fd))

            def close_owned(fd, identity):
                try:
                    current = stamp(os.fstat(fd))
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise
                else:
                    if current == identity:
                        os.close(fd)

            try:
                with os.fdopen(write_fd, "wb") as stream:
                    stream.write(payload)
                os.set_inheritable(excluded_fd, True)  # Deliberate, harmless owned negative control.
                self.assertNotEqual(source, excluded)
                self.assertFalse(os.get_inheritable(read_fd))
                marker_name, marker_value = WORKER.ROOT_PARENT_MARKER, WORKER.ROOT_PARENT_MARKER_VALUE
                env = {marker_name: marker_value, "LC_ALL": "C", "TMPDIR": str(fixture)}
                command = [sys.executable, "-I", "-B", "-S", "-c", observer, str(TOOLS),
                           str(read_fd), str(excluded_fd), json.dumps(source), json.dumps(excluded), digest,
                           marker_name, marker_value]
                self.assertTrue(all(marker not in value for value in (*command, *env.values())),
                                "raw synthetic payload must not enter argv or environment")
                actual = WORKER.subprocess
                started = []

                def only_observer(argv, **options):
                    self.assertTrue(argv == command and not started, "only the fixed finite observer may start")
                    self.assertTrue(options.get("cwd") == fixture and options.get("env") == env)
                    self.assertEqual(options.get("pass_fds"), (read_fd,))
                    self.assertTrue(options.get("start_new_session") is True and not options.get("shell"))
                    process = actual.Popen(argv, **options)
                    started.append(process)
                    return process

                def no_scan(*_args, **_kwargs):
                    self.fail("worker FD proof must not scan other processes")

                def owned_group(group, number):
                    self.assertTrue(len(started) == 1 and group == started[0].pid)
                    self.assertIn(number, (0, signal.SIGTERM, signal.SIGKILL))
                    if number:
                        self.assertIsNone(started[0].returncode, "never signal a reaped observer")
                    return os.killpg(group, number)

                class OwnedProcessOS:
                    def __getattr__(self, name):
                        return owned_group if name == "killpg" else getattr(os, name)

                process_api = SimpleNamespace(Popen=only_observer, DEVNULL=actual.DEVNULL,
                                              TimeoutExpired=actual.TimeoutExpired)
                temporary_api = SimpleNamespace(TemporaryFile=lambda **kw: tempfile.TemporaryFile(dir=fixture, **kw))
                with mock.patch.multiple(WORKER, subprocess=process_api, os=OwnedProcessOS(),
                                         tempfile=temporary_api, collection_process_ids=no_scan):
                    result, cancelled = WORKER.run_interruptible(command, fixture, 5, pass_fds=(read_fd,), env=env)
                self.assertFalse(cancelled)
                self.assertTrue(result == {"returncode": 0, "stdout": "owned-fd-custody-ok\n", "stderr": ""},
                                "observer must verify original/excluded/closed/reused FD identities")
                self.assertEqual(len(started), 1)
                self.assertEqual(stamp(os.fstat(read_fd)), source, "child closure must not close its parent's copy")
                self.assertFalse(os.get_inheritable(read_fd))
                self.assertEqual(os.read(read_fd, 1), b"", "the one owned reader must consume the whole packet")
                close_owned(read_fd, source)
                with self.assertRaises(OSError) as closed:
                    os.fstat(read_fd)
                self.assertEqual(closed.exception.errno, errno.EBADF)
                self.assertEqual(stamp(os.fstat(excluded_fd)), excluded, "leave the unrelated parent descriptor alone")
            finally:
                close_owned(read_fd, source)
                close_owned(excluded_fd, excluded)

    def test_run_interruptible_wakes_when_child_exits_without_fixed_poll_sleep(self):
        """An already-finished collector must not pay the 200 ms poll interval."""
        process = mock.Mock()
        process.pid = 424242
        process.returncode = 0
        process.poll.side_effect = (None, 0)
        process.wait.return_value = 0
        with mock.patch.object(WORKER.subprocess, "Popen", return_value=process), \
                mock.patch.object(WORKER, "_set_active_collector"), \
                mock.patch.object(WORKER, "_clear_active_collector"), \
                mock.patch.object(WORKER, "_process_group_exists", return_value=False), \
                mock.patch.object(WORKER, "_shutdown_requested", return_value=False), \
                mock.patch.object(WORKER, "lane_cancelled", return_value=False), \
                mock.patch.object(WORKER.time, "sleep", side_effect=AssertionError(
                    "completed collector must wake by wait, not a fixed sleep"
                )):
            result, cancelled = WORKER.run_interruptible(
                [sys.executable, "-B", "-c", "pass"], ROOT, 5,
            )
        self.assertEqual(0, result["returncode"])
        self.assertFalse(cancelled)
        first_wait = process.wait.call_args_list[0]
        self.assertEqual((), first_wait.args)
        self.assertGreater(first_wait.kwargs["timeout"], 0)
        self.assertLessEqual(first_wait.kwargs["timeout"], 0.2)

    def test_run_interruptible_timeout_still_stops_the_collector(self):
        with mock.patch.object(
            WORKER, "terminate_collector_process",
            wraps=WORKER.terminate_collector_process,
        ) as terminate:
            result, cancelled = WORKER.run_interruptible(
                [sys.executable, "-B", "-c", "import time; time.sleep(5)"],
                ROOT, 0.05,
            )
        self.assertEqual(124, result["returncode"])
        self.assertFalse(cancelled)
        self.assertEqual(1, terminate.call_count)
        self.assertIsNotNone(terminate.call_args.args[0].poll())

    def test_run_interruptible_cancel_still_stops_the_collector(self):
        cancel = WORKER._LANE_CANCEL[WORKER.COLLECTION_LANE]
        cancel.clear()
        timer = threading.Timer(0.05, cancel.set)
        timer.start()
        try:
            with mock.patch.object(
                WORKER, "terminate_collector_process",
                wraps=WORKER.terminate_collector_process,
            ) as terminate:
                result, cancelled = WORKER.run_interruptible(
                    [sys.executable, "-B", "-c", "import time; time.sleep(5)"],
                    ROOT, 5,
                )
        finally:
            timer.join(timeout=1)
            cancel.clear()
        self.assertTrue(cancelled)
        self.assertNotEqual(0, result["returncode"])
        self.assertEqual(1, terminate.call_count)
        self.assertIsNotNone(terminate.call_args.args[0].poll())

    def test_run_interruptible_reaps_remaining_group_after_leader_exits(self):
        process = mock.Mock()
        process.pid = 424242
        process.returncode = 0
        process.poll.side_effect = (None, 0)
        process.wait.return_value = 0
        with mock.patch.object(WORKER.subprocess, "Popen", return_value=process), \
                mock.patch.object(WORKER, "_set_active_collector"), \
                mock.patch.object(WORKER, "_clear_active_collector") as clear, \
                mock.patch.object(WORKER, "_process_group_exists", return_value=True), \
                mock.patch.object(WORKER, "terminate_collector_process", return_value=True) as terminate, \
                mock.patch.object(WORKER, "_shutdown_requested", return_value=False), \
                mock.patch.object(WORKER, "lane_cancelled", return_value=False):
            result, cancelled = WORKER.run_interruptible(
                [sys.executable, "-B", "-c", "pass"], ROOT, 5,
            )
        self.assertEqual(0, result["returncode"])
        self.assertFalse(cancelled)
        terminate.assert_called_once_with(process)
        clear.assert_called_once_with(process, WORKER.COLLECTION_LANE)

    def test_run_interruptible_unexpected_wait_error_cleans_up_group(self):
        process = mock.Mock()
        process.pid = 424242
        process.poll.return_value = None
        process.wait.side_effect = RuntimeError("wait-failure")
        with mock.patch.object(WORKER.subprocess, "Popen", return_value=process), \
                mock.patch.object(WORKER, "_set_active_collector"), \
                mock.patch.object(WORKER, "_clear_active_collector") as clear, \
                mock.patch.object(WORKER, "_process_group_exists", return_value=True), \
                mock.patch.object(WORKER, "terminate_collector_process", return_value=True) as terminate, \
                mock.patch.object(WORKER, "_shutdown_requested", return_value=False), \
                mock.patch.object(WORKER, "lane_cancelled", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "wait-failure"):
                WORKER.run_interruptible(
                    [sys.executable, "-B", "-c", "pass"], ROOT, 5,
                )
        terminate.assert_called_once_with(process)
        clear.assert_called_once_with(process, WORKER.COLLECTION_LANE)

    def test_setup_managed_selected_p2p_symlink_freezes_real_stem_and_rejects_retarget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "DAY0-Prepare" / "fixture-project"
            project.mkdir(parents=True)
            # R-016 §2: setup's pointer layout; the P2P tree link goes through activate-project.
            pointer = root / "DAY0-Prepare/activate-project"
            pointer.symlink_to(project.name)
            fixed_text = pointer_link_target("ztp/config/cumulus/template/P2P/p2p.xlsx", "p2p.xlsx")
            selected = project / "selected-fabric.xlsx"
            selected.write_bytes(b"independent selected workbook bytes")
            canonical = project / "p2p.xlsx"
            canonical.symlink_to(selected.name)
            p2p = root / "ztp/config/cumulus/template/P2P"
            output = p2p / "output-p2p"
            output.mkdir(parents=True)
            fixed = p2p / "p2p.xlsx"
            fixed.symlink_to(fixed_text)
            dot = output / "selected-fabric-lldpq.dot"
            dot.write_bytes(b'"leaf-a":"swp1" -- "leaf-z":"swp2"\n')
            (project / "p2p-rules").mkdir()
            (project / "p2p-rules/01-inventory.log").write_bytes(b"[Eth-SW]\nleaf-*\n")
            aliases = root / "tools/lldp-analyze-tool/04-lldp-device-aliases.json"
            aliases.parent.mkdir(parents=True)
            aliases.write_bytes(b'{"schema_version":1,"canonical_to_aliases":{}}')
            def snapshot(slot, bindings):
                return WORKER._collection_snapshot_activity_sources(
                    slot, bindings, project_key=hashlib.sha256(os.fsencode(project.resolve())).hexdigest())
            with mock.patch.object(WORKER, "HTTP_ROOT", root):
                bindings = WORKER._collection_managed_bindings(IDENTITY, "ethernet/prod")
                Path(bindings["input_inventory"]).parent.mkdir(parents=True)
                activity = snapshot(
                    "ethernet/prod", bindings,
                )
            self.assertIsNotNone(activity, "setup-managed real-stem DOT must be selected")
            self.assertEqual(selected.read_bytes(), Path(activity["topology"]["path"]).read_bytes())
            self.assertEqual(dot.read_bytes(), Path(activity["sources"]["dot"]["path"]).read_bytes())

            # A different project/source cannot be adopted by retargeting a
            # setup-managed name during the same freeze transaction.
            foreign = root / "outside.xlsx"
            foreign.write_bytes(selected.read_bytes())
            original_freeze = WORKER._collection_freeze_activity_member
            def move_after_first(source, destination, **kwargs):
                digest = original_freeze(source, destination, **kwargs)
                if source.resolve(strict=True) == selected.resolve(strict=True):
                    canonical.unlink()
                    canonical.symlink_to(os.path.relpath(foreign, project))
                return digest
            with mock.patch.object(WORKER, "HTTP_ROOT", root):
                second_identity = {**IDENTITY, "sequence": IDENTITY["sequence"] + 1}
                second_bindings = WORKER._collection_managed_bindings(
                    second_identity, "ethernet/prod",
                )
                Path(second_bindings["input_inventory"]).parent.mkdir(parents=True)
                with mock.patch.object(
                    WORKER, "_collection_freeze_activity_member",
                    side_effect=move_after_first,
                ):
                    with self.assertRaises(ValueError):
                        snapshot(
                            "ethernet/prod", second_bindings,
                        )
                # The same foreign target must also be rejected before launch.
                with self.assertRaises(ValueError):
                    snapshot(
                        "ethernet/prod", second_bindings,
                    )

                canonical.unlink()
                canonical.symlink_to(selected.name)
                wrong_name = output / "p2p-lldpq.dot"
                dot.rename(wrong_name)
                with self.assertRaisesRegex(ValueError, "matching DOT is missing"):
                    snapshot(
                        "ethernet/prod", second_bindings,
                    )
                wrong_name.rename(dot)

                other_project = root / "DAY0-Prepare/other-project"
                other_project.mkdir()
                other_selected = other_project / selected.name
                other_selected.write_bytes(selected.read_bytes())
                other_canonical = other_project / "p2p.xlsx"
                other_canonical.symlink_to(other_selected.name)
                third_identity = {**IDENTITY, "sequence": IDENTITY["sequence"] + 2}
                third_bindings = WORKER._collection_managed_bindings(
                    third_identity, "ethernet/prod",
                )
                Path(third_bindings["input_inventory"]).parent.mkdir(parents=True)
                def move_outer(source, destination, **kwargs):
                    digest = original_freeze(source, destination, **kwargs)
                    if source.resolve(strict=True) == selected.resolve(strict=True):
                        fixed.unlink()
                        fixed.symlink_to(os.path.relpath(other_canonical, p2p))
                    return digest
                with mock.patch.object(
                    WORKER, "_collection_freeze_activity_member",
                    side_effect=move_outer,
                ):
                    with self.assertRaisesRegex(ValueError, "selection changed"):
                        snapshot(
                            "ethernet/prod", third_bindings,
                        )

                # A project switch during the freeze (R-016 §6: one project per cycle) is detected
                # like a retargeted link: the pointer is bound with the two links.
                fixed.unlink()
                fixed.symlink_to(fixed_text)
                def switch_pointer(source, destination, **kwargs):
                    digest = original_freeze(source, destination, **kwargs)
                    if source.resolve(strict=True) == selected.resolve(strict=True):
                        pointer.unlink()
                        pointer.symlink_to(other_project.name)
                    return digest
                switched_bindings = WORKER._collection_managed_bindings(
                    {**IDENTITY, "sequence": IDENTITY["sequence"] + 4}, "ethernet/prod",
                )
                Path(switched_bindings["input_inventory"]).parent.mkdir(parents=True)
                with mock.patch.object(
                    WORKER, "_collection_freeze_activity_member",
                    side_effect=switch_pointer,
                ):
                    with self.assertRaisesRegex(ValueError, "selection changed"):
                        snapshot(
                            "ethernet/prod", switched_bindings,
                        )
                pointer.unlink()
                pointer.symlink_to(project.name)
                # The old layout's direct text is not setup's link any more (R-016 §8: setup rewrites it).
                fixed.unlink()
                fixed.symlink_to(os.path.relpath(canonical, p2p))
                with self.assertRaisesRegex(ValueError, "through activate-project"):
                    snapshot("ethernet/prod", switched_bindings)

                fixed.unlink()
                fixed.symlink_to(fixed_text)
                fourth_identity = {**IDENTITY, "sequence": IDENTITY["sequence"] + 3}
                fourth_bindings = WORKER._collection_managed_bindings(
                    fourth_identity, "ethernet/prod",
                )
                Path(fourth_bindings["input_inventory"]).parent.mkdir(parents=True)
                original_bytes = selected.read_bytes()
                def rewrite_same_length(source, destination, **kwargs):
                    digest = original_freeze(source, destination, **kwargs)
                    if source.resolve(strict=True) == selected.resolve(strict=True):
                        selected.write_bytes(b"X" * len(original_bytes))
                    return digest
                with mock.patch.object(
                    WORKER, "_collection_freeze_activity_member",
                    side_effect=rewrite_same_length,
                ):
                    with self.assertRaisesRegex(ValueError, "selected workbook identity changed"):
                        snapshot(
                            "ethernet/prod", fourth_bindings,
                        )

    def test_worker_binds_air_and_prod_rules_to_the_cycle_project(self):
        # The child has B's cycle key, not a grant to chase a new active A.
        for slot in ("ethernet/air", "ethernet/prod"):
            for active in ("public-a", "public-b"):
                with self.subTest(slot=slot, active=active), tempfile.TemporaryDirectory() as name:
                    root = Path(name).resolve()
                    day = root / "DAY0-Prepare"
                    for org in ("public-a", "public-b"):
                        project = day / org
                        rules = project / "p2p-rules"
                        rules.mkdir(parents=True)
                        (rules / "01-inventory.log").write_bytes((org + " inventory").encode())
                        (rules / "02-port-mapping.log").write_bytes((org + " mapping").encode())
                        (project / "spine.xlsx").write_bytes((org + " workbook").encode())
                        (project / "p2p.xlsx").symlink_to("spine.xlsx")
                    (day / "activate-project").symlink_to(active)
                    p2p = root / "ztp/config/cumulus/template/P2P"
                    out = p2p / "output-p2p"
                    out.mkdir(parents=True)
                    (p2p / "p2p.xlsx").symlink_to(pointer_link_target(
                        "ztp/config/cumulus/template/P2P/p2p.xlsx", "p2p.xlsx"))
                    # A stale old global file must never supply either rule.
                    (p2p / "01-inventory.log").write_bytes(b"WRONG shared inventory")
                    (p2p / "02-port-mapping.log").write_bytes(b"WRONG shared mapping")
                    (out / "spine-air.dot").write_bytes(b"public air")
                    (out / "spine-lldpq.dot").write_bytes(b"public prod")
                    (out / "spine-splitter-profiles.json").write_bytes(b"{}")
                    aliases = root / "tools/lldp-analyze-tool/04-lldp-device-aliases.json"
                    aliases.parent.mkdir(parents=True)
                    aliases.write_bytes(b"{}")
                    key = hashlib.sha256(os.fsencode(day / "public-b")).hexdigest()
                    private = root / "private"
                    bindings = {"input_inventory": str(private / "input.csv")}
                    with mock.patch.object(WORKER, "HTTP_ROOT", root):
                        if active == "public-a":
                            with self.assertRaisesRegex(ValueError, "project"):
                                WORKER._collection_snapshot_activity_sources(slot, bindings, project_key=key)
                            self.assertFalse(private.exists())
                            if slot == "ethernet/air":
                                script = root / "ethernet/monitor/cron.sh"
                                script.parent.mkdir(parents=True)
                                script.write_text("exit 99\n")
                                (script.parent / "eth.csv").write_text("hostname,type\nalpha,eth\n")
                                cycle = WORKER.build_collection_cycle_identity(
                                    str(day / "public-b"), "air", 1, IDENTITY["run_token"])
                                with mock.patch.object(WORKER, "SCRIPTS", {"ethernet": script}), \
                                        mock.patch.object(WORKER, "commands_for_scope", return_value=[[str(script)]]), \
                                        mock.patch.object(WORKER, "_collection_snapshot_inventory") as csv_reader, \
                                        mock.patch.object(WORKER, "run_interruptible") as collector:
                                    result = WORKER.run_collection_slots(
                                        cycle, artifact_bindings={}, timeout=1, lock_wait=0)
                                self.assertEqual("worker_error", result["outcomes"][0]["outcome"])
                                self.assertFalse((script.parent / "cron.lock").exists())
                                csv_reader.assert_not_called()
                                collector.assert_not_called()
                            continue
                        activity = WORKER._collection_snapshot_activity_sources(slot, bindings, project_key=key)
                    expected = [(activity["sources"]["inventory"], b"public-b inventory")]
                    if slot.endswith("/prod"):
                        expected.append((activity["derivation_sources"]["port_mapping"], b"public-b mapping"))
                    else:
                        self.assertNotIn("derivation_sources", activity)
                    for facts, payload in expected:
                        with self.subTest(expected=payload):
                            self.assertEqual(payload, Path(facts["path"]).read_bytes())
                            self.assertEqual(hashlib.sha256(payload).hexdigest(), facts["sha256"])
                    # Even identical rule bytes do not authorize a replacement directory.
                    real_freeze = WORKER._collection_freeze_activity_member
                    rules_b = day / "public-b/p2p-rules"
                    def rebind(source, destination, **kwargs):
                        digest = real_freeze(source, destination, **kwargs)
                        if source.name == "spine.xlsx":
                            rules_b.rename(rules_b.with_name("saved-rules"))
                            rules_b.mkdir()
                            (rules_b / "01-inventory.log").write_bytes(b"public-b inventory")
                            (rules_b / "02-port-mapping.log").write_bytes(b"public-b mapping")
                        return digest
                    with mock.patch.object(WORKER, "HTTP_ROOT", root), mock.patch.object(
                        WORKER, "_collection_freeze_activity_member", side_effect=rebind,
                    ), self.assertRaisesRegex(ValueError, "changed"):
                        WORKER._collection_snapshot_activity_sources(
                            slot, {"input_inventory": str(root / "rebind/input.csv")}, project_key=key)
                    leaf = "01-inventory.log" if slot.endswith("/air") else "02-port-mapping.log"
                    (rules_b / leaf).unlink()
                    (rules_b / leaf).symlink_to(day / "public-a/p2p-rules" / leaf)
                    with mock.patch.object(WORKER, "HTTP_ROOT", root), self.assertRaisesRegex(
                        ValueError, "regular file",
                    ):
                        WORKER._collection_snapshot_activity_sources(
                            slot, {"input_inventory": str(root / "unsafe/input.csv")}, project_key=key)

    def test_worker_freezes_exact_eth_plan_sources_before_collector_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/public-project"
            (project / "p2p-rules").mkdir(parents=True)
            (project.parent / "activate-project").symlink_to(project.name)
            p2p = root / "ztp/config/cumulus/template/P2P"
            output = p2p / "output-p2p"
            output.mkdir(parents=True)
            workbook = p2p / "p2p.xlsx"
            workbook.write_bytes(b"literal topology plan bytes")
            dot = output / "p2p-lldpq.dot"
            dot.write_bytes(b'"leaf-a":"swp1" -- "leaf-z":"swp2"\n')
            inventory = project / "p2p-rules/01-inventory.log"
            inventory.write_bytes(b"[Eth-SW]\nleaf-*\n")
            aliases = root / "tools/lldp-analyze-tool/04-lldp-device-aliases.json"
            aliases.parent.mkdir(parents=True)
            aliases.write_bytes(b'{"schema_version":1,"canonical_to_aliases":{}}')
            with mock.patch.object(WORKER, "HTTP_ROOT", root):
                bindings = WORKER._collection_managed_bindings(
                    IDENTITY, "ethernet/prod",
                )
                private = Path(bindings["input_inventory"]).parent
                private.mkdir(parents=True)
                activity = WORKER._collection_snapshot_activity_sources(
                    "ethernet/prod", bindings, project_key=hashlib.sha256(os.fsencode(project)).hexdigest(),
                )
            self.assertEqual("ethernet/prod", activity["source_slot"])
            self.assertEqual({"dot", "inventory", "device_aliases"},
                             set(activity["sources"]))
            for role, original in (
                ("dot", dot), ("inventory", inventory),
                ("device_aliases", aliases),
            ):
                frozen = Path(activity["sources"][role]["path"])
                self.assertEqual(original.read_bytes(), frozen.read_bytes())
                self.assertEqual(hashlib.sha256(frozen.read_bytes()).hexdigest(),
                                 activity["sources"][role]["sha256"])
            frozen_plan = Path(activity["topology"]["path"])
            self.assertEqual(workbook.read_bytes(), frozen_plan.read_bytes())
            self.assertEqual(hashlib.sha256(frozen_plan.read_bytes()).hexdigest(),
                             activity["topology"]["sha256"])

    def test_backup_task_parser_rejects_zero_planned_without_rejecting_empty_collection_slot(self):
        zero = legacy()
        zero["task"] = "yaml_backup"
        with self.assertRaisesRegex(ValueError, "zero planned devices"):
            WORKER.parse_task_result(
                marker(zero), "yaml_backup",
                permitted_operations=BACKUP_OPERATIONS,
            )

        zero["task"] = "switch_collection"
        self.assertEqual(
            zero,
            WORKER.parse_task_result(
                marker(zero), "switch_collection",
                permitted_operations=COLLECTION_OPERATIONS,
            ),
        )

    def test_shared_legacy_parser_consumes_only_bounds_and_preserves_backup_operations(self):
        source = (MONITOR / "switch-collection-worker.py").read_text(encoding="utf-8")
        self.assertNotIn("MAX_TASK_RESULT_DEVICES = 10000", source)
        self.assertNotIn("MAX_TASK_RESULT_TEXT_BYTES = 1024", source)
        self.assertEqual(
            COLLECTION_CYCLE_MAX_FAILED_DEVICES,
            WORKER.MAX_TASK_RESULT_DEVICES,
        )
        self.assertEqual(
            COLLECTION_CYCLE_MAX_FAILED_DEVICE_TEXT_BYTES,
            WORKER.MAX_TASK_RESULT_TEXT_BYTES,
        )

        for operation in ("yaml_backup", "connect"):
            payload = {
                "schema_version": 1,
                "task": "yaml_backup",
                "state": "failed",
                "planned": 1,
                "succeeded": 0,
                "failed_count": 1,
                "failed_devices": [{
                    "hostname": "leaf-backup",
                    "operation": operation,
                    "reason": "backup unavailable",
                }],
            }
            self.assertEqual(
                payload,
                WORKER.parse_task_result(
                    marker(payload), "yaml_backup",
                    permitted_operations=BACKUP_OPERATIONS,
                ),
            )

            collection_payload = legacy(state="failed")
            collection_payload["failed_devices"][0]["operation"] = operation
            with self.assertRaises(WORKER.CollectionSlotParseError):
                WORKER.parse_collection_slot_result(
                    marker(collection_payload),
                    expected_context=IDENTITY,
                    expected_slot="ethernet/prod",
                )

    def test_shared_legacy_parser_requires_explicit_closed_lane_authority(self):
        parameters = inspect.signature(WORKER.parse_task_result).parameters
        self.assertEqual(
            inspect.Parameter.KEYWORD_ONLY,
            parameters["permitted_operations"].kind,
        )
        self.assertIs(
            inspect.Parameter.empty,
            parameters["permitted_operations"].default,
        )
        self.assertEqual(("collection", "ssh_prepare"), COLLECTION_OPERATIONS)
        self.assertEqual(("connect", "yaml_backup"), BACKUP_OPERATIONS)

        collection = legacy(state="failed")
        collection["failed_devices"][0]["reason"] = "unreachable"
        backup = copy.deepcopy(collection)
        backup["task"] = "yaml_backup"
        backup["failed_devices"][0]["operation"] = "connect,yaml_backup"

        self.assertEqual(
            collection,
            WORKER.parse_task_result(
                marker(collection), "switch_collection",
                permitted_operations=COLLECTION_OPERATIONS,
            ),
        )
        self.assertEqual(
            backup,
            WORKER.parse_task_result(
                marker(backup), "yaml_backup",
                permitted_operations=BACKUP_OPERATIONS,
            ),
        )

        for payload, task, authority in (
            (collection, "switch_collection", BACKUP_OPERATIONS),
            (backup, "yaml_backup", COLLECTION_OPERATIONS),
        ):
            with self.subTest(task=task), self.assertRaisesRegex(
                ValueError, "operation"
            ):
                WORKER.parse_task_result(
                    marker(payload), task,
                    permitted_operations=authority,
                )

        for invalid_authority in (
            (),
            ("collection", "collection"),
            ("ssh_prepare", "collection"),
            ("Collection",),
            ("ssh-prepare",),
            ("",),
            ["collection"],
        ):
            with self.subTest(authority=invalid_authority), self.assertRaisesRegex(
                ValueError, "permitted_operations"
            ):
                WORKER.parse_task_result(
                    marker(collection), "switch_collection",
                    permitted_operations=invalid_authority,
                )

        for invalid_operation in (
            "collection,collection",
            "ssh_prepare,collection",
            "collection,",
            ",collection",
            "retrieve_info",
        ):
            invalid = copy.deepcopy(collection)
            invalid["failed_devices"][0]["operation"] = invalid_operation
            with self.subTest(operation=invalid_operation), self.assertRaisesRegex(
                ValueError, "operation"
            ):
                WORKER.parse_task_result(
                    marker(invalid), "switch_collection",
                    permitted_operations=COLLECTION_OPERATIONS,
                )

    def test_yaml_backup_production_caller_passes_its_lane_authority(self):
        source = (MONITOR / "switch-collection-worker.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("YAML_BACKUP_FAILED_DEVICE_OPERATIONS", source)
        self.assertIn(
            'parse_task_result(\n'
            '                result["stdout"], "yaml_backup",\n'
            '                permitted_operations=YAML_BACKUP_FAILED_DEVICE_OPERATIONS,\n'
            '            )',
            source,
        )

    def test_lifecycle_vocabulary_is_closed_unique_and_disjoint(self):
        child = WORKER.COLLECTION_SLOT_CHILD_STATES
        outcomes = WORKER.COLLECTION_SLOT_TERMINAL_OUTCOMES
        self.assertIsInstance(child, tuple)
        self.assertIsInstance(outcomes, tuple)
        self.assertEqual(("success", "partial", "failed"), child)
        self.assertEqual(len(child), len(set(child)))
        self.assertEqual(len(outcomes), len(set(outcomes)))
        self.assertFalse(set(child) & set(outcomes))
        # I-052 修法（v3.1.6 指导 :1508）：新结果 no_devices 进词表
        self.assertEqual({
            "accepted", "cancelled", "crashed", "worker_error",
            "missing_marker", "malformed_marker", "duplicate_marker",
            "extra_marker", "returncode_conflict", "artifact_mismatch",
            "identity_mismatch", "no_devices",
        }, set(outcomes))

    def test_new_run_api_requires_existing_timeout_and_lock_wait_authorities(self):
        parameters = inspect.signature(WORKER.run_collection_slots).parameters
        self.assertIs(inspect.Parameter.empty, parameters["timeout"].default)
        self.assertIs(inspect.Parameter.empty, parameters["lock_wait"].default)

    def test_dynamic_slots_refuse_v2_when_the_frozen_resolver_is_missing(self):
        # Missing resolver bytes cannot independently prove zero dynamic
        # targets; a static-looking plan is not qualifying v2 authority.
        for slot in ("ethernet/air", "ethernet/prod"):
            with self.subTest(slot=slot), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                inventory = root / "inputs/ethernet.csv"
                inventory.parent.mkdir()
                inventory.write_text("type,hostname,ip\neth,leaf-a,192.0.2.10\n",
                                     encoding="utf-8")
                lease = root / "dhcpd.leases"
                lease.write_text("", encoding="utf-8")
                log = root / "dhcp-runtime.log"
                log.write_text("", encoding="utf-8")
                air_json = root / "ztp/config/isc-dhcp-server/p2p-air.json"
                air_json.parent.mkdir(parents=True)
                air_json.write_text('{"nodes":{}}\n', encoding="utf-8")
                with mock.patch.object(WORKER, "HTTP_ROOT", root), mock.patch.dict(
                    "os.environ", {"DHCP_LEASES_FILE": str(lease),
                                   "DHCP_RUNTIME_LOG_FILE": str(log)},
                ):
                    snapshot = WORKER._collection_snapshot_runtime(
                        slot, {"input_inventory": str(inventory)}
                    )
                self.assertEqual("resolver_unavailable", snapshot["v2_unavailable"])
                self.assertEqual({}, snapshot["runtime_input_hashes"])

    def test_parser_accepts_v2_and_retains_bounded_v1_without_upgrade(self):
        slot = "ethernet/prod"
        parsed_v2 = WORKER.parse_collection_slot_result(
            marker(v2(slot)), expected_context=IDENTITY, expected_slot=slot,
        )
        self.assertEqual(v2(slot), parsed_v2)

        parsed_v1 = WORKER.parse_collection_slot_result(
            marker(legacy(state="failed")),
            expected_context=IDENTITY,
            expected_slot=slot,
        )
        self.assertEqual(1, parsed_v1["schema_version"])
        self.assertEqual("collection,ssh_prepare",
                         parsed_v1["failed_devices"][0]["operation"])
        self.assertEqual("界" * 341, parsed_v1["failed_devices"][0]["reason"])
        for forbidden in (*IDENTITY, "source_slot", "operations"):
            self.assertNotIn(forbidden, parsed_v1)

    def test_v2_evidence_digest_cannot_certify_an_invalid_manifest(self):
        """A matching hash authenticates bytes, not their artifact-role claims.

        CODEX-0274 / CLAUDE-R-0201 freeze three ordered roles and require the
        worker to validate them independently.  A child must not qualify by
        hashing a self-authored empty object and calling it evidence.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "evidence-manifest.json"
            envelope = root / "identity-envelope.json"
            inventory = root / "inventory.csv"
            evidence.write_bytes(b"{}\n")
            envelope.write_bytes(b"{}\n")
            inventory.write_bytes(b"hostname,type,eth0_ip\nleaf01,eth,192.0.2.1\n")
            child = v2("ethernet/prod")
            for field, path in (("evidence", evidence), ("envelope", envelope)):
                content = path.read_bytes()
                child[field] = {
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "size_bytes": len(content),
                }
            child["input_inventory_sha256"] = hashlib.sha256(
                inventory.read_bytes()
            ).hexdigest()
            self.assertFalse(WORKER._collection_slot_artifacts_match(
                child,
                {
                    "evidence": str(evidence),
                    "envelope": str(envelope),
                    "input_inventory": str(inventory),
                },
            ))

    def test_v2_manifest_rejects_escape_and_false_not_applicable(self):
        """A child's valid digest cannot authorize traversal or self-exemption."""
        def encoded(value: object) -> bytes:
            return json.dumps(
                value, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8") + b"\n"

        def digest(content: bytes) -> dict[str, object]:
            return {
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
            }

        with tempfile.TemporaryDirectory() as directory:
            outer = Path(directory)
            project = outer / "project"
            private = (
                project / "monitor/status/collection-cycles"
                / IDENTITY["project_key"] / "prod/switch_collection/artifacts"
                / "00000000000000000007/infiniband-prod"
            )
            private.mkdir(parents=True)
            evidence = private / "evidence-manifest.json"
            envelope = private / "identity-envelope.json"
            inventory = private.parent / "inputs/infiniband-prod.csv"
            inventory.parent.mkdir(parents=True)
            inventory.write_bytes(b"hostname,type,eth0_ip\nleaf-ib,ib,192.0.2.11\n")
            outside = outer / "outside.tar.gz"
            outside.write_bytes(b"attacker-controlled archive")
            escape = project / "infiniband/monitor/escape"
            escape.parent.mkdir(parents=True, exist_ok=True)
            escape.symlink_to(outer, target_is_directory=True)
            info = project / "infiniband/monitor/ib-info/20260925-0315.tar.gz"
            link = project / "infiniband/monitor/ib-link/20260925-0315.tar.gz"
            csv = project / "infiniband/monitor/ib-link/20260925-0315.csv"
            for path, content in (
                (info, b"info archive"), (link, b"link archive"),
                (csv, b"port,peer\n1,fixture\n"),
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)

            valid_roles = [
                {
                    "role": role,
                    "state": "present",
                    "relative_path": path.relative_to(project).as_posix(),
                    **digest(path.read_bytes()),
                }
                for role, path in (
                    ("info_archive", info),
                    ("link_archive", link),
                    ("link_csv", csv),
                )
            ]

            def bound_result(
                roles: list[dict[str, object]],
                *, replace_binding: tuple[str, str] | None = None,
            ) -> bool:
                evidence_bytes = encoded({"roles": roles})
                evidence.write_bytes(evidence_bytes)
                envelope_bytes = encoded({
                    "identity": IDENTITY,
                    "source_slot": "infiniband/prod",
                    "state": "success",
                    "planned": 1,
                    "succeeded": 1,
                    "failed_count": 0,
                    "input_inventory_sha256": digest(
                        inventory.read_bytes()
                    )["sha256"],
                    "evidence": digest(evidence_bytes),
                })
                envelope.write_bytes(envelope_bytes)
                child = v2("infiniband/prod")
                child.update({
                    "planned": 1, "succeeded": 1,
                    "evidence": digest(evidence_bytes),
                    "envelope": digest(envelope_bytes),
                    "input_inventory_sha256": digest(
                        inventory.read_bytes()
                    )["sha256"],
                })
                binding = {
                    "evidence": str(evidence),
                    "envelope": str(envelope),
                    "input_inventory": str(inventory),
                }
                if replace_binding is not None:
                    binding[replace_binding[0]] = replace_binding[1]
                with mock.patch.object(WORKER, "HTTP_ROOT", project):
                    return WORKER._collection_slot_artifacts_match(
                        child, binding,
                    )

            self.assertTrue(bound_result(valid_roles),
                            "valid three-role fixture must remain admissible")
            copied_evidence = outer / "copied-evidence-manifest.json"
            copied_evidence.write_bytes(evidence.read_bytes())
            linked_evidence = outer / "linked-evidence-manifest.json"
            linked_evidence.symlink_to(evidence)
            copied_inventory = outer / "copied-inventory.csv"
            copied_inventory.write_bytes(inventory.read_bytes())
            for name, binding in (
                ("evidence_outside_private", ("evidence", str(copied_evidence))),
                ("evidence_symlink", ("evidence", str(linked_evidence))),
                ("inventory_outside_private", ("input_inventory", str(copied_inventory))),
            ):
                with self.subTest(case=name):
                    self.assertFalse(bound_result(valid_roles, replace_binding=binding))
            for case in (
                "path_escape", "absolute_path", "symlink_escape",
                "noncanonical_path", "empty_path", "control_character",
                "link_timestamp_mismatch", "false_not_applicable",
            ):
                with self.subTest(case=case):
                    roles = copy.deepcopy(valid_roles)
                    if case == "path_escape":
                        roles[0]["relative_path"] = "../outside.tar.gz"
                        roles[0].update(digest(outside.read_bytes()))
                    elif case == "absolute_path":
                        roles[0]["relative_path"] = str(outside)
                        roles[0].update(digest(outside.read_bytes()))
                    elif case == "symlink_escape":
                        roles[0]["relative_path"] = (
                            "infiniband/monitor/escape/outside.tar.gz"
                        )
                        roles[0].update(digest(outside.read_bytes()))
                    elif case == "noncanonical_path":
                        roles[0]["relative_path"] = (
                            "infiniband/monitor/ib-info/./20260925-0315.tar.gz"
                        )
                    elif case == "empty_path":
                        roles[0]["relative_path"] = ""
                    elif case == "control_character":
                        roles[0]["relative_path"] += "\n"
                    elif case == "link_timestamp_mismatch":
                        late_csv = csv.with_name("20260925-0316.csv")
                        late_csv.write_bytes(csv.read_bytes())
                        roles[2]["relative_path"] = late_csv.relative_to(
                            project
                        ).as_posix()
                    elif case == "false_not_applicable":
                        roles[1] = {
                            "role": "link_archive", "state": "not_applicable",
                            "relative_path": None, "sha256": None,
                            "size_bytes": None,
                        }
                    self.assertFalse(bound_result(roles))

    def test_parser_reports_distinct_marker_and_identity_causes(self):
        slot = "ethernet/prod"
        bad_identity = v2(slot)
        bad_identity["run_token"] = "ffeeddccbbaa49888776655443322110"
        cases = (
            ("collector log only\n", "missing_marker"),
            (PREFIX + "{bad-json\n", "malformed_marker"),
            (marker(legacy()) * 2, "duplicate_marker"),
            (marker(legacy()) * 3, "extra_marker"),
            (marker(bad_identity), "identity_mismatch"),
        )
        for output, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(WORKER.CollectionSlotParseError) as caught:
                    WORKER.parse_collection_slot_result(
                        output,
                        expected_context=IDENTITY,
                        expected_slot=slot,
                    )
                self.assertEqual(expected, caught.exception.outcome)

    def test_run_returns_one_immutable_terminal_wrapper_per_declared_slot(self):
        commands = [["collector", slot] for slot in (
            "ethernet/prod", "infiniband/prod", "nvlink/prod",
        )]
        outputs = iter((
            ({"returncode": 0, "stdout": marker(legacy()), "stderr": ""}, False),
            ({"returncode": 1, "stdout": marker(legacy(state="failed")),
              "stderr": "unreachable"}, False),
            ({"returncode": -15, "stdout": "", "stderr": "terminated"}, False),
        ))
        with mock.patch.object(WORKER, "commands_for_scope", return_value=commands), \
                mock.patch.object(WORKER, "run_interruptible",
                                  side_effect=lambda *a, **k: next(outputs)):
            result = WORKER.run_collection_slots(
                copy.deepcopy(IDENTITY), artifact_bindings={}, timeout=10,
                lock_wait=0,
            )

        self.assertEqual(IDENTITY, result["identity"])
        self.assertEqual({"identity", "outcomes", "summary"}, set(result))
        self.assertIsNone(result["summary"])
        self.assertEqual(
            ["ethernet/prod", "infiniband/prod", "nvlink/prod"],
            [item["source_slot"] for item in result["outcomes"]],
        )
        self.assertEqual(
            ["accepted", "accepted", "crashed"],
            [item["outcome"] for item in result["outcomes"]],
        )
        self.assertTrue(all(
            set(item) == {"source_slot", "outcome", "child_result", "evidence"}
            for item in result["outcomes"]
        ))
        self.assertEqual(1, result["outcomes"][1]["child_result"]["schema_version"])
        self.assertIsNone(result["outcomes"][2]["child_result"])
        evidence = result["outcomes"][1]["evidence"]
        self.assertEqual({"stdout", "stderr", "returncode"}, set(evidence))
        self.assertEqual(
            {"sha256": hashlib.sha256(b"unreachable").hexdigest(),
             "size_bytes": len(b"unreachable")},
            evidence["stderr"],
        )

    def test_all_accepted_v1_children_still_have_no_run_summary(self):
        slots = ("ethernet/prod", "infiniband/prod", "nvlink/prod")
        commands = [["collector", slot] for slot in slots]
        outputs = iter(
            ({"returncode": 0, "stdout": marker(legacy()), "stderr": ""}, False)
            for _slot in slots
        )
        with mock.patch.object(WORKER, "commands_for_scope", return_value=commands), \
                mock.patch.object(WORKER, "run_interruptible",
                                  side_effect=lambda *a, **k: next(outputs)):
            result = WORKER.run_collection_slots(
                copy.deepcopy(IDENTITY), artifact_bindings={}, timeout=10,
                lock_wait=0,
            )

        self.assertEqual(["accepted"] * len(slots), [
            item["outcome"] for item in result["outcomes"]
        ])
        self.assertEqual([1] * len(slots), [
            item["child_result"]["schema_version"]
            for item in result["outcomes"]
        ])
        self.assertIsNone(
            result["summary"],
            "accepted legacy evidence must never become a run summary",
        )

    def test_non_success_wrapper_cannot_carry_or_be_upgraded_to_child(self):
        evidence = {
            "stdout": {"sha256": hashlib.sha256(b"").hexdigest(),
                       "size_bytes": 0},
            "stderr": {"sha256": hashlib.sha256(b"bad").hexdigest(),
                       "size_bytes": 3},
            "returncode": 2,
        }
        invalid = {
            "source_slot": "ethernet/prod",
            "outcome": "malformed_marker",
            "child_result": legacy(),
            "evidence": evidence,
        }
        with self.assertRaises(ValueError):
            WORKER.validate_collection_slot_outcome(
                invalid, expected_slot="ethernet/prod",
                expected_context=IDENTITY,
            )

    # I-052（问题文档 I-052 修法；v3.1.6 指导 WP-9 :1479-1502）：worker 用冻结后的本 lane
    # 清单字节判断，prod 的 slot 没有本 lane 的设备类型就记 no_devices、不跑 cron.sh。
    HEADER = "hostname,type,eth0_ip\n"
    RESOLVED_EMPTY_RUNTIME = {"air_dynamic_rows": [], "prod_runtime_rows": [],
                              "runtime_input_hashes": {}}

    def _run_slot_selection(self, inventories: dict, *, scope: str = "prod",
                            runtime: dict | None = None):
        """Run the real slot loop over a temporary tree; cron.sh itself is a stub.

        ``runtime`` replaces the frozen Production runtime of the ethernet slot;
        ``None`` keeps the real resolver with an absent lease file (unavailable).
        Returns (outcomes by slot, areas whose cron.sh was started).
        """
        identity = {key: IDENTITY[key] for key in (
            "project_key", "run_token", "sequence", "source")}
        identity["scope"] = scope
        identity["cycle_id"] = hashlib.sha256(json.dumps(
            identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        started = []

        def interruptible(command, cwd, timeout, **kwargs):
            started.append(Path(cwd).parent.name)
            return {"returncode": 1, "stdout": "", "stderr": "stub cron.sh"}, False

        real_runtime = WORKER._collection_snapshot_runtime

        def frozen_runtime(slot, bindings):
            if runtime is not None and slot == "ethernet/prod":
                return copy.deepcopy(runtime)
            return real_runtime(slot, bindings)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = {}
            for area, name in (("ethernet", "eth.csv"), ("infiniband", "ib.csv"),
                               ("nvlink", "nvsw.csv")):
                monitor = root / area / "monitor"
                monitor.mkdir(parents=True)
                (monitor / "cron.sh").write_text("#!/bin/bash\nexit 99\n", encoding="utf-8")
                (monitor / name).write_text(inventories[area], encoding="utf-8")
                scripts[area] = monitor / "cron.sh"
            bindings = {}
            for slot in WORKER.collection_cycle_source_slots(scope):
                stem = slot.replace("/", "-")
                bindings[slot] = {
                    "evidence": str(root / "cycle" / stem / "evidence-manifest.json"),
                    "envelope": str(root / "cycle" / stem / "identity-envelope.json"),
                    "input_inventory": str(root / "cycle/inputs" / f"{stem}.csv"),
                }
            with mock.patch.object(WORKER, "HTTP_ROOT", root), \
                    mock.patch.dict(WORKER.SCRIPTS, scripts), \
                    mock.patch.dict("os.environ", {
                        "DHCP_LEASES_FILE": str(root / "absent.leases"),
                    }), \
                    mock.patch.object(WORKER, "_collection_snapshot_runtime",
                                      side_effect=frozen_runtime), \
                    mock.patch.object(WORKER, "run_interruptible",
                                      side_effect=interruptible):
                result = WORKER.run_collection_slots(
                    identity, artifact_bindings=bindings, timeout=10, lock_wait=0,
                )
        return {item["source_slot"]: item for item in result["outcomes"]}, started

    def test_prod_slot_without_its_device_type_is_not_run(self):
        # 问题文档 I-052（B300：只有 IB 和 UFM 的项目）；指导 :1495
        other = self.HEADER + "jump-a,eth_jump,192.0.2.20\nleaf-x,ib,192.0.2.21\n" \
            "ufm-a,server_ufm,192.0.2.22\n"
        outcomes, started = self._run_slot_selection({
            "ethernet": other,
            "infiniband": self.HEADER + "leaf-ib,ib,192.0.2.11\n",
            "nvlink": other,
        }, runtime=self.RESOLVED_EMPTY_RUNTIME)
        for slot in ("ethernet/prod", "nvlink/prod"):
            self.assertEqual("no_devices", outcomes[slot]["outcome"], slot)
            self.assertIsNone(outcomes[slot]["child_result"])
        self.assertEqual(["infiniband"], started)
        self.assertNotEqual("no_devices", outcomes["infiniband/prod"]["outcome"])

    def test_header_only_inventory_still_runs_and_fails_closed(self):
        # CRON::parse_csv_hosts 的空 lane 注释：只有表头多半是链接或清单坏了，交给 cron.sh 判错
        outcomes, started = self._run_slot_selection({
            "ethernet": self.HEADER, "infiniband": self.HEADER, "nvlink": self.HEADER,
        }, runtime=self.RESOLVED_EMPTY_RUNTIME)
        self.assertEqual(["ethernet", "infiniband", "nvlink"], started)
        self.assertEqual(["worker_error"] * 3, [
            outcomes[slot]["outcome"]
            for slot in ("ethernet/prod", "infiniband/prod", "nvlink/prod")
        ])

    def test_commented_rows_do_not_count_as_devices(self):
        # cron.sh 的口径：主机名为空或以 # 开头的行不算
        outcomes, started = self._run_slot_selection({
            "ethernet": self.HEADER + "leaf-eth,eth,192.0.2.10\n",
            "infiniband": self.HEADER + "leaf-ib,ib,192.0.2.11\n",
            "nvlink": self.HEADER + "#leaf-nv,nvl,192.0.2.12\n ,nvl,192.0.2.13\n"
            "jump-a,eth_jump,192.0.2.20\n",
        }, runtime=self.RESOLVED_EMPTY_RUNTIME)
        self.assertEqual("no_devices", outcomes["nvlink/prod"]["outcome"])
        self.assertEqual(["ethernet", "infiniband"], started)

    def test_server_ufm_keeps_the_infiniband_slot(self):
        # CRON::parse_csv_hosts：同一 ib.csv 里的 server_ufm 也算这条 lane 的设备
        outcomes, started = self._run_slot_selection({
            "ethernet": self.HEADER + "leaf-eth,eth,192.0.2.10\n",
            "infiniband": self.HEADER + "ufm-a,server_ufm,192.0.2.22\n",
            "nvlink": self.HEADER + "leaf-nv,nvl,192.0.2.12\n",
        }, runtime=self.RESOLVED_EMPTY_RUNTIME)
        self.assertNotEqual("no_devices", outcomes["infiniband/prod"]["outcome"])
        self.assertEqual(["ethernet", "infiniband", "nvlink"], started)

    def test_ethernet_prod_runs_when_runtime_has_unbound_cumulus(self):
        # C2-O5 (a)；CRON::append_unbound_prod_cumulus_hosts 追加 cumulus 且 active/observed 的行
        no_eth = self.HEADER + "jump-a,eth_jump,192.0.2.20\n"
        inventories = {
            "ethernet": no_eth,
            "infiniband": self.HEADER + "leaf-ib,ib,192.0.2.11\n",
            "nvlink": self.HEADER + "leaf-nv,nvl,192.0.2.12\n",
        }
        for lease_state in ("active", "observed"):
            with self.subTest(lease_state=lease_state):
                runtime = dict(self.RESOLVED_EMPTY_RUNTIME, prod_runtime_rows=[
                    f"02:00:00:00:00:31|192.0.2.31|cumulus|{lease_state}",
                ])
                outcomes, started = self._run_slot_selection(inventories, runtime=runtime)
                self.assertNotEqual("no_devices", outcomes["ethernet/prod"]["outcome"])
                self.assertEqual(["ethernet", "infiniband", "nvlink"], started)
        # 不是 cumulus、或租约不是 active/observed 的行，cron.sh 也不会选
        runtime = dict(self.RESOLVED_EMPTY_RUNTIME, prod_runtime_rows=[
            "02:00:00:00:00:32|192.0.2.32|nvos|active",
            "02:00:00:00:00:33|192.0.2.33|cumulus|expired",
        ])
        outcomes, started = self._run_slot_selection(inventories, runtime=runtime)
        self.assertEqual("no_devices", outcomes["ethernet/prod"]["outcome"])
        self.assertEqual(["infiniband", "nvlink"], started)

    def test_ethernet_prod_runs_when_the_runtime_resolver_is_unavailable(self):
        # C2-O5 (a)：运行期解析器不可用（冻结上下文带 v2_unavailable）不能当作没有设备
        outcomes, started = self._run_slot_selection({
            "ethernet": self.HEADER + "jump-a,eth_jump,192.0.2.20\n",
            "infiniband": self.HEADER + "leaf-ib,ib,192.0.2.11\n",
            "nvlink": self.HEADER + "leaf-nv,nvl,192.0.2.12\n",
        }, runtime=None)
        self.assertNotEqual("no_devices", outcomes["ethernet/prod"]["outcome"])
        self.assertEqual(["ethernet", "infiniband", "nvlink"], started)

    def test_air_slot_is_never_skipped(self):
        # C2-O4 (a)：只 prod 三个 slot；AIR 由 cron.sh 自己判（含动态例外）
        outcomes, started = self._run_slot_selection({
            "ethernet": self.HEADER + "jump-a,eth_jump,192.0.2.20\n",
            "infiniband": self.HEADER, "nvlink": self.HEADER,
        }, scope="air", runtime=self.RESOLVED_EMPTY_RUNTIME)
        self.assertEqual(["ethernet"], started)
        self.assertEqual("worker_error", outcomes["ethernet/air"]["outcome"])

    def test_collect_treats_no_devices_as_neither_error_nor_result(self):
        # 问题文档 I-052 修法（跳过的 lane 不算失败）；指导 :1487、:1502
        statuses = []
        marked = []

        class Gate:
            cooldown_seconds = 600
            decision = type("Decision", (), {"allowed": True, "reason": "allowed"})()

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def mark_success(self):
                marked.append(True)
                return "2026-11-26T00:00:00+00:00"

        planned_one = {
            "schema_version": 1, "task": "switch_collection", "state": "success",
            "planned": 1, "succeeded": 1, "failed_count": 0, "failed_devices": [],
        }

        def run(outcomes):
            statuses.clear()
            marked.clear()
            cycle = {"identity": {}, "summary": None, "outcomes": [
                {"source_slot": slot, "outcome": outcome,
                 "child_result": dict(planned_one) if outcome == "accepted" else None,
                 "evidence": {}}
                for slot, outcome in zip(
                    ("ethernet/prod", "infiniband/prod", "nvlink/prod"), outcomes)
            ]}
            log = io.StringIO()
            with mock.patch.object(WORKER, "active_project_identity",
                                   return_value="project-a"), \
                    mock.patch.object(WORKER, "CollectionGate", return_value=Gate()), \
                    mock.patch.object(WORKER, "run_collection_cycle_coordinator",
                                      return_value=cycle), \
                    mock.patch.object(WORKER.subprocess, "run", return_value=(
                        WORKER.subprocess.CompletedProcess([], 0, "", ""))), \
                    mock.patch.object(WORKER, "write_status", side_effect=(
                        lambda state, **extra: statuses.append((state, extra)))), \
                    contextlib.redirect_stdout(log):
                returned = WORKER.collect("prod", 60, 7)
            return returned, log.getvalue()

        returned, log = run(("no_devices", "accepted", "no_devices"))
        self.assertTrue(returned)
        self.assertEqual("success", statuses[-1][0])
        self.assertNotIn("worker_error", str(statuses[-1][1].get("reason", "")))
        self.assertEqual([True], marked)
        for slot in ("ethernet/prod", "nvlink/prod"):
            self.assertIn(f"[SKIP] {slot}: 清单里没有这类设备", log)
        self.assertNotIn("[SKIP] infiniband/prod", log)

        returned, log = run(("no_devices", "no_devices", "no_devices"))
        self.assertFalse(returned)
        self.assertEqual("failed", statuses[-1][0])
        self.assertEqual("no devices selected", statuses[-1][1]["reason"])
        self.assertEqual([], marked)

    # I-053（问题文档 :1863 的修法；v3.1.6 指导 WP-10 :1519-1562）：worker 仍持有 cron.lock 时，
    # 把 cron.sh 规划、正式两次的输出追加到 lane 的 cronjob.log，格式照 12-ztp-monitor 的
    # append_collector_log（块头带 slot、cycle、phase）；满 10 MB 由写它的 worker 轮转（00 原则 :70）。
    LANE_ROWS = {
        "ethernet": ("eth.csv", "leaf-eth,eth,192.0.2.10\n"),
        "infiniband": ("ib.csv", "leaf-ib,ib,192.0.2.11\n"),
        "nvlink": ("nvsw.csv", "leaf-nv,nvl,192.0.2.12\n"),
    }
    # WORKER::timestamp 的写法：本地时区、精确到秒的 ISO 时间
    STAMPED = re.compile(r"\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}\] (.*)")
    # setup 写的链接文本（R-016 §2：经 DAY0-Prepare/activate-project 指针）
    SETUP_LANE_LOG_LINK = "../../DAY0-Prepare/activate-project/99-output-monitor/{}/cronjob.log"
    LOG_LIMIT = 10 * 1024 * 1024  # owner 2026-10-22：cronjob.log 满 10 MB 压缩，与 cron.sh 相同

    def _lane_log_tree(self, directory: str) -> Path:
        root = Path(directory)
        for area, (name, row) in self.LANE_ROWS.items():
            monitor = root / area / "monitor"
            monitor.mkdir(parents=True)
            (monitor / "cron.sh").write_text("#!/bin/bash\nexit 99\n", encoding="utf-8")
            (monitor / name).write_text(self.HEADER + row, encoding="utf-8")
        return root

    def _lane_log_project(self, root: Path) -> Path:
        """setup 的布局：指针 DAY0-Prepare/activate-project 选中真实项目目录（R-016 §2）。"""
        project = root / "DAY0-Prepare" / "project-a"
        for area in self.LANE_ROWS:
            (project / "99-output-monitor" / area).mkdir(parents=True)
        (root / "DAY0-Prepare" / "activate-project").symlink_to("project-a")
        return project

    def _sparse_log(self, path: Path) -> None:
        """一个刚好 10 MB 的日志，用稀疏文件，不真写 10 MB。"""
        with path.open("wb") as handle:
            handle.truncate(self.LOG_LIMIT)

    @staticmethod
    def _lane_plan_ok(area: str) -> dict:
        return {"returncode": 0, "stdout": f"plan out {area}\n",
                "stderr": f"plan note {area}\n"}

    @staticmethod
    def _lane_collect_ok(area: str) -> dict:
        return {"returncode": 0, "stdout": f"collect out {area}\n" + marker(legacy()),
                "stderr": f"collect note {area}\n"}

    def _run_lane_log_slots(self, root: Path, *, plan=None, commands=None, stream_collect=False):
        """Run the real prod slot loop over ``root``; cron.sh itself is a stub.

        Returns (outcomes by slot, worker stderr, [(lane area, command)] the stub received).
        """
        received = []
        plan_raw = WORKER._canonical_json_line({
            "eth": [], "spx": [], "ib": [], "nv": [], "dynamic_identities": [], "ufm": [],
        })

        run_child = WORKER.run_interruptible

        def interruptible(command, cwd, timeout, **kwargs):
            area = Path(cwd).parent.name
            received.append((area, list(command)))
            if "--emit-target-plan-fd" in command:
                result = (plan or self._lane_plan_ok)(area)
                if result["returncode"] == 0:
                    os.write(int(command[command.index("--emit-target-plan-fd") + 1]), plan_raw)
                return dict(result), False
            if stream_collect:
                # R27-08 writes stdout/stderr as the real subprocess runs, not from its returned dict.
                return run_child(command, cwd, timeout, **kwargs)
            return self._lane_collect_ok(area), False

        scripts = {area: root / area / "monitor" / "cron.sh" for area in self.LANE_ROWS}
        bindings = {}
        for slot in WORKER.collection_cycle_source_slots("prod"):
            stem = slot.replace("/", "-")
            bindings[slot] = {
                "evidence": str(root / "cycle" / stem / "evidence-manifest.json"),
                "envelope": str(root / "cycle" / stem / "identity-envelope.json"),
                "input_inventory": str(root / "cycle/inputs" / f"{stem}.csv"),
            }
        identity = copy.deepcopy(IDENTITY)
        if (root / "DAY0-Prepare/activate-project").is_symlink():
            project = (root / "DAY0-Prepare/project-a").resolve(strict=True)
            identity["project_key"] = hashlib.sha256(os.fsencode(project)).hexdigest()
            del identity["cycle_id"]
            identity["cycle_id"] = hashlib.sha256(json.dumps(
                identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(WORKER, "HTTP_ROOT", root))
            stack.enter_context(mock.patch.dict(WORKER.SCRIPTS, scripts))
            stack.enter_context(mock.patch.dict("os.environ", {
                "DHCP_LEASES_FILE": str(root / "absent.leases"),
            }))
            stack.enter_context(mock.patch.object(
                WORKER, "_collection_snapshot_runtime",
                side_effect=lambda _slot, _bindings: copy.deepcopy(self.RESOLVED_EMPTY_RUNTIME),
            ))
            stack.enter_context(mock.patch.object(
                WORKER, "run_interruptible", side_effect=interruptible))
            if commands is not None:
                stack.enter_context(mock.patch.object(
                    WORKER, "commands_for_scope", return_value=commands))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(contextlib.redirect_stderr(stderr))
            result = WORKER.run_collection_slots(
                identity, artifact_bindings=bindings, timeout=10, lock_wait=0,
            )
        outcomes = {item["source_slot"]: item for item in result["outcomes"]}
        return outcomes, stderr.getvalue(), received

    def _stamped(self, text: str) -> list[str]:
        """每一行都带 WORKER::timestamp 的时间；返回去掉时间后的内容。"""
        lines = []
        for line in text.splitlines():
            match = self.STAMPED.fullmatch(line)
            self.assertIsNotNone(match, line)
            lines.append(match.group(1))
        return lines

    def _expected_segment(self, slot: str, phase: str, command: list, result: dict) -> list[str]:
        # 12-ztp-monitor 的 append_collector_log：RUN 行（argv 用 shlex.join）、每行 stdout、
        # 每行 stderr 前加 [stderr]、EXIT <rc>；块头换成 SWITCH-COLLECTION 并带 slot、cycle、phase
        return [
            f"[SWITCH-COLLECTION][RUN] slot={slot} cycle={IDENTITY['sequence']} "
            f"phase={phase} {shlex.join(command)}",
            *result["stdout"].splitlines(),
            *(f"[stderr] {line}" for line in result["stderr"].splitlines()),
            f"[SWITCH-COLLECTION][EXIT] {result['returncode']}",
        ]

    def test_each_slot_appends_cron_output_to_its_lane_log(self):
        # 问题文档 :1863；12-ztp-monitor append_collector_log；指导 :1532
        with tempfile.TemporaryDirectory() as directory:
            root = self._lane_log_tree(directory)
            previous = "[2026-11-01T00:00:00+00:00] earlier cron.sh output\n"
            (root / "ethernet/monitor/cronjob.log").write_text(previous, encoding="utf-8")
            for area in self.LANE_ROWS:
                script = root / area / "monitor/cron.sh"
                script.write_text(
                    "#!/bin/bash\n"
                    '[[ "$HTTP_ZTP_LIVE_PROGRESS" == 1 ]] || exit 99\n'
                    f"printf '%s' {shlex.quote('collect out ' + area + chr(10) + marker(legacy()))}\n"
                    f"echo 'collect note {area}' >&2\n", encoding="utf-8")
            outcomes, _stderr, received = self._run_lane_log_slots(root, stream_collect=True)
            logs = {area: (root / area / "monitor/cronjob.log").read_text(encoding="utf-8")
                    if (root / area / "monitor/cronjob.log").is_file() else ""
                    for area in self.LANE_ROWS}
        self.assertEqual(["accepted"] * 3, [item["outcome"] for item in outcomes.values()])
        self.assertTrue(logs["ethernet"].startswith(previous), "原有内容要保留")
        logs["ethernet"] = logs["ethernet"][len(previous):]
        for area in self.LANE_ROWS:
            slot = f"{area}/prod"
            plan_command, collect_command = [command for owner, command in received
                                             if owner == area]
            self.assertIn("--emit-target-plan-fd", plan_command)
            self.assertNotIn("--emit-target-plan-fd", collect_command)
            self.assertEqual(
                self._expected_segment(slot, "plan", plan_command, self._lane_plan_ok(area))
                + self._expected_segment(slot, "collect", collect_command,
                                         self._lane_collect_ok(area)),
                self._stamped(logs[area]), slot,
            )

    def test_log_write_failure_does_not_change_the_outcome(self):
        # 问题文档 :1863（同 12-ztp-monitor：写不进只告警）；指导 :1535
        with tempfile.TemporaryDirectory() as directory:
            root = self._lane_log_tree(directory)
            (root / "ethernet/monitor/cronjob.log").mkdir()
            outcomes, stderr, _received = self._run_lane_log_slots(root)
            other = (root / "infiniband/monitor/cronjob.log").is_file()
        self.assertEqual("accepted", outcomes["ethernet/prod"]["outcome"])
        self.assertIn("[WARN]", stderr)
        self.assertIn("ethernet/monitor/cronjob.log", stderr)
        self.assertTrue(other, "别的 lane 照常写")

    def test_commands_without_a_lane_script_write_no_log(self):
        # 指导 :1534：打桩命令里没有 cron.sh 路径时不写（回归）
        slots = ("ethernet/prod", "infiniband/prod", "nvlink/prod")
        with tempfile.TemporaryDirectory() as directory:
            root = self._lane_log_tree(directory)
            outcomes, _stderr, _received = self._run_lane_log_slots(
                root, commands=[["collector", slot] for slot in slots])
            written = sorted(str(path.relative_to(root)) for path in root.rglob("cronjob.log*"))
        self.assertEqual(["accepted"] * 3, [outcomes[slot]["outcome"] for slot in slots])
        self.assertEqual([], written)

    def test_a_lane_without_its_inventory_writes_no_lane_log(self):
        # 问题文档 :1863（「仍持有 cron.lock 时」）；C3-O6 (a)：不持锁的老分支不写
        with tempfile.TemporaryDirectory() as directory:
            root = self._lane_log_tree(directory)
            (root / "nvlink/monitor/nvsw.csv").unlink()
            outcomes, _stderr, received = self._run_lane_log_slots(root)
            present = {area: (root / area / "monitor/cronjob.log").exists()
                       for area in self.LANE_ROWS}
        self.assertEqual([["bash", str(root / "nvlink/monitor/cron.sh"), "--wait-lock", "0"]],
                         [command for area, command in received if area == "nvlink"])
        self.assertEqual("accepted", outcomes["nvlink/prod"]["outcome"])
        self.assertEqual({"ethernet": True, "infiniband": True, "nvlink": False}, present)

    def test_a_lane_log_link_not_written_by_setup_is_left_alone(self):
        # C3-O7 (a)：只经 setup 写法的链接、沿途都是真实目录才写；否则不写不转、只打 WARN
        # （WORKER::run_collection_slots 以 O_NOFOLLOW 打开 cron.lock 的先例）
        def foreign_link(root: Path, project: Path) -> Path:
            target = root / "elsewhere.log"
            lane_log = root / "ethernet/monitor/cronjob.log"
            lane_log.unlink()
            lane_log.symlink_to("../../elsewhere.log")
            return target

        def linked_network_dir(root: Path, project: Path) -> Path:
            outside = root / "outside-network"
            outside.mkdir()
            (project / "99-output-monitor/ethernet").rmdir()
            (project / "99-output-monitor/ethernet").symlink_to(outside)
            return outside / "cronjob.log"

        def linked_output_dir(root: Path, project: Path) -> Path:
            outside = root / "outside-output"
            for area in self.LANE_ROWS:
                (outside / area).mkdir(parents=True)
            (project / "99-output-monitor").rename(root / "replaced-output")
            (project / "99-output-monitor").symlink_to(outside)
            return outside / "ethernet/cronjob.log"

        def linked_day0(root: Path, project: Path) -> Path:
            (root / "DAY0-Prepare").rename(root / "real-day0")
            (root / "DAY0-Prepare").symlink_to("real-day0")
            return root / "real-day0/project-a/99-output-monitor/ethernet/cronjob.log"

        def linked_project_log(root: Path, project: Path) -> Path:
            target = root / "outside.log"
            (project / "99-output-monitor/ethernet/cronjob.log").symlink_to(target)
            return target

        for case in (foreign_link, linked_network_dir, linked_output_dir, linked_day0,
                     linked_project_log):
            with self.subTest(case=case.__name__), \
                    tempfile.TemporaryDirectory() as directory:
                root = self._lane_log_tree(directory)
                project = self._lane_log_project(root)
                lane_log = root / "ethernet/monitor/cronjob.log"
                lane_log.symlink_to(self.SETUP_LANE_LOG_LINK.format("ethernet"))
                target = case(root, project)
                text = os.readlink(lane_log)
                self._sparse_log(target)
                outcomes, stderr, _received = self._run_lane_log_slots(root)
                self.assertEqual("accepted", outcomes["ethernet/prod"]["outcome"])
                self.assertTrue(lane_log.is_symlink())
                self.assertEqual(text, os.readlink(lane_log))
                self.assertEqual(self.LOG_LIMIT, target.stat().st_size, "不写也不转")
                self.assertFalse(target.with_name("cronjob.log.1.gz").exists())
                self.assertIn("[WARN]", stderr)
                self.assertIn("ethernet/monitor/cronjob.log", stderr)

    def test_lane_log_is_rotated_by_its_writer_at_the_limit(self):
        # 问题文档 :1863；00 原则 :70（谁写谁转）；tools/log_rotation：经链接时在真实文件旁轮转
        with tempfile.TemporaryDirectory() as directory:
            root = self._lane_log_tree(directory)
            project = self._lane_log_project(root)
            lane_log = root / "ethernet/monitor/cronjob.log"
            lane_log.symlink_to(self.SETUP_LANE_LOG_LINK.format("ethernet"))
            real = project / "99-output-monitor/ethernet/cronjob.log"
            self._sparse_log(real)
            outcomes, stderr, _received = self._run_lane_log_slots(root)
            copy_path = real.with_name("cronjob.log.1.gz")
            rotated = copy_path.is_file()
            archived = b""
            if rotated:
                with gzip.open(copy_path, "rb") as stream:
                    archived = stream.read()
            remaining = real.read_text(encoding="utf-8")
            link_kept = lane_log.is_symlink() and os.readlink(lane_log) == \
                self.SETUP_LANE_LOG_LINK.format("ethernet")
            beside_link = list((root / "ethernet/monitor").glob("cronjob.log.*"))
        self.assertEqual("accepted", outcomes["ethernet/prod"]["outcome"])
        self.assertNotIn("[WARN]", stderr)
        self.assertTrue(rotated)
        self.assertTrue(link_kept, "链接还在")
        self.assertEqual([], beside_link, "副本在真实文件旁，不在链接旁")
        self.assertGreater(len(archived), self.LOG_LIMIT)
        self.assertIn(b"phase=plan", archived[self.LOG_LIMIT:])
        self.assertLess(len(remaining), self.LOG_LIMIT)
        self.assertIn("phase=collect", remaining)

    def test_planning_failure_still_appends_the_plan_segment(self):
        # 问题文档 :1863；C3-O2；指导 :1532（规划失败正是最需要日志的一轮）〔R:E-collection-08〕
        failed = {"returncode": 1, "stdout": "",
                  "stderr": "ERROR: target planning refused the inventory\n"}

        def plan(area):
            return failed if area == "ethernet" else self._lane_plan_ok(area)

        with tempfile.TemporaryDirectory() as directory:
            root = self._lane_log_tree(directory)
            outcomes, _stderr, received = self._run_lane_log_slots(root, plan=plan)
            text = (root / "ethernet/monitor/cronjob.log").read_text(encoding="utf-8") \
                if (root / "ethernet/monitor/cronjob.log").is_file() else ""
        self.assertEqual("worker_error", outcomes["ethernet/prod"]["outcome"])
        (plan_command,) = [command for area, command in received if area == "ethernet"]
        self.assertEqual(
            self._expected_segment("ethernet/prod", "plan", plan_command, failed),
            self._stamped(text),
        )
        self.assertNotIn("phase=collect", text)

    def test_a_skipped_slot_leaves_one_skip_line_in_its_lane_log(self):
        # 指导 :1533：C2 跳过的 slot 也写一行 SKIP（I-052 与 I-053 的交界）
        with tempfile.TemporaryDirectory() as directory:
            root = self._lane_log_tree(directory)
            (root / "nvlink/monitor/nvsw.csv").write_text(
                self.HEADER + "jump-a,eth_jump,192.0.2.20\n", encoding="utf-8")
            outcomes, _stderr, received = self._run_lane_log_slots(root)
            text = (root / "nvlink/monitor/cronjob.log").read_text(encoding="utf-8") \
                if (root / "nvlink/monitor/cronjob.log").is_file() else ""
        self.assertEqual("no_devices", outcomes["nvlink/prod"]["outcome"])
        self.assertEqual([], [command for area, command in received if area == "nvlink"])
        self.assertEqual([
            f"[SWITCH-COLLECTION][SKIP] slot=nvlink/prod cycle={IDENTITY['sequence']}: "
            "清单里没有这类设备",
        ], self._stamped(text))


if __name__ == "__main__":
    unittest.main()
