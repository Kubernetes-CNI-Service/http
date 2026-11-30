"""Manual worker status publication: held stage identity and worker/CGI status.

Deterministic subset of TEST C212 (commit 0180d99bc7af87304f99889021a0c3ccda0202ee,
"Bind manual worker status publication to held parents and staged content"),
adapted to the DEV publisher ``monitor/manual-ztp-worker.py::atomic_json``
(guide v3.1.8 WP-4, D8-5 (a): only the stage/target identity checks DEV still
lacks).  DEV keeps its own landed rules: the status parent is not group/other
writable, a changed stage is retained as evidence, and the parent directory is
synced.  All filesystem changes stay in a private temporary tree; CGI
authentication fields are input models, and no device, Apache or daemon is used.
"""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
OLD = {"scope": "prod", "devices": {"leaf01": {"hostname": "leaf01", "state": "running"}}}
NEW = {"scope": "prod", "message": "正常状态", "devices": {"leaf01": {"hostname": "leaf01", "state": "success"}}}
FOREIGN = {"scope": "prod", "devices": {"leaf01": {"hostname": "leaf01", "state": "failed", "operation_id": "foreign:retained"}}}
STAGE_GLOB = ".manual-ztp.status.json.*"


def identity(path):
    metadata = path.lstat()
    return tuple(getattr(metadata, key) for key in (
        "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
        "st_size", "st_mtime_ns", "st_ctime_ns"))


def image(path):
    return identity(path), path.read_bytes()


class WorkerStatusPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="worker-status-publication-")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name).resolve()
        self.private.chmod(0o700)
        self.worker = load_script("status_publication_worker", ROOT / "monitor/manual-ztp-worker.py")
        self.control = load_script("status_publication_cgi", ROOT / "monitor/manual-ztp-control.cgi")

    def write_literal(self, path, payload, mode=0o644):
        path.write_text(json.dumps(payload, ensure_ascii=False) + "\n", encoding="utf-8")
        path.chmod(mode)

    def fixture(self, name):
        case = self.private / name
        case.mkdir(mode=0o700)
        visible = case / "status"
        # DEV publishes only through a parent that is not group/other writable
        # (test_monitor_stack_review ControlPlaneTests
        # .test_worker_publication_rejects_unsafe_prior_image_and_parent_without_repair);
        # the TEST status775 case is not taken.
        visible.mkdir(mode=0o755)
        visible.chmod(0o755)
        target = visible / "manual-ztp.status.json"
        self.write_literal(target, OLD, 0o640)
        return case, visible, target

    def cgi_get(self, status):
        raw = io.BytesIO()
        output = io.TextIOWrapper(raw, encoding="utf-8", newline="", write_through=True)
        environment = {"CONTROL_REQUIRE_AUTH": "1", "AUTH_TYPE": "Basic", "REMOTE_USER": "nvis",
                       "SCRIPT_NAME": "/monitor/control/manual-ztp", "PATH_INFO": "", "REQUEST_METHOD": "GET"}
        try:
            with mock.patch.dict(os.environ, environment, clear=True), \
                    mock.patch.multiple(self.control, STATUS_DIR=status.parent, STATUS_FILE=status,
                        REQUEST_FILE=status.parent / "absent-request.json", PID_FILE=status.parent / "absent-worker.pid"), \
                    mock.patch.object(self.control.sys, "stdout", output):
                self.control.main()
            output.flush()
            response = raw.getvalue()
        finally:
            output.detach()
        header, body = response.split(b"\r\n\r\n", 1)
        self.assertTrue(header.startswith(b"Status: 200 OK\r\n"))
        self.assertEqual(1, header.split(b"\r\n").count(b"Cache-Control: no-store"))
        self.assertIn(b"Content-Type: application/json; charset=utf-8", header)
        length = next(line for line in header.split(b"\r\n") if line.startswith(b"Content-Length: "))
        self.assertEqual(len(body), int(length.split(b": ", 1)[1]))
        value = json.loads(body.decode("utf-8"))
        self.assertFalse(value["process_alive"])
        self.assertFalse((status.parent / "absent-request.json").exists())
        self.assertFalse((status.parent / "absent-worker.pid").exists())
        return value

    def rebound_write(self, name, kind, writer):
        case, visible, target = self.fixture(name)
        original = image(target)
        detached = case / "detached"
        foreign = case / "foreign" if kind == "symlink" else visible
        actual_fsync = os.fsync
        observation = {}
        def after_real_stage_fsync(descriptor):
            actual_fsync(descriptor)
            if observation or not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return
            visible.rename(detached)
            foreign.mkdir(mode=0o700)
            if kind == "symlink":
                visible.symlink_to(foreign, target_is_directory=True)
            stages = list(detached.glob(STAGE_GLOB))
            self.assertEqual(1, len(stages), "rendezvous must be the actual staged JSON fsync")
            stage = stages[0]
            self.assertEqual(os.fstat(descriptor).st_ino, stage.stat().st_ino)
            # DEV syncs the stage after fchmod, so its mode is already the
            # requested one here (the TEST 0600 check belongs to its order).
            foreign_stage = foreign / stage.name
            foreign_stage.write_bytes(stage.read_bytes())
            foreign_stage.chmod(0o600)
            foreign_target = foreign / target.name
            self.write_literal(foreign_target, FOREIGN, 0o640)
            sentinel = foreign / "unrelated-sentinel.bin"
            sentinel.write_bytes(b"foreign bytes must not be mutated\x00\n")
            sentinel.chmod(0o600)
            observation.update(stage=stage.name, foreign_target=image(foreign_target),
                               foreign_stage=image(foreign_stage), sentinel=image(sentinel))
        failure = None
        with mock.patch.object(self.worker.os, "fsync", side_effect=after_real_stage_fsync):
            try:
                writer(target)
            except (OSError, ValueError) as exc:
                failure = exc
        self.assertTrue(observation, "actual fsync-before-commit window must execute")
        for key, path in (("foreign_target", foreign / target.name),
                          ("foreign_stage", foreign / observation["stage"]),
                          ("sentinel", foreign / "unrelated-sentinel.bin")):
            with self.subTest(retained=key):
                self.assertTrue(path.exists(), "no path cleanup may unlink a foreign same-name stage")
                self.assertEqual(observation[key], image(path))
        with self.subTest(retained="detached old formal target"):
            self.assertEqual(original, image(detached / target.name))
        with self.subTest(cleanup="this proven original staged inode only"):
            self.assertFalse((detached / observation["stage"]).exists(),
                             "the held original staged inode must be cleaned without touching its foreign namesake")
        with self.subTest(fail_closed=True):
            self.assertIsNotNone(failure, "directory rebinding must not return writer success")
        return target, detached, observation

    def test_normal_literal_payload_mode_and_current_owner(self):
        for mode, existing in ((0o644, False), (0o600, True), (0o640, True)):
            with self.subTest(mode=oct(mode), existing=existing):
                case, visible, target = self.fixture(f"normal-{mode}-{existing}")
                owner = target.stat().st_uid, target.stat().st_gid
                if not existing:
                    target.unlink()
                self.worker.atomic_json(target, NEW, mode=mode)
                self.assertEqual(NEW, json.loads(target.read_text(encoding="utf-8")))
                self.assertTrue(target.read_bytes().endswith(b"\n"))
                self.assertEqual(mode, stat.S_IMODE(target.stat().st_mode))
                self.assertEqual(owner, (target.stat().st_uid, target.stat().st_gid))
                self.assertEqual(0o755, stat.S_IMODE(visible.stat().st_mode))
                self.assertEqual([target.name], sorted(child.name for child in visible.iterdir()))

    def test_existing_target_group_is_kept_and_not_mistaken_for_drift(self):
        # The stage takes the previous image's owner (DEV fchown, 0180d99
        # fchown to the existing uid/gid); that owner is the expected one.
        case, visible, target = self.fixture("existing-group")
        group = target.stat().st_gid
        others = [value for value in os.getgroups() if value != group]
        if not others and os.geteuid() == 0:
            others = [group + 1]
        self.assertTrue(others, "the fixture needs a second group the test user may assign")
        os.chown(target, -1, others[0])
        self.worker.atomic_json(target, NEW, mode=0o640)
        self.assertEqual(NEW, json.loads(target.read_text(encoding="utf-8")))
        self.assertEqual((os.geteuid(), others[0]), (target.stat().st_uid, target.stat().st_gid))
        self.assertEqual(0o640, stat.S_IMODE(target.stat().st_mode))
        self.assertEqual([target.name], sorted(child.name for child in visible.iterdir()))

    def test_metadata_transition_cannot_adopt_equal_length_rewritten_payload(self):
        # C212: the stage content is bound to the bytes first written; a
        # same-length rewrite that restores mtime is not adopted (0180d99
        # "staged content changed; HOLD").
        case, visible, target = self.fixture("metadata-payload-drift")
        before = image(target)
        actual_fchmod = os.fchmod
        observation = {}
        def rewrite_after_real_fchmod(descriptor, mode):
            actual_fchmod(descriptor, mode)
            metadata = os.fstat(descriptor)
            stages = list(visible.glob(STAGE_GLOB))
            self.assertEqual(1, len(stages), "must hit the actual held stage")
            stage = stages[0]
            self.assertEqual(metadata.st_ino, stage.stat().st_ino)
            # The rewrite goes through the stage name (the held descriptor
            # may be write-only); its owner can open it while it is staged.
            original = stage.read_bytes()
            self.assertEqual(1, original.count(b'"state": "success"'))
            changed = original.replace(b'"state": "success"', b'"state": "failure"')
            self.assertEqual(len(original), len(changed))
            writer = os.open(stage, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                self.assertEqual(len(changed), os.pwrite(writer, changed, 0))
            finally:
                os.close(writer)
            os.utime(stage, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
            self.assertEqual(metadata.st_mtime_ns, os.fstat(descriptor).st_mtime_ns)
            self.assertEqual(metadata.st_size, os.fstat(descriptor).st_size)
            observation.update(inode=metadata.st_ino, rewritten=json.loads(changed))
        failure = None
        with mock.patch.object(self.worker.os, "fchmod", side_effect=rewrite_after_real_fchmod):
            try:
                self.worker.atomic_json(target, NEW)
            except (OSError, ValueError) as exc:
                failure = exc
        self.assertTrue(observation, "the real successful fchmod boundary must execute")
        self.assertEqual("failure", observation["rewritten"]["devices"]["leaf01"]["state"])
        with self.subTest(rejected=True):
            self.assertIsNotNone(failure, "controlled ctime changes must not adopt unknown stage content")
        with self.subTest(old_formal=True):
            self.assertEqual(before, image(target))
        with self.subTest(changed_stage_retained_not_published=True):
            # DEV keeps a changed stage as evidence (test_monitor_stack_review
            # ControlPlaneTests.test_worker_state_rejects_and_retains_foreign_stage_and_late_image).
            self.assertEqual([observation["inode"]], [path.stat().st_ino for path in visible.glob(STAGE_GLOB)])

    def test_metadata_transition_cannot_adopt_appended_payload(self):
        # C212: bytes appended to the stage after it was written, with mtime
        # restored, are not adopted either (0180d99 "staged content changed;
        # HOLD"; review-318-MZTP S1).
        case, visible, target = self.fixture("metadata-payload-append")
        before = image(target)
        actual_fchmod = os.fchmod
        observation = {}
        def append_after_real_fchmod(descriptor, mode):
            actual_fchmod(descriptor, mode)
            metadata = os.fstat(descriptor)
            stages = list(visible.glob(STAGE_GLOB))
            self.assertEqual(1, len(stages), "must hit the actual held stage")
            stage = stages[0]
            self.assertEqual(metadata.st_ino, stage.stat().st_ino)
            extra = b'{"state": "failure"}\n'
            writer = os.open(stage, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                self.assertEqual(len(extra), os.write(writer, extra))
            finally:
                os.close(writer)
            os.utime(stage, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
            self.assertEqual(metadata.st_mtime_ns, os.fstat(descriptor).st_mtime_ns)
            self.assertEqual(metadata.st_size + len(extra), os.fstat(descriptor).st_size)
            observation.update(inode=metadata.st_ino)
        failure = None
        with mock.patch.object(self.worker.os, "fchmod", side_effect=append_after_real_fchmod):
            try:
                self.worker.atomic_json(target, NEW)
            except (OSError, ValueError) as exc:
                failure = exc
        self.assertTrue(observation, "the real successful fchmod boundary must execute")
        with self.subTest(rejected=True):
            self.assertIsNotNone(failure, "appended stage bytes must not be published")
        with self.subTest(old_formal=True):
            self.assertEqual(before, image(target))
        with self.subTest(changed_stage_retained_not_published=True):
            self.assertEqual([observation["inode"]], [path.stat().st_ino for path in visible.glob(STAGE_GLOB)])

    def test_stage_mode_or_group_change_after_fchmod_is_not_adopted(self):
        # C212: after fchmod only the permission bits (and after fchown only
        # the owner) may differ from the written stage (0180d99 "staged
        # identity changed during fchmod; HOLD").
        for change in ("mode", "group"):
            with self.subTest(change=change):
                case, visible, target = self.fixture("transition-" + change)
                before = image(target)
                group = target.stat().st_gid
                others = [value for value in os.getgroups() if value != group]
                if not others and os.geteuid() == 0:
                    others = [group + 1]
                self.assertTrue(others, "the fixture needs a second group the test user may assign")
                actual_fchmod = os.fchmod
                observation = {}
                def drift_after_real_fchmod(descriptor, mode):
                    actual_fchmod(descriptor, mode)
                    if change == "mode":
                        actual_fchmod(descriptor, 0o666)
                    else:
                        os.fchown(descriptor, -1, others[0])
                    observation.update(inode=os.fstat(descriptor).st_ino)
                failure = None
                with mock.patch.object(self.worker.os, "fchmod", side_effect=drift_after_real_fchmod):
                    try:
                        self.worker.atomic_json(target, NEW)
                    except (OSError, ValueError) as exc:
                        failure = exc
                self.assertTrue(observation, "the real successful fchmod boundary must execute")
                with self.subTest(rejected=True):
                    self.assertIsNotNone(failure, "a stage whose mode/owner changed after fchmod must not be published")
                with self.subTest(old_formal=True):
                    self.assertEqual(before, image(target))
                with self.subTest(changed_stage_retained_not_published=True):
                    self.assertEqual([observation["inode"]], [path.stat().st_ino for path in visible.glob(STAGE_GLOB)])

    def test_actual_fsync_directory_and_symlink_rebind_preserve_foreign_objects(self):
        for kind in ("directory", "symlink"):
            with self.subTest(parent_kind=kind):
                self.rebound_write("direct-" + kind, kind,
                                   lambda path: self.worker.atomic_json(path, NEW))

    def test_real_worker_device_updates_reach_authenticated_cgi_get(self):
        case, visible, target = self.fixture("normal-workflow")
        with mock.patch.multiple(self.worker, STATUS_DIR=visible, STATUS_FILE=target):
            self.worker.initialize_status("prod")
            self.worker.write_device_status("leaf01", "config_sync_running", scope="prod", operation="replace-config", operation_id="model:first")
            self.worker.write_device_status("leaf02", "success", scope="prod", operation="ztp", operation_id="model:second")
        before = image(target)
        result = self.cgi_get(target)
        self.assertEqual("prod", result["scope"])
        self.assertEqual({"leaf01", "leaf02"}, set(result["devices"]))
        self.assertEqual(("config_sync_running", "replace-config", "model:first"), tuple(result["devices"]["leaf01"][key] for key in ("state", "operation", "operation_id")))
        self.assertEqual(("success", "ztp", "model:second"), tuple(result["devices"]["leaf02"][key] for key in ("state", "operation", "operation_id")))
        self.assertEqual(before, image(target), "GET is read-only")

    def test_real_worker_rebind_cannot_publish_false_success_to_cgi(self):
        def write_device(path):
            with mock.patch.multiple(self.worker, STATUS_DIR=path.parent, STATUS_FILE=path):
                self.worker.write_device_status("leaf01", "success", scope="prod", operation="ztp", operation_id="new:must-not-publish")
        target, detached, observation = self.rebound_write("rebound-workflow", "directory", write_device)
        result = self.cgi_get(target)
        self.assertEqual(FOREIGN["devices"], result["devices"])
        self.assertNotIn("new:must-not-publish", target.read_text(encoding="utf-8"))
        self.assertEqual(OLD, json.loads((detached / target.name).read_text(encoding="utf-8")))


class WorkerConfigSyncTimeoutTests(unittest.TestCase):
    def test_config_sync_outer_timeout_fails_once_without_resubmission(self):
        # F21 (TEST c14778d4ed97b21f57d62d7b35e3cdefa1d781dc) and guide v3.1.8
        # WP-4: an unknown submission outcome is never re-sent.
        worker = load_script("status_publication_timeout_worker", ROOT / "monitor/manual-ztp-worker.py")
        writes = []
        with mock.patch.object(worker, "write_device_status", side_effect=lambda host, state, **kw: writes.append((state, kw))), \
             mock.patch.object(worker, "active_project", return_value=None), \
             mock.patch.object(worker, "latest_device_state", return_value={}), \
             mock.patch.object(worker, "command_for", return_value=["local-test"]), \
             mock.patch.object(worker.subprocess, "run", side_effect=subprocess.TimeoutExpired("sync", 1)) as run:
            worker.execute("leaf01", "prod", 1, 1, 1, operation="replace-config",
                           operation_id="op", trigger_id="tr", requested_operation="replace-config",
                           preview_fingerprint={"current_sha256": "a" * 64})
        self.assertEqual(["config_sync_running", "failed"], [state for state, _ in writes])
        self.assertEqual("config_sync", writes[-1][1]["phase"])
        self.assertEqual(1, run.call_count)


if __name__ == "__main__":
    unittest.main()
