"""WP-14 R4-8 / S5,S9: reading a missing record is not a write operation."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest import mock


READER = Path(__file__).resolve().parents[1] / "tools" / "load-record.py"


class NativeRecordShowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.project = self.root / "DAY0-Prepare" / "demo"
        (self.project / "99-output-ztp").mkdir(parents=True)
        (self.project.parent / "activate-project").symlink_to("demo")
        self.show = runpy.run_path(str(READER))["main"]

    def snapshot(self):
        result = {}
        for p in [self.root, *self.root.rglob("*")]:
            st = p.lstat()
            result[p.relative_to(self.root)] = (st.st_ino, st.st_mode, st.st_mtime_ns)
        return result

    def expect_read_only_status(self, expected):
        before = self.snapshot()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = self.show(["show", "--json"], http_root=self.root)
        self.assertEqual(before, self.snapshot(), "reader changed the fixture tree")
        self.assertEqual(expected, status)
        return json.loads(output.getvalue())  # The CLI promises JSON, not a particular key order or layout.

    def test_missing_record_returns_three_without_creating_lock_or_record(self):
        self.expect_read_only_status(3)

    def test_held_deployment_lock_returns_five_then_three_after_release(self):
        def query(expected):
            if sys.platform == "darwin":
                # A reader mistakenly converted to a shared-lock probe would
                # return the same statuses; require the existing F_GETLK route.
                with mock.patch.object(fcntl, "flock", side_effect=AssertionError("Darwin reader called flock")):
                    self.expect_read_only_status(expected)
            else:
                self.expect_read_only_status(expected)

        with (self.root / ".deployment.lock").open("xb") as writer:
            fcntl.flock(writer.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            query(5)
        query(3)

    def test_no_activation_is_missing_without_touching_another_project(self):
        (self.project.parent / "activate-project").unlink()
        self.expect_read_only_status(3)

    def test_linux_reader_probes_once_and_closes_before_receipt_io(self):
        # Exercise Linux dispatch with real local flock; on Darwin this is not
        # evidence about a Linux kernel. The published fixture supplies identity.
        import types
        self._published()
        lock = self.root / ".deployment.lock"
        lock.touch(mode=0o600)
        observations = []
        real_flock = fcntl.flock
        original = self.show.__globals__["_read_bound"]

        def observe_probe(fd, op):
            observations.append((op, fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE))
            return real_flock(fd, op)

        def read_after_close(*args, **kwargs):
            # A fresh exclusive flock must succeed before opening either record.
            with lock.open("rb") as independent:
                real_flock(independent.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return original(*args, **kwargs)

        with mock.patch.dict(self.show.__globals__, {"sys": types.SimpleNamespace(platform="linux"),
                                                    "_read_bound": read_after_close}), \
                mock.patch.object(fcntl, "flock", side_effect=observe_probe):
            with lock.open("rb") as writer:
                real_flock(writer.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.expect_read_only_status(5)
            self.expect_read_only_status(0)
        self.assertEqual([(fcntl.LOCK_SH | fcntl.LOCK_NB, os.O_RDONLY)] * 2, observations)

    def test_external_pointer_is_not_a_missing_or_matching_active_project(self):
        link = self.project.parent / "activate-project"
        link.unlink()
        link.symlink_to("../outside")
        self.expect_read_only_status(4)

    def test_unknown_record_never_claims_matching_or_echoes_its_contents(self):
        records = self.project / "99-output-ztp/load-records"
        records.mkdir(mode=0o700)
        (records / "unknown.json").write_text('{"backend":"native","status":"committed_serving","secret":"secret-value"}')
        result = self.expect_read_only_status(4)
        self.assertNotIn("secret-value", str(result))

    def test_external_records_directory_is_rejected_without_reading_it(self):
        (self.root / "outside").mkdir()
        (self.project / "99-output-ztp/load-records").symlink_to(self.root / "outside")
        self.expect_read_only_status(4)

    def test_lock_symlink_is_not_opened_and_is_not_a_missing_lock(self):
        (self.root / ".deployment.lock").symlink_to(self.root / "unused")
        self.expect_read_only_status(4)

    def test_linux_probe_only_contention_is_busy(self):
        import errno
        import types
        (self.root / ".deployment.lock").touch(mode=0o600)
        with mock.patch.dict(self.show.__globals__, {"sys": types.SimpleNamespace(platform="linux")}):
            for err, status in [(errno.EWOULDBLOCK, 5), (errno.EACCES, 4), (errno.EINPROGRESS, 4)]:
                with self.subTest(err=err), mock.patch.object(fcntl, "flock", side_effect=OSError(err, "probe")):
                    self.expect_read_only_status(status)

    def test_real_native_writer_then_show_binds_changed_release_and_observes_actual_lock(self):
        """WP-14 S5/S6/S9: real store and lock in this owned project; no handcrafted success ticket."""
        from tools import deployment_lock, load_record_store
        rid = "0123456789abcdefabcd"
        output = self.project / "99-output-ztp"
        generation = "generations/" + rid
        (output / generation).mkdir(parents=True)
        (output / "current").symlink_to(generation)
        manifest = output / "current-release.json"
        payload = b'{"schema_version":2,"project":"demo","release_id":"0123456789abcdefabcd"}\n'
        expected_digest = hashlib.sha256(payload).hexdigest()
        manifest.write_bytes(payload)
        (output / generation / "current-release.json").write_bytes(payload)
        with mock.patch.object(load_record_store, "RECORD_UID", os.getuid()), \
                mock.patch.dict(self.show.__globals__, {"RECORD_UID": os.getuid()}):
            # Only the writer creates/acquires the lock. The reader must not
            # unlock it, remove it to get a green, or decide from a stale attempt.
            fd = deployment_lock.acquire_lock_descriptor(self.root)
            try:
                def guard():
                    deployment_lock.require_current_exclusive_lock_descriptor(self.root / ".deployment.lock", fd)
                with load_record_store.begin(self.project, guard, invocation=None,
                                             effective={"host_role": "management-server"}) as attempt:
                    attempt.finish("committed_serving", release_id=rid, expected_manifest_sha256=expected_digest)
                self.expect_read_only_status(5)
            finally:
                deployment_lock.release_lock_descriptor(fd)
            lock = self.root / ".deployment.lock"
            self.assertTrue(lock.is_file(), "the real writer leaves the named lock in place")
            result = self.expect_read_only_status(0)
            self.assertEqual(hashlib.sha256(payload).hexdigest(), result["release_manifest_sha256"])
            manifest.write_bytes(payload + b" ")
            self.expect_read_only_status(4)

    def _write_show_attempt(self, result, *, rid="0123456789abcdefabcd", source_batch=None):
        # Use the real Native writer and its deployment lock. Only the release
        # and invocation are synthetic; no handcrafted attempt or success file.
        from tools import deployment_lock, load_record_store
        output = self.project / "99-output-ztp"
        generation = "generations/" + rid
        manifest = output / "current-release.json"
        argv = ["demo", "--host-role", "management-server", "--prod", "--switch", "eth",
                "--ssh-dir", "ARGV-ONLY-SENTINEL"]
        effective = dict(host_role="management-server", scope="prod", switch="eth")
        if result == "committed_not_started":
            effective.update(service_start="non_tty_default", service_start_source="non_tty_default")
        else:
            argv.extend(["--update-passwords", "--start-services"])
            effective.update(service_start="flag", service_start_source="flag")
        if source_batch:
            argv.append("--import-configs")  # No timestamp supplied on the command line.
            effective.update(import_source_timestamp=source_batch, import_output_timestamp="20260606_060606")
        invocation = dict(cwd="/public", cwd_error=None, argv0="11-load.py", executable=sys.executable,
                          uid=os.getuid(), started_at_utc="2026-06-06T06:06:06+00:00", display_tz="UTC", argv=argv)
        with mock.patch.object(load_record_store, "RECORD_UID", os.getuid()):
            fd = deployment_lock.acquire_lock_descriptor(self.root)
            try:
                def guard():
                    deployment_lock.require_current_exclusive_lock_descriptor(self.root / ".deployment.lock", fd)
                with load_record_store.begin(self.project.resolve(), guard, invocation=invocation,
                                             effective=effective) as attempt:
                    if not (output / generation).exists():
                        (output / generation).mkdir(parents=True)
                        payload = ('{"schema_version":2,"project":"demo","release_id":"%s"}\n' % rid).encode()
                        manifest.write_bytes(payload)
                        (output / generation / "current-release.json").write_bytes(payload)
                        selector = output / "current"
                        if selector.is_symlink():
                            selector.unlink()
                        selector.symlink_to(generation)
                    attempt.finish(result, release_id=rid, expected_manifest_sha256=hashlib.sha256(
                        manifest.read_bytes()).hexdigest(),
                        failure_phase="服务启动门禁" if result == "committed_then_failed" else None)
                    return output / "load-records" / attempt.name
            finally:
                deployment_lock.release_lock_descriptor(fd)

    def _show_both(self, expected):
        with mock.patch.dict(self.show.__globals__, {"RECORD_UID": os.getuid()}):
            data = self.expect_read_only_status(expected)
            before, out = self.snapshot(), io.StringIO()
            with contextlib.redirect_stdout(out):
                status = self.show(["show"], http_root=self.root)
            self.assertEqual(expected, status)
            self.assertEqual(before, self.snapshot())
        for view in (json.dumps(data, ensure_ascii=False), out.getvalue()):
            self.assertNotIn("ARGV-ONLY-SENTINEL", view)
            self.assertNotIn("--update-passwords", view)
        return data, out.getvalue()

    def _expect_committed_failure(self, expected):
        data, text = self._show_both(expected)
        self.assertNotEqual("matched", data["state"])
        self.assertRegex(json.dumps(data, ensure_ascii=False), r"committed_then_failed|已提交.{0,16}失败")
        self.assertIn("已提交", text)
        self.assertIn("失败", text)
        self.assertRegex(text, r"(?:不可|不要|勿|禁止|不能).{0,12}(?:重跑|重放|重试|重新执行)")

    def test_show_warns_about_latest_postcommit_failure_even_without_success(self):
        # WP-14 / S12 #3: choose by sequence, never by file mtime.
        older = self._write_show_attempt("committed_not_started")
        newer = self._write_show_attempt("committed_then_failed")
        record = json.loads(newer.read_bytes())
        self.assertEqual("committed_then_failed", record["result"])
        self.assertEqual("服务启动门禁", record["failure_phase"])
        os.utime(older, (2000000000, 2000000000))
        self._expect_committed_failure(3)

    def test_show_warns_about_postcommit_failure_when_previous_success_is_stale(self):
        previous = self._write_show_attempt("committed_serving")
        success = previous.parent / "current_success.json"
        original = success.read_bytes()
        self._write_show_attempt("committed_then_failed", rid="ab" * 10)
        self.assertEqual(original, success.read_bytes())
        self._expect_committed_failure(4)

    def test_show_reports_not_started_separately_from_matching_success(self):
        # R4-3: the same release may have succeeded before; that is not this attempt.
        self._write_show_attempt("committed_serving")
        self._write_show_attempt("committed_not_started")
        data, text = self._show_both(0)
        self.assertEqual("committed_serving", data["result"])
        self.assertEqual("0123456789abcdefabcd", data["release_id"])
        self.assertRegex(json.dumps(data, ensure_ascii=False), r"committed_not_started|已提交.{0,16}未启动")
        self.assertIn("已提交", text)
        self.assertRegex(text, r"未启动|未.{0,4}启动服务|没有启动")

    def test_show_identifies_actual_source_batch_for_implicit_import(self):
        # WP-14 / S12 #6: identify the validated batch, not the output timestamp.
        self._write_show_attempt("committed_serving", source_batch="20220202_020202")
        data, text = self._show_both(0)
        self.assertEqual("20220202_020202", data["import_source_timestamp"])
        self.assertIn("20220202_020202", json.dumps(data, ensure_ascii=False))
        self.assertIn("20220202_020202", text)

    def test_implicit_import_batch_of_non_serving_attempt_is_not_the_previous_success(self):
        # S12 #4/#6: an implicit import can commit without starting services.
        self._write_show_attempt("committed_serving", source_batch="20220202_020202")
        # LOAD includes imported_configs.source_name in release_basis: a new batch changes the ID.
        self._write_show_attempt("committed_not_started", rid="ab" * 10, source_batch="20230303_030303")
        data, text = self._show_both(4)
        self.assertEqual("mismatch", data["state"])
        self.assertEqual("committed_not_started", data["latest_attempt_result"])
        self.assertNotIn("import_source_timestamp", data)
        self.assertNotIn("20220202_020202", text)
        self.assertEqual("20230303_030303", data["latest_attempt_import_source_timestamp"])
        self.assertIn("20230303_030303", text)
        self.assertNotIn("20260606_060606", text)

    def _published(self):
        # Synthetic private store belongs to the actual test uid; the CLI's
        # default remains uid 0. No chmod/chown outside this temporary project.
        owner = mock.patch.dict(self.show.__globals__, {"RECORD_UID": os.getuid()})
        owner.start()
        self.addCleanup(owner.stop)
        output = self.project / "99-output-ztp"
        records = output / "load-records"
        records.mkdir(mode=0o700)
        rid = "0123456789abcdefabcd"
        target = "generations/" + rid
        (output / target).mkdir(parents=True)
        (output / "current").symlink_to(target)
        manifest = b'{"schema_version":2,"project":"demo","release_id":"0123456789abcdefabcd"}\n'
        (output / "current-release.json").write_bytes(manifest)
        (output / target / "current-release.json").write_bytes(manifest)
        record = {"schema_version": 1, "attempt_id": "a"*32, "backend": "native",
                  "project": "demo", "invoked_by": "operator", "phase": "finished",
                  "result": "committed_serving", "release_id": rid, "selector_target": target,
                  "release_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                  "invocation": None}
        current = records / "current_success.json"
        current.write_text(json.dumps(record))
        current.chmod(0o600)
        return output, current, record

    def test_current_native_serving_receipt_matches_exact_active_release(self):
        _output, path, ticket = self._published()
        ticket["diagnostic"] = "UNREVIEWED-RECEIPT-CONTENT"
        path.write_text(json.dumps(ticket))
        result = self.expect_read_only_status(0)
        self.assertIn("不证明", result["note"])
        self.assertEqual("demo", result["project"])
        self.assertEqual("0123456789abcdefabcd", result["release_id"])
        self.assertEqual(ticket["release_manifest_sha256"], result["release_manifest_sha256"])
        self.assertNotIn("UNREVIEWED-RECEIPT-CONTENT", str(result))

    def test_matching_bytes_do_not_hide_a_dangling_activation_or_pending_restore(self):
        output, _path, record = self._published()
        selected = output / record["selector_target"]
        payload = (selected / "current-release.json").read_bytes()
        (selected / "current-release.json").unlink()
        selected.rmdir()
        self.expect_read_only_status(4)
        selected.mkdir()
        (selected / "current-release.json").write_bytes(payload)
        rollback = output / "rollback-receipts"
        rollback.mkdir(mode=0o700)
        (rollback / (record["release_id"] + ".restore-pending")).touch()
        self.assertIn("恢复", self.expect_read_only_status(4)["message"])

    def test_selected_generation_requires_actual_parent_manifest_bytes(self):
        output, _, record = self._published()
        leaf = output / record["selector_target"] / "current-release.json"
        payload = leaf.read_bytes()
        for condition in ("different_bytes", "missing", "symlink"):
            with self.subTest(condition=condition):
                leaf.unlink()
                if condition == "different_bytes":
                    leaf.write_bytes(payload + b" ")
                elif condition == "symlink":
                    leaf.symlink_to(output / "current-release.json")
                try:
                    self.expect_read_only_status(4)
                finally:
                    if os.path.lexists(leaf):
                        leaf.unlink()
                    leaf.write_bytes(payload)
        self.expect_read_only_status(0)

    def test_receipt_digest_cannot_authorize_other_project_or_manifest_schema(self):
        output, ticket, record = self._published()
        for values in ({"schema_version":1,"project":"demo"}, {"schema_version":2,"project":"other"},
                       {"schema_version":2}):
            with self.subTest(fields=values):
                payload = json.dumps(dict(values,release_id=record["release_id"])).encode()
                for directory in (output,output / record["selector_target"]):
                    (directory / "current-release.json").write_bytes(payload)
                ticket.write_text(json.dumps(dict(record,release_manifest_sha256=hashlib.sha256(payload).hexdigest())))
                self.expect_read_only_status(4)

    def test_changed_release_bytes_or_current_selector_do_not_match(self):
        output, _path, _record = self._published()
        manifest = output / "current-release.json"
        original = manifest.read_bytes()
        manifest.write_bytes(original + b" ")
        self.expect_read_only_status(4)
        manifest.write_bytes(original)
        (output / "current").unlink()
        (output / "current").symlink_to("generations/" + "f"*20)
        self.expect_read_only_status(4)

    def test_wrong_project_phase_result_backend_or_schema_does_not_match(self):
        _output, path, baseline = self._published()
        for key, value in (("project", "other"), ("phase", "started"), ("result", "committed_not_started"),
                           ("backend", "docker"), ("schema_version", True), ("release_id", None),
                           ("selector_target", None), ("release_manifest_sha256", None)):
            with self.subTest(key=key):
                path.write_text(json.dumps(dict(baseline, **{key: value})))
                result = self.expect_read_only_status(4)
                if key == "backend":
                    self.assertIn("不支持", result["message"])

    def test_links_duplicate_keys_and_oversized_receipt_are_rejected(self):
        _output, path, baseline = self._published()
        good = json.dumps(baseline)
        path.write_text(good[:-1] + ',"result":"committed_serving"}')
        self.expect_read_only_status(4)
        path.write_text(good + " "*(64*1024))
        self.expect_read_only_status(4)
        path.write_text(good)
        other = path.parent / "other.json"
        os.link(path, other)
        self.expect_read_only_status(4)
        path.unlink()
        path.symlink_to(other.name)
        self.expect_read_only_status(4)
