"""H4/R-004 direct contract in a caller-owned synthetic hosts file only."""

import ast
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest import mock

from test_cases.native_cpld_physical_io import owned_test_root
from tools import etc_hosts
from tools.etc_hosts import update_managed_hosts


class NativeHostsTargetTests(unittest.TestCase):
    """Synthetic fds only: neither the host root nor its /etc is opened."""

    def test_native_parent_accepts_root_owned_0755_without_following_links(self):
        from types import SimpleNamespace
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        safe = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        with mock.patch.object(etc_hosts.sys, "platform", "linux"), \
             mock.patch.object(os, "geteuid", return_value=0), \
             mock.patch.object(os, "open", side_effect=[41, 42]) as opened, \
             mock.patch.object(os, "fstat", return_value=safe) as statted, \
             mock.patch.object(os, "close") as closed:
            with etc_hosts._held_native_hosts_parent(Path("/etc")) as fd:
                self.assertEqual(fd, 42)
            self.assertEqual(opened.call_args_list,
                             [mock.call("/", flags), mock.call("etc", flags, dir_fd=41)])
            self.assertEqual(statted.call_args_list, [mock.call(41), mock.call(42)])
            self.assertEqual(closed.call_args_list, [mock.call(42), mock.call(41)])

    def test_native_parent_refuses_wrong_identity_path_permissions_or_symlink(self):
        from types import SimpleNamespace
        for platform, uid, path in (("darwin", 0, "/etc"), ("linux", 501, "/etc"),
                                    ("linux", 0, "/tmp/etc")):
            with self.subTest(platform=platform, uid=uid, path=path), \
                 mock.patch.object(etc_hosts.sys, "platform", platform), \
                 mock.patch.object(os, "geteuid", return_value=uid), \
                 mock.patch.object(os, "open") as opened:
                with self.assertRaises(ValueError), etc_hosts._held_native_hosts_parent(Path(path)):
                    self.fail("unqualified native target")
                opened.assert_not_called()
        for owner, mode, symlink in ((501, 0o755, False), (0, 0o775, False),
                                     (0, 0o777, False), (0, 0o755, True)):
            with self.subTest(owner=owner, mode=mode, symlink=symlink), \
                 mock.patch.object(etc_hosts.sys, "platform", "linux"), \
                 mock.patch.object(os, "geteuid", return_value=0), \
                 mock.patch.object(os, "open", side_effect=[41, OSError(errno.ELOOP, "link")
                                                            if symlink else 42]), \
                 mock.patch.object(os, "close"), \
                 mock.patch.object(os, "fstat", side_effect=[
                     SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755),
                     SimpleNamespace(st_uid=owner, st_mode=stat.S_IFDIR | mode)]):
                with self.assertRaises((ValueError, OSError)), etc_hosts._held_native_hosts_parent(Path("/etc")):
                    self.fail("unsafe native parent")

    def test_native_entry_uses_only_fixed_target_and_same_rechecked_parent(self):
        # The full update and its final re-open operate only on this synthetic directory.
        with tempfile.TemporaryDirectory(dir=owned_test_root()) as name:
            directory = Path(name)
            target = directory / "hosts"
            target.write_bytes(b"127.0.0.1 localhost\n")
            original = target.stat()
            parents = []

            @contextmanager
            def synthetic_parent(parent):
                self.assertEqual(parent, Path("/etc"))
                parents.append(parent)
                with etc_hosts._held_parent(directory) as fd:
                    yield fd

            kwargs = dict(project="synthetic", rows=({"hostname": "leaf.example",
                          "eth0_ip": "192.0.2.21"},), verified_device_names={"leaf.example"})
            with mock.patch.object(etc_hosts, "_held_native_hosts_parent", new=synthetic_parent):
                status, rows = etc_hosts.update_native_hosts_with_outcomes(**kwargs)
                self.assertEqual(status, "updated")
                self.assertEqual(rows[0][:2], ("leaf.example", "added"))
                self.assertEqual(len(parents), 2)
                self.assertEqual(etc_hosts.update_native_hosts_with_outcomes(**kwargs)[0], "unchanged")
            self.assertTrue(target.read_bytes().startswith(b"127.0.0.1 localhost\n"))
            self.assertIn(b"leaf.example leaf", target.read_bytes())
            final = target.stat()
            self.assertEqual((final.st_uid, final.st_gid, final.st_mode),
                             (original.st_uid, original.st_gid, original.st_mode))


class EtcHostsTests(unittest.TestCase):
    project = "synthetic-h4"
    before = (
        b"# preserve this line and spacing\n"
        b"127.0.0.1  localhost\n"
        b"# BEGIN http-ztp devices synthetic-other\n"
        b"198.51.100.41   other.example.test other\n"
        b"# END http-ztp devices synthetic-other\n"
        b"# preserve trailing spaces  \n"
    )

    def setUp(self):
        root = owned_test_root()
        temporary = tempfile.TemporaryDirectory(prefix="h4-hosts-", dir=root)
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        self.assertEqual(directory.parent, root)
        self.assertEqual(directory.resolve(strict=True), directory)
        info = directory.lstat()
        self.assertTrue(stat.S_ISDIR(info.st_mode))
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.hosts_path = directory / "synthetic.hosts"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(self.hosts_path, flags, 0o600), "wb") as stream:
            stream.write(self.before)
        self.original_info = self.hosts_path.lstat()

    def read_fixture(self):
        with os.fdopen(os.open(self.hosts_path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            info = os.fstat(stream.fileno())
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(info.st_uid, self.original_info.st_uid)
            self.assertEqual(stat.S_IMODE(info.st_mode), stat.S_IMODE(self.original_info.st_mode))
            return stream.read(len(self.before) + 4096), info

    def _read_finalized_outcomes(self, rows, notices):
        options = dict(project=self.project, rows=rows,
                       verified_device_names=frozenset(row["hostname"] for row in rows))
        result, outcomes = etc_hosts.update_managed_hosts_with_outcomes(self.hosts_path, **options)
        self.assertIsInstance(outcomes, tuple)
        notices.extend(outcomes)
        return result

    def test_per_device_collision_receipts_have_one_stable_reason_after_commit(self):
        # R-004 rules 2/3: distinguish existing vs staged collisions without
        # changing the original file's tokens, separators, or line order.
        extra = (b"192.0.2.52\tpre-full.lab.example.test  pre-full  # preserve   \n"
                 b"2001:db8::9\tpre-short.old.example.test pre-short legacy-alias  \n")
        with os.fdopen(os.open(self.hosts_path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW), "wb") as stream:
            self.assertEqual(self._inode(os.fstat(stream.fileno())), self._inode(self.original_info))
            stream.write(extra)
        existing = self.before + extra
        declarations = (
            ("ip-only.lab.example.test", "198.51.100.41", "skipped", "existing_ip"),
            ("PRE-FULL.LAB.EXAMPLE.TEST", "192.0.2.53", "skipped", "existing_name"),
            ("pre-short.new.example.test", "192.0.2.54", "skipped", "existing_short"),
            ("legacy-alias", "192.0.2.55", "skipped", "existing_short"),
            ("OTHER.EXAMPLE.TEST", "198.51.100.41", "skipped", "existing_ip"),
            ("first-new.lab.example.test", "192.0.2.57/24", "added", "added"),
            ("batch-ip.lab.example.test", "192.0.2.57", "skipped", "batch_ip"),
            ("first-new.next.example.test", "192.0.2.58", "skipped", "batch_short"),
        )
        rows = [{"hostname": name, "eth0_ip": address, "type": "ib"}
                for name, address, _disposition, _reason in declarations]
        notices, replaced = [], []
        parent_identity = self._inode(self.hosts_path.parent.lstat())
        real_replace = os.replace

        def observe_replace(source, destination, *, src_dir_fd, dst_dir_fd):
            self.assertEqual((self._inode(os.fstat(src_dir_fd)), self._inode(os.fstat(dst_dir_fd))),
                             (parent_identity, parent_identity))
            self.assertEqual(destination, self.hosts_path.name)
            self.assertTrue(Path(source).name == source and source.startswith(".h4-hosts-"))
            self.assertEqual(notices, [], "no per-device outcome before the atomic replacement")
            real_replace(source, destination, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
            replaced.append(True)

        with mock.patch.object(os, "replace", new=observe_replace):
            result = self._read_finalized_outcomes(rows, notices)
        self.assertEqual(result, "updated")
        self.assertEqual(replaced, [True])
        after, info = self.read_fixture()
        self.assertEqual(after, existing + b"# BEGIN http-ztp devices synthetic-h4\n"
                         b"192.0.2.57 first-new.lab.example.test first-new\n"
                         b"# END http-ztp devices synthetic-h4\n")
        self.assertEqual(info.st_gid, self.original_info.st_gid)
        self.assertEqual(notices, [(name, disposition, reason) for name, _address, disposition, reason in declarations],
                         "write receipts must explain each verified device exactly once, in source order")

    def test_per_device_outcomes_on_late_replace_failure_never_claim_an_addition(self):
        parent = self.hosts_path.parent
        blocked = parent / "h4-owned-replace-refusal"
        blocked.mkdir(mode=0o700)
        blocked_identity, parent_identity = self._inode(blocked.lstat()), self._inode(parent.lstat())
        actual_replace, notices, errors = os.replace, [], []
        rows = [
            {"hostname": "already-there.lab.example.test", "eth0_ip": "198.51.100.41", "type": "ib"},
            {"hostname": "candidate.lab.example.test", "eth0_ip": "192.0.2.61", "type": "ib"},
            {"hostname": "candidate.next.example.test", "eth0_ip": "192.0.2.62", "type": "ib"},
        ]

        def force_owned_replace_refusal(source, destination, *, src_dir_fd, dst_dir_fd):
            self.assertEqual(destination, self.hosts_path.name)
            self.assertTrue(Path(source).name == source and source.startswith(".h4-hosts-"))
            self.assertEqual((self._inode(os.fstat(src_dir_fd)), self._inode(os.fstat(dst_dir_fd))),
                             (parent_identity, parent_identity))
            self.assertEqual(self._inode(blocked.lstat()), blocked_identity)
            stage = os.stat(source, dir_fd=src_dir_fd, follow_symlinks=False)
            self.assertTrue(stat.S_ISREG(stage.st_mode) and stage.st_uid == os.geteuid() and stage.st_nlink == 1)
            self.assertEqual(notices, [], "do not publish even a planned addition before commit")
            try:
                actual_replace(source, blocked.name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
            except OSError as error:
                errors.append(error.errno)
                raise
            self.fail("a regular file cannot replace this owned directory")

        with mock.patch.object(os, "replace", new=force_owned_replace_refusal):
            result = self._read_finalized_outcomes(rows, notices)
        self.assertEqual(result, "refused")
        self.assertEqual(len(errors), 1)
        self.assertIn(errors[0], (errno.EISDIR, errno.ENOTDIR, errno.ENOTEMPTY, errno.EEXIST))
        self._assert_original_unmodified()
        self.assertEqual(self._inode(blocked.lstat()), blocked_identity)
        self.assertEqual(list(parent.glob(".h4-hosts-*")), [])
        self.assertEqual(notices, [
            ("already-there.lab.example.test", "skipped", "existing_ip"),
            ("candidate.lab.example.test", "not_written", "replace_failed"),
            ("candidate.next.example.test", "not_written", "replace_failed"),
        ], "a staged-only collision is not an effective skip after its pending row failed to commit")

    def test_owned_target_updates_only_verified_devices(self):
        rows = [
            {"hostname": "leaf-a.lab.example.test", "eth0_ip": "192.0.2.21/24", "type": "ib"},
            {"hostname": "leaf-b", "eth0_ip": "192.0.2.22", "type": "eth"},
            {"hostname": "empty.lab.example.test", "eth0_ip": "", "type": "eth"},
            {"hostname": "na.lab.example.test", "eth0_ip": "NA", "type": "ib"},
            {"hostname": "unconfirmed.lab.example.test", "eth0_ip": "192.0.2.23", "type": "eth"},
        ]
        result = update_managed_hosts(
            self.hosts_path, project=self.project, rows=rows,
            verified_device_names=frozenset(row["hostname"] for row in rows[:4]),
        )
        after, _ = self.read_fixture()
        begin = b"# BEGIN http-ztp devices synthetic-h4\n"
        end = b"# END http-ztp devices synthetic-h4\n"
        self.assertEqual(after.count(begin), 1, "one verified managed block must be written")
        self.assertEqual(after.count(end), 1)
        before_block, _, remainder = after.partition(begin)
        block, _, after_block = remainder.partition(end)
        self.assertEqual(before_block + after_block, self.before)
        self.assertCountEqual([line.split() for line in block.splitlines()], [
            [b"192.0.2.21", b"leaf-a.lab.example.test", b"leaf-a"],
            [b"192.0.2.22", b"leaf-b"],
        ])
        self.assertEqual(result, "updated")

    def test_invalid_nonempty_eth0_refuses_atomically(self):
        rows = [
            {"hostname": "leaf-a.lab.example.test", "eth0_ip": "192.0.2.21/24", "type": "ib"},
            {"hostname": "invalid.lab.example.test", "eth0_ip": "not-an-IP", "type": "eth"},
        ]
        result = update_managed_hosts(
            self.hosts_path, project=self.project, rows=rows,
            verified_device_names=frozenset(row["hostname"] for row in rows),
        )
        after, info = self.read_fixture()
        self.assertEqual(after, self.before)
        self.assertEqual((info.st_dev, info.st_ino),
                         (self.original_info.st_dev, self.original_info.st_ino))
        self.assertEqual(result, "refused", "a nonempty invalid eth0 must refuse the entire block")

    def test_nonempty_ipv6_in_verified_ipv4_batch_leaves_exact_owned_target_unmodified(self):
        # R-004 rule 4 requires LOAD validation and no partial block:
        # a syntactically valid IPv6 address is not an admitted eth0 IPv4.
        rows = [
            {"hostname": "valid-v4.lab.example.test", "eth0_ip": "192.0.2.38/24", "type": "ib"},
            {"hostname": "unexpected-v6.lab.example.test", "eth0_ip": "2001:db8:1::11/64", "type": "eth"},
        ]
        result = update_managed_hosts(
            self.hosts_path, project=self.project, rows=rows,
            verified_device_names=frozenset(row["hostname"] for row in rows),
        )
        self.assertEqual(result, "refused", "reject the entire verified batch when eth0 is not IPv4")
        after, info = self.read_fixture()
        self.assertEqual(after, self.before)
        metadata = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_mtime_ns", "st_ctime_ns")
        self.assertEqual(tuple(getattr(info, field) for field in metadata),
                         tuple(getattr(self.original_info, field) for field in metadata))

    def test_unmanaged_legacy_ipv6_survives_ipv4_ingress_and_keeps_its_name(self):
        # Existing lines are not ingress. Preserve their original bytes and
        # names even when those addresses would be refused as new CSV input.
        legacy = b"2001:db8::9\tlegacy-six.lab.example.test  legacy-six  # keep whitespace  \n"
        with os.fdopen(os.open(self.hosts_path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW), "wb") as stream:
            still_original = os.fstat(stream.fileno())
            self.assertEqual((still_original.st_dev, still_original.st_ino),
                             (self.original_info.st_dev, self.original_info.st_ino))
            stream.write(legacy)
        rows = [
            {"hostname": "legacy-six.other.example.test", "eth0_ip": "192.0.2.39", "type": "eth"},
            {"hostname": "new-v4.lab.example.test", "eth0_ip": "192.0.2.40/24", "type": "ib"},
        ]
        result = update_managed_hosts(
            self.hosts_path, project=self.project, rows=rows,
            verified_device_names=frozenset(row["hostname"] for row in rows),
        )
        self.assertEqual(result, "updated")
        after, _ = self.read_fixture()
        outside_before, begin, tail = after.partition(b"# BEGIN http-ztp devices synthetic-h4\n")
        block, end, outside_after = tail.partition(b"# END http-ztp devices synthetic-h4\n")
        self.assertTrue(begin and end)
        self.assertEqual(outside_before + outside_after, self.before + legacy)
        self.assertEqual([line.split() for line in block.splitlines()],
                         [[b"192.0.2.40", b"new-v4.lab.example.test", b"new-v4"]])

    def test_post_replace_cleanup_error_does_not_report_refused(self):
        from contextlib import contextmanager
        import errno

        from tools import etc_hosts

        parent = self.hosts_path.parent
        real_held_parent = etc_hosts._held_parent
        scopes = []
        published = []

        @contextmanager
        def inject_after_replacement_scope(path):
            self.assertEqual(parent, path)
            scopes.append(path)
            position = len(scopes)
            with real_held_parent(path) as descriptor:
                yield descriptor
            if position == 2:
                # The nested scope exited normally through the real replacement
                # and closes before the simulated teardown exception.
                with self.assertRaises(OSError) as closed:
                    os.fstat(descriptor)
                self.assertEqual(errno.EBADF, closed.exception.errno)
                current, info = self.read_fixture()
                self.assertNotEqual(self.original_info.st_ino, info.st_ino)
                self.assertTrue(current.startswith(self.before))
                self.assertIn(b"192.0.2.71 post-commit.lab.example.test post-commit\n", current)
                published.append((current, info.st_dev, info.st_ino))
                raise OSError(errno.EIO, "synthetic H4 cleanup failure after owned replacement")

        with mock.patch.object(etc_hosts, "_held_parent", new=inject_after_replacement_scope):
            result, outcomes = etc_hosts.update_managed_hosts_with_outcomes(
                self.hosts_path, project=self.project,
                rows=[{"hostname": "post-commit.lab.example.test", "eth0_ip": "192.0.2.71", "type": "eth"}],
                verified_device_names=frozenset({"post-commit.lab.example.test"}),
            )
        self.assertEqual(1, len(published), "fault injection must follow one real replacement")
        current, info = self.read_fixture()
        self.assertEqual(published[0], (current, info.st_dev, info.st_ino), "no rollback or second replacement")
        self.assertEqual([self.hosts_path], list(parent.iterdir()), "no staged file may linger after replacement")
        self.assertEqual("updated", result, "a committed replacement must not be reported as refused")
        self.assertEqual(outcomes, (("post-commit.lab.example.test", "added", "added"),))

    def test_late_stage_name_rebinding_preserves_target_and_does_not_authorize_cleanup(self):
        from contextlib import contextmanager
        from unittest import mock

        from tools import etc_hosts

        parent = self.hosts_path.parent
        moved = parent / "fixture-retained-upload"
        replacement_bytes = b"# independent late replacement must survive\n"
        original_held_parent = etc_hosts._held_parent
        parent_calls = []
        rebound = []

        @contextmanager
        def rebind_at_parent_recheck(path):
            self.assertEqual(parent, path)
            with original_held_parent(path) as descriptor:
                parent_calls.append(path)
                if len(parent_calls) == 2:
                    # The real writer has already verified the staged name at
                    # this seam. Rebind only these two owned fixture leaves.
                    staged, = (entry for entry in parent.iterdir() if entry.name.startswith(".h4-hosts-"))
                    original_stage_bytes = staged.read_bytes()
                    self.assertIn(b"192.0.2.71 new.lab.example.test new\n", original_stage_bytes)
                    stage_info = staged.lstat()
                    self.assertTrue(stat.S_ISREG(stage_info.st_mode))
                    self.assertFalse(moved.exists())
                    staged.rename(moved)
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                    with os.fdopen(os.open(staged, flags, 0o600), "wb") as stream:
                        stream.write(replacement_bytes)
                    replacement_info = staged.lstat()
                    self.assertNotEqual(stage_info.st_ino, replacement_info.st_ino)
                    rebound.append((staged, stage_info, original_stage_bytes, replacement_info))
                yield descriptor

        with mock.patch.object(etc_hosts, "_held_parent", new=rebind_at_parent_recheck):
            result = update_managed_hosts(
                self.hosts_path, project=self.project,
                rows=[{"hostname": "new.lab.example.test", "eth0_ip": "192.0.2.71", "type": "eth"}],
                verified_device_names=frozenset({"new.lab.example.test"}),
            )
        self.assertEqual(1, len(rebound), "the late real-writer rebind must be exercised once")
        self.assertEqual("refused", result, "a post-validation stage rebind must not publish")
        actual, target_info = self.read_fixture()
        self.assertEqual(self.before, actual)
        self.assertEqual((self.original_info.st_dev, self.original_info.st_ino),
                         (target_info.st_dev, target_info.st_ino))
        staged, stage_info, original_stage_bytes, replacement_info = rebound[0]
        self.assertEqual(replacement_bytes, staged.read_bytes(), "cleanup must not unlink the replacement")
        new_info = staged.lstat()
        self.assertEqual((replacement_info.st_dev, replacement_info.st_ino), (new_info.st_dev, new_info.st_ino))
        self.assertEqual(original_stage_bytes, moved.read_bytes(), "the renamed stage is no longer at our leaf")
        moved_info = moved.lstat()
        self.assertEqual((stage_info.st_dev, stage_info.st_ino), (moved_info.st_dev, moved_info.st_ino))

    def test_existing_project_entries_survive_verified_subset_collisions_and_repeat(self):
        # A partial INIT result does not revoke earlier entries. The existing
        # block contains independent collisions by IP, full name and short alias.
        begin = b"# BEGIN http-ztp devices synthetic-h4\n"
        end = b"# END http-ztp devices synthetic-h4\n"
        old_rows = (
            b"192.0.2.41   occupied.lab.example.test occupied\n"
            b"192.0.2.42\tblocked-full.lab.example.test alternate  # keep spelling\n"
            b"192.0.2.43  previous.lab.example.test blocked-alias  \n"
            b"192.0.2.44\twas-verified.lab.example.test was-verified  \n"
        )
        prefix = self.before + begin + old_rows
        suffix = end + b"# preserve original suffix   \n"
        initial = prefix + suffix
        with os.fdopen(os.open(self.hosts_path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW), "wb") as stream:
            stream.write(initial)
        self.original_info = self.hosts_path.lstat()

        rows = [
            {"hostname": "was-verified.lab.example.test", "eth0_ip": "192.0.2.44", "type": "ib"},
            {"hostname": "blocked-ip.lab.example.test", "eth0_ip": "192.0.2.41/24", "type": "eth"},
            {"hostname": "blocked-full.lab.example.test", "eth0_ip": "192.0.2.51", "type": "ib"},
            {"hostname": "blocked-alias.new.example.test", "eth0_ip": "192.0.2.52", "type": "eth"},
            {"hostname": "blocked-other-project.lab.example.test", "eth0_ip": "198.51.100.41", "type": "eth"},
            {"hostname": "fresh-server.lab.example.test", "eth0_ip": "192.0.2.53/24", "type": "server"},
        ]
        verified = frozenset(row["hostname"] for row in rows[1:])
        result = update_managed_hosts(
            self.hosts_path, project=self.project, rows=rows, verified_device_names=verified,
        )
        first, after_update = self.read_fixture()
        self.assertNotEqual(first, initial, "the unique verified row must be appended")
        self.assertTrue(first.startswith(prefix), "all existing lines, including unverified ones, must survive")
        self.assertTrue(first.endswith(suffix), "the end marker and unmanaged suffix must survive")
        added = first[len(prefix):-len(suffix)]
        self.assertEqual([line.split() for line in added.splitlines() if line.strip()], [
            [b"192.0.2.53", b"fresh-server.lab.example.test", b"fresh-server"],
        ])
        self.assertEqual(result, "updated")
        self.assertEqual(after_update.st_dev, self.original_info.st_dev)
        self.assertNotEqual(after_update.st_ino, self.original_info.st_ino, "success must replace, not edit, the file")
        self.assertEqual((self.original_info.st_gid, 1), (after_update.st_gid, after_update.st_nlink))

        update_managed_hosts(
            self.hosts_path, project=self.project, rows=rows, verified_device_names=verified,
        )
        repeat, after_repeat = self.read_fixture()
        self.assertEqual(repeat, first)

        def write_identity(info):
            return (info.st_dev, info.st_ino, info.st_gid, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)

        self.assertEqual(write_identity(after_repeat), write_identity(after_update),
                         "a repeat must not rewrite even identical bytes")

    def _candidate_update(self):
        name = "candidate.lab.example.test"
        return update_managed_hosts(
            self.hosts_path, project=self.project,
            rows=[{"hostname": name, "eth0_ip": "192.0.2.56", "type": "eth"}],
            verified_device_names=frozenset({name}),
        )

    @staticmethod
    def _inode(info):
        return info.st_dev, info.st_ino

    def _assert_original_unmodified(self):
        payload, info = self.read_fixture()
        self.assertEqual(payload, self.before)
        self.assertEqual(self._inode(info), self._inode(self.original_info))

    def test_stage_name_rebind_does_not_unlink_the_foreign_occupant(self):
        parent = self.hosts_path.parent
        moved_stage = parent / "displaced-test-stage"
        replacement = b"# unrelated synthetic file, keep exactly\n"
        actual_fsync = os.fsync
        swaps = []

        def swap_after_sync(fd):
            self.assertEqual(swaps, [])
            actual_fsync(fd)
            held = os.fstat(fd)
            candidates = list(parent.glob(".h4-hosts-*"))
            self.assertEqual(len(candidates), 1)
            stage = candidates[0]
            self.assertEqual(stage.parent, parent)
            named = stage.lstat()
            self.assertEqual(self._inode(named), self._inode(held))
            self.assertTrue(stat.S_ISREG(named.st_mode))
            self.assertEqual((named.st_uid, named.st_nlink), (os.geteuid(), 1))
            self.assertFalse(os.path.lexists(moved_stage))
            stage.rename(moved_stage)
            self.assertEqual(self._inode(moved_stage.lstat()), self._inode(held))
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(stage, flags, 0o600), "wb") as stream:
                stream.write(replacement)
                foreign_inode = self._inode(os.fstat(stream.fileno()))
            self.assertNotEqual(foreign_inode, self._inode(held))
            swaps.append((stage, foreign_inode, self._inode(held)))

        with mock.patch.object(os, "fsync", side_effect=swap_after_sync):
            self.assertEqual(self._candidate_update(), "refused")
        self.assertEqual(len(swaps), 1, "must reach the real staged-file sync boundary")
        self._assert_original_unmodified()
        stage, foreign_inode, displaced_inode = swaps[0]
        self.assertEqual(self._inode(moved_stage.lstat()), displaced_inode)
        self.assertTrue(os.path.lexists(stage), "cleanup unlinked a foreign occupant of the stale staged name")
        with os.fdopen(os.open(stage, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            self.assertEqual(self._inode(os.fstat(stream.fileno())), foreign_inode)
            self.assertEqual(stream.read(len(replacement) + 1), replacement)

    def test_replace_failure_cleans_the_still_owned_stage_without_mutating_original(self):
        parent = self.hosts_path.parent
        blocked = parent / "existing-test-directory"
        blocked.mkdir(mode=0o700)
        blocked_inode = self._inode(blocked.lstat())
        parent_inode = self._inode(parent.lstat())
        actual_replace = os.replace
        errors = []

        def replace_into_existing_directory(source, destination, *, src_dir_fd, dst_dir_fd):
            self.assertEqual(destination, self.hosts_path.name)
            self.assertTrue(source.startswith(".h4-hosts-"))
            self.assertEqual(Path(source).name, source)
            self.assertEqual(self._inode(os.fstat(src_dir_fd)), parent_inode)
            self.assertEqual(self._inode(os.fstat(dst_dir_fd)), parent_inode)
            staged = os.stat(source, dir_fd=src_dir_fd, follow_symlinks=False)
            self.assertTrue(stat.S_ISREG(staged.st_mode))
            self.assertEqual((staged.st_uid, staged.st_nlink), (os.geteuid(), 1))
            self.assertEqual(self._inode(blocked.lstat()), blocked_inode)
            try:
                # Exercise the kernel's regular-file-to-directory refusal,
                # still entirely within the same owned synthetic directory.
                actual_replace(source, blocked.name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
            except OSError as error:
                errors.append(error.errno)
                raise
            self.fail("a regular staged file must not replace the owned directory control")

        with mock.patch.object(os, "replace", side_effect=replace_into_existing_directory):
            self.assertEqual(self._candidate_update(), "refused")
        self.assertEqual(len(errors), 1, "must observe exactly one real replacement error")
        self.assertIn(errors[0], (errno.EISDIR, errno.ENOTDIR, errno.ENOTEMPTY, errno.EEXIST))
        self.assertEqual(self._inode(blocked.lstat()), blocked_inode)
        self._assert_original_unmodified()
        self.assertEqual(list(parent.glob(".h4-hosts-*")), [], "the still-owned stage must be cleaned")


class H4LoadSourceOrderTest(unittest.TestCase):
    def test_load_hosts_writer_is_on_final_success_path_before_unlock(self):
        """WP-2 375/381/383: source placement only; never import or call LOAD."""
        load = Path(__file__).resolve().parents[1] / "DAY0-Prepare/11-load.py"
        tree = ast.parse(load.read_bytes(), filename=str(load))
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        main = functions["main"]
        writer = "update_managed_hosts_with_outcomes"
        targets = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                targets.update(f"{item.asname or item.name}.{writer}" for item in node.names
                               if item.name in {"etc_hosts", "tools.etc_hosts"})
            elif isinstance(node, ast.ImportFrom):
                if node.module in {"etc_hosts", "tools.etc_hosts"}:
                    targets.update(item.asname or item.name for item in node.names if item.name == writer)
                elif node.module == "tools":
                    targets.update(f"{item.asname or item.name}.{writer}" for item in node.names
                                   if item.name == "etc_hosts")

        def calls(function, names):
            return [node for node in ast.walk(function) if isinstance(node, ast.Call)
                    and ast.unparse(node.func) in names]

        writers = [(function, call) for function in functions.values() for call in calls(function, targets)]
        self.assertEqual(1, len(writers), "LOAD needs exactly one call to the H4 hosts writer")
        function, dispatch = writers[0]
        if function is not main:
            invocations = calls(main, {function.name})
            self.assertEqual(1, len(invocations), "main must dispatch its H4 writer adapter exactly once")
            dispatch = invocations[0]

        # Identify the actual deployment-lock finally, not arbitrary ordering
        # between two textual mentions. No release or writer code is executed.
        unlocks = calls(main, {"release_deployment_lock"})
        self.assertEqual(1, len(unlocks))
        unlock = unlocks[0]
        transactions = [node for node in main.body if isinstance(node, ast.Try)
                        and any(unlock is leaf for part in node.finalbody for leaf in ast.walk(part))]
        self.assertEqual(1, len(transactions), "LOAD release must remain in its transaction finally")
        transaction = transactions[0]
        parents = {child: node for node in ast.walk(transaction) for child in ast.iter_child_nodes(node)}
        self.assertIn(dispatch, parents, "H4 dispatch must remain within the deployment transaction")
        self.assertLess(dispatch.lineno, unlock.lineno, "hosts writes must not be moved beyond lock release")
        final_repairs = [call for call in calls(main, {"repair_project_permissions"})
                         if any(call is node for statement in transaction.finalbody for node in ast.walk(statement))]
        self.assertEqual(1, len(final_repairs), "retain the existing final permission repair")
        self.assertLess(final_repairs[0].lineno, dispatch.lineno,
                        "late repair failure must still be able to prevent the hosts write")

        def requires_completed_success(condition):
            return (isinstance(condition, ast.Name) and condition.id == "completed_successfully"
                    or isinstance(condition, ast.BoolOp) and isinstance(condition.op, ast.And)
                    and any(requires_completed_success(term) for term in condition.values))

        branch = dispatch
        successful_finally_guard = False
        while parents[branch] is not transaction:
            parent = parents[branch]
            self.assertNotIsInstance(parent, ast.ExceptHandler, "H4 dispatch cannot run as failure handling")
            if isinstance(parent, ast.If) and branch in parent.body:
                self.assertNotEqual("args.dry_run", ast.unparse(parent.test),
                                    "H4 dispatch cannot be located in the explicit dry-run branch")
                successful_finally_guard |= requires_completed_success(parent.test)
            branch = parent

        if branch in transaction.finalbody:
            self.assertTrue(successful_finally_guard, "common cleanup must not run H4 on failed LOAD")
        else:
            self.assertIn(branch, transaction.body, "H4 dispatch must be on the success or guarded-finally path")
            success = transaction.body[-1]
            self.assertTrue(isinstance(success, ast.Return) and isinstance(success.value, ast.Constant)
                            and type(success.value.value) is int and success.value.value == 0,
                            "LOAD must retain its original successful return")
            service_calls = calls(main, {"start_switch_collection_worker"})
            self.assertEqual(1, len(service_calls))
            self.assertLess(service_calls[0].lineno, dispatch.lineno,
                            "H4 belongs after LOAD's existing service dispatch, not during preparation")
            self.assertLess(dispatch.lineno, success.lineno)


class H4BoundInventoryTests(unittest.TestCase):
    def setUp(self):
        parent = owned_test_root()
        holder = tempfile.TemporaryDirectory(prefix="h4-master-", dir=parent)
        self.addCleanup(holder.cleanup)
        self.project = Path(holder.name)
        self.assertEqual(self.project.resolve(strict=True), self.project)
        self.assertEqual(self.project.parent, parent)
        self.assertEqual(stat.S_IMODE(self.project.stat().st_mode), 0o700)
        self.master = self.project / "02-devices_config.csv"

    def _read(self, sha):
        read = getattr(etc_hosts, "read_bound_master_inventory", None)
        if not callable(read):
            self.fail("missing the H4 bound master inventory reader")
        return read(self.project, sha)

    def test_exact_bom_master_produces_all_projected_rows_and_ignores_mini_table(self):
        import hashlib

        raw = (b"\xef\xbb\xbf HOSTNAME ,Type, Eth0_IP \r\n"
               b"first.lab.example.test,ib,192.0.2.17/24\r\n"
               b"ufm.lab.example.test,server_ufm,192.0.2.23\r\n"
               b"jump.lab.example.test,eth_jump,NA\r\n")
        self.master.write_bytes(raw)
        (self.project / "mini.csv").write_bytes(
            b"hostname,type,eth0_ip\nother.lab.example.test,ib,192.0.2.67\n"
        )
        before = self.master.stat()
        self.assertEqual(self._read(hashlib.sha256(raw).hexdigest()), (
            {"hostname": "first.lab.example.test", "eth0_ip": "192.0.2.17/24"},
            {"hostname": "ufm.lab.example.test", "eth0_ip": "192.0.2.23"},
            {"hostname": "jump.lab.example.test", "eth0_ip": "NA"},
        ))
        after = self.master.stat()
        self.assertEqual((after.st_ino, after.st_mtime_ns, after.st_ctime_ns),
                         (before.st_ino, before.st_mtime_ns, before.st_ctime_ns))

    def test_refuses_same_size_rewrite_symlink_hardlink_and_wrong_digest(self):
        import hashlib

        raw = b"hostname,eth0_ip\nleaf.lab.example.test,192.0.2.17\n"
        sha = hashlib.sha256(raw).hexdigest()
        self.master.write_bytes(raw.replace(b".17", b".18"))
        self.assertIsNone(self._read(sha), "a same-size edit must not match the old release")
        self.master.unlink()
        other = self.project / "possible-substitute.csv"
        other.write_bytes(raw)
        self.master.symlink_to(other.name)
        self.assertIsNone(self._read(sha), "matching bytes cannot authorize a symbolic alias in this slice")
        self.master.unlink()
        os.link(other, self.master)
        self.assertIsNone(self._read(sha), "matching bytes cannot authorize a hard-linked master")
        self.assertEqual(other.read_bytes(), raw)

    def test_refuses_ambiguous_fields_duplicate_names_and_short_rows(self):
        import hashlib

        for table in (
            b"hostname, HOSTNAME ,eth0_ip\nfirst.lab.example.test,second.lab.example.test,192.0.2.17\n",
            b"hostname,eth0_ip\nfirst.lab.example.test,192.0.2.17\nFIRST.LAB.EXAMPLE.TEST,192.0.2.18\n",
            b"hostname,eth0_ip,type\nfirst.lab.example.test,192.0.2.17\n",
        ):
            with self.subTest(table=table.split(b"\n")[0]):
                self.master.write_bytes(table)
                self.assertIsNone(self._read(hashlib.sha256(table).hexdigest()))


class H4PathPipeTest(unittest.TestCase):
    """WP-2/OD-8: a bounded locator frame, not summary or path authority."""

    path = Path("/h4-synthetic/公开 summary.json")

    @staticmethod
    def _identity(fd):
        info = os.fstat(fd)
        return info.st_dev, info.st_ino, info.st_mode

    @contextmanager
    def _pipe(self):
        reader, writer = os.pipe()
        identities = {fd: self._identity(fd) for fd in (reader, writer)}
        try:
            for fd in identities:
                os.set_blocking(fd, False)
            yield reader, writer
        finally:
            for fd, identity in identities.items():
                try:
                    if self._identity(fd) == identity:
                        os.close(fd)
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise

    def _helper(self, name):
        helper = getattr(etc_hosts, name, None)
        self.assertTrue(callable(helper), f"H4 frame helper missing: {name}")
        return helper

    def test_handoff_path_writer_emits_one_exact_frame_without_closing_fd(self):
        write = self._helper("write_handoff_path")
        with self._pipe() as (reader, writer):
            identity = self._identity(writer)
            self.assertIs(write(writer, self.path), True)
            self.assertEqual(self._identity(writer), identity)
            self.assertEqual(os.read(reader, 512), os.fsencode(self.path) + b"\n")
            with self.assertRaises(BlockingIOError):
                os.read(reader, 1)

    def test_handoff_path_reader_accepts_one_complete_encoded_frame_and_keeps_fd(self):
        read = self._helper("read_handoff_path")
        frame = os.fsencode(self.path) + b"\n"
        with self._pipe() as (reader, writer):
            identity = self._identity(reader)
            self.assertEqual(os.write(writer, frame), len(frame))
            os.close(writer)
            observed = read(reader)
            self.assertIsInstance(observed, Path)
            self.assertEqual(observed, self.path)
            self.assertEqual(self._identity(reader), identity)

    def test_handoff_path_reader_refuses_missing_multiple_or_noncanonical_frames(self):
        read = self._helper("read_handoff_path")
        frame = os.fsencode(self.path) + b"\n"
        for reason, payload in (
            ("empty", b""), ("no-newline", frame[:-1]), ("two-frames", frame * 2),
            ("relative", b"synthetic/summary.json\n"), ("dot", b"/synthetic/./summary.json\n"),
            ("parent", b"/synthetic/../summary.json\n"), ("double-slash", b"/synthetic//summary.json\n"),
            ("NUL", b"/synthetic/sum\x00mary.json\n"), ("CR", b"/synthetic/sum\rmary.json\n"),
            ("control", b"/synthetic/sum\x01mary.json\n"),
        ):
            with self.subTest(reason=reason), self._pipe() as (reader, writer):
                identity = self._identity(reader)
                if payload:
                    self.assertEqual(os.write(writer, payload), len(payload))
                os.close(writer)
                self.assertIsNone(read(reader))
                self.assertEqual(self._identity(reader), identity)

    def test_handoff_path_writer_refuses_oversize_and_control_paths_without_partial_frame(self):
        write = self._helper("write_handoff_path")
        with self._pipe() as (reader, writer):
            limit = max(4096, os.fpathconf(writer, "PC_PIPE_BUF"))
            oversized = Path("/h4-synthetic/" + "component/" * (limit // 10 + 2) + "summary.json")
            self.assertGreater(len(os.fsencode(oversized)) + 1, limit)
            identity = self._identity(writer)
            for reason, bad in (
                ("oversized", oversized), ("relative", Path("synthetic/summary.json")),
                ("NUL", Path("/synthetic/sum\x00mary.json")), ("CR", Path("/synthetic/sum\rmary.json")),
                ("LF", Path("/synthetic/sum\nmary.json")), ("control", Path("/synthetic/sum\x01mary.json")),
            ):
                with self.subTest(reason=reason):
                    self.assertIs(write(writer, bad), False)
                    self.assertEqual(self._identity(writer), identity)
                    with self.assertRaises(BlockingIOError):
                        os.read(reader, 1)

    def test_handoff_path_reader_refuses_valid_prefix_while_another_writer_remains(self):
        read = self._helper("read_handoff_path")
        frame = os.fsencode(self.path) + b"\n"
        with self._pipe() as (reader, writer):
            identity = self._identity(reader)
            still_held = os.dup(writer)
            try:
                self.assertEqual(os.write(writer, frame), len(frame))
                os.close(writer)
                self.assertFalse(os.get_blocking(reader), "the fixture must already be nonblocking")
                start = time.monotonic()
                self.assertIsNone(read(reader), "a valid prefix without EOF cannot authorize a locator")
                self.assertLess(time.monotonic() - start, 3)
                self.assertFalse(os.get_blocking(reader), "helper changed caller's nonblocking setting")
                self.assertEqual(self._identity(reader), identity)
            finally:
                os.close(still_held)

    def test_handoff_path_helpers_refuse_wrong_pipe_ends_and_owned_regular_fd(self):
        read = self._helper("read_handoff_path")
        write = self._helper("write_handoff_path")
        with self._pipe() as (reader, writer):
            identities = [self._identity(reader), self._identity(writer)]
            self.assertIsNone(read(writer))
            self.assertIs(write(reader, self.path), False)
            self.assertEqual([self._identity(reader), self._identity(writer)], identities)
        with tempfile.TemporaryFile(dir=owned_test_root()) as fixture:
            frame = os.fsencode(self.path) + b"\n"
            fixture.write(frame)
            fixture.flush()
            fd = fixture.fileno()
            os.lseek(fd, 0, os.SEEK_SET)
            identity = self._identity(fd)
            self.assertIsNone(read(fd))
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            self.assertIs(write(fd, self.path), False)
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            self.assertEqual(os.fstat(fd).st_size, len(frame))
            self.assertEqual(self._identity(fd), identity)

    def test_handoff_helpers_refuse_blocking_endpoints_without_changing_flags(self):
        read = self._helper("read_handoff_path")
        write = self._helper("write_handoff_path")
        frame = os.fsencode(self.path) + b"\n"
        with self._pipe() as (reader, writer):
            self.assertEqual(os.write(writer, frame), len(frame))
            os.close(writer)
            os.set_blocking(reader, True)
            self.assertIsNone(read(reader), "do not use a blocking endpoint for a synchronous handoff")
            self.assertTrue(os.get_blocking(reader))
            self.assertEqual(os.read(reader, len(frame)), frame)
        with self._pipe() as (reader, writer):
            os.set_blocking(writer, True)
            self.assertIs(write(writer, self.path), False)
            self.assertTrue(os.get_blocking(writer))
            with self.assertRaises(BlockingIOError):
                os.read(reader, 1)


class H4HostRoleDeclarationTests(unittest.TestCase):
    """The private role decoder borrows only an independently held directory."""

    leaf = "h4-host-role.json"
    declaration = b'{"schema_version":1,"runtime":"native","host_role":"management-server"}\n'

    @staticmethod
    def _identity(info):
        return info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode

    @contextmanager
    def _held_fixture_directory(self):
        root = owned_test_root()
        with tempfile.TemporaryDirectory(prefix="h4-role-declaration-", dir=root) as name:
            outer = Path(name)
            self.assertEqual((outer.parent, outer.resolve(strict=True)), (root, outer))
            info = outer.lstat()
            self.assertTrue(stat.S_ISDIR(info.st_mode))
            self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode)), (os.geteuid(), 0o700))
            application = outer / "synthetic-application"
            application.mkdir(mode=0o700)
            descriptor = os.open(application, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            expected = self._identity(os.fstat(descriptor))[:2]
            try:
                yield application, descriptor
            finally:
                try:
                    observed = self._identity(os.fstat(descriptor))[:2]
                except OSError as error:
                    if error.errno != errno.EBADF:
                        raise
                else:
                    if observed == expected:
                        os.close(descriptor)

    def _write(self, path, payload=None, *, mode=0o600):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(self.declaration if payload is None else payload)

    def _role_module(self):
        from importlib import import_module

        try:
            return import_module("tools.h4_host_role")
        except ModuleNotFoundError as error:
            if error.name != "tools.h4_host_role":
                raise
            self.fail("the private H4 directory-descriptor reader is missing")

    def _role_reader(self, name):
        reader = getattr(self._role_module(), name, None)
        self.assertTrue(callable(reader), "the private H4 directory-descriptor reader is missing")
        return reader

    def _probe(self, directory_fd, *, administrator_uid=None, after_open=None):
        reader = self._role_reader("_read_role_declaration_at")
        role_uid = os.geteuid() if administrator_uid is None else administrator_uid
        before = self._identity(os.fstat(directory_fd))
        real_open = os.open

        def open_owned_leaf(path, flags, mode=0o777, *, dir_fd=None):
            self.assertEqual((os.fsdecode(path), dir_fd), (self.leaf, directory_fd),
                             "the role decoder must not resolve an external path")
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            self.assertEqual(flags & (os.O_NOFOLLOW | os.O_NONBLOCK),
                             os.O_NOFOLLOW | os.O_NONBLOCK)
            self.assertFalse(flags & (os.O_CREAT | os.O_TRUNC))
            file_fd = real_open(path, flags, mode, dir_fd=dir_fd)
            try:
                if after_open is not None:
                    after_open()
            except BaseException:
                os.close(file_fd)
                raise
            return file_fd

        with mock.patch.object(os, "open", new=open_owned_leaf):
            result = reader(directory_fd, administrator_uid=role_uid)
        self.assertEqual(self._identity(os.fstat(directory_fd)), before,
                         "the role decoder must not close or replace the supplied directory")
        return result

    def _probe_below(self, root_fd, *, administrator_uid=None, after_directory_open=None,
                     reader_name="_read_role_declaration_below", reader_args=()):
        reader = self._role_reader(reader_name)
        role_uid = os.geteuid() if administrator_uid is None else administrator_uid
        before = self._identity(os.fstat(root_fd))
        authority = {before[:2]: "etc"}
        next_component = {"etc": "http-ztp-native", "http-ztp-native": self.leaf}
        real_open = os.open
        opened = []

        def deny_path_open(*_args, **_kwargs):
            self.fail("the role-chain reader attempted an ambient pathname read")

        def open_owned_chain(path, flags, mode=0o777, *, dir_fd=None):
            self.assertIsNotNone(dir_fd, "role paths must originate from a held descriptor")
            parent = self._identity(os.fstat(dir_fd))[:2]
            self.assertIn(parent, authority)
            component = os.fsdecode(path)
            self.assertEqual(component, authority[parent])
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            self.assertTrue(flags & os.O_NOFOLLOW)
            self.assertFalse(flags & (os.O_CREAT | os.O_TRUNC))
            directory = component in next_component
            self.assertTrue(flags & (os.O_DIRECTORY if directory else os.O_NONBLOCK))
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            try:
                opened.append(component)
                if directory:
                    identity = self._identity(os.fstat(descriptor))[:2]
                    authority[identity] = next_component[component]
                    if after_directory_open is not None:
                        after_directory_open(component, descriptor, dir_fd)
            except BaseException:
                os.close(descriptor)
                raise
            return descriptor

        with mock.patch.object(os, "open", new=open_owned_chain), \
                mock.patch.object(Path, "open", new=deny_path_open):
            result = reader(root_fd, *reader_args, administrator_uid=role_uid)
        self.assertEqual(self._identity(os.fstat(root_fd)), before,
                         "the role-chain reader must keep the supplied root descriptor")
        return result, opened

    def _create_fixed_chain(self, root):
        etc = root / "etc"
        etc.mkdir(mode=0o700)
        application = etc / "http-ztp-native"
        application.mkdir(mode=0o700)
        self._write(application / self.leaf)
        return application

    def test_h4_role_accepts_exact_private_management_declaration(self):
        with self._held_fixture_directory() as (application, directory_fd):
            leaf = application / self.leaf
            self._write(leaf)
            initial = self._identity(leaf.lstat())
            self.assertIs(self._probe(directory_fd), True)
            self.assertEqual(self._identity(leaf.lstat()), initial)
            self.assertEqual(leaf.read_bytes(), self.declaration)

    def test_h4_role_refuses_wrong_schema_roles_and_oversized_valid_json(self):
        for case, payload in (
            ("non-native", self.declaration.replace(b'"native"', b'"docker"')),
            ("non-management", self.declaration.replace(b'"management-server"', b'"workstation"')),
            ("boolean-version", self.declaration.replace(b'"schema_version":1', b'"schema_version":true')),
            ("float-version", self.declaration.replace(b'"schema_version":1', b'"schema_version":1.0')),
            ("other-version", self.declaration.replace(b'"schema_version":1', b'"schema_version":2')),
            ("duplicate-version", self.declaration.replace(
                b'"schema_version":1', b'"schema_version":1,"schema_version":1')),
            ("unexpected-key", self.declaration.replace(b'{', b'{"extra":0,', 1)),
            ("missing-key", b'{"schema_version":1,"runtime":"native"}\n'),
            ("not-an-object", b'[]\n'),
            ("invalid-utf8", self.declaration.replace(b'"native"', b'"na\xfftive"')),
            ("trailing-object", self.declaration + b'{}'),
            ("valid-but-oversized", self.declaration.ljust(4097, b" ")),
        ):
            with self.subTest(case=case), self._held_fixture_directory() as (application, directory_fd):
                self._write(application / self.leaf, payload)
                self.assertIs(self._probe(directory_fd), False)

    def test_h4_role_refuses_wrong_owner_writable_dirs_and_unsafe_leaf_shapes(self):
        for case in (
            "missing", "different-name", "wrong-directory-owner", "group-writable-dir",
            "world-writable-dir", "group-writable-file", "world-writable-file",
            "soft-link", "hard-link", "directory-leaf",
        ):
            with self.subTest(case=case), self._held_fixture_directory() as (application, directory_fd):
                leaf = application / self.leaf
                expected_uid = os.geteuid()
                if case in ("soft-link", "hard-link", "different-name"):
                    other = application / "same-valid-but-not-authority.json"
                    self._write(other)
                    if case == "soft-link":
                        leaf.symlink_to(other.name)
                    elif case == "hard-link":
                        os.link(other, leaf)
                        self.assertEqual(leaf.lstat().st_nlink, 2)
                elif case == "directory-leaf":
                    leaf.mkdir(mode=0o700)
                elif case != "missing":
                    mode = {"group-writable-file": 0o620, "world-writable-file": 0o602}.get(case, 0o600)
                    self._write(leaf, mode=mode)
                    if case == "wrong-directory-owner":
                        expected_uid ^= 1
                    elif case in ("group-writable-dir", "world-writable-dir"):
                        # The outer directory remains current-UID 0700.
                        os.fchmod(directory_fd, 0o720 if case == "group-writable-dir" else 0o702)
                self.assertIs(self._probe(directory_fd, administrator_uid=expected_uid), False)

    def test_h4_role_refuses_same_bytes_rebinding_after_the_leaf_open(self):
        with self._held_fixture_directory() as (application, directory_fd):
            leaf = application / self.leaf
            replacement = application / "independent-replacement.json"
            self._write(leaf)
            self._write(replacement)
            original = self._identity(leaf.lstat())
            different = self._identity(replacement.lstat())
            self.assertNotEqual(original[:2], different[:2])
            rebinds = []

            def rebind_owned_leaf():
                rebinds.append(True)
                if len(rebinds) == 1:
                    os.replace(replacement.name, self.leaf,
                               src_dir_fd=directory_fd, dst_dir_fd=directory_fd)

            self.assertIs(self._probe(directory_fd, after_open=rebind_owned_leaf), False)
            self.assertEqual(rebinds, [True], "observe a swap without retrying the rebound name")
            self.assertEqual(self._identity(leaf.lstat()), different)
            self.assertEqual(leaf.read_bytes(), self.declaration)

    def test_h4_role_reads_only_the_fixed_chain_below_the_held_root(self):
        with self._held_fixture_directory() as (root, root_fd):
            application = self._create_fixed_chain(root)
            (root / "decoy").mkdir(mode=0o700)
            self._write(root / "decoy" / self.leaf)
            observed, opened = self._probe_below(root_fd)
            self.assertIs(observed, True)
            self.assertEqual(opened, ["etc", "http-ztp-native", self.leaf])
            self.assertEqual((application / self.leaf).read_bytes(), self.declaration)

    def test_h4_role_below_refuses_wrong_writable_or_linked_ancestors(self):
        for case in (
            "unrelated-root", "wrong-root-owner", "writable-root", "writable-etc",
            "writable-application", "linked-etc", "linked-application",
        ):
            with self.subTest(case=case), self._held_fixture_directory() as (root, root_fd):
                application = self._create_fixed_chain(root)
                script_uid = os.geteuid()
                if case == "unrelated-root":
                    with self._held_fixture_directory() as (_unrelated, unrelated_fd):
                        observed, opened = self._probe_below(unrelated_fd)
                    self.assertIs(observed, False)
                    self.assertEqual(opened, [])
                    continue
                if case == "wrong-root-owner":
                    script_uid ^= 1
                elif case == "writable-root":
                    os.fchmod(root_fd, 0o720)
                elif case == "writable-etc":
                    application.parent.chmod(0o702)
                elif case == "writable-application":
                    application.chmod(0o720)
                else:
                    original = application.parent if case == "linked-etc" else application
                    other_name = original.with_name("valid-but-wrongly-linked")
                    original.rename(other_name)
                    original.symlink_to(other_name.name, target_is_directory=True)
                observed, opened = self._probe_below(root_fd, administrator_uid=script_uid)
                self.assertIs(observed, False)
                self.assertNotIn(self.leaf, opened, "reject the ancestor before opening the role data")
                if case in ("wrong-root-owner", "writable-root"):
                    self.assertEqual(opened, [])

    def test_h4_role_below_refuses_same_name_directory_rebind_without_retry(self):
        with self._held_fixture_directory() as (root, root_fd):
            application = self._create_fixed_chain(root)
            replacement = application.parent / "independent-application"
            replacement.mkdir(mode=0o700)
            self._write(replacement / self.leaf)
            previous = self._identity(application.lstat())
            new = self._identity(replacement.lstat())
            self.assertNotEqual(previous[:2], new[:2])
            swaps = []

            def rebind(component, descriptor, parent_fd):
                if component == "http-ztp-native" and not swaps:
                    self.assertEqual(self._identity(os.fstat(descriptor)), previous)
                    os.rename(component, "previous-application",
                              src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                    os.rename(replacement.name, component,
                              src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                    swaps.append(True)

            observed, opened = self._probe_below(root_fd, after_directory_open=rebind)
            self.assertIs(observed, False)
            self.assertEqual(swaps, [True])
            self.assertEqual(opened.count("http-ztp-native"), 1, "do not retry the rebound name")
            self.assertEqual(self._identity(application.lstat()), new)
            self.assertEqual((application / self.leaf).read_bytes(), self.declaration)

    def _exercise_administrator_role_entry(self, *, platform, effective_uid, outcome):
        module = self._role_module()
        entry = getattr(module, "has_administrator_native_management_declaration", None)
        self.assertTrue(callable(entry), "the no-argument H4 administrator entry is missing")
        with self._held_fixture_directory() as (_owned, fixture_fd):
            events, opened, closed = [], [], []
            initial = self._identity(os.fstat(fixture_fd))
            test = self

            class SyntheticSys:
                @property
                def platform(self):
                    events.append("platform")
                    return platform

                def __getattr__(self, name):
                    test.fail("administrator role must not use sys." + name)

            class SyntheticOS:
                def __getattr__(self, name):
                    if name.startswith("O_"):
                        return getattr(os, name)
                    test.fail("administrator role must not use ambient os." + name)

                def geteuid(self):
                    events.append("euid")
                    return effective_uid

                def open(self, path, flags, mode=0o777, *, dir_fd=None):
                    test.assertIn("platform", events)
                    test.assertIn("euid", events)
                    test.assertNotEqual(outcome, "ineligible", "reject before any open")
                    test.assertEqual((path, dir_fd), ("/", None))
                    required = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                    test.assertEqual(flags & required, required)
                    test.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
                    test.assertFalse(flags & (os.O_CREAT | os.O_TRUNC))
                    events.append("root-open")
                    if outcome == "open-error":
                        raise OSError(errno.EACCES, "synthetic root open refused")
                    # The only permitted operation is a dup of the owned
                    # fixture. The system root is never actually opened.
                    descriptor = os.dup(fixture_fd)
                    opened.append(descriptor)
                    return descriptor

                def close(self, descriptor):
                    test.assertEqual(opened, [descriptor])
                    test.assertEqual(closed, [])
                    os.close(descriptor)
                    closed.append(descriptor)
                    events.append("close")

            def below(root_fd, *, administrator_uid):
                self.assertEqual(opened, [root_fd])
                self.assertEqual(self._identity(os.fstat(root_fd)), initial)
                self.assertIs(type(administrator_uid), int)
                self.assertEqual(administrator_uid, 0)
                events.append("delegate")
                if outcome == "read-error":
                    raise OSError(errno.EIO, "synthetic declaration read refused")
                return outcome == "accepted"

            try:
                with mock.patch.object(module, "sys", new=SyntheticSys(), create=True), \
                        mock.patch.object(module, "os", new=SyntheticOS(), create=True), \
                        mock.patch.object(module, "_read_role_declaration_below", new=below, create=True):
                    self.assertIs(entry(), outcome == "accepted")
                self.assertEqual(self._identity(os.fstat(fixture_fd)), initial)
                custody = [event for event in events if event in ("root-open", "delegate", "close")]
                if outcome == "ineligible":
                    self.assertEqual(custody, [])
                elif outcome == "open-error":
                    self.assertEqual(custody, ["root-open"])
                    self.assertEqual(opened, [])
                else:
                    self.assertEqual(custody, ["root-open", "delegate", "close"])
                    self.assertEqual(closed, opened)
                    with self.assertRaises(OSError) as released:
                        os.fstat(opened[0])
                    self.assertEqual(released.exception.errno, errno.EBADF)
            finally:
                for descriptor in opened:
                    try:
                        actual = self._identity(os.fstat(descriptor))
                    except OSError as error:
                        if error.errno != errno.EBADF:
                            raise
                    else:
                        if descriptor != fixture_fd and actual == initial:
                            os.close(descriptor)

    def test_h4_administrator_role_gate_refuses_before_io_on_non_linux_or_non_root(self):
        for platform, uid in (("darwin", 0), ("freebsd", 0), ("linux", 501), ("linux", False)):
            with self.subTest(platform=platform, effective_uid=uid):
                self._exercise_administrator_role_entry(
                    platform=platform, effective_uid=uid, outcome="ineligible")

    def test_h4_fixed_role_capture_and_fresh_recheck_reopen_only_literal_root(self):
        module = self._role_module()
        captured = getattr(module, "capture_administrator_native_management_declaration", lambda: None)
        current = getattr(module, "administrator_native_management_declaration_is_current", lambda unused: False)
        sentinel = module._RoleDeclarationSnapshot((), (), "a" * 64)
        other = module._RoleDeclarationSnapshot((), (), "b" * 64)
        with (mock.patch.object(module.sys, "platform", "linux"),
              mock.patch.object(module.os, "geteuid", return_value=0),
              mock.patch.object(module.os, "open", side_effect=[131, 132, 133]) as opened,
              mock.patch.object(module.os, "close") as closed,
              mock.patch.object(module, "_capture_role_declaration_below",
                                side_effect=[sentinel, sentinel, other]) as read):
            self.assertIs(captured(), sentinel)
            self.assertTrue(current(sentinel))
            self.assertFalse(current(sentinel))
            self.assertFalse(current(None))
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        self.assertEqual(opened.call_args_list, [mock.call("/", flags)] * 3)
        self.assertEqual(read.call_args_list, [mock.call(fd, administrator_uid=0) for fd in (131,132,133)])
        self.assertEqual(closed.call_args_list, [mock.call(fd) for fd in (131,132,133)])

    def test_h4_administrator_role_gate_delegates_only_literal_root_and_closes_its_fd(self):
        # A true result verifies the administrative declaration only; this
        # fixture does not establish any runtime role or authorize hosts I/O.
        for outcome in ("accepted", "refused", "read-error", "open-error"):
            with self.subTest(outcome=outcome):
                self._exercise_administrator_role_entry(
                    platform="linux", effective_uid=0, outcome=outcome)

    def test_h4_role_snapshot_changes_for_valid_bytes_or_bound_identities(self):
        from collections.abc import MutableMapping, MutableSequence, MutableSet

        with self._held_fixture_directory() as (root, root_fd):
            application = self._create_fixed_chain(root)
            leaf = application / self.leaf

            def capture():
                snapshot, opened = self._probe_below(
                    root_fd, reader_name="_capture_role_declaration_below")
                self.assertEqual(opened, ["etc", "http-ztp-native", self.leaf])
                self.assertIsNotNone(snapshot)
                return snapshot

            original = capture()
            self.assertEqual(original, capture(), "unchanged independent captures must compare equal")
            self.assertNotIsInstance(original, (MutableMapping, MutableSequence, MutableSet))
            with self.assertRaises((AttributeError, TypeError)):
                setattr(original, "synthetic_test_mutation", True)

            # Both documents have the same valid schema, field values, and byte
            # length, but a snapshot must not reduce them to parsed values.
            reordered = b'{"runtime":"native","host_role":"management-server","schema_version":1}\n'
            self.assertNotEqual(reordered, self.declaration)
            self.assertEqual(len(reordered), len(self.declaration))
            original_leaf = self._identity(leaf.lstat())
            with os.fdopen(os.open(leaf, os.O_WRONLY | os.O_NOFOLLOW), "wb") as held:
                self.assertEqual(self._identity(os.fstat(held.fileno())), original_leaf)
                held.write(reordered)
            self.assertEqual(self._identity(leaf.lstat()), original_leaf)
            self.assertEqual(leaf.read_bytes(), reordered)
            edited = capture()
            self.assertNotEqual(edited, original)

            alternate = application / "replacement-declaration.json"
            self._write(alternate, reordered)
            self.assertNotEqual(self._identity(alternate.lstat())[:2], original_leaf[:2])
            os.replace(alternate, leaf)
            self.assertEqual(leaf.read_bytes(), reordered)
            rebound_leaf = capture()
            self.assertNotEqual(rebound_leaf, edited, "same bytes do not preserve leaf identity")

            # Retain the same directory with the same file inode and bytes, but
            # change its etc ancestor under the original supplied root FD.
            etc = application.parent
            former_etc = self._identity(etc.lstat())[:2]
            leaf_before = leaf.lstat()
            alternate_etc = root / "replacement-etc"
            alternate_etc.mkdir(mode=0o700)
            application.rename(alternate_etc / application.name)
            etc.rename(root / "detached-etc")
            alternate_etc.rename(etc)
            self.assertNotEqual(self._identity(etc.lstat())[:2], former_etc)
            leaf_after = leaf.lstat()
            self.assertEqual(self._identity(leaf_after), self._identity(leaf_before))
            self.assertEqual((leaf_after.st_size, leaf_after.st_mtime_ns, leaf_after.st_ctime_ns),
                             (leaf_before.st_size, leaf_before.st_mtime_ns, leaf_before.st_ctime_ns))
            self.assertEqual(leaf.read_bytes(), reordered)
            rebound_ancestor = capture()
            self.assertNotEqual(rebound_ancestor, rebound_leaf,
                                "stable leaf identity does not hide an ancestor replacement")
            self.assertEqual(rebound_ancestor, capture())

    def test_h4_role_snapshot_never_returns_authority_for_removed_or_invalid_data(self):
        for case, payload in (
            ("unsupported-version", self.declaration.replace(b'"schema_version":1', b'"schema_version":2')),
            ("different-runtime", self.declaration.replace(b'"native"', b'"docker"')),
            ("malformed-json", b'{"schema_version":1,\n'),
            ("removed", None),
        ):
            with self.subTest(case=case), self._held_fixture_directory() as (root, root_fd):
                application = self._create_fixed_chain(root)
                leaf = application / self.leaf
                registered, _ = self._probe_below(
                    root_fd, reader_name="_capture_role_declaration_below")
                self.assertIsNotNone(registered, "establish usable declaration before revocation")
                if payload is None:
                    leaf.unlink()
                else:
                    expected = self._identity(leaf.lstat())
                    with os.fdopen(os.open(leaf, os.O_WRONLY | os.O_NOFOLLOW), "wb") as held:
                        self.assertEqual(self._identity(os.fstat(held.fileno())), expected)
                        os.ftruncate(held.fileno(), 0)
                        held.write(payload)
                captured, _ = self._probe_below(
                    root_fd, reader_name="_capture_role_declaration_below")
                self.assertIsNone(captured)
                boolean, _ = self._probe_below(root_fd)
                self.assertIs(boolean, False)

    def test_h4_current_role_requires_an_exact_snapshot_and_fresh_custody(self):
        from contextlib import ExitStack

        capture_name = "_capture_role_declaration_below"
        current_name = "_role_declaration_is_current_below"
        with self._held_fixture_directory() as (root, root_fd):
            application = self._create_fixed_chain(root)
            leaf = application / self.leaf
            module = self._role_module()
            current = self._role_reader(current_name)
            root_identity = self._identity(os.fstat(root_fd))
            original, opened = self._probe_below(root_fd, reader_name=capture_name)
            expected_opens = ["etc", "http-ztp-native", self.leaf]
            self.assertEqual(opened, expected_opens)
            self.assertIsNotNone(original)

            def denied(*_args, **_kwargs):
                self.fail("an invalid expected snapshot reached comparison or filesystem access")

            class ForeignEquality:
                __eq__ = __ne__ = denied

            for label, foreign in (("none", None), ("bool", True), ("foreign", ForeignEquality())):
                with self.subTest(expected=label), ExitStack() as guards:
                    guards.enter_context(mock.patch.object(module, capture_name, new=denied))
                    for name in ("open", "stat", "lstat", "fstat", "read"):
                        guards.enter_context(mock.patch.object(os, name, new=denied))
                    guards.enter_context(mock.patch.object(Path, "open", new=denied))
                    self.assertIs(current(root_fd, foreign, administrator_uid=os.geteuid()), False)

            def recheck(expected):
                result, opened = self._probe_below(
                    root_fd, reader_name=current_name, reader_args=(expected,))
                self.assertIs(type(result), bool)
                return result, opened

            self.assertEqual(recheck(original), (True, expected_opens))

            replacement = application / "replacement-declaration.json"
            self._write(replacement)
            self.assertNotEqual(self._identity(replacement.lstat())[:2], self._identity(leaf.lstat())[:2])
            os.replace(replacement, leaf)
            self.assertEqual(leaf.read_bytes(), self.declaration)
            self.assertEqual(recheck(original), (False, expected_opens))
            rebound, _ = self._probe_below(root_fd, reader_name=capture_name)
            self.assertIsNotNone(rebound, "same-byte rebound declaration remains independently valid")
            self.assertEqual(recheck(rebound), (True, expected_opens))

            leaf.unlink()
            revoked, opened = recheck(rebound)
            self.assertIs(revoked, False)
            self.assertNotIn(self.leaf, opened)
            self.assertEqual(self._identity(os.fstat(root_fd)), root_identity)
