"""REQ-19 direct, fixed-expectation contract for project-owned infra logs."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager, redirect_stdout
import hashlib
import errno
import io
from itertools import product
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
SETUP = load_script("req19_direct_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
UNSETUP = load_script("req19_direct_unsetup", ROOT / "DAY0-Prepare/02-unsetup.py")
CONTRACT = load_script("req19_direct_contract", ROOT / "tools/project_contract.py")
MAPPING = ("infra/logs", "99-output-infra", "dir")
EXPECTED_OUTPUTS = {
    "99-output-backup", "99-output-dhcp", "99-output-eth",
    "99-output-ib_nvl", "99-output-infra", "99-output-monitor",
    "99-output-p2p", "99-output-ztp",
}


class Req19InfraLogContractTests(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory).resolve() / "http"
        logs = root / "infra/logs"
        logs.parent.mkdir(parents=True)
        template = root / "DAY0-Prepare/template/99-output-infra"
        template.mkdir(parents=True)
        (template / ".gitkeep").write_bytes(b"")
        projects = [root / "DAY0-Prepare/site-a", root / "DAY0-Prepare/site-b"]
        for project in projects:
            (project / "99-output-infra").mkdir(parents=True)
            (project / "p2p.xlsx").write_bytes(b"isolated fixture")
            (project / "01-global.yaml").write_text(
                "common:\n  mgmt:\n    dhcp-server: {status: disabled}\n"
                "    ztp: {status: disabled}\n", encoding="utf-8",
            )
            (project / "02-devices_config.csv").write_text("hostname,type,eth0_ip\nleaf01,eth,192.0.2.1\n")
            (project / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
            )
        return root, logs, *projects

    def bind(self, root, project, *, manifest_failure=False):
        unrelated = (
            "_initialize_project_from_template", "_prepare_laptop_public_key",
            "_remove_legacy_links", "_process_bin_files",
            "_process_xlsx_files", "_reconcile_table_links", "_process_pubkeys",
            "_process_latest_yaml", "_process_optimize_sample",
            "_print_next_steps",
        )
        with ExitStack() as patches:
            patches.enter_context(mock.patch.multiple(
                SETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare"),
                ZTP=str(root / "ztp"), TEMPLATE_DIR=str(root / "DAY0-Prepare/template"),
                MANIFEST_FILE=str(root / "ztp/.setup_manifest"),
                IMAGE_DIR=str(root / "image"), MAPPINGS=[], _NET_CSV_LINKS=[],
                P2P_INPUT_LINKS=[], P2P_OUTPUT_LINKS=[],
                P2P_AIR_JSON_LINK=str(root / "ztp/p2p-air.json"),
                BRINGUP_OUTPUT_MAPPINGS=[], ANALYZER_INPUT_MAPPINGS=[],
                ANALYZER_OUTPUT_MAPPINGS=[], _DRY_RUN=False,
                _AUTO_YES=True, _CONFIRM_PROJECT_SWITCH=True,
            ))
            for name in unrelated:
                patches.enter_context(mock.patch.object(SETUP, name))
            if manifest_failure:
                patches.enter_context(mock.patch.object(
                    SETUP, "_write_manifest", side_effect=OSError("injected manifest failure"),
                ))
            else:
                patches.enter_context(mock.patch.object(SETUP, "_write_manifest"))
            patches.enter_context(mock.patch.object(
                SETUP, "_select_p2p_source", return_value=str(project / "p2p.xlsx"),
            ))
            patches.enter_context(mock.patch.object(SETUP, "_validate_project", return_value=True))
            patches.enter_context(mock.patch.object(
                SETUP, "_ensure_project_p2p_link", return_value=str(project / "p2p.xlsx"),
            ))
            patches.enter_context(mock.patch.object(SETUP, "_confirm_overwrite", return_value=True))
            with redirect_stdout(io.StringIO()):
                SETUP.setup(str(project))

    def assert_rejected(self, root, project):
        with self.assertRaises((OSError, ValueError, SystemExit)):
            self.bind(root, project)

    def assert_recovery_receipt(self, root, logs, project, payloads):
        receipt = root / "infra/.logs-migration.json"
        self.assertTrue(stat.S_ISREG(receipt.lstat().st_mode))
        data = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(1, data["schema_version"])
        self.assertEqual(str(logs), data["source"]["path"])
        self.assertEqual(logs.lstat().st_dev, data["source"]["dev"])
        self.assertEqual(logs.lstat().st_ino, data["source"]["ino"])
        self.assertEqual(str(project / "99-output-infra"), data["destination"]["path"])
        for name, payload in payloads.items():
            self.assertEqual(len(payload), data["entries"][name]["size"])
            self.assertEqual(hashlib.sha256(payload).hexdigest(),
                             data["entries"][name]["sha256"])
        return receipt

    def seed_pending_backup(self, root, logs, project, payload=b"original log bytes\n"):
        """Build a fixed-format interrupted migration with no infra/logs leaf."""
        destination = project / "99-output-infra"
        backup = destination / ".logs-migration-source"
        backup.mkdir()
        (backup / "owned.log").write_bytes(payload)
        identity = backup.lstat()
        receipt = root / "infra/.logs-migration.json"
        receipt.write_text(json.dumps({
            "schema_version": 1,
            "source": {"path": str(logs), "dev": identity.st_dev, "ino": identity.st_ino},
            "destination": {"path": str(destination)},
            "directories": [],
            "entries": {"owned.log": {
                "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
            }},
        }), encoding="utf-8")
        return backup, receipt

    def seed_committing_backup(self, root, logs, project, payload=b"committed log bytes\n"):
        backup, receipt = self.seed_pending_backup(root, logs, project, payload)
        destination = project / "99-output-infra"
        os.link(backup / "owned.log", destination / "owned.log")
        # The committed link in setup's R-016 §2 form, the pointer selecting this project (O4 左列：R-016).
        pointer = project.parent / "activate-project"
        if os.path.lexists(pointer):
            pointer.unlink()
        pointer.symlink_to(project.name)
        logs.symlink_to(os.path.relpath(pointer / "99-output-infra", logs.parent))
        return backup, receipt

    def test_cross_device_rollback_keeps_original_link_backup_and_receipt(self):
        with tempfile.TemporaryDirectory(prefix="req19-rollback-device-") as tmp:
            root, logs, project, _ = self.fixture(tmp)
            destination = project / "99-output-infra"
            payload = b"independent rollback source bytes\n"
            backup, receipt = self.seed_committing_backup(root, logs, project, payload)
            original_lstat, original_remove = os.lstat, os.remove
            link_before, backup_before = original_lstat(logs), original_lstat(backup)
            link_target = os.readlink(logs)
            receipt_bytes, receipt_before = receipt.read_bytes(), original_lstat(receipt)
            file_before = original_lstat(backup / "owned.log")
            document = json.loads(receipt_bytes)
            state = (str(logs), str(backup), str(destination), document)

            def different_device(path, *args, **kwargs):
                info = original_lstat(path, *args, **kwargs)
                if os.path.abspath(os.fspath(path)) == str(logs.parent):
                    values = list(info)
                    values[2] = backup_before.st_dev + 100000
                    return os.stat_result(values)
                return info

            # Only this test's two setup globals and path roots are replaced;
            # pending state must survive the rejected rollback, then patch
            # restoration prevents it contaminating a later unittest.
            with mock.patch.multiple(SETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare"),
                    _INFRA_LOG_MIGRATION=state), \
                 mock.patch.object(SETUP.os, "lstat", side_effect=different_device), \
                 mock.patch.object(SETUP.os, "remove", wraps=original_remove) as remove, \
                 mock.patch.object(SETUP, "_rename_infra_log_dir_noreplace",
                    side_effect=OSError(errno.EXDEV, "independent rollback cross-device rename sentinel")) as rename:
                with self.assertRaises(OSError) as rejected:
                    SETUP._rollback_infra_log_migration()
                self.assertEqual(rejected.exception.errno, errno.EXDEV)
                self.assertIs(SETUP._INFRA_LOG_MIGRATION, state)
                self.assertEqual(remove.call_count, 0, "REQ19_ROLLBACK_REMOVED_ORIGINAL_ENTRY_BEFORE_EXDEV")
                self.assertEqual(rename.call_count, 0, "REQ19_ROLLBACK_ATTEMPTED_CROSS_DEVICE_RENAME")
            self.assertTrue(logs.is_symlink())
            self.assertEqual(os.readlink(logs), link_target)
            self.assertEqual((logs.lstat().st_dev, logs.lstat().st_ino), (link_before.st_dev, link_before.st_ino))
            self.assertEqual((backup.lstat().st_dev, backup.lstat().st_ino), (backup_before.st_dev, backup_before.st_ino))
            self.assertEqual((backup / "owned.log").lstat().st_ino, file_before.st_ino)
            self.assertEqual((backup / "owned.log").read_bytes(), payload)
            self.assertEqual((logs / "owned.log").read_bytes(), payload)
            self.assertEqual(receipt.read_bytes(), receipt_bytes)
            self.assertEqual((receipt.lstat().st_dev, receipt.lstat().st_ino), (receipt_before.st_dev, receipt_before.st_ino))

    def test_eight_output_skeleton_and_exact_managed_mapping(self):
        template = ROOT / "DAY0-Prepare/template"
        self.assertEqual(EXPECTED_OUTPUTS, {p.name for p in template.glob("99-output-*") if p.is_dir()})
        self.assertFalse((template / "99-output-infra").is_symlink())
        keep = template / "99-output-infra/.gitkeep"
        self.assertTrue(stat.S_ISREG(keep.lstat().st_mode))
        self.assertEqual(
            b"# Retain this empty runtime-output skeleton in source checkouts.\n",
            keep.read_bytes(),
        )
        for mapping in (CONTRACT.SETUP_WORKSPACE_INPUT_MAPPINGS, SETUP.WORKSPACE_INPUT_MAPPINGS):
            self.assertEqual([MAPPING], [row for row in mapping if row[0] == "infra/logs"])
        self.assertIn("99-output-infra", SETUP.OUTPUT_DIRS)
        self.assertNotIn("/infra/logs/", (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())

    def test_absent_state_creates_exact_project_link(self):
        with tempfile.TemporaryDirectory(prefix="req19-absent-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            self.assertFalse(os.path.lexists(logs))
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            # R-016 §2 (O4 左列): the link names the pointer, which setup's switch points at the project.
            self.assertEqual("../DAY0-Prepare/activate-project/99-output-infra", os.readlink(logs))
            self.assertEqual((a / "99-output-infra").resolve(), logs.resolve())

    def test_real_directory_migrates_all_bytes_before_link(self):
        with tempfile.TemporaryDirectory(prefix="req19-real-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payloads = {
                "one.log": b"first\n",
                "two.log": b"second\n",
                "clients/run-1/deploy.log": b"nested client run\n",
            }
            for name, data in payloads.items():
                (logs / name).parent.mkdir(parents=True, exist_ok=True)
                (logs / name).write_bytes(data)
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            for name, data in payloads.items():
                self.assertEqual(data, (a / "99-output-infra" / name).read_bytes())

    def test_cross_device_migration_rejected_before_receipt_or_transfer(self):
        # Device identities are injected, not a claim of physical mount testing.
        for boundary in ("empty-root", "destination-root", "source-parent", "source-child",
                         "destination-child", "source-file"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory(prefix="req19-device-") as tmp:
                root, logs, a, _ = self.fixture(tmp)
                logs.mkdir()
                destination = a / "99-output-infra"
                payloads = {} if boundary == "empty-root" else {
                    "first.log": b"independent first log\n",
                    "clients/second.log": b"independent nested log\n",
                }
                for name, payload in payloads.items():
                    (logs / name).parent.mkdir(parents=True, exist_ok=True)
                    (logs / name).write_bytes(payload)
                if boundary == "destination-child":
                    (destination / "clients").mkdir()
                foreign_path = {
                    "empty-root": destination,
                    "destination-root": destination,
                    "source-parent": logs.parent,
                    "source-child": logs / "clients",
                    "destination-child": destination / "clients",
                    "source-file": logs / "clients/second.log",
                }[boundary]
                original_lstat = os.lstat
                source_identity = (logs.lstat().st_dev, logs.lstat().st_ino)
                source_inodes = {name: (logs / name).lstat().st_ino for name in payloads}

                def different_device(path, *args, **kwargs):
                    info = original_lstat(path, *args, **kwargs)
                    if os.path.abspath(os.fspath(path)) == str(foreign_path):
                        values = list(info)
                        values[2] = source_identity[0] + 100000
                        return os.stat_result(values)
                    return info

                with mock.patch.object(SETUP.os, "lstat", side_effect=different_device), \
                        mock.patch.object(SETUP.os, "link", wraps=os.link) as transfer, \
                        mock.patch.object(SETUP, "_publish_infra_log_receipt", wraps=SETUP._publish_infra_log_receipt) as publish, \
                        mock.patch.object(SETUP, "_rename_infra_log_dir_noreplace", wraps=SETUP._rename_infra_log_dir_noreplace) as rename:
                    with self.assertRaisesRegex(OSError, "同文件系统|跨设备") as rejected:
                        self.bind(root, a)
                    self.assertEqual(errno.EXDEV, rejected.exception.errno)
                    transfer.assert_not_called()
                    publish.assert_not_called()
                    rename.assert_not_called()
                self.assertFalse(logs.is_symlink())
                self.assertEqual(source_identity, (logs.lstat().st_dev, logs.lstat().st_ino))
                for name, payload in payloads.items():
                    self.assertEqual(payload, (logs / name).read_bytes())
                    self.assertEqual(source_inodes[name], (logs / name).lstat().st_ino)
                    self.assertFalse(os.path.lexists(destination / name))
                self.assertFalse(os.path.lexists(root / "infra/.logs-migration.json"))
                self.assertFalse(os.path.lexists(destination / ".logs-migration-source"))

    def test_cross_device_retry_preserves_existing_receipt_and_partial_copy(self):
        with tempfile.TemporaryDirectory(prefix="req19-device-retry-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payloads = {"first.log": b"original first\n", "second.log": b"original second\n"}
            for name, payload in payloads.items():
                (logs / name).write_bytes(payload)
            destination = a / "99-output-infra"
            original_link = os.link

            def interrupt_second(source, target, *args, **kwargs):
                if Path(source).name == "second.log":
                    raise OSError("independent transfer interruption")
                return original_link(source, target, *args, **kwargs)

            with mock.patch.object(SETUP.os, "link", side_effect=interrupt_second):
                with self.assertRaisesRegex(OSError, "independent transfer interruption"):
                    self.bind(root, a)
            receipt = self.assert_recovery_receipt(root, logs, a, payloads)
            receipt_bytes, receipt_inode = receipt.read_bytes(), receipt.lstat().st_ino
            copied = destination / "first.log"
            copied_inode = copied.lstat().st_ino
            source_inode = logs.lstat().st_ino
            original_lstat = os.lstat

            def different_device(path, *args, **kwargs):
                info = original_lstat(path, *args, **kwargs)
                if os.path.abspath(os.fspath(path)) == str(destination):
                    values = list(info)
                    values[2] = original_lstat(logs).st_dev + 100000
                    return os.stat_result(values)
                return info

            with mock.patch.object(SETUP.os, "lstat", side_effect=different_device), \
                    mock.patch.object(SETUP.os, "link", wraps=original_link) as transfer:
                with self.assertRaisesRegex(OSError, "同文件系统|跨设备") as rejected:
                    self.bind(root, a)
                self.assertEqual(errno.EXDEV, rejected.exception.errno)
                transfer.assert_not_called()
            self.assertEqual(receipt_bytes, receipt.read_bytes())
            self.assertEqual(receipt_inode, receipt.lstat().st_ino)
            self.assertEqual(source_inode, logs.lstat().st_ino)
            self.assertFalse(logs.is_symlink())
            self.assertEqual(copied_inode, copied.lstat().st_ino)
            self.assertEqual(payloads["first.log"], copied.read_bytes())
            self.assertFalse(os.path.lexists(destination / "second.log"))
            for name, payload in payloads.items():
                self.assertEqual(payload, (logs / name).read_bytes())
            # Returning to the supported topology resumes the original contract.
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertFalse(os.path.lexists(receipt))
            for name, payload in payloads.items():
                self.assertEqual(payload, (destination / name).read_bytes())

    def test_pending_link_restore_rejects_cross_device_before_unlink_or_rename(self):
        with tempfile.TemporaryDirectory(prefix="req19-pending-device-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            payload = b"independent pending original log bytes\n"
            backup, receipt = self.seed_committing_backup(root, logs, a, payload)
            destination = a / "99-output-infra"
            original_lstat, original_remove = os.lstat, os.remove
            link_before = original_lstat(logs)
            lexical_before = os.readlink(logs)
            backup_before, receipt_before = original_lstat(backup), original_lstat(receipt)
            file_before = original_lstat(backup / "owned.log")
            receipt_bytes = receipt.read_bytes()
            foreign_path = logs.parent

            def different_device(path, *args, **kwargs):
                info = original_lstat(path, *args, **kwargs)
                if os.path.abspath(os.fspath(path)) == str(foreign_path):
                    values = list(info); values[2] = backup_before.st_dev + 100000
                    return os.stat_result(values)
                return info

            # The sentinel never performs a real rename or mount. On the
            # old implementation it exposes the too-late EXDEV after unlink.
            with mock.patch.multiple(SETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare")), \
                    mock.patch.object(SETUP.os, "lstat", side_effect=different_device), \
                    mock.patch.object(SETUP.os, "remove", wraps=original_remove) as remove, \
                    mock.patch.object(SETUP, "_rename_infra_log_dir_noreplace",
                        side_effect=OSError(errno.EXDEV, "independent cross-device rename sentinel")) as rename:
                with self.assertRaises(OSError) as rejected:
                    SETUP._restore_pending_infra_log_backup(str(logs), str(destination))
                self.assertEqual(errno.EXDEV, rejected.exception.errno)
                self.assertEqual(0, remove.call_count,
                    'REQ19_RECOVERY_CROSS_DEVICE_UNLINKED_ORIGINAL_ENTRY')
                self.assertEqual(0, rename.call_count,
                    'REQ19_RECOVERY_CROSS_DEVICE_RENAME_ATTEMPTED')
            self.assertTrue(logs.is_symlink())
            self.assertEqual((link_before.st_dev, link_before.st_ino),
                             (logs.lstat().st_dev, logs.lstat().st_ino))
            self.assertEqual(lexical_before, os.readlink(logs))
            self.assertEqual(a, CONTRACT.managed_infra_log_project(logs, root / "DAY0-Prepare"))
            self.assertEqual((backup_before.st_dev, backup_before.st_ino),
                             (backup.lstat().st_dev, backup.lstat().st_ino))
            self.assertEqual(file_before.st_ino, (backup / "owned.log").lstat().st_ino)
            self.assertEqual(payload, (backup / "owned.log").read_bytes())
            self.assertEqual(payload, (logs / "owned.log").read_bytes())
            self.assertEqual((receipt_before.st_dev, receipt_before.st_ino),
                             (receipt.lstat().st_dev, receipt.lstat().st_ino))
            self.assertEqual(receipt_bytes, receipt.read_bytes())

    def test_backup_name_collision_moves_zero_source_bytes(self):
        for variant in ("file", "directory", "symlink"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(prefix="req19-backup-collision-") as tmp:
                root, logs, a, _ = self.fixture(tmp)
                logs.mkdir()
                source = logs / "one.log"
                source.write_bytes(b"original source\n")
                original_inode = logs.lstat().st_ino
                backup = a / "99-output-infra/.logs-migration-source"
                if variant == "file":
                    backup.write_bytes(b"foreign backup name\n")
                elif variant == "directory":
                    backup.mkdir()
                    (backup / "foreign.log").write_bytes(b"foreign backup bytes\n")
                else:
                    foreign = Path(tmp) / "foreign"
                    foreign.mkdir()
                    backup.symlink_to(foreign)
                backup_inode = backup.lstat().st_ino
                with self.assertRaisesRegex(ValueError, "日志迁移备份位置冲突"):
                    self.bind(root, a)
                self.assertTrue(logs.is_dir() and not logs.is_symlink())
                self.assertEqual(original_inode, logs.lstat().st_ino)
                self.assertEqual(b"original source\n", source.read_bytes())
                self.assertEqual(backup_inode, backup.lstat().st_ino)
                self.assertFalse((a / "99-output-infra/one.log").exists())

    def test_backup_created_after_precheck_is_never_replaced(self):
        with tempfile.TemporaryDirectory(prefix="req19-backup-race-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            (logs / "one.log").write_bytes(b"source survives race\n")
            source_inode = logs.lstat().st_ino
            backup = a / "99-output-infra/.logs-migration-source"
            original_lexists = os.path.lexists
            checks = []
            competitor_inode = []

            def create_competitor_after_negative_probe(path):
                exists = original_lexists(path)
                if os.path.abspath(os.fspath(path)) == str(backup):
                    checks.append(exists)
                    if len(checks) == 2 and not exists:
                        backup.mkdir()
                        competitor_inode.append(backup.lstat().st_ino)
                return exists

            with mock.patch.object(os.path, "lexists", side_effect=create_competitor_after_negative_probe):
                self.assert_rejected(root, a)
            self.assertEqual(2, len(checks))
            self.assertEqual(1, len(competitor_inode))
            self.assertTrue(logs.is_dir() and not logs.is_symlink())
            self.assertEqual(source_inode, logs.lstat().st_ino)
            self.assertEqual(b"source survives race\n", (logs / "one.log").read_bytes())
            self.assertEqual(competitor_inode[0], backup.lstat().st_ino)
            self.assertTrue((root / "infra/.logs-migration.json").is_file())

    def test_unavailable_atomic_rename_fails_closed_with_real_source(self):
        with tempfile.TemporaryDirectory(prefix="req19-no-rename-excl-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            (logs / "one.log").write_bytes(b"original source\n")
            source_inode = logs.lstat().st_ino
            with mock.patch.object(SETUP.sys, "platform", "unsupported-no-rename-excl"):
                with self.assertRaisesRegex(OSError, "atomic no-replace rename is unavailable"):
                    self.bind(root, a)
            self.assertTrue(logs.is_dir() and not logs.is_symlink())
            self.assertEqual(source_inode, logs.lstat().st_ino)
            self.assertEqual(b"original source\n", (logs / "one.log").read_bytes())
            self.assertFalse(os.path.lexists(a / "99-output-infra/.logs-migration-source"))
            self.assertTrue((root / "infra/.logs-migration.json").is_file())

    def test_pending_backup_restore_never_replaces_raced_empty_log_root(self):
        with tempfile.TemporaryDirectory(prefix="req19-restore-race-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            payload = b"backup survives restore race\n"
            backup, receipt = self.seed_pending_backup(root, logs, a, payload)
            backup_inode, receipt_bytes = backup.lstat().st_ino, receipt.read_bytes()
            original_lexists = os.path.lexists
            competitor = []

            def create_competitor_after_negative_probe(path):
                exists = original_lexists(path)
                if os.path.abspath(os.fspath(path)) == str(logs) and not exists and not competitor:
                    # An empty directory is deliberate: ordinary POSIX rename
                    # can replace it, unlike a nonempty directory.
                    logs.mkdir()
                    competitor.append(logs.lstat().st_ino)
                return exists

            with mock.patch.multiple(SETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare")), \
                    mock.patch.object(os.path, "lexists", side_effect=create_competitor_after_negative_probe):
                with self.assertRaises(OSError):
                    SETUP._restore_pending_infra_log_backup(str(logs), str(a / "99-output-infra"))
            self.assertEqual(1, len(competitor))
            self.assertEqual(competitor[0], logs.lstat().st_ino)
            self.assertEqual(backup_inode, backup.lstat().st_ino)
            self.assertEqual(payload, (backup / "owned.log").read_bytes())
            self.assertEqual(receipt_bytes, receipt.read_bytes())

    def test_pending_backup_restore_requires_atomic_noreplace_primitive(self):
        with tempfile.TemporaryDirectory(prefix="req19-restore-no-primitive-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            payload = b"backup survives missing primitive\n"
            backup, receipt = self.seed_pending_backup(root, logs, a, payload)
            backup_inode, receipt_bytes = backup.lstat().st_ino, receipt.read_bytes()
            with mock.patch.multiple(SETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare")), \
                    mock.patch.object(SETUP.sys, "platform", "unsupported-no-rename-excl"):
                with self.assertRaisesRegex(OSError, "atomic no-replace rename is unavailable"):
                    SETUP._restore_pending_infra_log_backup(str(logs), str(a / "99-output-infra"))
            self.assertFalse(os.path.lexists(logs))
            self.assertEqual(backup_inode, backup.lstat().st_ino)
            self.assertEqual(payload, (backup / "owned.log").read_bytes())
            self.assertEqual(receipt_bytes, receipt.read_bytes())

    def test_failed_link_publication_restore_never_replaces_raced_log_root(self):
        with tempfile.TemporaryDirectory(prefix="req19-link-restore-race-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payload = b"source survives link restore race\n"
            (logs / "owned.log").write_bytes(payload)
            source_inode = logs.lstat().st_ino
            backup = a / "99-output-infra/.logs-migration-source"
            original_symlink, original_lexists = os.symlink, os.path.lexists
            competitor = []

            def interrupt_log_publication(target, link_name, *args, **kwargs):
                if os.path.abspath(os.fspath(link_name)) == str(logs):
                    raise OSError("injected log link publication failure")
                return original_symlink(target, link_name, *args, **kwargs)

            def create_competitor_after_negative_probe(path):
                exists = original_lexists(path)
                if (os.path.abspath(os.fspath(path)) == str(logs)
                        and not exists and backup.is_dir() and not competitor):
                    logs.mkdir()
                    competitor.append(logs.lstat().st_ino)
                return exists

            with mock.patch.object(os, "symlink", side_effect=interrupt_log_publication), \
                    mock.patch.object(os.path, "lexists", side_effect=create_competitor_after_negative_probe):
                self.assert_rejected(root, a)
            self.assertEqual(1, len(competitor))
            self.assertEqual(competitor[0], logs.lstat().st_ino)
            self.assertEqual(source_inode, backup.lstat().st_ino)
            self.assertEqual(payload, (backup / "owned.log").read_bytes())
            self.assertTrue((root / "infra/.logs-migration.json").is_file())

    def test_manifest_rollback_never_replaces_raced_empty_log_root(self):
        with tempfile.TemporaryDirectory(prefix="req19-rollback-race-") as tmp:
            # A failed rollback intentionally leaves process-local migration
            # state pending; only this hermetic test may clear its own fixture.
            self.addCleanup(setattr, SETUP, "_INFRA_LOG_MIGRATION", None)
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payload = b"source survives manifest rollback race\n"
            (logs / "owned.log").write_bytes(payload)
            source_inode = logs.lstat().st_ino
            backup = a / "99-output-infra/.logs-migration-source"
            original_remove = os.remove
            competitor = []

            def create_competitor_after_managed_link_removal(path, *args, **kwargs):
                result = original_remove(path, *args, **kwargs)
                if os.path.abspath(os.fspath(path)) == str(logs):
                    logs.mkdir()
                    competitor.append(logs.lstat().st_ino)
                return result

            with mock.patch.object(os, "remove", side_effect=create_competitor_after_managed_link_removal):
                with self.assertRaises(OSError):
                    self.bind(root, a, manifest_failure=True)
            self.assertEqual(1, len(competitor))
            self.assertEqual(competitor[0], logs.lstat().st_ino)
            self.assertEqual(source_inode, backup.lstat().st_ino)
            self.assertEqual(payload, (backup / "owned.log").read_bytes())
            self.assertTrue((root / "infra/.logs-migration.json").is_file())

    def test_valid_managed_link_repoints_without_misattributing_old_bytes(self):
        with tempfile.TemporaryDirectory(prefix="req19-switch-") as tmp:
            root, logs, a, b = self.fixture(tmp)
            old = a / "99-output-infra/owned.log"
            old.write_bytes(b"site-a-only\n")
            logs.symlink_to(os.path.relpath(old.parent, logs.parent))
            original_remove = os.remove

            def forbid_unlinking_log_root(path, *args, **kwargs):
                if os.path.abspath(os.fspath(path)) == str(logs):
                    raise AssertionError("setup must not unlink the prior log owner before atomic re-point")
                return original_remove(path, *args, **kwargs)

            with mock.patch.object(os, "remove", side_effect=forbid_unlinking_log_root):
                self.bind(root, b)
            self.assertEqual((b / "99-output-infra").resolve(), logs.resolve())
            self.assertEqual(b"site-a-only\n", old.read_bytes())
            self.assertFalse((b / "99-output-infra/owned.log").exists())

    def test_real_prebinder_stages_never_unlink_managed_or_foreign_log_root(self):
        # Seed the independently fixed REQ-19 tuple to expose pre-binder behavior
        # even while the production registration test remains RED.
        mapping = [row for row in SETUP.WORKSPACE_INPUT_MAPPINGS if row[0] != "infra/logs"] + [MAPPING]
        for variant in ("managed", "foreign"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(prefix="req19-prebind-") as tmp:
                root, logs, a, b = self.fixture(tmp)
                old = a / "99-output-infra/owned.log"
                old.write_bytes(b"original owner\n")
                if variant == "managed":
                    target = os.path.relpath(old.parent, logs.parent)
                else:
                    outside = Path(tmp) / "outside"
                    outside.mkdir()
                    target = os.path.relpath(outside, logs.parent)
                logs.symlink_to(target)
                removed = []
                original_remove, original_unlink = os.remove, os.unlink

                def observe(operation, label):
                    def recorded(path, *args, **kwargs):
                        if os.path.abspath(os.fspath(path)) == str(logs):
                            removed.append(label)
                        return operation(path, *args, **kwargs)
                    return recorded

                error = None
                with mock.patch.object(SETUP, "WORKSPACE_INPUT_MAPPINGS", mapping), \
                        mock.patch.object(os, "remove", side_effect=observe(original_remove, "remove")), \
                        mock.patch.object(os, "unlink", side_effect=observe(original_unlink, "unlink")):
                    try:
                        self.bind(root, b)
                    except (OSError, ValueError, SystemExit) as caught:
                        error = caught
                self.assertEqual([], removed, "generic cleanup/conflict stages must not unlink infra/logs")
                self.assertEqual(b"original owner\n", old.read_bytes())
                if variant == "managed":
                    self.assertIsNone(error)
                    self.assertEqual((b / "99-output-infra").resolve(), logs.resolve())
                else:
                    self.assertIsNotNone(error)
                    self.assertEqual(target, os.readlink(logs))

    def test_foreign_chained_broken_and_cycle_symlinks_fail_closed(self):
        for variant in ("foreign", "chain", "broken", "cycle"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(prefix="req19-badlink-") as tmp:
                root, logs, a, b = self.fixture(tmp)
                old = a / "99-output-infra/owned.log"
                old.write_bytes(b"original\n")
                if variant == "foreign":
                    outside = Path(tmp) / "outside"
                    outside.mkdir()
                    target = os.path.relpath(outside, logs.parent)
                elif variant == "chain":
                    intermediate = root / "infra/intermediate"
                    intermediate.symlink_to(os.path.relpath(old.parent, intermediate.parent))
                    target = "intermediate"
                elif variant == "broken":
                    # A dangling link that is not setup's text (R-016 §2): the pointer form cannot be "broken",
                    # setup's switch repairs its pointer, so this fixture keeps a foreign dangling text.
                    target = "../DAY0-Prepare/gone/99-output-infra"
                else:
                    target = "logs"
                logs.symlink_to(target)
                self.assert_rejected(root, b)
                self.assertTrue(logs.is_symlink())
                self.assertEqual(target, os.readlink(logs))
                self.assertEqual(b"original\n", old.read_bytes())

    def test_file_and_fifo_other_state_fail_closed(self):
        for variant in ("file", "fifo"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(prefix="req19-other-") as tmp:
                root, logs, a, _ = self.fixture(tmp)
                if variant == "file":
                    logs.write_bytes(b"unowned\n")
                else:
                    os.mkfifo(logs)
                old_ino = logs.lstat().st_ino
                self.assert_rejected(root, a)
                self.assertEqual(old_ino, logs.lstat().st_ino)
                if variant == "file":
                    self.assertEqual(b"unowned\n", logs.read_bytes())

    def test_collision_preflight_moves_zero_objects(self):
        with tempfile.TemporaryDirectory(prefix="req19-collision-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            (logs / "first.log").write_bytes(b"source first\n")
            (logs / "second.log").write_bytes(b"source second\n")
            target = a / "99-output-infra/second.log"
            target.write_bytes(b"destination second\n")
            old_first_ino = (logs / "first.log").stat().st_ino
            self.assert_rejected(root, a)
            self.assertFalse(logs.is_symlink())
            self.assertEqual(old_first_ino, (logs / "first.log").stat().st_ino)
            self.assertEqual(b"source second\n", (logs / "second.log").read_bytes())
            self.assertEqual(b"destination second\n", target.read_bytes())
            self.assertFalse((a / "99-output-infra/first.log").exists())

    def test_nested_collision_preflight_moves_zero_objects(self):
        with tempfile.TemporaryDirectory(prefix="req19-nested-collision-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            first = logs / "first.log"
            first.write_bytes(b"source first\n")
            source = logs / "clients/run-1/deploy.log"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"source nested\n")
            target = a / "99-output-infra/clients/run-1/deploy.log"
            target.parent.mkdir(parents=True)
            target.write_bytes(b"destination nested\n")
            first_ino = first.stat().st_ino
            self.assert_rejected(root, a)
            self.assertTrue(logs.is_dir() and not logs.is_symlink())
            self.assertEqual(first_ino, first.stat().st_ino)
            self.assertEqual(b"source nested\n", source.read_bytes())
            self.assertEqual(b"destination nested\n", target.read_bytes())
            self.assertFalse((a / "99-output-infra/first.log").exists())

    def test_symlink_source_is_rejected_before_any_migration(self):
        with tempfile.TemporaryDirectory(prefix="req19-source-link-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            (logs / "first.log").write_bytes(b"safe source\n")
            outside = Path(tmp) / "outside.log"
            outside.write_bytes(b"not a migration source\n")
            (logs / "second.log").symlink_to(outside)
            self.assert_rejected(root, a)
            self.assertTrue(logs.is_dir() and not logs.is_symlink())
            self.assertEqual(b"safe source\n", (logs / "first.log").read_bytes())
            self.assertFalse((a / "99-output-infra/first.log").exists())
            self.assertEqual(b"not a migration source\n", outside.read_bytes())

    def test_durable_receipt_binds_source_destination_before_first_transfer(self):
        with tempfile.TemporaryDirectory(prefix="req19-receipt-first-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payloads = {"first.log": b"one\n", "clients/run-1/deploy.log": b"nested\n"}
            for name, payload in payloads.items():
                path = logs / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload)
            destination = a / "99-output-infra"
            observed = []
            originals = (os.rename, os.replace, os.link, shutil.copyfile)

            def guard(operation):
                def wrapped(source, target, *args, **kwargs):
                    source_path = Path(os.fspath(source))
                    target_path = Path(os.fspath(target))
                    if (source_path == logs or logs in source_path.parents) and (
                            target_path == destination or destination in target_path.parents):
                        self.assert_recovery_receipt(root, logs, a, payloads)
                        observed.append(source_path)
                    return operation(source, target, *args, **kwargs)
                return wrapped

            with mock.patch.object(os, "rename", side_effect=guard(originals[0])), \
                    mock.patch.object(os, "replace", side_effect=guard(originals[1])), \
                    mock.patch.object(os, "link", side_effect=guard(originals[2])), \
                    mock.patch.object(shutil, "copyfile", side_effect=guard(originals[3])):
                self.bind(root, a)
            self.assertTrue(observed, "at least one real source entry must cross the transfer boundary")
            self.assertTrue(logs.is_symlink())
            self.assertFalse((root / "infra/.logs-migration.json").exists())

    def test_injected_move_failure_keeps_a_recoverable_real_directory(self):
        with tempfile.TemporaryDirectory(prefix="req19-fault-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payloads = {"first.log": b"one\n", "second.log": b"two\n"}
            for name, data in payloads.items():
                (logs / name).write_bytes(data)
            destination = a / "99-output-infra"
            attempted = []
            original_rename, original_replace = os.rename, os.replace
            original_link, original_copyfile = os.link, shutil.copyfile

            def fail_second_entry_transfer(operation):
                def guarded(source, target, *args, **kwargs):
                    source_path = Path(os.fspath(source))
                    target_path = Path(os.fspath(target))
                    if source_path.parent == logs and target_path.parent == destination:
                        if source_path.name not in attempted:
                            attempted.append(source_path.name)
                        if len(attempted) >= 2:
                            raise OSError("injected second-entry transfer failure")
                    return operation(source, target, *args, **kwargs)
                return guarded

            # Exercise the observable file-transfer boundary; no private
            # product helper or one mandatory no-clobber primitive is assumed.
            with mock.patch.object(os, "rename", side_effect=fail_second_entry_transfer(original_rename)), \
                    mock.patch.object(os, "replace", side_effect=fail_second_entry_transfer(original_replace)), \
                    mock.patch.object(os, "link", side_effect=fail_second_entry_transfer(original_link)), \
                    mock.patch.object(shutil, "copyfile", side_effect=fail_second_entry_transfer(original_copyfile)):
                self.assert_rejected(root, a)
            self.assertEqual(2, len(attempted), "the second source entry must reach the injected transfer boundary")
            self.assertTrue(logs.is_dir() and not logs.is_symlink())
            self.assert_recovery_receipt(root, logs, a, payloads)
            for name, data in payloads.items():
                copies = [path for path in (logs / name, destination / name) if path.exists()]
                self.assertTrue(copies, f"{name}: interrupted transfer lost both copies")
                for copy in copies:
                    self.assertEqual(data, copy.read_bytes())

    def test_interrupted_transfer_retries_without_overwriting_or_losing_bytes(self):
        with tempfile.TemporaryDirectory(prefix="req19-resume-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payloads = {"first.log": b"one\n", "second.log": b"two\n"}
            for name, payload in payloads.items():
                (logs / name).write_bytes(payload)
            destination = a / "99-output-infra"
            attempted = []
            originals = (os.rename, os.replace, os.link, shutil.copyfile)

            def interrupt_second(operation):
                def guarded(source, target, *args, **kwargs):
                    source_path = Path(os.fspath(source))
                    if source_path.parent == logs and Path(os.fspath(target)).parent == destination:
                        if source_path.name not in attempted:
                            attempted.append(source_path.name)
                        if len(attempted) >= 2:
                            raise OSError("injected second transfer failure")
                    return operation(source, target, *args, **kwargs)
                return guarded

            with mock.patch.object(os, "rename", side_effect=interrupt_second(originals[0])), \
                    mock.patch.object(os, "replace", side_effect=interrupt_second(originals[1])), \
                    mock.patch.object(os, "link", side_effect=interrupt_second(originals[2])), \
                    mock.patch.object(shutil, "copyfile", side_effect=interrupt_second(originals[3])):
                self.assert_rejected(root, a)
            self.assertEqual(2, len(attempted))
            self.assert_recovery_receipt(root, logs, a, payloads)
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            for name, payload in payloads.items():
                self.assertEqual(payload, (destination / name).read_bytes())
            self.assertFalse((root / "infra/.logs-migration.json").exists())

    def test_manifest_failure_after_migration_restores_real_root_without_loss(self):
        with tempfile.TemporaryDirectory(prefix="req19-manifest-rollback-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payloads = {"one.log": b"one\n", "clients/run-1/deploy.log": b"nested\n"}
            for name, payload in payloads.items():
                path = logs / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload)
            original_inode = logs.lstat().st_ino
            with self.assertRaisesRegex(OSError, "injected manifest failure"):
                self.bind(root, a, manifest_failure=True)
            self.assertTrue(logs.is_dir() and not logs.is_symlink())
            self.assertEqual(original_inode, logs.lstat().st_ino)
            for name, payload in payloads.items():
                self.assertEqual(payload, (logs / name).read_bytes())
            destination = a / "99-output-infra"
            self.assertFalse(os.path.lexists(destination / ".logs-migration-source"))
            if any((destination / name).exists() for name in payloads):
                self.assert_recovery_receipt(root, logs, a, payloads)

    def test_interrupted_link_publication_recovers_receipt_bound_backup(self):
        with tempfile.TemporaryDirectory(prefix="req19-backup-resume-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            (logs / "one.log").write_bytes(b"source bytes\n")
            original_inode = logs.lstat().st_ino
            backup = a / "99-output-infra/.logs-migration-source"
            original_symlink = os.symlink

            def interrupt_link(target, link_name, *args, **kwargs):
                if os.path.abspath(os.fspath(link_name)) == str(logs):
                    raise OSError("injected log link publication failure")
                return original_symlink(target, link_name, *args, **kwargs)

            with mock.patch.object(os, "symlink", side_effect=interrupt_link):
                with self.assertRaisesRegex(OSError, "injected log link publication failure"):
                    self.bind(root, a)
            self.assertTrue(logs.is_dir() and not logs.is_symlink())
            self.assertEqual(original_inode, logs.lstat().st_ino)
            self.assertFalse(os.path.lexists(backup))
            self.assertEqual(b"source bytes\n", (logs / "one.log").read_bytes())
            receipt = root / "infra/.logs-migration.json"
            self.assertTrue(receipt.is_file())
            document = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(original_inode, document["source"]["ino"])
            self.assertEqual(str(a / "99-output-infra"), document["destination"]["path"])
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertEqual(b"source bytes\n", (a / "99-output-infra/one.log").read_bytes())
            self.assertFalse(os.path.lexists(backup))
            self.assertFalse(os.path.lexists(receipt))

    def test_successful_commit_excludes_backup_from_published_logs(self):
        with tempfile.TemporaryDirectory(prefix="req19-backup-commit-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            (logs / "one.log").write_bytes(b"project log\n")
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertEqual({"one.log"}, {entry.name for entry in logs.iterdir()})
            self.assertFalse(os.path.lexists(a / "99-output-infra/.logs-migration-source"))
            self.assertFalse(os.path.lexists(root / "infra/.logs-migration.json"))

    def test_interrupted_backup_cleanup_retries_without_partial_real_root(self):
        with tempfile.TemporaryDirectory(prefix="req19-backup-cleanup-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            payloads = {"first.log": b"first source\n", "second.log": b"second source\n"}
            for name, payload in payloads.items():
                (logs / name).write_bytes(payload)
            backup = a / "99-output-infra/.logs-migration-source"
            original_unlink = os.unlink
            removed = []

            def fail_second_backup_entry(path, *args, **kwargs):
                item = Path(os.fspath(path))
                if item.parent == backup:
                    removed.append(item.name)
                    if len(removed) == 2:
                        raise OSError("injected second backup cleanup failure")
                return original_unlink(path, *args, **kwargs)

            with mock.patch.object(os, "unlink", side_effect=fail_second_backup_entry):
                with self.assertRaisesRegex(OSError, "injected second backup cleanup failure"):
                    self.bind(root, a)
            self.assertEqual(2, len(removed))
            receipt = root / "infra/.logs-migration.json"
            self.assertTrue(receipt.is_file())
            if logs.is_symlink():
                for name, payload in payloads.items():
                    self.assertEqual(payload, (logs / name).read_bytes())
            else:
                self.assertTrue(logs.is_dir())
                for name, payload in payloads.items():
                    self.assertEqual(payload, (logs / name).read_bytes())
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            for name, payload in payloads.items():
                self.assertEqual(payload, (logs / name).read_bytes())
            self.assertFalse(os.path.lexists(backup))
            self.assertFalse(os.path.lexists(receipt))

    def test_interrupted_receipt_cleanup_retries_after_backup_is_gone(self):
        with tempfile.TemporaryDirectory(prefix="req19-receipt-cleanup-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            (logs / "one.log").write_bytes(b"committed source\n")
            receipt = root / "infra/.logs-migration.json"
            backup = a / "99-output-infra/.logs-migration-source"
            original_unlink = os.unlink

            def interrupt_receipt_remove(path, *args, **kwargs):
                if os.path.abspath(os.fspath(path)) == str(receipt):
                    raise OSError("injected receipt cleanup failure")
                return original_unlink(path, *args, **kwargs)

            with mock.patch.object(os, "unlink", side_effect=interrupt_receipt_remove):
                with self.assertRaisesRegex(OSError, "injected receipt cleanup failure"):
                    self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertEqual(b"committed source\n", (logs / "one.log").read_bytes())
            self.assertFalse(os.path.lexists(backup))
            self.assertTrue(receipt.is_file())
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertFalse(os.path.lexists(receipt))

    def test_process_crash_before_receipt_replace_preserves_orphan_for_offline_restore(self):
        with tempfile.TemporaryDirectory(prefix="req19-crash-pre-replace-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            payload = b"pre-replace original bytes\n"
            backup, receipt = self.seed_committing_backup(root, logs, a, payload)
            backup_inode, receipt_inode = backup.lstat().st_ino, receipt.lstat().st_ino
            receipt_bytes = receipt.read_bytes()
            original_replace = os.replace
            child = os.fork()
            if child == 0:
                def crash_before_replace(source, destination, *args, **kwargs):
                    if os.path.abspath(os.fspath(destination)) == str(receipt):
                        os._exit(73)
                    return original_replace(source, destination, *args, **kwargs)
                try:
                    with mock.patch.object(SETUP, "HTTP_BASE", str(root)), \
                            mock.patch.object(os, "replace", side_effect=crash_before_replace):
                        SETUP._mark_infra_log_receipt_finalizing(json.loads(receipt_bytes))
                except BaseException:
                    os._exit(99)
                os._exit(98)
            _pid, status = os.waitpid(child, 0)
            self.assertTrue(os.WIFEXITED(status))
            self.assertEqual(73, os.WEXITSTATUS(status))
            orphans = sorted(path for path in (root / "infra").iterdir()
                             if path.name.startswith(".logs-migration.")
                             and path.name != ".logs-migration.json")
            self.assertEqual(1, len(orphans), "crash must leave the fsynced atomic temp visible")
            orphan = orphans[0]
            orphan_inode, orphan_bytes = orphan.lstat().st_ino, orphan.read_bytes()
            self.assertEqual("finalizing", json.loads(orphan_bytes)["phase"])
            self.assertEqual(receipt_inode, receipt.lstat().st_ino)
            self.assertEqual(receipt_bytes, receipt.read_bytes())
            self.assertEqual(backup_inode, backup.lstat().st_ino)
            self.assertEqual(payload, (backup / "owned.log").read_bytes())
            self.assertEqual(payload, (logs / "owned.log").read_bytes())

            # A newer temp is ambiguous, not an instruction to commit or
            # discard it.  Inventory it and refuse setup until an offline
            # operator has retained its exact bytes outside the worktree.
            with self.assertRaises(ValueError) as rejected:
                self.bind(root, a)
            self.assertIn(orphan.name, str(rejected.exception))
            self.assertEqual(orphan_inode, orphan.lstat().st_ino)
            self.assertEqual(orphan_bytes, orphan.read_bytes())
            self.assertEqual(receipt_bytes, receipt.read_bytes())
            self.assertEqual(backup_inode, backup.lstat().st_ino)
            evidence = Path(tmp) / "offline-orphan-evidence"
            evidence.mkdir()
            quarantined = evidence / orphan.name
            os.rename(orphan, quarantined)
            self.assertEqual(orphan_inode, quarantined.lstat().st_ino)
            self.assertEqual(orphan_bytes, quarantined.read_bytes())
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertEqual(payload, (logs / "owned.log").read_bytes())
            self.assertFalse(os.path.lexists(backup))
            self.assertFalse(os.path.lexists(receipt))
            self.assertEqual(orphan_bytes, quarantined.read_bytes())

    def test_orphan_without_receipt_is_inventory_blocker_not_auto_deleted(self):
        with tempfile.TemporaryDirectory(prefix="req19-orphan-alone-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            orphan = root / "infra/.logs-migration.ABC123"
            orphan.write_bytes(b"untrusted interrupted receipt bytes\n")
            near_match = root / "infra/.logs-migrationx"
            near_match.write_bytes(b"unrelated near-match bytes\n")
            orphan_inode, orphan_bytes = orphan.lstat().st_ino, orphan.read_bytes()
            with self.assertRaises(ValueError) as rejected:
                self.bind(root, a)
            self.assertIn(orphan.name, str(rejected.exception))
            self.assertFalse(os.path.lexists(logs))
            self.assertEqual(orphan_inode, orphan.lstat().st_ino)
            self.assertEqual(orphan_bytes, orphan.read_bytes())
            self.assertEqual(b"unrelated near-match bytes\n", near_match.read_bytes())
            evidence = Path(tmp) / "retained-orphan"
            os.rename(orphan, evidence)
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertEqual(orphan_bytes, evidence.read_bytes())
            self.assertEqual(b"unrelated near-match bytes\n", near_match.read_bytes())

    def test_pending_hoststate_inventory_is_exact_and_never_follows_entries(self):
        with tempfile.TemporaryDirectory(prefix="req19-pending-inventory-") as tmp:
            root, _, _, _ = self.fixture(tmp)
            infra = root / "infra"
            (infra / ".logs-migration.json").write_bytes(b"pending receipt\n")
            (infra / ".logs-migration.file").write_bytes(b"pending temp\n")
            (infra / ".logs-migration.directory").mkdir()
            foreign = Path(tmp) / "foreign"
            foreign.write_bytes(b"foreign bytes stay outside\n")
            (infra / ".logs-migration.symlink").symlink_to(foreign)
            (infra / ".logs-migration.dangling").symlink_to("missing")
            (infra / ".logs-migrationx").write_bytes(b"near match\n")
            (infra / ".logs-migration-backup").write_bytes(b"near match\n")
            self.assertEqual(
                tuple(sorted((
                    ".logs-migration.json", ".logs-migration.file",
                    ".logs-migration.directory", ".logs-migration.symlink",
                    ".logs-migration.dangling",
                ))),
                CONTRACT.infra_log_pending_state_names(root),
            )
            self.assertEqual(b"foreign bytes stay outside\n", foreign.read_bytes())

    def test_process_crash_after_receipt_replace_recovers_without_false_commit(self):
        with tempfile.TemporaryDirectory(prefix="req19-crash-post-replace-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            payload = b"post-replace original bytes\n"
            backup, receipt = self.seed_committing_backup(root, logs, a, payload)
            backup_inode = backup.lstat().st_ino
            original_fsync = os.fsync
            child = os.fork()
            if child == 0:
                def crash_before_parent_directory_fsync(descriptor):
                    if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                        os._exit(74)
                    return original_fsync(descriptor)
                try:
                    with mock.patch.object(SETUP, "HTTP_BASE", str(root)), \
                            mock.patch.object(os, "fsync", side_effect=crash_before_parent_directory_fsync):
                        SETUP._mark_infra_log_receipt_finalizing(json.loads(receipt.read_bytes()))
                except BaseException:
                    os._exit(99)
                os._exit(98)
            _pid, status = os.waitpid(child, 0)
            self.assertTrue(os.WIFEXITED(status))
            self.assertEqual(74, os.WEXITSTATUS(status))
            self.assertEqual("finalizing", json.loads(receipt.read_bytes())["phase"])
            self.assertEqual(backup_inode, backup.lstat().st_ino)
            self.assertEqual(payload, (backup / "owned.log").read_bytes())
            self.assertEqual(payload, (logs / "owned.log").read_bytes())
            self.assertFalse(any(path.name.startswith(".logs-migration.")
                                 and path.name != ".logs-migration.json"
                                 for path in (root / "infra").iterdir()))
            self.bind(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertEqual(payload, (logs / "owned.log").read_bytes())
            self.assertFalse(os.path.lexists(backup))
            self.assertFalse(os.path.lexists(receipt))

    def test_receipt_path_traversal_is_rejected_before_recovery(self):
        for field in ("entries", "directories"):
            with self.subTest(field=field), tempfile.TemporaryDirectory(prefix="req19-receipt-path-") as tmp:
                root, logs, a, _ = self.fixture(tmp)
                receipt = root / "infra/.logs-migration.json"
                document = {
                    "schema_version": 1,
                    "phase": "finalizing",
                    "source": {"path": str(logs), "dev": 1, "ino": 2},
                    "destination": {"path": str(a / "99-output-infra")},
                    "entries": {}, "directories": [],
                }
                if field == "entries":
                    document[field]["../../outside.log"] = {"size": 1, "sha256": "0" * 64}
                else:
                    document[field].append("../../outside")
                receipt.write_text(json.dumps(document), encoding="utf-8")
                with mock.patch.object(SETUP, "HTTP_BASE", str(root)):
                    with self.assertRaisesRegex(ValueError, "不安全"):
                        SETUP._read_infra_log_receipt()

    def test_log_lock_rejects_symlink_and_hardlink_substitution(self):
        for variant in ("symlink", "hardlink"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory(prefix="req19-lock-owner-") as tmp:
                root, logs, a, _ = self.fixture(tmp)
                foreign = Path(tmp) / "foreign.lock"
                foreign.write_bytes(b"do not lock or rewrite this object\n")
                lock = root / "infra/.logs.lock"
                if variant == "symlink":
                    lock.symlink_to(foreign)
                else:
                    os.link(foreign, lock)
                old_inode = foreign.stat().st_ino
                self.assert_rejected(root, a)
                self.assertFalse(os.path.lexists(logs))
                self.assertEqual(old_inode, foreign.stat().st_ino)
                self.assertEqual(b"do not lock or rewrite this object\n", foreign.read_bytes())

    def test_partial_migration_keeps_real_dir_and_recovery_evidence(self):
        with tempfile.TemporaryDirectory(prefix="req19-partial-") as tmp:
            root, logs, a, _ = self.fixture(tmp)
            logs.mkdir()
            (logs / "remaining.log").write_bytes(b"unverified source\n")
            already_moved = a / "99-output-infra/moved.log"
            already_moved.write_bytes(b"verified destination\n")
            self.assert_rejected(root, a)
            self.assertTrue(logs.is_dir() and not logs.is_symlink())
            self.assertEqual(b"unverified source\n", (logs / "remaining.log").read_bytes())
            self.assertEqual(b"verified destination\n", already_moved.read_bytes())

    def test_real_unsetup_preserves_foreign_chained_broken_and_cycle_log_links(self):
        for variant, with_manifest in product(("foreign", "chain", "broken", "cycle"), (False, True)):
            with self.subTest(variant=variant, with_manifest=with_manifest), tempfile.TemporaryDirectory(prefix="req19-unsetup-bad-") as tmp:
                root, logs, a, _ = self.fixture(tmp)
                owned = a / "99-output-infra/owned.log"
                owned.write_bytes(b"owned by site-a\n")
                if variant == "foreign":
                    outside = Path(tmp) / "foreign"
                    outside.mkdir()
                    target = os.path.relpath(outside, logs.parent)
                elif variant == "chain":
                    bridge = root / "infra/bridge"
                    bridge.symlink_to(os.path.relpath(owned.parent, bridge.parent))
                    target = "bridge"
                elif variant == "broken":
                    # A dangling link that is not setup's text (R-016 §2): see the setup variant above.
                    target = "../DAY0-Prepare/missing/99-output-infra"
                else:
                    target = "logs"
                logs.symlink_to(target)
                old_ino = logs.lstat().st_ino
                manifest = root / "ztp/.setup_manifest"
                manifest_bytes = f"# setup manifest — proj: {a}\n{logs}\n".encode()
                if with_manifest:
                    manifest.parent.mkdir(parents=True)
                    manifest.write_bytes(manifest_bytes)
                with mock.patch.multiple(
                    UNSETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare"),
                    ZTP=str(root / "ztp"), MANIFEST_FILE=str(manifest),
                    _AUTO_YES=True, _DRY_RUN=False,
                ), redirect_stdout(io.StringIO()):
                    # Call the real filesystem decision stage, not main(), which
                    # would stop host services outside this hermetic fixture.
                    UNSETUP._main_locked(SimpleNamespace(project=None))
                self.assertTrue(logs.is_symlink())
                self.assertEqual(old_ino, logs.lstat().st_ino)
                self.assertEqual(target, os.readlink(logs))
                if with_manifest:
                    self.assertEqual(manifest_bytes, manifest.read_bytes())
                else:
                    self.assertFalse(manifest.exists())
                self.assertEqual(b"owned by site-a\n", owned.read_bytes())

    def test_real_unsetup_removes_only_valid_managed_log_link_not_project_bytes(self):
        for with_manifest in (False, True):
            with self.subTest(with_manifest=with_manifest), tempfile.TemporaryDirectory(prefix="req19-unsetup-owned-") as tmp:
                root, logs, a, _ = self.fixture(tmp)
                owned = a / "99-output-infra/owned.log"
                owned.write_bytes(b"owned by site-a\n")
                # setup's infra/logs names the pointer (R-016 §2, O4 左列：R-016).
                logs.symlink_to("../DAY0-Prepare/activate-project/99-output-infra")
                text = os.readlink(logs)
                # R-016 §4.4: unsetup <project> runs only while that project is the active one.
                pointer = root / "DAY0-Prepare/activate-project"
                pointer.symlink_to(a.name)
                manifest = root / "ztp/.setup_manifest"
                if with_manifest:
                    manifest.parent.mkdir(parents=True)
                    manifest.write_text(f"# setup manifest — proj: {a}\n{logs}\n", encoding="utf-8")
                with mock.patch.multiple(
                    UNSETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare"),
                    ZTP=str(root / "ztp"), MANIFEST_FILE=str(manifest),
                    _AUTO_YES=True, _DRY_RUN=False,
                ), redirect_stdout(io.StringIO()):
                    result = UNSETUP._main_locked(SimpleNamespace(project=str(a)))
                self.assertEqual(0, result)
                # Contract changed by Q7 (R-016 §13, owner 2026-11-03 「好的」) and O14 (owner 2026-11-07
                # 「同意你的建议。」 via http dev): unsetup unlinks the pointer and keeps the log link.
                self.assertFalse(os.path.lexists(pointer))
                self.assertEqual(text, os.readlink(logs))
                self.assertFalse(manifest.exists())
                self.assertEqual(b"owned by site-a\n", owned.read_bytes())

    def test_real_unsetup_preserves_finalizing_receipt_and_managed_owner(self):
        for pending in (True, False):
            with self.subTest(pending=pending), tempfile.TemporaryDirectory(prefix="req19-unsetup-receipt-") as tmp:
                root, logs, a, _ = self.fixture(tmp)
                destination = a / "99-output-infra"
                owned = destination / "owned.log"
                owned.write_bytes(b"committed project bytes\n")
                # setup's infra/logs names the pointer (R-016 §2, O4 左列：R-016).
                logs.symlink_to("../DAY0-Prepare/activate-project/99-output-infra")
                link_inode = logs.lstat().st_ino
                # R-016 §4.4: unsetup <project> runs only while that project is the active one.
                pointer = root / "DAY0-Prepare/activate-project"
                pointer.symlink_to(a.name)
                manifest = root / "ztp/.setup_manifest"
                manifest.parent.mkdir(parents=True)
                manifest_bytes = f"# setup manifest — proj: {a}\n{logs}\n".encode()
                manifest.write_bytes(manifest_bytes)
                receipt = root / "infra/.logs-migration.json"
                backup = destination / ".logs-migration-source"
                if pending:
                    backup.mkdir()
                    os.link(owned, backup / "owned.log")
                    backup_inode = backup.lstat().st_ino
                    payload = owned.read_bytes()
                    receipt.write_text(json.dumps({
                        "schema_version": 1, "phase": "finalizing",
                        "source": {"path": str(logs), "dev": backup.lstat().st_dev,
                                   "ino": backup_inode},
                        "destination": {"path": str(destination)},
                        "directories": [],
                        "entries": {"owned.log": {
                            "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                        }},
                    }), encoding="utf-8")
                    receipt_inode, receipt_bytes = receipt.lstat().st_ino, receipt.read_bytes()
                with mock.patch.multiple(
                    UNSETUP, HTTP_BASE=str(root), HERE=str(root / "DAY0-Prepare"),
                    ZTP=str(root / "ztp"), MANIFEST_FILE=str(manifest),
                    _AUTO_YES=True, _DRY_RUN=False,
                ), redirect_stdout(io.StringIO()):
                    result = UNSETUP._main_locked(SimpleNamespace(project=str(a)))
                if pending:
                    self.assertNotEqual(0, result)
                    self.assertTrue(logs.is_symlink())
                    self.assertEqual(link_inode, logs.lstat().st_ino)
                    self.assertTrue(pointer.is_symlink())
                    self.assertEqual(manifest_bytes, manifest.read_bytes())
                    self.assertEqual(receipt_inode, receipt.lstat().st_ino)
                    self.assertEqual(receipt_bytes, receipt.read_bytes())
                    self.assertEqual(backup_inode, backup.lstat().st_ino)
                    self.assertEqual(b"committed project bytes\n", (backup / "owned.log").read_bytes())
                else:
                    self.assertEqual(0, result)
                    # Contract changed by Q7 (R-016 §13, owner 2026-11-03 「好的」) and O14 (owner 2026-11-07
                    # 「同意你的建议。」 via http dev): unsetup unlinks the pointer and keeps the log link.
                    self.assertFalse(os.path.lexists(pointer))
                    self.assertEqual(link_inode, logs.lstat().st_ino)
                    self.assertFalse(manifest.exists())
                self.assertEqual(b"committed project bytes\n", owned.read_bytes())


class Req19RealEnvironmentDocumentationTests(unittest.TestCase):
    """Independent acceptance-card contract; fixture success is not field proof."""

    CASE_ID = "TC-REAL-REQ19-INFRA-LOG-RECOVERY-001"

    def case(self):
        document = (ROOT / "test_cases/REAL_ENVIRONMENT.md").read_text(encoding="utf-8")
        heading = re.compile(rf"^## {self.CASE_ID}[^\n]*$", re.MULTILINE)
        matches = list(heading.finditer(document))
        self.assertEqual(1, len(matches), f"expected exactly one {self.CASE_ID} card")
        following = re.search(r"^## ", document[matches[0].end():], re.MULTILINE)
        end = matches[0].end() + following.start() if following else len(document)
        return document[matches[0].start():end]

    def test_card_is_blocked_and_names_hermetic_prerequisites(self):
        case = self.case()
        for expected in (
            "REQ-19", "BLOCKED / NOT RUN / REAL_ENV REQUIRED",
            "test_cases.test_req19_infra_log_contract",
            "test_cases.test_req19_infra_log_workflow",
            "01-a-setup.py", "infra-setup.sh", "check_infra.py", "deploy_infra.py",
            "99-output-infra", "infra/logs", ".logs-migration.json",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, case)

    def test_recovery_and_cross_device_boundaries_have_distinct_evidence(self):
        case = self.case()
        for expected in (
            "同设备", "跨设备", "EXDEV", "st_dev", "SHA-256",
            "断电", "恢复", "重试", "不覆盖", "fail closed",
            ".logs-migration-source", "log.owner.project", "log.file",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, case)

    def test_card_records_authorization_cleanup_and_data_loss_risk(self):
        case = self.case()
        for expected in (
            "owner", "前置条件", "证据", "清理", "风险",
            "隔离", "可回滚", "生产", "归属", "不得", "未运行",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, case)

    def test_owner_same_filesystem_scope_is_explicit_without_claiming_real_run(self):
        case = self.case()
        for expected in ("2026-10-07", "限定同文件系统", "跨设备明确拒绝",
                         "凭据发布", "首次转移", "嵌套", "NOT RUN"):
            with self.subTest(expected=expected):
                self.assertIn(expected, case)
        manual = (ROOT / "docs/scripts/infra/infra-setup.md").read_text(encoding="utf-8")
        for expected in ("99-output-infra", "仅支持同文件系统", "EXDEV",
                         "首次转移", "unassigned", "log.owner.project"):
            with self.subTest(expected=expected):
                self.assertIn(expected, manual)


class WP9bInfraLogPointerTests(unittest.TestCase):
    """v3.1.1 WP-9b: every infra/logs reader resolves DAY0-Prepare/activate-project.

    Expected values come from the design, never from the implementation:
    - R-016 §2: the managed link is relpath("DAY0-Prepare/activate-project/99-output-infra", "infra"), i.e.
      ../DAY0-Prepare/activate-project/99-output-infra; the pointer is a link whose text is one plain name, not
      template / activate-project / tests / test_cases / dumps, not starting with "."; DAY0-Prepare/<name> is
      a real directory.
    - R-016 §5.1, 详细工作指导 WP-9: Python resolves the project with active_project_dir and
      managed_infra_log_project keeps its signature and return meaning (None: not a managed link).
    - R-016 §5.2: each shell reader has one small function that reads the pointer once and checks it before
      taking the name.
    """

    SHELLS = ("infra/infra-teardown.sh",)
    MANAGED = "../DAY0-Prepare/activate-project/99-output-infra"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="req19-wp9b-pointer-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "http"
        self.day0 = self.root / "DAY0-Prepare"
        for name in ("site-p", "site-q"):
            (self.day0 / name / "99-output-infra").mkdir(parents=True)
        self.pointer = self.day0 / "activate-project"
        self.infra = self.root / "infra"
        self.infra.mkdir()
        self.logs = self.infra / "logs"
        self.logs.symlink_to(self.MANAGED)

    def point(self, name):
        if os.path.lexists(self.pointer):
            self.pointer.unlink()
        if name is not None:
            self.pointer.symlink_to(name)

    def test_python_owner_is_the_project_the_pointer_selects(self):
        for name in ("site-p", "site-q"):
            self.point(name)
            self.assertEqual(self.day0 / name, CONTRACT.managed_infra_log_project(self.logs, self.day0))
        # R-016 Q7 (http dev 2026-11-08, WP-6 交接): after unsetup removed the pointer the fixed link dangles
        # but is still setup's.  It stays managed (a second unsetup and the next setup accept it); its owner
        # is the pointer path, which no writer can use as a project output.
        self.point(None)
        self.assertEqual(self.pointer, CONTRACT.managed_infra_log_project(self.logs, self.day0))
        self.assertFalse(os.path.lexists(self.pointer / "99-output-infra"))
        (self.day0 / "template/99-output-infra").mkdir(parents=True)
        for name in ("missing", "template"):
            with self.subTest(pointer=name):
                self.point(name)
                self.assertIsNone(CONTRACT.managed_infra_log_project(self.logs, self.day0))
        self.point("site-p")
        self.logs.unlink()
        self.logs.symlink_to("../DAY0-Prepare/site-p/99-output-infra")  # an earlier setup's direct form
        self.assertIsNone(CONTRACT.managed_infra_log_project(self.logs, self.day0))

    def test_python_writer_and_collector_refuse_when_no_project_is_active(self):
        deploy = load_script("req19_wp9b_deploy_infra", ROOT / "infra/deploy_infra.py")
        check = load_script("req19_wp9b_check_infra", ROOT / "infra/check_infra.py")
        owned = self.day0 / "site-p/99-output-infra"
        with mock.patch.object(deploy, "SCRIPT_DIR", self.infra), mock.patch.object(check, "SCRIPT_DIR", self.infra):
            self.point("site-p")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(0, deploy.run_with_log("deploy_infra", lambda: 0))
            self.assertEqual(1, len(list(owned.glob("deploy_infra-*.log"))))
            self.point(None)
            with self.assertRaisesRegex(deploy.DeployError, "no active project"):
                deploy.run_with_log("deploy_infra", lambda: 0)
            with self.assertRaisesRegex(check.DeployError, "no active project"), redirect_stdout(io.StringIO()):
                check.collect_local(self.base / "collected")
        self.assertEqual(1, len(list(owned.glob("deploy_infra-*.log"))))
        self.assertFalse(os.path.lexists(self.base / "collected"))

    def test_shell_readers_take_the_name_from_one_checked_pointer_read(self):
        import subprocess
        (self.day0 / "template").mkdir()
        (self.day0 / "tests").mkdir()
        (self.day0 / ".hidden").mkdir()
        (self.day0 / "linked").symlink_to("site-p")
        cases = (("site-p", "site-p"), ("site-q", "site-q"), (None, None), ("template", None),
                 ("tests", None), (".hidden", None), ("site-p/99-output-infra", None), ("linked", None),
                 ("missing", None))
        for relative in self.SHELLS:
            source = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn(f'"$log_target" != "{self.MANAGED}"', source, relative)
            function = re.search(r"^active_project_name\(\) \{\n.*?^\}\n", source, re.S | re.M)
            self.assertIsNotNone(function, f"{relative}: R-016 §5.2 small pointer function")
            for target, expected in cases:
                with self.subTest(script=relative, pointer=target):
                    self.point(target)
                    result = subprocess.run(
                        ["bash", "-c", function.group(0) + 'active_project_name "$1"', "probe", str(self.day0)],
                        capture_output=True, text=True, check=False, timeout=30,
                    )
                    if expected is None:
                        self.assertNotEqual(0, result.returncode)
                        self.assertEqual("", result.stdout)
                    else:
                        self.assertEqual((0, expected + "\n"), (result.returncode, result.stdout))

    def test_the_three_shell_pointer_functions_agree_on_every_name(self):
        # 第三轮审查 A6 (http dev 2026-11-08): infra-setup.sh and infra-teardown.sh take the check_infra probe's
        # character set, the one check_infra.py parses the probe's project name with ([A-Za-z0-9._-]+).  The three
        # copies of R-016 §5.2's small function give one answer for every name; each name below is a real
        # directory, so only the name decides.
        import subprocess
        check = load_script("req19_rv3_check_infra", ROOT / "infra/check_infra.py")
        sources = {relative: (ROOT / relative).read_text(encoding="utf-8") for relative in self.SHELLS}
        sources["infra/check_infra.py (probe)"] = check.remote_probe_script()
        functions = {}
        for label, source in sources.items():
            function = re.search(r"^active_project_name\(\) \{\n.*?^\}\n", source, re.S | re.M)
            self.assertIsNotNone(function, label)
            functions[label] = function.group(0)
        names = {"site-p": True, "Site_2.b-x": True, "site p": False, "site$p": False, "site*p": False,
                 "site:p": False, "site@p": False, "site,p": False, "site+p": False}
        for name, accepted in names.items():
            (self.day0 / name).mkdir(exist_ok=True)
            self.point(name)
            answers = {}
            for label, function in functions.items():
                result = subprocess.run(
                    ["bash", "-c", function + 'active_project_name "$1"', "probe", str(self.day0)],
                    capture_output=True, text=True, check=False, timeout=30,
                )
                answers[label] = (result.returncode == 0, result.stdout)
            with self.subTest(name=name):
                self.assertEqual({label: (accepted, name + "\n" if accepted else "") for label in functions},
                                 answers)

    def test_real_probe_reports_the_project_the_pointer_selects(self):
        import subprocess
        from test_cases import test_req19_infra_log_workflow as flow
        for name in ("site-p", "site-q"):
            self.point(name)
            self.assertIn(f"log.owner.project={name}\n", flow.hermetic_probe(self.infra, self.base))
        for name in (None, "missing", "template"):
            with self.subTest(pointer=name):
                self.point(name)
                with self.assertRaises(subprocess.CalledProcessError) as refused:
                    flow.hermetic_probe(self.infra, self.base)
                self.assertIn("invalid infra log project", refused.exception.stderr)
                self.assertNotIn("log.owner.kind=project", refused.exception.stdout)
        self.point("site-p")
        self.logs.unlink()
        self.logs.symlink_to("../DAY0-Prepare/site-p/99-output-infra")
        with self.assertRaises(subprocess.CalledProcessError) as refused:
            flow.hermetic_probe(self.infra, self.base)
        self.assertIn("not a managed project link", refused.exception.stderr)


TEARDOWN = ROOT / "infra/infra-teardown.sh"
MANAGED_LOG_LINK = "../DAY0-Prepare/activate-project/99-output-infra"
UNLOAD = load_script("req19_unl_unload", ROOT / "DAY0-Prepare/13-unload.py")


def fake_flock_bin(directory: Path) -> Path:
    """A flock(1) stand-in with the same -x/-u descriptor semantics (macOS has none), as the req19 workflow uses."""
    fake_bin = directory / "unl-fake-bin"
    fake_bin.mkdir(exist_ok=True)
    flock = fake_bin / "flock"
    flock.write_text(
        "#!/usr/bin/env python3\n"
        "import fcntl, sys\n"
        "fcntl.flock(int(sys.argv[2]), fcntl.LOCK_EX if sys.argv[1] == '-x' else fcntl.LOCK_UN)\n",
        encoding="utf-8",
    )
    flock.chmod(0o700)
    return fake_bin


def teardown_log_binding(script: Path, infra: Path, fake_bin: Path, *arguments: str, cwd: Path | None = None):
    """Run the given infra-teardown.sh's own option parsing and log binding with `arguments`, nothing after it.

    The root check and the host lock under /run/lock sit between the two parts and are left out; runtime_dir is
    `infra`, the directory the script derives from its own location.  On success the bound log file receives
    UNL-BOUND and its path is the last stdout line.
    """
    source = script.read_text(encoding="utf-8")
    parse = source[:source.index('source_dir=$(dirname -- "${BASH_SOURCE[0]}")')]
    start = source.index('log_dir="${runtime_dir}/logs"')
    end = source.index('echo "[$(date', start)
    shell = "\n".join((
        parse, f"runtime_dir={shlex.quote(os.fspath(infra))}", source[start:end],
        "printf '%s\\n' UNL-BOUND >&3", 'printf \'%s\\n\' "$log_file"',
    ))
    environment = dict(os.environ, PATH=f"{fake_bin}:{os.environ.get('PATH', '')}")
    return subprocess.run(
        ["bash", "-c", shell, "infra-teardown.sh", *arguments], cwd=cwd or infra, env=environment,
        capture_output=True, text=True, timeout=30, check=False,
    )


class UNLTeardownLogDirTests(unittest.TestCase):
    """v3.1.1 UNL (owner option A, http dev 2026-11-08): infra-teardown.sh --log-dir after unsetup.

    Expected values come from the work order and R-016, never from the implementation:
    - R-016 Q7: unsetup removes DAY0-Prepare/activate-project; setup's fixed link infra/logs keeps its text
      ../DAY0-Prepare/activate-project/99-output-infra and dangles, meaning "no project is active".
    - Option A: in exactly that state teardown accepts --log-dir DIR with DIR = <runtime>/../DAY0-Prepare/<name>/
      99-output-infra: <name> is a plain project name (non-empty, no leading ".", no "/", not template /
      activate-project / tests / test_cases / dumps); DAY0-Prepare, the project and 99-output-infra are real
      directories, none a symlink; the run's log goes into that directory.
    - While the pointer exists it decides the log directory: --log-dir is refused.
    - In the Q7 state without --log-dir teardown refuses and tells how to pass it.
    - Any other infra/logs state (real directory, absent, another text) refuses --log-dir; without the option
      the existing behaviour is unchanged.
    """

    OPTIONS = ("--non-interactive", "--yes")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="req19-unl-teardown-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "http"
        self.day0 = self.root / "DAY0-Prepare"
        for name in ("site-p", "site-q"):
            (self.day0 / name / "99-output-infra").mkdir(parents=True)
        self.pointer = self.day0 / "activate-project"
        self.infra = self.root / "infra"
        self.infra.mkdir()
        self.logs = self.infra / "logs"
        self.logs.symlink_to(MANAGED_LOG_LINK)  # R-016 Q7: setup's link, the pointer already gone
        self.fake_bin = fake_flock_bin(self.base)
        self.owned = self.day0 / "site-q/99-output-infra"

    def bind(self, *arguments, cwd=None):
        return teardown_log_binding(TEARDOWN, self.infra, self.fake_bin, *self.OPTIONS, *arguments, cwd=cwd)

    def written(self):
        return sorted(os.path.relpath(path, self.base) for path in self.base.rglob("infra-teardown-*.log"))

    def assert_refused(self, result, label):
        self.assertNotEqual(0, result.returncode, f"{label}: {result.stdout}")
        self.assertIn("ERROR", result.stderr, label)
        self.assertNotIn("Unknown option", result.stderr, f"{label}: refused for the state, not the option")
        self.assertNotIn("UNL-BOUND", result.stdout, label)
        self.assertEqual([], self.written(), label)

    def test_without_a_pointer_log_dir_binds_this_run_to_that_project(self):
        alias = self.base / "alias"
        alias.symlink_to("http")  # 13-unload hands a resolved path; teardown spells the runtime lexically
        for spelled, cwd in ((os.fspath(self.owned), None), ("DAY0-Prepare/site-q/99-output-infra", self.root),
                             (os.fspath(alias / "DAY0-Prepare/site-q/99-output-infra"), None)):
            with self.subTest(log_dir=spelled):
                result = self.bind("--log-dir", spelled, cwd=cwd)
                self.assertEqual(0, result.returncode, result.stderr)
                log = Path(result.stdout.splitlines()[-1])
                self.assertEqual(self.owned.resolve(), log.parent.resolve())
                self.assertIn(b"UNL-BOUND", log.read_bytes())
                log.unlink()
        self.assertEqual([], self.written())
        self.assertEqual([], list((self.day0 / "site-p/99-output-infra").iterdir()))
        self.assertFalse(os.path.lexists(self.pointer), "teardown never recreates the pointer")
        self.assertEqual(MANAGED_LOG_LINK, os.readlink(self.logs))

    def test_without_a_pointer_and_without_log_dir_teardown_refuses_and_names_the_option(self):
        result = self.bind()
        self.assert_refused(result, "Q7 without --log-dir")
        self.assertEqual(1, result.returncode)
        self.assertIn("no active project", result.stderr)
        self.assertIn("--log-dir DAY0-Prepare/<project>/99-output-infra", result.stderr)

    def test_log_dir_is_refused_while_the_pointer_exists(self):
        (self.day0 / "template/99-output-infra").mkdir(parents=True)
        for target in ("site-p", "site-q", "missing", "template"):
            with self.subTest(pointer=target):
                self.pointer.symlink_to(target)
                try:
                    refused = self.bind("--log-dir", os.fspath(self.owned))
                    self.assert_refused(refused, f"pointer -> {target}")
                    self.assertIn("DAY0-Prepare/activate-project", refused.stderr)
                finally:
                    self.pointer.unlink()
        self.pointer.mkdir()
        try:
            refused = self.bind("--log-dir", os.fspath(self.owned))
            self.assert_refused(refused, "pointer is a directory")
            self.assertIn("DAY0-Prepare/activate-project", refused.stderr)
        finally:
            self.pointer.rmdir()
        # Without --log-dir a valid pointer still decides, as before.
        self.pointer.symlink_to("site-p")
        result = self.bind()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual((self.day0 / "site-p/99-output-infra").resolve(),
                         Path(result.stdout.splitlines()[-1]).parent.resolve())

    def test_log_dir_must_be_a_real_project_output_under_this_day0(self):
        def directory(relative):
            path = self.base / relative
            path.mkdir(parents=True)
            return path

        def link(relative, target):
            path = self.base / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(target)
            return path

        cases = {
            # the directory itself, the project or DAY0-Prepare spelled as a symlink, even to the right place
            "log dir is a link": link("mirror-a/DAY0-Prepare/site-q/99-output-infra", self.owned),
            "project is a link": link("mirror-b/DAY0-Prepare/site-q", self.day0 / "site-q") / "99-output-infra",
            "DAY0-Prepare is a link": link("mirror-c/DAY0-Prepare", self.day0) / "site-q/99-output-infra",
            "project under DAY0 is a link": link("http/DAY0-Prepare/site-l", "site-q") / "99-output-infra",
            "output under DAY0 is a link": link("http/DAY0-Prepare/site-o/99-output-infra",
                                                "../site-q/99-output-infra"),
            # not under this runtime's DAY0-Prepare
            "outside DAY0": directory("outside/site-q/99-output-infra"),
            "another DAY0 tree": directory("other/DAY0-Prepare/site-q/99-output-infra"),
            # not a project's 99-output-infra
            "another output": directory("http/DAY0-Prepare/site-q/99-output-ztp"),
            "the project itself": self.day0 / "site-q",
            "DAY0 itself": self.day0,
            # not a plain project name
            **{f"name {name}": directory(f"http/DAY0-Prepare/{name}/99-output-infra")
               for name in ("template", ".hidden", "tests", "test_cases", "dumps")},
            "name activate-project": self.pointer / "99-output-infra",
            "nested project": directory("http/DAY0-Prepare/site-q/sub/99-output-infra"),
            # missing
            "project missing": self.day0 / "site-z/99-output-infra",
            "output missing": directory("http/DAY0-Prepare/site-m") / "99-output-infra",
        }
        for label, spelled in cases.items():
            with self.subTest(case=label):
                self.assert_refused(self.bind("--log-dir", os.fspath(spelled)), label)
        self.assertFalse(os.path.lexists(self.pointer))

    def test_log_dir_is_refused_unless_infra_logs_is_setups_link(self):
        outside = self.base / "outside"
        outside.mkdir()
        for text in ("../DAY0-Prepare/site-q/99-output-infra", os.path.relpath(outside, self.infra)):
            with self.subTest(link=text):
                self.logs.unlink()
                self.logs.symlink_to(text)
                self.assert_refused(self.bind("--log-dir", os.fspath(self.owned)), text)
        self.logs.unlink()
        self.logs.mkdir()
        self.assert_refused(self.bind("--log-dir", os.fspath(self.owned)), "real infra/logs")
        result = self.bind()  # unchanged: a real infra/logs takes the log
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(self.logs, Path(result.stdout.splitlines()[-1]).parent)
        shutil.rmtree(self.logs)
        self.assert_refused(self.bind("--log-dir", os.fspath(self.owned)), "absent infra/logs")
        self.assertFalse(os.path.lexists(self.logs), "a refused --log-dir creates nothing")
        result = self.bind()  # unchanged: an absent infra/logs is created
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(self.logs.is_dir() and not self.logs.is_symlink())
        self.assertEqual(0o700, stat.S_IMODE(self.logs.stat().st_mode))

    def test_log_dir_needs_a_value_and_help_names_it(self):
        missing = self.bind("--log-dir")
        self.assertEqual(2, missing.returncode)
        self.assertIn("--log-dir", missing.stderr)
        self.assertNotIn("Unknown option", missing.stderr)
        self.assertEqual([], self.written())
        shown = subprocess.run(["bash", os.fspath(TEARDOWN), "--help"], capture_output=True, text=True,
                               timeout=30, check=False, cwd=self.base)
        self.assertEqual(0, shown.returncode, shown.stderr)
        self.assertIn("--log-dir DIR", shown.stdout)


class UNLUnloadHandsLogDirTests(unittest.TestCase):
    """v3.1.1 UNL (option A): 13-unload --teardown-infra hands teardown the project it resolved before unsetup.

    main resolves the project again inside the deployment lock; unsetup then removes the pointer (R-016 Q7), so
    teardown gets <that project>/99-output-infra as --log-dir, in the real run and in the dry-run listing.  With
    no project (None) the command stays as before.
    """

    def run_main(self, argv, resolved):
        events = []

        @contextmanager
        def held(_root, *, dry_run=False, finish_transaction_id=None):
            yield 9

        def record(name):
            return lambda *_args, **_kwargs: events.append((name,))

        with ExitStack() as stack:
            def patch(name, **kwargs):
                stack.enter_context(mock.patch.object(UNLOAD, name, **kwargs))

            patch("resolve_project", side_effect=list(resolved))
            stack.enter_context(mock.patch.object(UNLOAD.os, "geteuid", return_value=0))
            patch("confirm", return_value=True)
            patch("service_runtime_backend", return_value=SimpleNamespace(name="systemd"))
            patch("deployment_lock", new=held)
            for name in ("stop_monitor", "stop_monitor_workers", "stop_services", "remove_ztp_prefix_publication"):
                patch(name, side_effect=record(name))
            patch("unmanaged_dhcp_runtime_files", return_value=[])
            patch("remove_dhcp_runtime_files", return_value=[])
            patch("remove_project_links", side_effect=lambda project, **_kwargs: events.append(("unsetup", project)))
            patch("run", side_effect=lambda command, **_kwargs: events.append(("run", list(command))))
            printed = io.StringIO()
            with redirect_stdout(printed):
                code = UNLOAD.main(argv)
        return code, events, printed.getvalue()

    def setUp(self):
        self.first = ROOT / "DAY0-Prepare/unl-site-p"
        self.second = ROOT / "DAY0-Prepare/unl-site-q"
        self.base_command = ["bash", os.fspath(UNLOAD.INFRA_TEARDOWN), "--non-interactive", "--yes"]

    def test_teardown_gets_the_log_dir_of_the_project_resolved_inside_the_lock(self):
        code, events, _printed = self.run_main(["-y", "--teardown-infra"], [self.first, self.second])
        self.assertEqual(0, code)
        runs = [event for event in events if event[0] == "run"]
        self.assertEqual(
            [("run", [*self.base_command, "--log-dir", os.fspath(self.second / "99-output-infra")])], runs)
        self.assertLess(events.index(("unsetup", self.second)), events.index(runs[0]),
                        "the project is named before unsetup removes the pointer; teardown runs after it")

    def test_without_a_project_teardown_gets_no_log_dir(self):
        code, events, _printed = self.run_main(["-y", "--teardown-infra"], [None, None])
        self.assertEqual(0, code)
        self.assertEqual([("run", self.base_command)], [event for event in events if event[0] == "run"])

    def test_dry_run_lists_the_same_log_dir(self):
        code, events, printed = self.run_main(["--dry-run", "--teardown-infra"], [self.second])
        self.assertEqual(0, code)
        self.assertEqual([], [event for event in events if event[0] == "run"])
        lines = [line for line in printed.splitlines() if "infra-teardown.sh" in line]
        self.assertEqual(
            ["[DRY]   " + " ".join([*self.base_command, "--log-dir", os.fspath(self.second / "99-output-infra")])],
            lines)
        code, _events, printed = self.run_main(["--dry-run", "--teardown-infra"], [None])
        self.assertEqual(0, code)
        self.assertEqual(["[DRY]   " + " ".join(self.base_command)],
                         [line for line in printed.splitlines() if "infra-teardown.sh" in line])


class RV3DeployInfraWithoutActiveProjectTests(unittest.TestCase):
    """v3.1.1 RV3, 第三轮审查 S2 (http dev 2026-11-08 选 (a)): deploy_infra.py after unsetup.

    Expected values come from the review and http dev's ruling, never from the implementation:
    - R-016 Q7: unsetup removes DAY0-Prepare/activate-project; setup's link infra/logs keeps its text
      ../DAY0-Prepare/activate-project/99-output-infra and dangles, meaning "no project is active".
    - REQ-19 / WP-9b: deploy_infra.py writes its log only into the active project's 99-output-infra, so in that state
      every action is refused; this rule does not change (no --log-dir, 改法 (a)).
    - 改法 (a): the refusal is one [ERROR] line naming the state and what to do -- run 01-a-setup.py <项目> to activate
      the project first, or roll the clients back before unsetup -- exit 1, no Python traceback.  With a pointer the
      script behaves as before.
    The script runs as itself (__main__) in a copied minimal tree; the devices are synthetic, nothing connects.
    """

    REFUSAL = ("[ERROR] 没有激活的项目（DAY0-Prepare/activate-project 不存在），infra 日志无处可写："
               "请先运行 01-a-setup.py <项目> 激活项目再执行，或在 unsetup 之前回滚客户端")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="req19-rv3-deploy-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "http"
        for relative in ("infra/deploy_infra.py", "infra/infra-teardown.sh",
                         "tools/cli_args.py", "tools/ntp_servers.py",
                         "tools/infra_components.py", "tools/project_contract.py", "tools/project_pointer.py"):
            (self.root / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, self.root / relative)
        self.owned = self.root / "DAY0-Prepare/site-p/99-output-infra"
        self.owned.mkdir(parents=True)
        (self.root / "infra/logs").symlink_to(MANAGED_LOG_LINK)   # R-016 Q7: setup's link, no pointer
        self.devices = self.base / "devices.csv"
        self.devices.write_text("hostname,type,eth0_ip\nclient-a,server,192.0.2.21\n", encoding="utf-8")

    def deploy(self, *arguments):
        return subprocess.run(
            [sys.executable, "-B", os.fspath(self.root / "infra/deploy_infra.py"), *arguments,
             "--devices-file", os.fspath(self.devices), "--dry-run"],
            cwd=self.root, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False,
        )

    def test_after_unsetup_every_action_names_the_order_instead_of_a_traceback(self):
        for action in (("--teardown",), ()):   # the client rollback, and an ordinary setup run
            with self.subTest(action=action):
                result = self.deploy(*action)
                self.assertEqual(1, result.returncode, result.stdout + result.stderr)
                self.assertIn(self.REFUSAL, result.stderr)
                self.assertNotIn("Traceback", result.stdout + result.stderr)
        self.assertEqual([], sorted(self.owned.iterdir()), "nothing is written anywhere")

    def test_with_a_pointer_the_rollback_runs_as_before(self):
        (self.root / "DAY0-Prepare/activate-project").symlink_to("site-p")
        result = self.deploy("--teardown")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("[DRY] client-a (192.0.2.21)", result.stdout)
        self.assertNotIn("[ERROR]", result.stdout + result.stderr)
        self.assertEqual(1, len(list(self.owned.glob("deploy_infra-*.log"))))


class RV5CheckInfraWithoutActiveProjectTests(unittest.TestCase):
    """v3.1.1 RV5, 第 4 轮审查 S5 的代码部分 (http dev 2026-11-08): check_infra.py after unsetup.

    Expected values come from the review and the dispatch, never from the implementation:
    - R-016 Q7: after unsetup DAY0-Prepare/activate-project is gone and setup's link infra/logs
      (../DAY0-Prepare/activate-project/99-output-infra) dangles; the log binding refuses that state, and that
      rule does not change (presentation only).
    - Dispatch, as RV3 did for deploy_infra.py: the refusal is one [ERROR] line with what to do -- first run
      01-a-setup.py <项目> to activate the project; a read-only check of this host can run after activation --
      exit 1, no Python traceback.  With a pointer the script behaves as before.
    The script runs as itself (__main__) in a copied minimal tree; the CSV has no server rows, nothing connects.
    """

    REFUSAL = ("[ERROR] 没有激活的项目（DAY0-Prepare/activate-project 不存在），infra 日志无处可写："
               "请先运行 01-a-setup.py <项目> 激活项目；只读检查本机时可在激活后再跑")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="req19-rv5-check-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "http"
        for relative in ("infra/check_infra.py", "infra/deploy_infra.py",
                         "tools/cli_args.py", "tools/ntp_servers.py",
                         "tools/infra_components.py", "tools/project_contract.py", "tools/project_pointer.py"):
            (self.root / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, self.root / relative)
        self.owned = self.root / "DAY0-Prepare/site-p/99-output-infra"
        self.owned.mkdir(parents=True)
        (self.root / "infra/logs").symlink_to(MANAGED_LOG_LINK)   # R-016 Q7: setup's link, no pointer
        self.devices = self.base / "devices.csv"
        self.devices.write_text("hostname,type,eth0_ip\nleaf-a,eth,192.0.2.21\n", encoding="utf-8")
        self.reports = self.base / "check-output"

    def check(self):
        return subprocess.run(
            [sys.executable, "-B", os.fspath(self.root / "infra/check_infra.py"), "--clients-only",
             "--devices-file", os.fspath(self.devices), "--output-dir", os.fspath(self.reports)],
            cwd=self.root, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False,
        )

    def test_after_unsetup_check_infra_names_the_order_instead_of_a_traceback(self):
        result = self.check()
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn(self.REFUSAL, result.stderr)
        self.assertNotIn("Traceback", result.stdout + result.stderr)
        self.assertEqual([], sorted(self.owned.iterdir()), "nothing is written anywhere")
        self.assertFalse(os.path.lexists(self.reports))
        self.assertEqual(MANAGED_LOG_LINK, os.readlink(self.root / "infra/logs"))

    def test_with_a_pointer_check_infra_runs_as_before(self):
        (self.root / "DAY0-Prepare/activate-project").symlink_to("site-p")
        result = self.check()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("[WARN] devices CSV 中没有可检查的 type=server/server_mgmt 设备", result.stdout)
        self.assertNotIn("[ERROR]", result.stdout + result.stderr)
        self.assertEqual(1, len(list(self.owned.glob("check_infra-*.log"))))


if __name__ == "__main__":
    unittest.main()
