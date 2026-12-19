#!/usr/bin/env python3
"""CLI, 3-layer archive, manifest, disk-space, and final-mode contracts for tar-for-download.py."""

from __future__ import annotations

from collections import namedtuple
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/tar-for-download.py"
SPEC = importlib.util.spec_from_file_location("download_cli_contract", SCRIPT)
assert SPEC and SPEC.loader
DOWNLOAD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DOWNLOAD)

DiskUsage = namedtuple("usage", ["total", "used", "free"])


class DownloadCliContractTests(unittest.TestCase):
    def test_project_folder_is_the_default_positional_argument(self):
        expected = "DAY0-Prepare/2099-example-site/"
        self.assertEqual(expected, DOWNLOAD.parse_args([expected]).project)
        self.assertEqual(
            "2099-example-site",
            DOWNLOAD.parse_args(["-p", "2099-example-site"]).project,
        )

    def test_positional_and_project_option_are_mutually_exclusive(self):
        with (
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as ctx,
        ):
            DOWNLOAD.parse_args(["customer", "-p", "other"])
        self.assertEqual(2, ctx.exception.code)

    def test_cli_enforces_allow_abbrev_false_no_verbose_and_retired_flags(self):
        help_res = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--help"],
            cwd=ROOT, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(0, help_res.returncode, help_res.stderr)
        help_out = help_res.stdout
        for required_flag in (
            "--project", "--output", "--all-day0",
            "--stop-services", "--overwrite", "--yes",
        ):
            self.assertIn(required_flag, help_out)
        for retired_flag in (
            "--verbose", "--full-workspace", "--include-images",
            "--include-apps", "--include-firmware", "--max-file-size-mib",
        ):
            self.assertNotIn(retired_flag, help_out)

        for bad_argv in (
            ["--overw"],
            ["-v"],
            ["--verbose"],
            ["--full-workspace"],
            ["--include-images"],
            ["--include-apps"],
            ["--include-firmware"],
            ["--max-file-size-mib", "10"],
        ):
            with self.subTest(bad_argv=bad_argv):
                err = io.StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
                    DOWNLOAD.parse_args(bad_argv)
                self.assertEqual(2, ctx.exception.code)

    def test_all_day0_rejects_positional_project_and_stop_services(self):
        args = DOWNLOAD.parse_args(["customer", "--all-day0"])
        with self.assertRaisesRegex(ValueError, "--all-day0"):
            DOWNLOAD.validate_scope_options(args)

        args_stop = DOWNLOAD.parse_args(["--all-day0", "--stop-services"])
        with self.assertRaisesRegex(ValueError, "--stop-services"):
            DOWNLOAD.validate_scope_options(args_stop)

    def test_validated_final_archive_is_owner_only_0600_and_contains_manifest(self):
        self.assertIn("0600", DOWNLOAD.HELP_EPILOG)
        self.assertNotIn("0644", DOWNLOAD.HELP_EPILOG)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/customer"
            project.mkdir(parents=True)
            (project / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
            (project / "02-devices_config.csv").write_text("hostname,type\n", encoding="utf-8")
            (project / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
            output = root / "customer-download.tar.gz"
            args = DOWNLOAD.parse_args(["customer", "-o", str(output)])
            previous_umask = os.umask(0o022)
            try:
                with (
                    mock.patch.multiple(
                        DOWNLOAD.package_core, ROOT=root, DAY0=root / "DAY0-Prepare",
                    ),
                    redirect_stdout(io.StringIO()),
                ):
                    DOWNLOAD.create_day0_archive(args)
            finally:
                os.umask(previous_umask)
            self.assertEqual(0o600, stat.S_IMODE(output.stat().st_mode))
            with tarfile.open(output, "r:gz") as tf:
                names = set(tf.getnames())
                self.assertIn("archive-manifest.json", names)
                self.assertIn("service-snapshot/host-summary.txt", names)
                self.assertIn("service-snapshot/collection-notes.json", names)
                manifest = json.loads(tf.extractfile("archive-manifest.json").read().decode("utf-8"))
                self.assertEqual(1, manifest["schema_version"])
                self.assertIs(False, manifest["services_stopped_before_archive"])
                by_path = {row["path"]: row for row in manifest["files"]}
                self.assertNotIn("archive-manifest.json", by_path)
                expected_payload = b"hostname,type\n"
                self.assertEqual(
                    hashlib.sha256(expected_payload).hexdigest(),
                    by_path["DAY0-Prepare/customer/02-devices_config.csv"]["sha256"],
                )

    def test_insufficient_free_disk_space_aborts_with_zero_disk_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/customer"
            project.mkdir(parents=True)
            (project / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
            (project / "02-devices_config.csv").write_bytes(b"x" * 8192)
            (project / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
            out_dir = root / "uncreated-subdir"
            output = out_dir / "customer-download.tar.gz"
            args = DOWNLOAD.parse_args(["customer", "-o", str(output)])

            with (
                mock.patch.multiple(
                    DOWNLOAD.package_core, ROOT=root, DAY0=root / "DAY0-Prepare",
                ),
                mock.patch.object(
                    DOWNLOAD.shutil, "disk_usage",
                    return_value=DiskUsage(total=100_000, used=99_900, free=100),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "空间不足|free space|磁盘"):
                    DOWNLOAD.create_day0_archive(args)
            self.assertFalse(out_dir.exists())
            self.assertFalse(output.exists())

    def test_overwrite_replaces_existing_regular_file_while_default_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/customer"
            project.mkdir(parents=True)
            (project / "01-global.yaml").write_text("schema_version: 2\n", encoding="utf-8")
            (project / "02-devices_config.csv").write_text("hostname,type\n", encoding="utf-8")
            (project / "02-dhcp-subnet_config.csv").write_text("shared_network,subnet\n", encoding="utf-8")
            output = root / "customer-download.tar.gz"
            output.write_bytes(b"existing-archive")

            with mock.patch.multiple(
                DOWNLOAD.package_core, ROOT=root, DAY0=root / "DAY0-Prepare",
            ):
                with self.assertRaises(FileExistsError):
                    DOWNLOAD.create_day0_archive(DOWNLOAD.parse_args(["customer", "-o", str(output)]))
                self.assertEqual(b"existing-archive", output.read_bytes())

                with redirect_stdout(io.StringIO()):
                    DOWNLOAD.create_day0_archive(
                        DOWNLOAD.parse_args(["customer", "-o", str(output), "--overwrite"])
                    )
            self.assertTrue(tarfile.is_tarfile(output))
            self.assertEqual(0o600, stat.S_IMODE(output.lstat().st_mode))

    def test_project_archive_rebound_output_parent_cannot_publish_foreign_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/customer"
            project.mkdir(parents=True)
            (project / "02-devices_config.csv").write_text(
                "hostname,type\n", encoding="utf-8",
            )
            safe = root / "safe"
            moved = root / "safe-moved"
            foreign = root / "foreign"
            safe.mkdir()
            foreign.mkdir()
            output = safe / "customer-download.tar.gz"
            args = DOWNLOAD.parse_args(["customer", "-o", str(output)])
            original_open = DOWNLOAD.tarfile.open
            archive_opens = 0

            @contextmanager
            def rebind_after_validation(*open_args, **open_kwargs):
                nonlocal archive_opens
                with original_open(*open_args, **open_kwargs) as archive:
                    yield archive
                archive_opens += 1
                if archive_opens == 2:
                    safe.rename(moved)
                    safe.symlink_to(foreign, target_is_directory=True)
                    stages = list(moved.glob(".*.tar.gz"))
                    self.assertEqual(1, len(stages))
                    (foreign / stages[0].name).write_bytes(b"attacker stage")
                    (foreign / output.name).write_bytes(b"foreign original")

            with (
                mock.patch.multiple(
                    DOWNLOAD.package_core, ROOT=root, DAY0=root / "DAY0-Prepare",
                ),
                mock.patch.object(
                    DOWNLOAD.package_core, "resolve_project", return_value=project,
                ),
                mock.patch.object(
                    DOWNLOAD.package_core, "managed_pubkey_paths", return_value=[],
                ),
                mock.patch.object(DOWNLOAD.tarfile, "open", side_effect=rebind_after_validation),
                redirect_stdout(io.StringIO()),
            ):
                with self.assertRaisesRegex(
                    ValueError, "输出目录在归档校验后发生变化",
                ):
                    DOWNLOAD.create_day0_archive(args)
            self.assertEqual(2, archive_opens)
            self.assertEqual(b"foreign original", (foreign / output.name).read_bytes())

    def test_project_archive_does_not_replace_output_created_during_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/customer"
            project.mkdir(parents=True)
            (project / "02-devices_config.csv").write_text(
                "hostname,type\n", encoding="utf-8",
            )
            output = root / "customer-download.tar.gz"
            args = DOWNLOAD.parse_args(["customer", "-o", str(output)])
            original_open = DOWNLOAD.tarfile.open
            archive_opens = 0

            @contextmanager
            def create_output_after_validation(*open_args, **open_kwargs):
                nonlocal archive_opens
                with original_open(*open_args, **open_kwargs) as archive:
                    yield archive
                archive_opens += 1
                if archive_opens == 2:
                    output.write_bytes(b"concurrent original")

            with (
                mock.patch.multiple(
                    DOWNLOAD.package_core, ROOT=root, DAY0=root / "DAY0-Prepare",
                ),
                mock.patch.object(
                    DOWNLOAD.package_core, "resolve_project", return_value=project,
                ),
                mock.patch.object(
                    DOWNLOAD.package_core, "managed_pubkey_paths", return_value=[],
                ),
                mock.patch.object(
                    DOWNLOAD.tarfile, "open", side_effect=create_output_after_validation,
                ),
                redirect_stdout(io.StringIO()),
            ):
                with self.assertRaises(FileExistsError):
                    DOWNLOAD.create_day0_archive(args)
            self.assertEqual(2, archive_opens)
            self.assertEqual(b"concurrent original", output.read_bytes())

    def test_project_archive_replaced_stage_cannot_be_published(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / "DAY0-Prepare/customer"
            project.mkdir(parents=True)
            (project / "02-devices_config.csv").write_text(
                "hostname,type\n", encoding="utf-8",
            )
            output = root / "customer-download.tar.gz"
            args = DOWNLOAD.parse_args(["customer", "-o", str(output)])
            original_open = DOWNLOAD.tarfile.open
            archive_opens = 0

            @contextmanager
            def replace_stage_after_validation(*open_args, **open_kwargs):
                nonlocal archive_opens
                with original_open(*open_args, **open_kwargs) as archive:
                    yield archive
                archive_opens += 1
                if archive_opens == 2:
                    stages = list(root.glob(".customer-*.tar.gz"))
                    self.assertEqual(1, len(stages))
                    stages[0].unlink()
                    stages[0].write_bytes(b"attacker stage")

            with (
                mock.patch.multiple(
                    DOWNLOAD.package_core, ROOT=root, DAY0=root / "DAY0-Prepare",
                ),
                mock.patch.object(
                    DOWNLOAD.package_core, "resolve_project", return_value=project,
                ),
                mock.patch.object(
                    DOWNLOAD.package_core, "managed_pubkey_paths", return_value=[],
                ),
                mock.patch.object(DOWNLOAD.tarfile, "open", side_effect=replace_stage_after_validation),
                redirect_stdout(io.StringIO()),
            ):
                with self.assertRaisesRegex(ValueError, "临时归档身份已变化"):
                    DOWNLOAD.create_day0_archive(args)
            self.assertEqual(2, archive_opens)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
