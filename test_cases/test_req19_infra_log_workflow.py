"""REQ-19: real setup/deploy/check modules on a hermetic temporary tree."""

from __future__ import annotations

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import fcntl
import errno
import io
import os
from pathlib import Path
import select
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases.module_loader import load_script


ROOT = Path(__file__).resolve().parents[1]
SETUP = load_script("req19_flow_setup", ROOT / "DAY0-Prepare/01-a-setup.py")
DEPLOY = load_script("req19_flow_deploy", ROOT / "infra/deploy_infra.py")
CHECK = load_script("req19_flow_check", ROOT / "infra/check_infra.py")
INFRA_SETUP = load_script("req19_flow_infra_setup", ROOT / "infra/infra-setup.py")


def setup_bound_to(infra: Path):
    """A real InfraSetup whose script location (and so runtime/log root) is `infra`."""
    options = INFRA_SETUP.parse_arguments(["--client", "--non-interactive"])
    with mock.patch.object(INFRA_SETUP, "SCRIPT_PATH", str(infra / "infra-setup.py")):
        return INFRA_SETUP.InfraSetup(options)
MAPPING = ("infra/logs", "99-output-infra", "dir")


def link_managed_logs(infra: Path, project: Path) -> Path:
    """setup's infra/logs in the R-016 §2 form with the pointer selecting `project` (O4 左列：R-016).

    The managed text is relpath(DAY0-Prepare/activate-project/99-output-infra, infra); switching projects
    replaces only the pointer (R-016 §1 第 2 条), see switch_pointer.
    """
    pointer = project.parent / "activate-project"
    if os.path.lexists(pointer):
        pointer.unlink()
    pointer.symlink_to(project.name)
    logs = infra / "logs"
    logs.symlink_to(os.path.relpath(pointer / "99-output-infra", infra))
    return logs


def switch_pointer(project: Path) -> None:
    """R-016 §4.2 step 4: a temporary link renamed over DAY0-Prepare/activate-project."""
    temporary = project.parent / ".activate-project.test.tmp"
    temporary.symlink_to(project.name)
    os.replace(temporary, project.parent / "activate-project")


def hermetic_probe(infra: Path, temporary: Path) -> str:
    """Execute check's real probe with networking/privileged commands stubbed."""
    fake_bin = temporary / "fake-bin"
    fake_bin.mkdir(exist_ok=True)
    for name, script in (
        ("sudo", "#!/bin/sh\nexit 1\n"),
        ("systemctl", "#!/bin/sh\nexit 1\n"),
        ("hostname", "#!/bin/sh\nprintf 'isolated-host\\n'\n"),
        ("wget", "#!/bin/sh\nexit 93\n"),
        ("curl", "#!/bin/sh\nexit 93\n"),
    ):
        path = fake_bin / name
        path.write_text(script, encoding="utf-8")
        path.chmod(0o700)
    env = os.environ.copy()
    env.update(INFRA_BASE=str(infra), PATH=f"{fake_bin}:{os.environ.get('PATH', '')}")
    result = subprocess.run(
        ["bash", "-s"], input=CHECK.remote_probe_script(), cwd=infra,
        env=env, text=True, capture_output=True, check=True, timeout=10,
    )
    if "public.status=not_run" not in result.stdout:
        raise AssertionError("unexpected host/network probe branch")
    return result.stdout


class Req19InfraLogWorkflowTests(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory) / "http"
        infra = root / "infra"
        infra.mkdir(parents=True)
        template = root / "DAY0-Prepare/template/99-output-infra"
        template.mkdir(parents=True)
        (template / ".gitkeep").write_bytes(b"")
        a, b = (root / "DAY0-Prepare/site-a", root / "DAY0-Prepare/site-b")
        for project in (a, b):
            project.mkdir(parents=True)
            (project / "p2p.xlsx").write_bytes(b"isolated fixture")
            (project / "99-output-infra").mkdir()
            (project / "01-global.yaml").write_text(
                "common:\n  mgmt:\n    dhcp-server: {status: disabled}\n"
                "    ztp: {status: disabled}\n", encoding="utf-8",
            )
            (project / "02-devices_config.csv").write_text("hostname,type,eth0_ip\nleaf01,eth,192.0.2.1\n")
            (project / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
            )
        return root, infra, a, b

    def setup_project(self, root, project):
        unrelated = (
            "_initialize_project_from_template", "_prepare_laptop_public_key",
            "_remove_legacy_links", "_process_bin_files",
            "_process_xlsx_files", "_reconcile_table_links", "_process_pubkeys",
            "_process_latest_yaml", "_process_optimize_sample",
            "_write_manifest", "_print_next_steps",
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

    def test_manifest_failure_rollback_cross_device_preserves_pending_owner_and_blocks_consumers(self):
        from test_cases import test_req19_infra_log_contract as direct_fixture
        setup = direct_fixture.SETUP
        with tempfile.TemporaryDirectory(prefix="req19-rollback-device-flow-") as tmp:
            root, infra, project, _ = self.fixture(tmp)
            logs = infra / "logs"
            logs.mkdir()
            payload = b"original preproject log survives manifest failure\n"
            (logs / "owned.log").write_bytes(payload)
            original_inode = logs.lstat().st_ino
            destination = project / "99-output-infra"
            backup = destination / ".logs-migration-source"
            receipt = infra / ".logs-migration.json"
            original_lstat, original_remove = os.lstat, os.remove
            original_rename = setup._rename_infra_log_dir_noreplace
            original_rollback = setup._rollback_infra_log_migration
            snapshots, rollback_rename_attempts = [], []
            changed_parent = False

            def observe_real_rollback():
                nonlocal changed_parent
                # Reached only from real setup's manifest-failure handler,
                # after the original tree was actually migrated and linked.
                primary = sys.exc_info()[1]
                self.assertIs(type(primary), OSError)
                self.assertEqual(primary.args, ("injected manifest failure",))
                state = setup._INFRA_LOG_MIGRATION
                self.assertIsNotNone(state)
                self.assertEqual(state[:3], (str(logs), str(backup), str(destination)))
                self.assertEqual(state[3].get("phase", "pending"), "pending")
                self.assertEqual(original_lstat(backup).st_ino, original_inode)
                self.assertTrue(logs.is_symlink())
                snapshots.append((state, original_lstat(logs), os.readlink(logs),
                    original_lstat(backup), receipt.read_bytes(), original_lstat(receipt),
                    original_lstat(backup / "owned.log")))
                # Only the rollback target-parent metadata changes. Forward
                # migration was real and stayed on its supported filesystem.
                changed_parent = True
                return original_rollback()

            def different_device(path, *args, **kwargs):
                info = original_lstat(path, *args, **kwargs)
                if changed_parent and os.path.abspath(os.fspath(path)) == str(infra):
                    values = list(info)
                    values[2] = snapshots[0][3].st_dev + 100000
                    return os.stat_result(values)
                return info

            def rename(source, target):
                if (source, target) == (str(backup), str(logs)):
                    rollback_rename_attempts.append((source, target))
                    raise OSError(errno.EXDEV, "independent rollback cross-device rename sentinel")
                return original_rename(source, target)

            with mock.patch.multiple(setup, _INFRA_LOG_MIGRATION=None), \
                 mock.patch.object(setup.os, "lstat", side_effect=different_device), \
                 mock.patch.object(setup.os, "remove", wraps=original_remove) as remove, \
                 mock.patch.object(setup, "_rename_infra_log_dir_noreplace", side_effect=rename), \
                 mock.patch.object(setup, "_rollback_infra_log_migration", side_effect=observe_real_rollback):
                with self.assertRaises(OSError) as rejected:
                    # Existing helper injects only manifest publication failure;
                    # real setup/migration and the original rollback execute.
                    direct_fixture.Req19InfraLogContractTests().bind(root, project, manifest_failure=True)
                self.assertEqual(rejected.exception.errno, errno.EXDEV)
                self.assertEqual(len(snapshots), 1)
                self.assertIs(setup._INFRA_LOG_MIGRATION, snapshots[0][0])
            state, link_before, link_target, backup_before, receipt_bytes, receipt_before, file_before = snapshots[0]

            invoked = []
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(DEPLOY.DeployError, "migration state pending"):
                    DEPLOY.run_with_log("deploy_infra", lambda: invoked.append(True) or 0)
            self.assertEqual(invoked, [])
            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), \
                 mock.patch.object(CHECK.subprocess, "run",
                    side_effect=AssertionError("pending rollback cannot start collector probe")) as probe, \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(CHECK.DeployError, "migration state pending"):
                    CHECK.collect_local(Path(tmp) / "collected")
                probe.assert_not_called()
            self.assertEqual(receipt.read_bytes(), receipt_bytes)
            self.assertEqual((receipt.lstat().st_dev, receipt.lstat().st_ino), (receipt_before.st_dev, receipt_before.st_ino))
            self.assertEqual((backup.lstat().st_dev, backup.lstat().st_ino), (backup_before.st_dev, backup_before.st_ino))
            self.assertEqual((backup / "owned.log").lstat().st_ino, file_before.st_ino)
            self.assertEqual((backup / "owned.log").read_bytes(), payload)
            self.assertEqual(remove.call_count, 0, "REQ19_SETUP_ROLLBACK_REMOVED_ORIGINAL_ENTRY_BEFORE_EXDEV")
            self.assertEqual(rollback_rename_attempts, [], "REQ19_SETUP_ROLLBACK_ATTEMPTED_CROSS_DEVICE_RENAME")
            self.assertTrue(logs.is_symlink())
            self.assertEqual(os.readlink(logs), link_target)
            self.assertEqual((logs.lstat().st_dev, logs.lstat().st_ino), (link_before.st_dev, link_before.st_ino))
            self.assertEqual((logs / "owned.log").read_bytes(), payload)
            self.assertEqual({p.name for p in destination.iterdir()}, {"owned.log", ".logs-migration-source"})

    def test_preproject_logs_real_setup_then_real_deploy_and_check(self):
        with tempfile.TemporaryDirectory(prefix="req19-flow-") as tmp:
            root, infra, a, _ = self.fixture(tmp)
            logs = infra / "logs"
            logs.mkdir()
            prior = logs / "infra-setup-20260924_010203.log"
            prior.write_bytes(b"pre-project shell log\n")
            self.setup_project(root, a)
            self.assertTrue(logs.is_symlink())
            self.assertEqual(b"pre-project shell log\n", (logs / prior.name).read_bytes())
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                self.assertEqual(0, DEPLOY.run_with_log("deploy_infra", lambda: 0))
            self.assertEqual(1, len(list((a / "99-output-infra").glob("deploy_infra-*.log"))))
            probe = hermetic_probe(infra, Path(tmp))
            self.assertIn(f"log.file=logs/{prior.name}", probe)
            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), mock.patch.object(
                CHECK.subprocess, "run",
                return_value=subprocess.CompletedProcess(["bash", "-s"], 0, probe, ""),
            ), redirect_stdout(io.StringIO()):
                observed = CHECK.collect_local(Path(tmp) / "collected")
            self.assertIn(f"logs/{prior.name}", observed["logs"])
            self.assertEqual(
                {"kind": "project", "project": str(a.resolve()),
                 "target": str((a / "99-output-infra").resolve())},
                observed["infra_log_ownership"],
            )

    def test_cross_device_setup_rejection_preserves_real_preproject_writers_and_probe(self):
        with tempfile.TemporaryDirectory(prefix="req19-device-flow-") as tmp:
            root, infra, a, _ = self.fixture(tmp)
            logs = infra / "logs"
            logs.mkdir()
            prior = logs / "infra-setup-20260924_010203.log"
            prior.write_bytes(b"independent unassigned log\n")
            destination = a / "99-output-infra"
            original_lstat = os.lstat
            original_inode = logs.lstat().st_ino

            def different_device(path, *args, **kwargs):
                info = original_lstat(path, *args, **kwargs)
                if os.path.abspath(os.fspath(path)) == str(destination):
                    values = list(info)
                    values[2] = original_lstat(logs).st_dev + 100000
                    return os.stat_result(values)
                return info

            with mock.patch.object(SETUP.os, "lstat", side_effect=different_device):
                with self.assertRaisesRegex(OSError, "同文件系统|跨设备") as rejected:
                    self.setup_project(root, a)
                self.assertEqual(errno.EXDEV, rejected.exception.errno)
            self.assertFalse(logs.is_symlink())
            self.assertEqual(original_inode, logs.lstat().st_ino)
            self.assertEqual(b"independent unassigned log\n", prior.read_bytes())
            self.assertFalse(os.path.lexists(infra / ".logs-migration.json"))
            self.assertEqual([], list(destination.iterdir()))
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                self.assertEqual(0, DEPLOY.run_with_log("deploy_infra", lambda: 0))
            self.assertEqual(1, len(list(logs.glob("deploy_infra-*.log"))))
            probe = hermetic_probe(infra, Path(tmp))
            self.assertIn(f"log.file=logs/{prior.name}", probe)
            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), mock.patch.object(
                CHECK.subprocess, "run",
                return_value=subprocess.CompletedProcess(["bash", "-s"], 0, probe, ""),
            ), redirect_stdout(io.StringIO()):
                observed = CHECK.collect_local(Path(tmp) / "collected")
            self.assertEqual(
                {"kind": "unassigned", "project": None, "target": str(logs.resolve())},
                observed["infra_log_ownership"],
            )
            self.assertEqual([], list(destination.iterdir()))

    def test_cross_device_pending_restore_keeps_original_link_and_real_consumers_on_hold(self):
        from test_cases.test_req19_infra_log_contract import Req19InfraLogContractTests
        with tempfile.TemporaryDirectory(prefix="req19-pending-device-flow-") as tmp:
            root, infra, a, _ = self.fixture(tmp)
            logs = infra / "logs"
            payload = b"independent original project log before recovery\n"
            backup, receipt = Req19InfraLogContractTests().seed_committing_backup(root, logs, a, payload)
            original_lstat, original_remove = os.lstat, os.remove
            link_before, backup_before = original_lstat(logs), original_lstat(backup)
            lexical_before = os.readlink(logs)
            receipt_before, file_before = original_lstat(receipt), original_lstat(backup / "owned.log")
            receipt_bytes = receipt.read_bytes()

            def different_device(path, *args, **kwargs):
                info = original_lstat(path, *args, **kwargs)
                if os.path.abspath(os.fspath(path)) == str(infra):
                    values = list(info); values[2] = backup_before.st_dev + 100000
                    return os.stat_result(values)
                return info

            with mock.patch.object(SETUP.os, "lstat", side_effect=different_device), \
                    mock.patch.object(SETUP.os, "remove", wraps=original_remove) as remove, \
                    mock.patch.object(SETUP, "_rename_infra_log_dir_noreplace",
                        side_effect=OSError(errno.EXDEV, "independent cross-device rename sentinel")) as rename:
                with self.assertRaises(OSError) as rejected:
                    self.setup_project(root, a)
                self.assertEqual(errno.EXDEV, rejected.exception.errno)

            # The original pending receipt must continue blocking publication:
            # keeping a readable link is NOT permission to use unsettled logs.
            invoked = []
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(DEPLOY.DeployError, "migration state pending"):
                    DEPLOY.run_with_log("deploy_infra", lambda: invoked.append(True) or 0)
            self.assertEqual([], invoked)
            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), \
                    mock.patch.object(CHECK.subprocess, "run",
                        side_effect=AssertionError("pending recovery must not start collector probe")) as run, \
                    redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(CHECK.DeployError, "migration state pending"):
                    CHECK.collect_local(Path(tmp) / "collected")
                run.assert_not_called()
            self.assertEqual(receipt_bytes, receipt.read_bytes())
            self.assertEqual((receipt_before.st_dev, receipt_before.st_ino),
                             (receipt.lstat().st_dev, receipt.lstat().st_ino))
            self.assertEqual((backup_before.st_dev, backup_before.st_ino),
                             (backup.lstat().st_dev, backup.lstat().st_ino))
            self.assertEqual(file_before.st_ino, (backup / "owned.log").lstat().st_ino)
            self.assertEqual(payload, (backup / "owned.log").read_bytes())
            self.assertEqual(0, remove.call_count,
                'REQ19_SETUP_RECOVERY_UNLINKED_ORIGINAL_PROJECT_ENTRY')
            self.assertEqual(0, rename.call_count,
                'REQ19_SETUP_RECOVERY_CROSS_DEVICE_RENAME_ATTEMPTED')
            self.assertTrue(logs.is_symlink())
            self.assertEqual((link_before.st_dev, link_before.st_ino),
                             (logs.lstat().st_dev, logs.lstat().st_ino))
            self.assertEqual(lexical_before, os.readlink(logs))
            self.assertEqual(a, CHECK.managed_infra_log_project(logs, root / "DAY0-Prepare"))
            self.assertEqual(payload, (logs / "owned.log").read_bytes())
            self.assertEqual({"owned.log", ".logs-migration-source"},
                             {item.name for item in (a / "99-output-infra").iterdir()})

    def test_real_probe_follows_managed_link_but_not_foreign_link(self):
        with tempfile.TemporaryDirectory(prefix="req19-probe-") as tmp:
            root, infra, a, _ = self.fixture(tmp)
            target = a / "99-output-infra"
            (target / "infra-setup-20260924_010203.log").write_bytes(b"owned\n")
            logs = link_managed_logs(infra, a)
            self.assertIn(
                "log.file=logs/infra-setup-20260924_010203.log",
                hermetic_probe(infra, Path(tmp)),
            )
            logs.unlink()
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (outside / "infra-setup-20260924_010204.log").write_bytes(b"foreign\n")
            logs.symlink_to(os.path.relpath(outside, infra))
            with self.assertRaises(subprocess.CalledProcessError) as rejection:
                hermetic_probe(infra, Path(tmp))
            self.assertNotIn("log.file=logs/infra-setup-20260924_010204.log", rejection.exception.stdout)
            self.assertIn("logs", rejection.exception.stderr)

    def test_preproject_real_log_root_reports_explicitly_unassigned_owner(self):
        with tempfile.TemporaryDirectory(prefix="req19-preproject-") as tmp:
            _root, infra, _a, _b = self.fixture(tmp)
            logs = infra / "logs"
            logs.mkdir()
            (logs / "infra-setup-20260924_010203.log").write_bytes(b"pre-project\n")
            probe = hermetic_probe(infra, Path(tmp))
            self.assertIn("log.file=logs/infra-setup-20260924_010203.log", probe)
            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), mock.patch.object(
                CHECK.subprocess, "run",
                return_value=subprocess.CompletedProcess(["bash", "-s"], 0, probe, ""),
            ), redirect_stdout(io.StringIO()):
                observed = CHECK.collect_local(Path(tmp) / "collected")
            self.assertEqual(
                {"kind": "unassigned", "project": None, "target": str(logs.resolve())},
                observed["infra_log_ownership"],
            )

    def test_local_collector_rejects_foreign_log_leaf_in_managed_owner(self):
        with tempfile.TemporaryDirectory(prefix="req19-leaf-foreign-") as tmp:
            _root, infra, a, _b = self.fixture(tmp)
            output = Path(tmp) / "collected"
            foreign = Path(tmp) / "foreign.log"
            foreign.write_bytes(b"FOREIGN-LOG-CONTENT")
            owned = a / "99-output-infra"
            (owned / "infra-setup-20260924_010203.log").symlink_to(foreign)
            link_managed_logs(infra, a)
            probe = "public.status=not_run\nsystem.hostname=isolated-host\n"
            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), mock.patch.object(
                CHECK.subprocess, "run",
                return_value=subprocess.CompletedProcess(["bash", "-s"], 0, probe, ""),
            ), redirect_stdout(io.StringIO()):
                with self.assertRaises((CHECK.DeployError, OSError, ValueError)):
                    CHECK.collect_local(output)
            self.assertFalse(any(
                b"FOREIGN-LOG-CONTENT" in path.read_bytes()
                for path in output.rglob("*.log")
            ))

    def test_local_collector_rejects_owner_directory_swap_after_probe(self):
        with tempfile.TemporaryDirectory(prefix="req19-local-swap-") as tmp:
            _root, infra, a, _b = self.fixture(tmp)
            output = Path(tmp) / "collected"
            owned = a / "99-output-infra"
            link_managed_logs(infra, a)
            foreign = Path(tmp) / "outside"
            foreign.mkdir()
            (foreign / "infra-setup-20260924_010203.log").write_bytes(b"FOREIGN-SWAP-CONTENT")

            def swap_after_probe(*_args, **_kwargs):
                owned.rename(a / "saved-output-infra")
                owned.symlink_to(foreign)
                return subprocess.CompletedProcess(
                    ["bash", "-s"], 0,
                    "public.status=not_run\nsystem.hostname=isolated-host\n", "",
                )

            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), mock.patch.object(
                CHECK.subprocess, "run", side_effect=swap_after_probe,
            ), redirect_stdout(io.StringIO()):
                with self.assertRaises((CHECK.DeployError, OSError, ValueError)):
                    CHECK.collect_local(output)
            self.assertFalse(any(
                b"FOREIGN-SWAP-CONTENT" in path.read_bytes()
                for path in output.rglob("*.log")
            ))

    def test_remote_collector_never_scps_repointed_foreign_log_after_probe(self):
        with tempfile.TemporaryDirectory(prefix="req19-remote-swap-") as tmp:
            home = Path(tmp) / "home"
            runtime = home / "http-infra"
            runtime.mkdir(parents=True)
            owned = home / "DAY0-Prepare/site-a/99-output-infra"
            owned.mkdir(parents=True)
            name = "infra-setup-20260924_010203.log"
            (owned / name).write_bytes(b"ORIGINAL-OWNER")
            logs = runtime / "logs"
            logs.symlink_to(os.path.relpath(owned, runtime))
            foreign = Path(tmp) / "foreign"
            foreign.mkdir()
            (foreign / name).write_bytes(b"FOREIGN-REMOTE-CONTENT")
            output = Path(tmp) / "collected"
            output.mkdir()

            def fake_remote(command, **_kwargs):
                if command[0] == "scp":
                    source = Path(command[-2].split(":", 1)[1])
                    destination = Path(command[-1])
                    destination.write_bytes(source.read_bytes())
                    return subprocess.CompletedProcess(command, 0, "", "")
                if command[-1] == "printf '%s' \"$HOME\"":
                    return subprocess.CompletedProcess(command, 0, str(home), "")
                replacement = runtime / ".logs-test-repoint"
                replacement.symlink_to(foreign)
                os.replace(replacement, logs)
                probe = (
                    "public.status=not_run\nsystem.hostname=isolated-host\n"
                    "log.owner.kind=project\nlog.owner.project=site-a\n"
                    f"log.file=logs/{name}\n"
                )
                return subprocess.CompletedProcess(command, 0, probe, "")

            with mock.patch.object(CHECK, "key_login_works", return_value=True), \
                    mock.patch.object(CHECK.subprocess, "run", side_effect=fake_remote), \
                    redirect_stdout(io.StringIO()):
                try:
                    CHECK.collect_server(
                        {"hostname": "server-a", "address": "192.0.2.3"},
                        "root", None, output,
                    )
                except (CHECK.DeployError, OSError, subprocess.CalledProcessError):
                    pass  # Fail-closed is as valid as copying the pinned old owner.
            self.assertFalse(any(
                b"FOREIGN-REMOTE-CONTENT" in path.read_bytes()
                for path in output.rglob("*.log")
            ))

    def test_python_writer_rejects_foreign_log_link_before_callback_or_write(self):
        with tempfile.TemporaryDirectory(prefix="req19-writer-foreign-") as tmp:
            _root, infra, _a, _b = self.fixture(tmp)
            foreign = Path(tmp) / "foreign"
            foreign.mkdir()
            (infra / "logs").symlink_to(os.path.relpath(foreign, infra))
            invoked = []
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                with self.assertRaises((DEPLOY.DeployError, OSError, ValueError)):
                    DEPLOY.run_with_log("deploy_infra", lambda: invoked.append(True) or 0)
            self.assertEqual([], invoked)
            self.assertEqual([], list(foreign.iterdir()))

    def test_pending_receipt_blocks_writer_and_collector_even_with_managed_link(self):
        with tempfile.TemporaryDirectory(prefix="req19-pending-link-") as tmp:
            _root, infra, a, _b = self.fixture(tmp)
            owned = a / "99-output-infra"
            link_managed_logs(infra, a)
            (infra / ".logs-migration.json").write_text("{}", encoding="utf-8")
            invoked = []
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                with self.assertRaises((DEPLOY.DeployError, OSError, ValueError)):
                    DEPLOY.run_with_log("deploy_infra", lambda: invoked.append(True) or 0)
            self.assertEqual([], invoked)
            self.assertEqual([], list(owned.iterdir()))
            probe = "public.status=not_run\nsystem.hostname=isolated-host\n"
            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), mock.patch.object(
                CHECK.subprocess, "run",
                return_value=subprocess.CompletedProcess(["bash", "-s"], 0, probe, ""),
            ) as run, redirect_stdout(io.StringIO()):
                with self.assertRaises((CHECK.DeployError, OSError, ValueError)):
                    CHECK.collect_local(Path(tmp) / "collected")
                run.assert_not_called()

    def test_orphan_receipt_temp_blocks_writer_local_and_remote_collector(self):
        with tempfile.TemporaryDirectory(prefix="req19-orphan-link-") as tmp:
            _root, infra, a, _b = self.fixture(tmp)
            owned = a / "99-output-infra"
            link_managed_logs(infra, a)
            orphan = infra / ".logs-migration.ABC123"
            orphan.write_bytes(b"unpublished receipt bytes\n")
            orphan_inode = orphan.lstat().st_ino
            invoked = []
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                with self.assertRaises((DEPLOY.DeployError, OSError, ValueError)):
                    DEPLOY.run_with_log("deploy_infra", lambda: invoked.append(True) or 0)
            self.assertEqual([], invoked)
            self.assertEqual([], list(owned.iterdir()))
            with mock.patch.object(CHECK, "SCRIPT_DIR", infra), mock.patch.object(
                CHECK.subprocess, "run",
            ) as run, redirect_stdout(io.StringIO()):
                with self.assertRaises((CHECK.DeployError, OSError, ValueError)):
                    CHECK.collect_local(Path(tmp) / "collected")
                run.assert_not_called()
            with self.assertRaises(subprocess.CalledProcessError) as rejection:
                hermetic_probe(infra, Path(tmp))
            self.assertIn("migration", rejection.exception.stderr)
            self.assertEqual(orphan_inode, orphan.lstat().st_ino)
            self.assertEqual(b"unpublished receipt bytes\n", orphan.read_bytes())

            orphan.unlink()
            (infra / ".logs-migrationx").write_bytes(b"unrelated neighbor\n")
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                self.assertEqual(0, DEPLOY.run_with_log("deploy_infra", lambda: 0))
            self.assertEqual(1, len(list(owned.glob("deploy_infra-*.log"))))
            self.assertIn("public.status=not_run", hermetic_probe(infra, Path(tmp)))

    def test_python_writer_open_log_stays_with_original_project_after_repoint(self):
        with tempfile.TemporaryDirectory(prefix="req19-writer-switch-") as tmp:
            _root, infra, a, b = self.fixture(tmp)
            logs = infra / "logs"
            first = a / "99-output-infra"
            second = b / "99-output-infra"
            link_managed_logs(infra, a)

            def switch_after_open():
                switch_pointer(b)
                print("AFTER-REPOINT-OLD-OWNER")
                return 0

            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                self.assertEqual(0, DEPLOY.run_with_log("deploy_infra", switch_after_open))
            original = list(first.glob("deploy_infra-*.log"))
            self.assertEqual(1, len(original))
            self.assertIn(b"AFTER-REPOINT-OLD-OWNER", original[0].read_bytes())
            self.assertEqual([], list(second.iterdir()))

    def test_real_shell_tee_keeps_fd3_owner_after_log_link_repoint(self):
        with tempfile.TemporaryDirectory(prefix="req19-shell-tee-") as tmp:
            _root, infra, a, b = self.fixture(tmp)
            logs = infra / "logs"
            first = a / "99-output-infra"
            second = b / "99-output-infra"
            logs.symlink_to(os.path.relpath(first, infra))
            replacement = infra / ".logs-test-repoint"
            replacement.symlink_to(os.path.relpath(second, infra))
            source = (ROOT / "infra/infra-teardown.sh").read_text(encoding="utf-8")
            start = source.index("apt_log() {")
            end = source.index("\n}\n", start) + 2
            actual_function = source[start:end]
            log_name = "infra-setup-20260924_010203.log"
            script = "\n".join((
                "set -eu",
                f"log_file={shlex.quote(str(logs / log_name))}",
                'exec 3>>"$log_file"',
                f"python3 -c 'import os,sys;os.replace(sys.argv[1],sys.argv[2])' "
                f"{shlex.quote(str(replacement))} {shlex.quote(str(logs))}",
                'info() { printf "%s\\n" "$*" >&3; }',
                'warn() { printf "%s\\n" "$*" >&3; }',
                'success() { printf "%s\\n" "$*" >&3; }',
                'error() { printf "%s\\n" "$*" >&3; }',
                'apt_lock_timeout=1',
                actual_function,
                "apt_log bash -c 'printf SHELL-TEE-OLD-OWNER'",
            ))
            result = subprocess.run(
                ["bash", "-c", script], cwd=infra, text=True,
                capture_output=True, timeout=10,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn(b"SHELL-TEE-OLD-OWNER", (first / log_name).read_bytes())
            self.assertFalse((second / log_name).exists())

    def test_python_setup_live_output_keeps_log_owner_after_link_repoint(self):
        with tempfile.TemporaryDirectory(prefix="req19-setup-tee-") as tmp:
            _root, infra, a, b = self.fixture(tmp)
            logs = infra / "logs"
            first = a / "99-output-infra"
            second = b / "99-output-infra"
            link_managed_logs(infra, a)
            setup = setup_bound_to(infra)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                setup.open_log()
                switch_pointer(b)
                self.assertEqual(0, setup.apt_log(["bash", "-c", "printf PY-TEE-OLD-OWNER"]))
            os.close(setup.log_fd)
            written = list(first.glob("infra-setup-*.log"))
            self.assertEqual(1, len(written))
            self.assertIn(b"PY-TEE-OLD-OWNER", written[0].read_bytes())
            self.assertEqual([], list(second.iterdir()))

    def test_real_shell_log_open_rejects_foreign_link_and_accepts_managed_owner(self):
        with tempfile.TemporaryDirectory(prefix="req19-shell-owner-") as tmp:
            _root, infra, a, _b = self.fixture(tmp)
            logs = infra / "logs"
            outside = Path(tmp) / "outside"
            outside.mkdir()
            fake_bin = Path(tmp) / "bin"
            fake_bin.mkdir()
            flock = fake_bin / "flock"
            flock.write_text(
                "#!/usr/bin/env python3\n"
                "import fcntl, sys\n"
                "fcntl.flock(int(sys.argv[2]), "
                "fcntl.LOCK_EX if sys.argv[1] == '-x' else fcntl.LOCK_UN)\n",
                encoding="utf-8",
            )
            flock.chmod(0o700)
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
            self.assert_python_setup_log_open_rules(infra, outside, a / "99-output-infra")
            for script_name in ("infra-teardown.sh",):
                source = (ROOT / "infra" / script_name).read_text(encoding="utf-8")
                start = source.index('log_dir="${runtime_dir}/logs"')
                end = source.index('echo "[$(date', start)
                actual_open = source[start:end]
                logs.symlink_to(os.path.relpath(outside, infra))
                shell = "\n".join((
                    "set -euo pipefail", f"runtime_dir={shlex.quote(str(infra))}",
                    actual_open, "printf '%s\\n' OWNED-ONLY >&3",
                ))
                rejected = subprocess.run(
                    ["bash", "-c", shell], cwd=infra, capture_output=True,
                    text=True, timeout=10, env=env,
                )
                self.assertNotEqual(0, rejected.returncode, script_name)
                self.assertEqual([], list(outside.iterdir()), script_name)
                logs.unlink()
                owned = a / "99-output-infra"
                link_managed_logs(infra, a)
                accepted = subprocess.run(
                    ["bash", "-c", shell], cwd=infra, capture_output=True,
                    text=True, timeout=10, env=env,
                )
                self.assertEqual(0, accepted.returncode, accepted.stderr)
                self.assertTrue(any(b"OWNED-ONLY" in p.read_bytes() for p in owned.glob("infra-*.log")))
                before_receipt = {p.name: p.read_bytes() for p in owned.glob("infra-*.log")}
                receipt = infra / ".logs-migration.json"
                receipt.write_text("{}", encoding="utf-8")
                try:
                    pending = subprocess.run(
                        ["bash", "-c", shell], cwd=infra, capture_output=True,
                        text=True, timeout=10, env=env,
                    )
                    self.assertNotEqual(0, pending.returncode, script_name)
                    self.assertEqual(
                        before_receipt,
                        {p.name: p.read_bytes() for p in owned.glob("infra-*.log")},
                        script_name,
                    )
                finally:
                    receipt.unlink()
                orphan = infra / ".logs-migration.ABC123"
                orphan.write_bytes(b"unpublished receipt bytes\n")
                try:
                    pending = subprocess.run(
                        ["bash", "-c", shell], cwd=infra, capture_output=True,
                        text=True, timeout=10, env=env,
                    )
                    self.assertNotEqual(0, pending.returncode, script_name)
                    self.assertEqual(
                        before_receipt,
                        {p.name: p.read_bytes() for p in owned.glob("infra-*.log")},
                        script_name,
                    )
                    self.assertEqual(b"unpublished receipt bytes\n", orphan.read_bytes())
                finally:
                    orphan.unlink()
                logs.unlink()

    def assert_python_setup_log_open_rules(self, infra: Path, outside: Path, owned: Path) -> None:
        logs = infra / "logs"

        def open_log():
            setup = setup_bound_to(infra)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                try:
                    setup.open_log()
                except INFRA_SETUP.SetupExit as exc:
                    return exc.code
            setup.to_log("OWNED-ONLY")
            os.close(setup.log_fd)
            return 0

        logs.symlink_to(os.path.relpath(outside, infra))
        self.assertNotEqual(0, open_log())
        self.assertEqual([], list(outside.iterdir()))
        logs.unlink()
        link_managed_logs(infra, owned.parent)
        self.assertEqual(0, open_log())
        self.assertTrue(any(b"OWNED-ONLY" in p.read_bytes() for p in owned.glob("infra-setup-*.log")))
        before = {p.name: p.read_bytes() for p in owned.glob("infra-*.log")}
        for pending, payload in ((".logs-migration.json", b"{}"),
                                 (".logs-migration.ABC123", b"unpublished receipt bytes\n")):
            receipt = infra / pending
            receipt.write_bytes(payload)
            try:
                self.assertNotEqual(0, open_log(), pending)
                self.assertEqual(before, {p.name: p.read_bytes() for p in owned.glob("infra-*.log")})
                self.assertEqual(payload, receipt.read_bytes())
            finally:
                receipt.unlink()
        logs.unlink()

    def test_python_setup_log_open_waits_for_independent_log_root_lock(self):
        with tempfile.TemporaryDirectory(prefix="req19-setup-lock-") as tmp:
            _root, infra, _a, _b = self.fixture(tmp)
            descriptor = os.open(infra / ".logs.lock", os.O_CREAT | os.O_RDWR, 0o600)
            process = None
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                child_code = "\n".join((
                    "from pathlib import Path",
                    "import sys",
                    f"sys.path.insert(0, {str(ROOT)!r})",
                    "from test_cases.module_loader import load_script",
                    f"module = load_script('req19_setup_lock_child', Path({str(ROOT / 'infra/infra-setup.py')!r}))",
                    "module.SCRIPT_PATH = str(Path(sys.argv[1]) / 'infra-setup.py')",
                    "setup = module.InfraSetup(module.parse_arguments(['--client']))",
                    "print('READY', flush=True)",
                    "setup.open_log()",
                ))
                process = subprocess.Popen(
                    [sys.executable, "-B", "-c", child_code, str(infra)],
                    cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                ready, _, _ = select.select([process.stdout], [], [], 10)
                self.assertTrue(ready, "setup did not reach the log-root lock gate")
                self.assertEqual("READY\n", process.stdout.readline())
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=0.4)
                self.assertEqual([], list(infra.glob("logs/infra-setup-*.log")))
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)
                if process is not None:
                    try:
                        _out, error = process.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate(timeout=5)
                        raise
                    self.assertEqual(0, process.returncode, error)
            self.assertEqual(1, len(list(infra.glob("logs/infra-setup-*.log"))))

    def test_real_shell_log_open_waits_for_independent_log_root_lock(self):
        with tempfile.TemporaryDirectory(prefix="req19-shell-lock-") as tmp:
            _root, infra, _a, _b = self.fixture(tmp)
            fake_bin = Path(tmp) / "bin"
            fake_bin.mkdir()
            flock = fake_bin / "flock"
            flock.write_text(
                "#!/usr/bin/env python3\n"
                "import fcntl, sys\n"
                "fcntl.flock(int(sys.argv[2]), "
                "fcntl.LOCK_EX if sys.argv[1] == '-x' else fcntl.LOCK_UN)\n",
                encoding="utf-8",
            )
            flock.chmod(0o700)
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
            source = (ROOT / "infra/infra-teardown.sh").read_text(encoding="utf-8")
            start = source.index('log_dir="${runtime_dir}/logs"')
            end = source.index('echo "[$(date', start)
            actual_open = source[start:end]
            shell = "\n".join((
                "set -euo pipefail", f"runtime_dir={shlex.quote(str(infra))}",
                "printf 'READY\\n'", actual_open,
            ))
            descriptor = os.open(infra / ".logs.lock", os.O_CREAT | os.O_RDWR, 0o600)
            process = None
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                process = subprocess.Popen(
                    ["bash", "-c", shell], cwd=infra, env=env, text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                ready, _, _ = select.select([process.stdout], [], [], 10)
                self.assertTrue(ready)
                self.assertEqual("READY\n", process.stdout.readline())
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=0.4)
                self.assertEqual([], list(infra.glob("logs/infra-teardown-*.log")))
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)
                if process is not None:
                    try:
                        _out, error = process.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate(timeout=5)
                        raise
                    self.assertEqual(0, process.returncode, error)

    def test_python_writer_waits_for_independent_log_root_lock(self):
        with tempfile.TemporaryDirectory(prefix="req19-writer-lock-") as tmp:
            _root, infra, _a, _b = self.fixture(tmp)
            lock_path = infra / ".logs.lock"
            descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            process = None
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                child_code = "\n".join((
                    "from pathlib import Path",
                    "import sys",
                    f"sys.path.insert(0, {str(ROOT)!r})",
                    "from test_cases.module_loader import load_script",
                    f"module = load_script('req19_lock_child', Path({str(ROOT / 'infra/deploy_infra.py')!r}))",
                    "module.SCRIPT_DIR = Path(sys.argv[1])",
                    "print('READY', flush=True)",
                    "module.run_with_log('deploy_infra', lambda: 0)",
                ))
                process = subprocess.Popen(
                    [sys.executable, "-B", "-c", child_code, str(infra)],
                    cwd=ROOT, text=True, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                ready, _, _ = select.select([process.stdout], [], [], 10)
                self.assertTrue(ready, "writer did not reach the lock gate")
                self.assertEqual("READY\n", process.stdout.readline())
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=0.4)
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)
                if process is not None:
                    try:
                        _out, error = process.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate(timeout=5)
                        raise
                    self.assertEqual(0, process.returncode, error)

    def test_client_run_error_log_keeps_original_project_after_switch(self):
        with tempfile.TemporaryDirectory(prefix="req19-client-switch-") as tmp:
            root, infra, a, b = self.fixture(tmp)
            logs = infra / "logs"
            first = a / "99-output-infra"
            second = b / "99-output-infra"
            link_managed_logs(infra, a)
            args = SimpleNamespace(
                teardown=True, prepare_only=False, dry_run=False,
                max_workers=1, devices_file=root / "devices.csv", hosts=None,
                user="root", identity=None, setup_script=ROOT / "infra/infra-setup.py",
                teardown_script=ROOT / "infra/infra-teardown.sh",
                http_server_ip=None,
                load_components_v1=None,
            )
            server = {"hostname": "server-a", "address": "192.0.2.3"}

            def switch_and_fail(*_args, **_kwargs):
                switch_pointer(b)
                raise DEPLOY.DeployError("isolated injected client failure")

            with ExitStack() as patches:
                patches.enter_context(mock.patch.object(DEPLOY, "SCRIPT_DIR", infra))
                patches.enter_context(mock.patch.object(DEPLOY, "parse_args", return_value=args))
                patches.enter_context(mock.patch.object(DEPLOY, "load_servers", return_value=[server]))
                patches.enter_context(mock.patch.object(DEPLOY, "confirm_teardown_targets", return_value=True))
                patches.enter_context(mock.patch.object(
                    DEPLOY, "prepare_server_access", return_value=("root", None, False, None),
                ))
                patches.enter_context(mock.patch.object(DEPLOY, "deploy_server", side_effect=switch_and_fail))
                patches.enter_context(mock.patch.object(
                    DEPLOY.subprocess, "run",
                    side_effect=lambda command, **_kwargs: subprocess.CompletedProcess(command, 0, "", ""),
                ))
                patches.enter_context(redirect_stdout(io.StringIO()))
                self.assertEqual(1, DEPLOY.main())
            original = list(first.glob("clients/*/*.log"))
            self.assertEqual(1, len(original), "one run must retain its client error log in the old project")
            self.assertIn(b"FINAL ERROR: server-a", original[0].read_bytes())
            self.assertEqual([], list(second.rglob("*.log")))

    def test_two_projects_never_move_the_previous_owners_deploy_log(self):
        with tempfile.TemporaryDirectory(prefix="req19-two-projects-") as tmp:
            root, infra, a, b = self.fixture(tmp)
            self.setup_project(root, a)
            with mock.patch.object(DEPLOY, "SCRIPT_DIR", infra), redirect_stdout(io.StringIO()):
                self.assertEqual(0, DEPLOY.run_with_log("deploy_infra", lambda: 0))
            old = list((a / "99-output-infra").glob("deploy_infra-*.log"))
            self.assertEqual(1, len(old))
            bytes_a = old[0].read_bytes()
            self.setup_project(root, b)
            self.assertEqual((b / "99-output-infra").resolve(), (infra / "logs").resolve())
            self.assertEqual(bytes_a, old[0].read_bytes())
            self.assertFalse((b / "99-output-infra" / old[0].name).exists())


if __name__ == "__main__":
    unittest.main()
