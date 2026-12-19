#!/usr/bin/env python3
"""REQ-16 setup/load entrypoint contracts; no host key or project is touched."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import fcntl
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases.test_ssh_key_preparation_contract import (
    NATIVE_NO_LAPTOP_LOAD_LINE, disposable_server_pair, extended_public_line, fingerprint,
    native_project, public_line,
)


ROOT = Path(__file__).resolve().parents[1]
SETUP_PATH = ROOT / "DAY0-Prepare/01-a-setup.py"
LOAD_PATH = ROOT / "DAY0-Prepare/11-load.py"


def load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def stop_at_real_p2p_selection(stop: type, planned: Path):
    """R-016 §4.2 (D4, http dev 2026-11-08): step 1 only plans the P2P source (plan_only, nothing written); step 2
    prepares laptop.pub and then selects for real -- the point these tests stop at."""
    def select(_project, *, plan_only=False):
        if plan_only:
            return str(planned)
        raise stop()
    return select


def project_with_marker(path: Path, laptop: bytes, management: bytes) -> Path:
    path.mkdir(mode=0o700)
    # REQ16 workflow reaches real setup/load, whose R22 preflight requires
    # these inputs even when local DHCP and ZTP are both disabled.
    (path / "01-global.yaml").write_text(
        "common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n"
        "    ztp:\n      status: disabled\n", encoding="utf-8",
    )
    (path / "02-dhcp-subnet_config.csv").write_text(
        "shared_network,subnet,netmask,range_start,range_end,routers,"
        "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
    )
    marker = path / ".management-pubkeys"
    marker.write_bytes(b"mgmt-server.pub\n")
    marker.chmod(0o644)
    for name, payload in (("laptop.pub", laptop), ("mgmt-server.pub", management)):
        leaf = path / name
        leaf.write_bytes(payload)
        leaf.chmod(0o644)
    return path


class SshKeyPreparationWorkflow(unittest.TestCase):
    def test_setup_then_load_rejects_rebound_staged_management_private(self):
        """Real setup→load must not publish a different private inode at install."""
        setup = load_script("r16_staged_rebind_setup", SETUP_PATH)
        loader = load_script("r16_staged_rebind_load", LOAD_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-staged-rebind-workflow-") as temporary:
            root = Path(temporary).resolve()
            laptop_home = root / "laptop-home"
            laptop_ssh = laptop_home / ".ssh"
            laptop_ssh.mkdir(parents=True, mode=0o700)
            laptop_key = public_line("ssh-ed25519", 152, "operator@laptop")
            (laptop_ssh / "id_ed25519.pub").write_bytes(laptop_key)
            server_ssh = root / "server-home/.ssh"
            server_ssh.mkdir(parents=True, mode=0o700)
            management = public_line("ssh-ed25519", 153, "root@management-server")
            project = project_with_marker(root / "project", b"", management)
            with mock.patch.dict(os.environ, {"HOME": str(laptop_home)}), \
                 mock.patch.object(setup, "_DRY_RUN", False), \
                 redirect_stdout(io.StringIO()):
                setup._prepare_laptop_public_key(project)
            laptop = project / "laptop.pub"
            self.assertEqual(laptop_key, laptop.read_bytes())
            project_before = {
                path: (path.stat().st_ino, path.read_bytes())
                for path in (laptop, project / "mgmt-server.pub")
            }
            fake_keygen = root / "ssh-keygen"
            fake_keygen.write_bytes(b"synthetic-only-keygen-fixture")
            outside = root / "outside-sentinel"
            outside.write_bytes(b"synthetic-foreign-private")
            outside.chmod(0o600)
            outside_before = outside.stat()
            held_original = root / "held-generated-private"
            final_private = server_ssh / "id_ed25519"
            original_link = os.link
            injection_count = 0

            def generate_staged_pair(argv, **kwargs):
                staged_private = Path(argv[argv.index("-f") + 1])
                self.assertEqual(str(fake_keygen), argv[0])
                staged_private.write_bytes(b"synthetic-generated-private")
                staged_private.with_suffix(".pub").write_bytes(management)
                return SimpleNamespace(returncode=0)

            def rebind_private_at_install(source, destination, **kwargs):
                nonlocal injection_count
                if Path(destination) == final_private:
                    staged_private = Path(source)
                    staged_private.rename(held_original)
                    original_link(outside, staged_private)
                    injection_count += 1
                return original_link(source, destination, **kwargs)

            with mock.patch.object(loader.ssh_keys, "KEYGEN", fake_keygen), \
                 mock.patch.object(loader.ssh_keys.subprocess, "run", side_effect=generate_staged_pair), \
                 mock.patch.object(loader.ssh_keys.os, "link", side_effect=rebind_private_at_install), \
                 mock.patch.object(loader, "_open_management_pair", side_effect=AssertionError("must reject before private open")) as open_pair, \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(loader.LoadError, "staged private|private key"):
                    loader.ensure_management_key(
                        server_ssh, dry_run=False, allow_generation=True,
                    )
            open_pair.assert_not_called()
            self.assertEqual(1, injection_count)
            self.assertEqual(b"synthetic-generated-private", held_original.read_bytes())
            self.assertEqual(
                (outside_before.st_dev, outside_before.st_ino, outside_before.st_size),
                (outside.stat().st_dev, outside.stat().st_ino, outside.stat().st_size),
            )
            self.assertEqual(b"synthetic-foreign-private", outside.read_bytes())
            self.assertFalse(final_private.exists())
            self.assertFalse((server_ssh / "id_ed25519.pub").exists())
            self.assertEqual([], list(server_ssh.glob(".ssh-key-prep-*")))
            for path, (inode, data) in project_before.items():
                self.assertEqual((inode, data), (path.stat().st_ino, path.read_bytes()))

    def test_setup_then_load_private_chmod_race_preserves_external_inode(self):
        """The management-key stage cannot change an external inode's mode."""
        setup = load_script("r16_chmod_race_setup", SETUP_PATH)
        loader = load_script("r16_chmod_race_load", LOAD_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-chmod-race-workflow-") as temporary:
            root = Path(temporary).resolve()
            laptop_home = root / "laptop-home"
            laptop_ssh = laptop_home / ".ssh"
            laptop_ssh.mkdir(parents=True, mode=0o700)
            laptop_key = public_line("ssh-ed25519", 155, "operator@laptop")
            (laptop_ssh / "id_ed25519.pub").write_bytes(laptop_key)
            server_ssh = root / "server-home/.ssh"
            server_ssh.mkdir(parents=True, mode=0o700)
            management = public_line("ssh-ed25519", 156, "root@management-server")
            project = project_with_marker(root / "project", b"", management)
            with mock.patch.dict(os.environ, {"HOME": str(laptop_home)}), \
                 mock.patch.object(setup, "_DRY_RUN", False), \
                 redirect_stdout(io.StringIO()):
                setup._prepare_laptop_public_key(project)
            laptop = project / "laptop.pub"
            self.assertEqual(laptop_key, laptop.read_bytes())
            project_before = {
                path: (path.stat().st_ino, path.read_bytes())
                for path in (laptop, project / "mgmt-server.pub")
            }
            fake_keygen = root / "ssh-keygen"
            fake_keygen.write_bytes(b"synthetic-only-keygen-fixture")
            outside = root / "outside-private-sentinel"
            outside.write_bytes(b"synthetic-foreign-private")
            outside.chmod(0o640)
            outside_before = outside.stat()
            held_original = root / "held-generated-private"
            staged_private = None
            generated_inode = None
            injected = False
            original_chmod = os.chmod
            original_fchmod = os.fchmod
            original_link = os.link

            def generate_staged_pair(argv, **kwargs):
                nonlocal staged_private, generated_inode
                staged_private = Path(argv[argv.index("-f") + 1])
                self.assertEqual(str(fake_keygen), argv[0])
                staged_private.write_bytes(b"synthetic-generated-private")
                generated_inode = staged_private.stat().st_ino
                staged_private.with_suffix(".pub").write_bytes(management)
                return SimpleNamespace(returncode=0)

            def replace_stage_name():
                nonlocal injected
                self.assertFalse(injected)
                self.assertIsNotNone(staged_private)
                staged_private.rename(held_original)
                original_link(outside, staged_private)
                injected = True

            def path_chmod(path, mode, **kwargs):
                if Path(path) == staged_private and not injected:
                    replace_stage_name()
                return original_chmod(path, mode, **kwargs)

            def fd_chmod(fd, mode):
                if generated_inode is not None and os.fstat(fd).st_ino == generated_inode and not injected:
                    replace_stage_name()
                return original_fchmod(fd, mode)

            with mock.patch.object(loader.ssh_keys, "KEYGEN", fake_keygen), \
                 mock.patch.object(loader.ssh_keys.subprocess, "run", side_effect=generate_staged_pair), \
                 mock.patch.object(loader.ssh_keys.os, "chmod", side_effect=path_chmod), \
                 mock.patch.object(loader.ssh_keys.os, "fchmod", side_effect=fd_chmod), \
                 mock.patch.object(loader, "_open_management_pair", side_effect=AssertionError("must reject before private open")) as open_pair, \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(loader.LoadError, "staged private|private key"):
                    loader.ensure_management_key(server_ssh, dry_run=False, allow_generation=True)
            open_pair.assert_not_called()
            self.assertTrue(injected, "the stage-private mode boundary must be exercised")
            outside_after = outside.stat()
            self.assertEqual(
                (outside_before.st_dev, outside_before.st_ino, outside_before.st_size,
                 outside_before.st_mode & 0o777, outside_before.st_mtime_ns),
                (outside_after.st_dev, outside_after.st_ino, outside_after.st_size,
                 outside_after.st_mode & 0o777, outside_after.st_mtime_ns),
            )
            self.assertEqual(b"synthetic-foreign-private", outside.read_bytes())
            self.assertEqual(b"synthetic-generated-private", held_original.read_bytes())
            self.assertFalse((server_ssh / "id_ed25519").exists())
            self.assertFalse((server_ssh / "id_ed25519.pub").exists())
            self.assertEqual([], list(server_ssh.glob(".ssh-key-prep-*")))
            for path, (inode, data) in project_before.items():
                self.assertEqual((inode, data), (path.stat().st_ino, path.read_bytes()))

    def test_setup_then_load_rejects_staged_public_chmod_and_link_rebind(self):
        """Two real scripts cannot promote an external management public key."""
        setup = load_script("r16_public_rebind_setup", SETUP_PATH)
        loader = load_script("r16_public_rebind_load", LOAD_PATH)
        for at_mode_update in (True, False):
            with self.subTest(at_mode_update=at_mode_update), \
                 tempfile.TemporaryDirectory(prefix="r16-public-rebind-workflow-") as temporary:
                root = Path(temporary).resolve()
                laptop_home = root / "laptop-home"
                laptop_ssh = laptop_home / ".ssh"
                laptop_ssh.mkdir(parents=True, mode=0o700)
                laptop_key = public_line("ssh-ed25519", 159, "operator@laptop")
                (laptop_ssh / "id_ed25519.pub").write_bytes(laptop_key)
                server_ssh = root / "server-home/.ssh"
                server_ssh.mkdir(parents=True, mode=0o700)
                management = public_line("ssh-ed25519", 160, "root@management-server")
                foreign = public_line("ssh-ed25519", 161, "foreign-server")
                project = project_with_marker(root / "project", b"", management)
                with mock.patch.dict(os.environ, {"HOME": str(laptop_home)}), \
                     mock.patch.object(setup, "_DRY_RUN", False), \
                     redirect_stdout(io.StringIO()):
                    setup._prepare_laptop_public_key(project)
                laptop = project / "laptop.pub"
                self.assertEqual(laptop_key, laptop.read_bytes())
                project_before = {
                    path: (path.stat().st_ino, path.read_bytes())
                    for path in (laptop, project / "mgmt-server.pub")
                }
                fake_keygen = root / "ssh-keygen"
                fake_keygen.write_bytes(b"synthetic-only-keygen-fixture")
                outside = root / "outside-public-sentinel"
                outside.write_bytes(foreign)
                outside.chmod(0o600 if at_mode_update else 0o644)
                outside_before = outside.stat()
                held_original = root / "held-generated-public"
                public = server_ssh / "id_ed25519.pub"
                staged_public = None
                generated_inode = None
                injected = False
                original_chmod = os.chmod
                original_fchmod = os.fchmod
                original_link = os.link

                def generate_staged_pair(argv, **kwargs):
                    nonlocal staged_public, generated_inode
                    staged_private = Path(argv[argv.index("-f") + 1])
                    self.assertEqual(str(fake_keygen), argv[0])
                    staged_private.write_bytes(b"synthetic-generated-private")
                    staged_public = staged_private.with_suffix(".pub")
                    staged_public.write_bytes(management)
                    generated_inode = staged_public.stat().st_ino
                    return SimpleNamespace(returncode=0)

                def replace_stage_name():
                    nonlocal injected
                    self.assertFalse(injected)
                    self.assertIsNotNone(staged_public)
                    staged_public.rename(held_original)
                    original_link(outside, staged_public)
                    injected = True

                def path_chmod(path, mode, **kwargs):
                    if at_mode_update and Path(path) == staged_public and not injected:
                        replace_stage_name()
                    return original_chmod(path, mode, **kwargs)

                def fd_chmod(fd, mode):
                    if (at_mode_update and generated_inode is not None
                            and os.fstat(fd).st_ino == generated_inode and not injected):
                        replace_stage_name()
                    return original_fchmod(fd, mode)

                def link_at_publish(source, destination, **kwargs):
                    if not at_mode_update and Path(destination) == public and not injected:
                        replace_stage_name()
                    return original_link(source, destination, **kwargs)

                rejected = False
                with mock.patch.object(loader.ssh_keys, "KEYGEN", fake_keygen), \
                     mock.patch.object(loader.ssh_keys.subprocess, "run", side_effect=generate_staged_pair), \
                     mock.patch.object(loader.ssh_keys.os, "chmod", side_effect=path_chmod), \
                     mock.patch.object(loader.ssh_keys.os, "fchmod", side_effect=fd_chmod), \
                     mock.patch.object(loader.ssh_keys.os, "link", side_effect=link_at_publish), \
                     mock.patch.object(loader, "_open_management_pair", side_effect=AssertionError("must reject before private open")) as open_pair, \
                     redirect_stdout(io.StringIO()):
                    try:
                        loader.ensure_management_key(
                            server_ssh, dry_run=False, allow_generation=True,
                        )
                    except loader.LoadError as exc:
                        self.assertRegex(str(exc), "staged public|public key")
                        rejected = True
                open_pair.assert_not_called()
                self.assertTrue(injected, "the public-key mode/link boundary must be exercised")
                outside_after = outside.stat()
                self.assertEqual(
                    (outside_before.st_dev, outside_before.st_ino, outside_before.st_size,
                     outside_before.st_mode & 0o777, outside_before.st_mtime_ns),
                    (outside_after.st_dev, outside_after.st_ino, outside_after.st_size,
                     outside_after.st_mode & 0o777, outside_after.st_mtime_ns),
                )
                self.assertEqual(foreign, outside.read_bytes())
                self.assertTrue(rejected, "a foreign management key must not be published")
                self.assertEqual(management, held_original.read_bytes())
                self.assertFalse((server_ssh / "id_ed25519").exists())
                self.assertFalse(public.exists())
                self.assertEqual([], list(server_ssh.glob(".ssh-key-prep-*")))
                for path, (inode, data) in project_before.items():
                    self.assertEqual((inode, data), (path.stat().st_ino, path.read_bytes()))

    def test_darwin_sparse_setup_namespace_defaults_workstation_before_transaction(self):
        """Older embedding Namespace objects remain safe on Darwin."""
        setup = load_script("r16_darwin_sparse_setup", SETUP_PATH)
        args = argparse.Namespace(
            project="synthetic", status=False, list_projects=False,
            dry_run=True, auto_yes=False, force=False, strict=False,
            confirm_project_switch=False, create=False,
        )
        with mock.patch("platform.system", return_value="Darwin"), \
             mock.patch.object(setup, "_parse_args", return_value=args), \
             mock.patch.object(setup, "deployment_lock", return_value=mock.MagicMock()), \
             mock.patch.object(setup, "_main_locked", return_value=0) as transaction:
            self.assertEqual(0, setup.main([]))
        self.assertEqual("workstation", args.host_role)
        transaction.assert_called_once_with(args)

    def test_linux_setup_create_without_role_stops_before_project_creation(self):
        """Direct setup has no authority to infer a Linux host role."""
        setup = load_script("r16_ambiguous_linux_create_setup", SETUP_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-linux-create-role-") as temporary:
            root = Path(temporary).resolve()
            target = root / "new-project"
            output = io.StringIO()
            with mock.patch("platform.system", return_value="Linux"), \
                 mock.patch.object(setup, "HERE", str(root)), \
                 mock.patch.object(setup, "HTTP_BASE", str(root)), \
                 mock.patch.object(setup, "deployment_lock", return_value=mock.MagicMock()), \
                 mock.patch.object(setup, "_initialize_project_from_template") as template, \
                 mock.patch.object(setup, "_prepare_laptop_public_key") as key_writer, \
                 redirect_stdout(output):
                result = setup.main(["--create", str(target)])
            self.assertEqual(1, result)
            self.assertRegex(output.getvalue(), "role|角色|身份")
            self.assertFalse(target.exists())
            template.assert_not_called()
            key_writer.assert_not_called()

    def test_linux_workstation_setup_does_not_quiesce_server_monitors(self):
        """A declared workstation can prepare config without server actions."""
        setup = load_script("r16_linux_workstation_setup", SETUP_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-workstation-monitor-") as temporary:
            root = Path(temporary).resolve()
            project = root / "project"
            project.mkdir(mode=0o700)
            (project / "01-global.yaml").write_text(
                "common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n"
                "    ztp:\n      status: disabled\n", encoding="utf-8",
            )
            (project / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
            )
            with mock.patch("platform.system", return_value="Linux"), \
                 mock.patch.object(setup, "HERE", str(root)), \
                 mock.patch.object(setup, "HTTP_BASE", str(root)), \
                 mock.patch.object(setup, "deployment_lock", return_value=mock.MagicMock()), \
                 mock.patch.object(setup, "require_project_eligible"), \
                 mock.patch.object(setup, "stop_native_ztp_monitors") as stop, \
                 mock.patch.object(setup, "setup") as setup_transaction, \
                 redirect_stdout(io.StringIO()):
                result = setup.main(["--host-role=workstation", str(project)])
            self.assertEqual(0, result)
            stop.assert_not_called()
            setup_transaction.assert_called_once_with(str(project))

    @unittest.skipUnless(Path("/usr/bin/ssh-keygen").is_file(),
                         "requires pinned synthetic Ed25519 key generator")
    def test_ambiguous_linux_load_stops_before_key_write_or_delegated_setup(self):
        """Real Linux-shaped load→setup must not infer server role from OS.

        All inputs are private synthetic fixtures; unrelated generation and
        service stages are stopped before they can act. No role is declared.
        A remote HTTP root/listener makes service readiness false, but that
        fact alone is not used to call this host a laptop either.
        """
        loader = load_script("r16_ambiguous_linux_main_load", LOAD_PATH)
        setup = load_script("r16_ambiguous_linux_main_setup", SETUP_PATH)

        class StopAfterKeyBoundary(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="r16-ambiguous-linux-main-") as temporary:
            root = Path(temporary).resolve()
            (root / "infra").mkdir(mode=0o700)
            home = root / "synthetic-home"
            ssh = home / ".ssh"
            ssh.mkdir(parents=True, mode=0o700)
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                 "-C", "synthetic@ambiguous", "-f", str(ssh / "id_ed25519")],
                check=True, capture_output=True,
            )
            project = project_with_marker(
                root / "project", public_line("ssh-ed25519", 112, "laptop"), b"",
            )
            for name in (
                "01-global.yaml", "02-devices_config.csv",
                "02-dhcp-subnet_config.csv", "p2p.xlsx",
            ):
                (project / name).write_bytes(name.encode("ascii") + b"\n")
            laptop = project / "laptop.pub"
            management = project / "mgmt-server.pub"
            before = {
                path: (hashlib.sha256(path.read_bytes()).hexdigest(),
                       path.stat().st_dev, path.stat().st_ino,
                       path.stat().st_mtime_ns)
                for path in (laptop, management)
            }
            settings = SimpleNamespace(
                schema_version=1, http_root=Path("/remote-management-root"),
                http_listener_ips=("198.51.100.77",),
                http_address="198.51.100.77", http_enabled=True,
                dhcp_enabled=False,
            )
            reached: list[Path] = []
            child_modes: list[str | None] = []

            def run_real_setup(command, **kwargs):
                reached.append(Path(command[1]).resolve())
                child_env = kwargs.get("env") or {}
                child_modes.append(child_env.get("HTTP_SETUP_KEY_MODE"))
                with mock.patch.dict(os.environ, child_env, clear=True):
                    setup.main(command[2:])
                return subprocess.CompletedProcess(command, 0)

            lock_path = root / ".deployment.lock"
            lock_path.touch(mode=0o600)
            parent_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
            fcntl.flock(parent_fd, fcntl.LOCK_EX)
            child_fd = os.dup(parent_fd)
            try:
                with ExitStack() as stack:
                    stack.enter_context(mock.patch.dict(os.environ, {"HOME": str(home)}))
                    stack.enter_context(mock.patch.object(loader, "runtime_os", return_value="Linux"))
                    stack.enter_context(mock.patch.object(
                        loader, "service_runtime_backend",
                        return_value=SimpleNamespace(name="systemd"),
                    ))
                    stack.enter_context(mock.patch.object(loader, "stop_native_ztp_monitors"))
                    stack.enter_context(mock.patch.object(loader, "acquire_deployment_lock", return_value=child_fd))
                    stack.enter_context(mock.patch.object(loader, "release_deployment_lock"))
                    stack.enter_context(mock.patch.object(loader, "resolve_project", return_value=project))
                    stack.enter_context(mock.patch.object(loader, "sync_marker_present", return_value=False))
                    stack.enter_context(mock.patch.object(loader, "initialize_from_template"))
                    stack.enter_context(mock.patch.object(loader, "_load_global_document", return_value={}))
                    stack.enter_context(mock.patch.object(loader, "load_global", return_value=settings))
                    stack.enter_context(mock.patch.object(loader, "find_placeholder_password_sections", return_value=()))
                    stack.enter_context(mock.patch.object(loader, "apply_subnet_service_ips", return_value=settings))
                    stack.enter_context(mock.patch.object(loader, "load_device_types", return_value=frozenset()))
                    stack.enter_context(mock.patch.object(loader, "select_p2p", return_value=project / "p2p.xlsx"))
                    stack.enter_context(mock.patch.object(loader, "validate_subnet_file"))
                    stack.enter_context(mock.patch.object(loader, "project_air_topology_policy", return_value=None))
                    stack.enter_context(mock.patch.object(loader, "project_mini_air_devices", return_value=(None, None)))
                    stack.enter_context(mock.patch.object(loader, "validate_shared_artifact_receipts"))
                    stack.enter_context(mock.patch.object(loader, "local_ipv4_addresses", return_value={"127.0.0.1"}))
                    stack.enter_context(mock.patch.object(loader, "active_project", return_value=None))
                    stack.enter_context(mock.patch.object(loader, "_run_subprocess", side_effect=run_real_setup))
                    stack.enter_context(mock.patch.object(setup, "HTTP_BASE", str(root)))
                    stack.enter_context(mock.patch.dict(
                        setup.deployment_lock.__globals__,
                        {"assert_writer_allowed": lambda **_kw: None},
                    ))
                    stack.enter_context(mock.patch.object(setup, "stop_native_ztp_monitors"))
                    stack.enter_context(mock.patch.object(setup, "_initialize_project_from_template"))
                    stack.enter_context(mock.patch.object(
                        setup, "_select_p2p_source", side_effect=StopAfterKeyBoundary,
                    ))
                    stack.enter_context(redirect_stdout(io.StringIO()))
                    stack.enter_context(redirect_stderr(io.StringIO()))
                    result = loader.main([
                        str(project), "--no-upgrade", "--skip-infra",
                        "--ssh-dir", str(ssh),
                    ])
            finally:
                try:
                    os.close(child_fd)
                except OSError:
                    pass  # real setup may close its inherited same-process copy.
                fcntl.flock(parent_fd, fcntl.LOCK_UN)
                os.close(parent_fd)

            self.assertEqual(1, result, "ambiguous Linux role must stop visibly")
            with self.subTest("no project public-key write"):
                for path in (laptop, management):
                    self.assertEqual(before[path], (
                        hashlib.sha256(path.read_bytes()).hexdigest(),
                        path.stat().st_dev, path.stat().st_ino,
                        path.stat().st_mtime_ns,
                    ))
            with self.subTest("no server-delegated setup child"):
                self.assertEqual([], reached)
                self.assertEqual([], child_modes)

    def test_true_server_internal_delegation_is_not_defined_by_ip_readiness(self):
        """A held-lock server-role call remains server-role if its IP is down.

        This calibrates an already trusted internal role boundary, not a new
        CLI/host-role carrier. The future role resolver must not use this
        service-readiness failure to select the laptop path.
        """
        loader = load_script("r16_down_ip_server_load", LOAD_PATH)
        setup = load_script("r16_down_ip_server_setup", SETUP_PATH)

        class StopAfterKeyBoundary(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="r16-down-ip-server-") as temporary:
            root = Path(temporary).resolve()
            (root / "infra").mkdir(mode=0o700)
            project = project_with_marker(
                root / "project", public_line("ssh-ed25519", 113, "laptop"),
                public_line("ssh-ed25519", 114, "server"),
            )
            before = {
                name: (project / name).read_bytes()
                for name in ("laptop.pub", "mgmt-server.pub")
            }
            settings = SimpleNamespace(
                http_root=Path("/remote-management-root"),
                http_listener_ips=("198.51.100.77",),
                http_address="198.51.100.77", http_enabled=True,
                dhcp_enabled=False,
            )
            with mock.patch.object(loader, "local_ipv4_addresses", return_value={"127.0.0.1"}), \
                 redirect_stdout(io.StringIO()):
                self.assertFalse(loader.validate_management_host(settings, dry_run=True))

            modes: list[str | None] = []

            def run_real_setup(command, **kwargs):
                child_env = kwargs.get("env") or {}
                modes.append(child_env.get("HTTP_SETUP_KEY_MODE"))
                with mock.patch.dict(os.environ, child_env, clear=True):
                    setup.main(command[2:])

            lock_path = root / ".deployment.lock"
            lock_path.touch(mode=0o600)
            parent_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
            fcntl.flock(parent_fd, fcntl.LOCK_EX)
            child_fd = os.dup(parent_fd)
            try:
                with mock.patch.object(loader, "_run_subprocess", side_effect=run_real_setup), \
                     mock.patch("platform.system", return_value="Linux"), \
                     mock.patch.object(setup, "HTTP_BASE", str(root)), \
                     mock.patch.object(setup, "HERE", str(root)), \
                     mock.patch.dict(
                         setup.deployment_lock.__globals__,
                         {"assert_writer_allowed": lambda **_kw: None},
                     ), \
                     mock.patch.object(setup, "stop_native_ztp_monitors"), \
                     mock.patch.object(setup, "_initialize_project_from_template"), \
                     mock.patch.object(setup, "_select_p2p_source", side_effect=StopAfterKeyBoundary), \
                     redirect_stdout(io.StringIO()):
                    with self.assertRaises(StopAfterKeyBoundary):
                        loader.run(
                            [sys.executable, str(SETUP_PATH), "-y",
                             "--confirm-project-switch", "--host-role=management-server",
                             str(project)],
                            inherited_lock_descriptor=child_fd,
                            setup_key_context=True,
                        )
            finally:
                try:
                    os.close(child_fd)
                except OSError:
                    pass  # real setup may close its inherited same-process copy.
                fcntl.flock(parent_fd, fcntl.LOCK_UN)
                os.close(parent_fd)
            self.assertEqual(["server-delegated"], modes)
            for name, payload in before.items():
                self.assertEqual(payload, (project / name).read_bytes())

    @unittest.skipUnless(Path("/usr/bin/ssh-keygen").is_file(),
                         "requires pinned synthetic Ed25519 key generator")
    def test_laptop_setup_then_server_load_rejects_foreign_real_management_key(self):
        """Two actual scripts cannot publish an unknown valid management identity."""
        setup = load_script("r16_no_touch_workflow_setup", SETUP_PATH)
        loader = load_script("r16_no_touch_workflow_load", LOAD_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-no-touch-workflow-") as temporary:
            root = Path(temporary).resolve()
            laptop_home = root / "laptop-home"
            laptop_ssh = laptop_home / ".ssh"
            laptop_ssh.mkdir(parents=True, mode=0o700)
            laptop_key = public_line("ssh-ed25519", 105, "laptop")
            (laptop_ssh / "id_ed25519.pub").write_bytes(laptop_key)
            server_ssh = root / "server-home/.ssh"
            server_ssh.mkdir(parents=True, mode=0o700)
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                 "-C", "root@management-server", "-f", str(server_ssh / "id_ed25519")],
                check=True, capture_output=True,
            )
            (server_ssh / "id_ed25519.pub").chmod(0o644)
            self.assertEqual(0o644, stat.S_IMODE((server_ssh / "id_ed25519.pub").stat().st_mode))
            stale_management = public_line("ssh-ed25519", 106, "foreign-server")
            project = project_with_marker(root / "project", b"", stale_management)
            laptop = project / "laptop.pub"
            management = project / "mgmt-server.pub"
            with mock.patch.dict(os.environ, {"HOME": str(laptop_home)}), \
                 mock.patch.object(setup, "_DRY_RUN", False), \
                 redirect_stdout(io.StringIO()):
                setup._prepare_laptop_public_key(project)
            self.assertEqual(laptop_key, laptop.read_bytes())
            before = {path: path.stat() for path in (laptop, management)}
            narration = io.StringIO()
            with mock.patch.dict(os.environ, {"HOME": str(server_ssh.parent)}), \
                 mock.patch.object(loader, "_run_subprocess", side_effect=AssertionError("setup child may not run")) as child, \
                 redirect_stdout(narration):
                with self.assertRaises(loader.LoadError):
                    loader.prepare_pubkeys(
                        project, ssh_dir=server_ssh, dry_run=False,
                        inject_management_key=True,
                        allow_management_key_generation=False,
                    )
            child.assert_not_called()
            for path, contents in ((laptop, laptop_key), (management, stale_management)):
                after = path.stat()
                self.assertEqual(contents, path.read_bytes())
                self.assertEqual((before[path].st_dev, before[path].st_ino, before[path].st_size),
                                 (after.st_dev, after.st_ino, after.st_size))
            self.assertIn("mgmt-server.pub", narration.getvalue())
            self.assertIn("mismatch", narration.getvalue().casefold())

    def test_macos_load_main_reaches_real_setup_with_two_empty_template_keys(self):
        """Real load prevalidation precedes the real setup child's laptop key bind.

        An explicit synthetic stop at P2P selection keeps this two-script test
        away from links, services, generation, and any production environment.
        """
        loader = load_script("r16_macos_empty_main_load", LOAD_PATH)
        setup = load_script("r16_macos_empty_main_setup", SETUP_PATH)

        class StopAfterKeyPreparation(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="r16-macos-empty-main-") as temporary:
            root = Path(temporary).resolve()
            (root / "infra").mkdir(mode=0o700)
            home = root / "laptop-home"
            ssh = home / ".ssh"
            ssh.mkdir(parents=True, mode=0o700)
            host_key = public_line("ssh-ed25519", 87, "operator-laptop")
            (ssh / "id_ed25519.pub").write_bytes(host_key)
            project = project_with_marker(root / "project", b"", b"")
            # Keep the fixture's R22-valid global/subnet inputs intact; only
            # these unrelated loader placeholders are deliberately inert.
            for name in ("02-devices_config.csv", "p2p.xlsx"):
                (project / name).write_bytes(name.encode("ascii") + b"\n")
            laptop = project / "laptop.pub"
            management = project / "mgmt-server.pub"
            before = {
                path: (path.stat().st_dev, path.stat().st_ino, path.stat().st_mtime_ns)
                for path in (laptop, management)
            }
            settings = SimpleNamespace(schema_version=1, versions={})
            reached: list[Path] = []

            def run_real_setup(command, **kwargs):
                reached.append(Path(command[1]).resolve())
                self.assertEqual(SETUP_PATH, reached[-1])
                child_env = kwargs.get("env") or {}
                self.assertNotEqual("server-delegated", child_env.get("HTTP_SETUP_KEY_MODE"))
                # The real loader must leave both placeholders unchanged until
                # the real setup child makes its authorized HOME selection.
                self.assertEqual(b"", laptop.read_bytes())
                self.assertEqual(b"", management.read_bytes())
                for path in (laptop, management):
                    self.assertEqual(before[path], (
                        path.stat().st_dev, path.stat().st_ino, path.stat().st_mtime_ns,
                    ))
                with mock.patch.dict(os.environ, child_env, clear=True):
                    setup.main(command[2:])
                return subprocess.CompletedProcess(command, 0)

            with ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, {"HOME": str(home)}))
                stack.enter_context(mock.patch.object(loader, "runtime_os", return_value="Darwin"))
                stack.enter_context(mock.patch.object(loader, "print_macos_client_requirements"))
                stack.enter_context(mock.patch.object(loader, "validate_macos_client_requirements"))
                stack.enter_context(mock.patch.object(loader, "supports_local_ztp_services", return_value=False))
                stack.enter_context(mock.patch.object(loader, "acquire_deployment_lock", return_value=None))
                stack.enter_context(mock.patch.object(loader, "release_deployment_lock"))
                stack.enter_context(mock.patch.object(loader, "resolve_project", return_value=project))
                stack.enter_context(mock.patch.object(loader, "sync_marker_present", return_value=False))
                stack.enter_context(mock.patch.object(loader, "initialize_from_template"))
                stack.enter_context(mock.patch.object(loader, "_load_global_document", return_value={}))
                stack.enter_context(mock.patch.object(loader, "load_global", return_value=settings))
                stack.enter_context(mock.patch.object(loader, "find_placeholder_password_sections", return_value=()))
                stack.enter_context(mock.patch.object(loader, "apply_subnet_service_ips", return_value=settings))
                stack.enter_context(mock.patch.object(loader, "load_device_types", return_value=frozenset()))
                stack.enter_context(mock.patch.object(loader, "select_p2p", return_value=project / "p2p.xlsx"))
                stack.enter_context(mock.patch.object(loader, "validate_subnet_file"))
                stack.enter_context(mock.patch.object(loader, "project_air_topology_policy", return_value=None))
                stack.enter_context(mock.patch.object(loader, "project_mini_air_devices", return_value=(None, None)))
                stack.enter_context(mock.patch.object(loader, "validate_shared_artifact_receipts"))
                stack.enter_context(mock.patch.object(loader, "ensure_management_key", side_effect=AssertionError("not a laptop key")))
                stack.enter_context(mock.patch.object(loader, "active_project", return_value=None))
                stack.enter_context(mock.patch.object(loader, "_run_subprocess", side_effect=run_real_setup))
                stack.enter_context(mock.patch.object(setup, "HTTP_BASE", str(root)))
                stack.enter_context(mock.patch.object(setup, "HERE", str(root)))
                stack.enter_context(mock.patch.dict(setup.deployment_lock.__globals__, {"assert_writer_allowed": lambda **_kw: None}))
                stack.enter_context(mock.patch.object(setup, "stop_native_ztp_monitors"))
                stack.enter_context(mock.patch.object(setup, "_initialize_project_from_template"))
                stack.enter_context(mock.patch.object(
                    setup, "_select_p2p_source",
                    side_effect=stop_at_real_p2p_selection(StopAfterKeyPreparation, project / "p2p.xlsx"),
                ))
                # Step 1's input validation is not this test's subject (R-016 §4.2 order, D4).
                stack.enter_context(mock.patch.object(setup, "_validate_project", return_value=True))
                stack.enter_context(redirect_stdout(io.StringIO()))
                stack.enter_context(redirect_stderr(io.StringIO()))
                result = loader.main([str(project), "--no-upgrade"])

            self.assertEqual(1, result, "synthetic stop must be inside setup, not load prevalidation")
            self.assertEqual([SETUP_PATH], reached)
            self.assertEqual(host_key, laptop.read_bytes())
            self.assertEqual(b"", management.read_bytes())
            self.assertFalse((ssh / "id_ed25519").exists())

    def test_workstation_load_of_a_project_without_laptop_pub_passes_the_key_preflight(self):
        """review S1 (http dev 2026-11-08, 改法 (a)): nothing mocks the template completion.

        A workstation load of a project holding only 01, 02, the subnet table and the P2P -- no
        laptop.pub -- runs load's own template entry (setup's one completion on the real template), then
        its configuration-only key preflight, which runs before setup and accepts only an empty regular
        laptop.pub placeholder (11-load.py::_prepare_pubkeys_without_management_injection: "Only its
        explicitly named empty regular placeholder may be planned as a static key").  The v3.1.0 load
        (f741269) got that placeholder by copying the template's empty file; the preflight must pass
        again.  The run stops where load hands over to the setup child, which prepares the real key.
        """
        loader = load_script("r16_s1_workstation_load", LOAD_PATH)

        class StopAtSetupChild(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="r16-s1-workstation-") as temporary:
            root = Path(temporary).resolve()
            home = root / "laptop-home"
            (home / ".ssh").mkdir(parents=True, mode=0o700)
            project = root / "project"
            project.mkdir(mode=0o700)
            (project / "01-global.yaml").write_text(
                "common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n"
                "    ztp:\n      status: disabled\n", encoding="utf-8",
            )
            (project / "02-devices_config.csv").write_text("hostname,type\n", encoding="utf-8")
            (project / "02-dhcp-subnet_config.csv").write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,"
                "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
            )
            (project / "p2p.xlsx").write_bytes(b"p2p.xlsx\n")
            self.assertFalse(os.path.lexists(project / "laptop.pub"))
            real_preflight = loader._prepare_pubkeys_without_management_injection
            preflight: list[tuple] = []
            reached: list[Path] = []

            def observed_preflight(path, **kwargs):
                try:
                    selected = real_preflight(path, **kwargs)
                except loader.LoadError as exc:
                    preflight.append(("refused", str(exc)))
                    raise
                laptop = os.lstat(path / "laptop.pub")
                preflight.append((
                    "passed", [item.name for item in selected],
                    stat.S_ISREG(laptop.st_mode), laptop.st_size,
                ))
                return selected

            def stop_at_setup_child(command, **_kwargs):
                reached.append(Path(command[1]).resolve())
                raise StopAtSetupChild

            settings = SimpleNamespace(schema_version=1, versions={})
            with ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, {"HOME": str(home)}))
                stack.enter_context(mock.patch.object(loader, "runtime_os", return_value="Darwin"))
                stack.enter_context(mock.patch.object(loader, "print_macos_client_requirements"))
                stack.enter_context(mock.patch.object(loader, "validate_macos_client_requirements"))
                stack.enter_context(mock.patch.object(loader, "supports_local_ztp_services", return_value=False))
                stack.enter_context(mock.patch.object(loader, "acquire_deployment_lock", return_value=None))
                stack.enter_context(mock.patch.object(loader, "release_deployment_lock"))
                stack.enter_context(mock.patch.object(loader, "resolve_project", return_value=project))
                stack.enter_context(mock.patch.object(loader, "sync_marker_present", return_value=False))
                stack.enter_context(mock.patch.object(loader, "_load_global_document", return_value={}))
                stack.enter_context(mock.patch.object(loader, "load_global", return_value=settings))
                stack.enter_context(mock.patch.object(loader, "find_placeholder_password_sections", return_value=()))
                stack.enter_context(mock.patch.object(loader, "apply_subnet_service_ips", return_value=settings))
                stack.enter_context(mock.patch.object(loader, "load_device_types", return_value=frozenset()))
                stack.enter_context(mock.patch.object(loader, "select_p2p", return_value=project / "p2p.xlsx"))
                stack.enter_context(mock.patch.object(loader, "validate_subnet_file"))
                stack.enter_context(mock.patch.object(loader, "project_air_topology_policy", return_value=None))
                stack.enter_context(mock.patch.object(loader, "project_mini_air_devices", return_value=(None, None)))
                stack.enter_context(mock.patch.object(loader, "validate_shared_artifact_receipts"))
                stack.enter_context(mock.patch.object(loader, "ensure_management_key", side_effect=AssertionError("not a laptop key")))
                stack.enter_context(mock.patch.object(loader, "active_project", return_value=None))
                stack.enter_context(mock.patch.object(
                    loader, "_prepare_pubkeys_without_management_injection", side_effect=observed_preflight,
                ))
                stack.enter_context(mock.patch.object(loader, "_run_subprocess", side_effect=stop_at_setup_child))
                stack.enter_context(redirect_stdout(io.StringIO()))
                stack.enter_context(redirect_stderr(io.StringIO()))
                result = loader.main([str(project), "--no-upgrade"])

            self.assertEqual([("passed", ["laptop.pub", "mgmt-server.pub"], True, 0)], preflight)
            self.assertEqual([SETUP_PATH], reached, "load handed over to the setup child")
            self.assertEqual(1, result, "the synthetic stop is at the setup child")

    def test_config_only_laptop_load_leaves_empty_pub_for_real_setup_child(self):
        """Preflight is read-only; the real setup child prepares the laptop key."""
        loader = load_script("r16_config_only_load", LOAD_PATH)
        setup = load_script("r16_config_only_setup", SETUP_PATH)

        class StopAfterKeyPreparation(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="r16-config-only-load-") as temporary:
            root = Path(temporary).resolve()
            (root / "infra").mkdir(mode=0o700)
            home = root / "laptop-home"
            ssh = home / ".ssh"
            ssh.mkdir(parents=True, mode=0o700)
            laptop_key = public_line("ssh-ed25519", 85, "laptop")
            (ssh / "id_ed25519.pub").write_bytes(laptop_key)
            project = project_with_marker(root / "project", b"", b"")
            laptop_target = project / "laptop.pub"
            management_target = project / "mgmt-server.pub"
            laptop_before = laptop_target.stat()
            management_before = management_target.stat()
            invoked: list[Path] = []

            def run_real_setup(command, **kwargs):
                invoked.append(Path(command[1]).resolve())
                self.assertEqual(SETUP_PATH, invoked[-1])
                self.assertNotEqual(
                    "server-delegated",
                    (kwargs.get("env") or {}).get("HTTP_SETUP_KEY_MODE"),
                )
                with mock.patch.dict(os.environ, kwargs.get("env") or {}, clear=True):
                    setup.main(command[2:])

            with mock.patch.dict(os.environ, {"HOME": str(home)}), \
                 mock.patch.object(loader, "supports_local_ztp_services", return_value=False), \
                 mock.patch.object(loader, "_run_subprocess", side_effect=run_real_setup), \
                 mock.patch.object(setup, "HTTP_BASE", str(root)), \
                 mock.patch.object(setup, "HERE", str(root)), \
                 mock.patch.dict(setup.deployment_lock.__globals__, {"assert_writer_allowed": lambda **_kw: None}), \
                 mock.patch.object(setup, "stop_native_ztp_monitors"), \
                 mock.patch.object(setup, "_initialize_project_from_template"), \
                 mock.patch.object(setup, "_select_p2p_source",
                                   side_effect=stop_at_real_p2p_selection(StopAfterKeyPreparation,
                                                                          project / "p2p.xlsx")), \
                 mock.patch.object(setup, "_validate_project", return_value=True), \
                 redirect_stdout(io.StringIO()):
                selected = loader.prepare_pubkeys(
                    project, ssh_dir=ssh, dry_run=False,
                    inject_management_key=False,
                    allow_management_key_generation=False,
                )
                self.assertIn(laptop_target, selected)
                self.assertEqual(b"", laptop_target.read_bytes())
                self.assertEqual(b"", management_target.read_bytes())
                self.assertEqual(
                    (laptop_before.st_dev, laptop_before.st_ino, laptop_before.st_mtime_ns),
                    (laptop_target.stat().st_dev, laptop_target.stat().st_ino, laptop_target.stat().st_mtime_ns),
                )
                self.assertEqual(
                    (management_before.st_dev, management_before.st_ino, management_before.st_mtime_ns),
                    (management_target.stat().st_dev, management_target.stat().st_ino, management_target.stat().st_mtime_ns),
                )
                with self.assertRaises(StopAfterKeyPreparation):
                    loader.activate_project(
                        project, project / "p2p.xlsx", strict=False,
                        host_role="workstation",
                    )

            self.assertEqual([SETUP_PATH], invoked)
            self.assertEqual(laptop_key, laptop_target.read_bytes())
            self.assertEqual(b"", management_target.read_bytes())
            self.assertFalse((ssh / "id_ed25519").exists())

    def test_server_load_mismatch_refuses_before_setup_and_preserves_both_keys(self):
        """An unknown real management C stops server B before delegated setup.

        A/B/C are independently chosen synthetic inputs. The adjacent matched
        two-HOME test still proves the real load→setup child non-writer path.
        """
        loader = load_script("r16_two_home_mismatch_load", LOAD_PATH)
        setup = load_script("r16_two_home_mismatch_setup", SETUP_PATH)

        class StopAfterKeyPreparation(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="r16-two-home-mismatch-") as temporary:
            root = Path(temporary).resolve()
            (root / "infra").mkdir(mode=0o700)
            laptop_home = root / "laptop-home"
            server_home = root / "server-home"
            for home in (laptop_home, server_home):
                (home / ".ssh").mkdir(parents=True, mode=0o700)
            laptop_key = public_line("ssh-ed25519", 91, "laptop")
            stale_management_key = public_line("ssh-ed25519", 92, "old-server")
            (laptop_home / ".ssh/id_ed25519.pub").write_bytes(laptop_key)
            server_ssh = server_home / ".ssh"
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                 "root@management-server", "-f", str(server_ssh / "id_ed25519")],
                check=True, capture_output=True,
            )
            (server_ssh / "id_ed25519.pub").chmod(0o644)
            self.assertEqual(0o644, stat.S_IMODE((server_ssh / "id_ed25519.pub").stat().st_mode))
            server_key = (server_ssh / "id_ed25519.pub").read_bytes()
            self.assertNotEqual(laptop_key, server_key)
            self.assertNotEqual(stale_management_key, server_key)
            project = project_with_marker(
                root / "project", laptop_key, stale_management_key,
            )
            laptop_target = project / "laptop.pub"
            management_target = project / "mgmt-server.pub"
            laptop_before = laptop_target.stat()
            management_before = management_target.stat()
            output = io.StringIO()
            invoked: list[Path] = []
            child_environment: dict[str, str] = {}

            def run_real_setup(command, **kwargs):
                invoked.append(Path(command[1]).resolve())
                self.assertEqual(SETUP_PATH, invoked[-1])
                self.assertEqual((child_fd,), kwargs.get("pass_fds"))
                child_environment.update(kwargs.get("env") or {})
                self.assertEqual(str(child_fd), child_environment.get("HTTP_DEPLOYMENT_LOCK_FD"))
                with mock.patch.dict(os.environ, child_environment, clear=True):
                    setup.main(command[2:])

            lock_path = root / ".deployment.lock"
            lock_path.touch(mode=0o600)
            parent_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
            fcntl.flock(parent_fd, fcntl.LOCK_EX)
            child_fd = os.dup(parent_fd)
            try:
                with mock.patch.dict(os.environ, {"HOME": str(server_home)}), \
                     mock.patch.object(loader, "active_project", return_value=None), \
                     mock.patch.object(loader, "supports_local_ztp_services", return_value=True), \
                     mock.patch.object(loader, "_run_subprocess", side_effect=run_real_setup), \
                     mock.patch.object(setup, "HTTP_BASE", str(root)), \
                     mock.patch.dict(setup.deployment_lock.__globals__, {"assert_writer_allowed": lambda **_kw: None}), \
                     mock.patch.object(setup, "stop_native_ztp_monitors"), \
                     mock.patch.object(setup, "_initialize_project_from_template"), \
                     mock.patch.object(setup, "_prepare_laptop_public_key", side_effect=AssertionError("server HOME cannot prepare laptop.pub")) as laptop_preparation, \
                     mock.patch.object(setup, "_select_p2p_source", side_effect=StopAfterKeyPreparation), \
                     redirect_stdout(output):
                    with self.assertRaisesRegex(loader.LoadError, "management public key mismatch"):
                        loader.prepare_pubkeys(
                            project, ssh_dir=server_ssh, dry_run=False,
                            inject_management_key=True,
                            allow_management_key_generation=False,
                        )
                    self.assertEqual(laptop_key, laptop_target.read_bytes())
                    self.assertEqual(
                        (laptop_before.st_dev, laptop_before.st_ino),
                        (laptop_target.stat().st_dev, laptop_target.stat().st_ino),
                    )
                laptop_preparation.assert_not_called()
            finally:
                try:
                    os.close(child_fd)
                except OSError:
                    pass  # setup closed its inherited child copy.
                fcntl.flock(parent_fd, fcntl.LOCK_UN)
                os.close(parent_fd)

            self.assertEqual([], invoked)
            self.assertEqual({}, child_environment)
            self.assertEqual(laptop_key, laptop_target.read_bytes())
            self.assertEqual(
                (laptop_before.st_dev, laptop_before.st_ino),
                (laptop_target.stat().st_dev, laptop_target.stat().st_ino),
            )
            self.assertEqual(stale_management_key, management_target.read_bytes())
            self.assertEqual(
                (management_before.st_dev, management_before.st_ino),
                (management_target.stat().st_dev, management_target.stat().st_ino),
            )
            self.assertIn(str(server_ssh / "id_ed25519.pub"), output.getvalue())
            self.assertIn(fingerprint(stale_management_key), output.getvalue())
            self.assertIn(fingerprint(server_key), output.getvalue())
            self.assertFalse((laptop_home / ".ssh/id_ed25519").exists())

    def test_server_load_setup_does_not_rebind_laptop_key_from_server_home(self):
        """A server's setup child cannot turn its own HOME key into laptop.pub."""
        loader = load_script("r16_two_home_load", LOAD_PATH)
        setup = load_script("r16_two_home_setup", SETUP_PATH)

        class StopAfterKeyPreparation(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="r16-two-home-") as temporary:
            root = Path(temporary).resolve()
            (root / "infra").mkdir(mode=0o700)
            laptop_home = root / "laptop-home"
            server_home = root / "server-home"
            for home in (laptop_home, server_home):
                (home / ".ssh").mkdir(parents=True, mode=0o700)
            laptop_key = public_line("ssh-ed25519", 81, "laptop")
            server_key = public_line("ssh-ed25519", 82, "server")
            (laptop_home / ".ssh/id_ed25519.pub").write_bytes(laptop_key)
            (server_home / ".ssh/id_ed25519.pub").write_bytes(server_key)
            project = project_with_marker(root / "project", laptop_key, server_key)
            laptop_target = project / "laptop.pub"
            management_target = project / "mgmt-server.pub"
            laptop_identity = (laptop_target.stat().st_dev, laptop_target.stat().st_ino)
            management_identity = (management_target.stat().st_dev, management_target.stat().st_ino)
            invoked: list[Path] = []
            child_environment: dict[str, str] = {}

            def run_real_setup(command, **kwargs):
                invoked.append(Path(command[1]).resolve())
                self.assertEqual(SETUP_PATH, invoked[-1])
                self.assertEqual((child_fd,), kwargs.get("pass_fds"))
                child_environment.update(kwargs.get("env") or {})
                self.assertEqual(str(child_fd), child_environment.get("HTTP_DEPLOYMENT_LOCK_FD"))
                with mock.patch.dict(os.environ, child_environment, clear=True):
                    setup.main(command[2:])

            # Keep a real private lock FD, run real load.run's env/pass_fds
            # construction, and enter real setup.main; only the process launch
            # is bridged in-memory so links, services and production stay inert.
            lock_path = root / ".deployment.lock"
            lock_path.touch(mode=0o600)
            parent_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
            fcntl.flock(parent_fd, fcntl.LOCK_EX)
            child_fd = os.dup(parent_fd)
            try:
                with mock.patch.dict(os.environ, {"HOME": str(server_home)}), \
                     mock.patch("platform.system", return_value="Linux"), \
                     mock.patch.object(loader, "active_project", return_value=None), \
                     mock.patch.object(loader, "supports_local_ztp_services", return_value=True), \
                     mock.patch.object(loader, "_run_subprocess", side_effect=run_real_setup), \
                     mock.patch.object(setup, "HTTP_BASE", str(root)), \
                     mock.patch.object(setup, "HERE", str(root)), \
                     mock.patch.dict(setup.deployment_lock.__globals__, {"assert_writer_allowed": lambda **_kw: None}), \
                     mock.patch.object(setup, "stop_native_ztp_monitors"), \
                     mock.patch.object(setup, "_initialize_project_from_template"), \
                     mock.patch.object(setup, "_select_p2p_source", side_effect=StopAfterKeyPreparation), \
                     redirect_stdout(io.StringIO()):
                    with self.assertRaises(StopAfterKeyPreparation):
                        loader.activate_project(
                            project, project / "p2p.xlsx", strict=False,
                            deployment_lock_descriptor=child_fd,
                            host_role="management-server",
                        )
            finally:
                try:
                    os.close(child_fd)
                except OSError:
                    pass  # setup closed its inherited child copy.
                fcntl.flock(parent_fd, fcntl.LOCK_UN)
                os.close(parent_fd)

            self.assertEqual([SETUP_PATH], invoked)
            self.assertEqual(laptop_key, laptop_target.read_bytes())
            self.assertEqual(laptop_identity, (laptop_target.stat().st_dev, laptop_target.stat().st_ino))
            self.assertEqual(server_key, management_target.read_bytes())
            self.assertEqual(management_identity, (management_target.stat().st_dev, management_target.stat().st_ino))
            self.assertFalse((laptop_home / ".ssh/id_ed25519").exists())
            self.assertFalse((server_home / ".ssh/id_ed25519").exists())
            self.assertEqual("server-delegated", child_environment.get("HTTP_SETUP_KEY_MODE"))

    def test_setup_create_does_not_copy_template_when_host_pair_is_incomplete(self):
        setup = load_script("r16_setup_incomplete_host", SETUP_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-setup-incomplete-") as temporary:
            root = Path(temporary).resolve()
            home = root / "home"
            ssh = home / ".ssh"
            ssh.mkdir(parents=True, mode=0o700)
            private = ssh / "id_ed25519"
            private.write_bytes(b"private-sentinel")
            private.chmod(0o600)
            template = root / "template"
            template.mkdir()
            (template / "laptop.pub").write_bytes(public_line("ssh-ed25519", 43, "template"))
            project = root / "new-project"
            args = argparse.Namespace(project=str(project), create=True,
                                      csv_dir=None, p2p_file=None)
            with mock.patch.dict(os.environ, {"HOME": str(home)}), \
                 mock.patch.object(setup, "TEMPLATE_DIR", str(template)), \
                 mock.patch.object(setup, "HERE", str(root)), \
                 mock.patch.object(setup, "_DRY_RUN", False), \
                 redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit):
                    setup._main_locked(args)
            self.assertFalse((project / "laptop.pub").exists())
            self.assertEqual(b"private-sentinel", private.read_bytes())
            self.assertFalse((ssh / "id_ed25519.pub").exists())

    def test_load_preserves_legacy_static_ecdsa_and_security_key_identity(self):
        loader = load_script("r16_load_static_types", LOAD_PATH)
        static_keys = (
            extended_public_line(b"ecdsa-sha2-nistp256", b"nistp256", b"\x04" + b"\x11" * 64),
            extended_public_line(b"sk-ssh-ed25519@openssh.com", b"\x22" * 32, b"ssh:fixture"),
            extended_public_line(b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", b"\x04" + b"\x33" * 64, b"ssh:fixture"),
        )
        with tempfile.TemporaryDirectory(prefix="r16-static-types-") as temporary:
            root = Path(temporary).resolve()
            service = root / "service-ssh"
            service.mkdir(mode=0o700)
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                 "root@management-server", "-f", str(service / "id_ed25519")],
                check=True, capture_output=True,
            )
            (service / "id_ed25519.pub").chmod(0o644)
            self.assertEqual(0o644, stat.S_IMODE((service / "id_ed25519.pub").stat().st_mode))
            for index, static_key in enumerate(static_keys):
                with self.subTest(key_type=static_key.split(b" ", 1)[0]):
                    project = project_with_marker(root / f"project-{index}", static_key, b"")
                    result = loader.prepare_pubkeys(
                        project, ssh_dir=service, dry_run=False,
                        inject_management_key=True, allow_management_key_generation=False,
                    )
                    self.assertIn(project / "laptop.pub", result)
                    self.assertEqual(static_key, (project / "laptop.pub").read_bytes())

    def test_setup_create_uses_laptop_public_key_not_template_material(self):
        setup = load_script("r16_setup_create", SETUP_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-setup-") as temporary:
            root = Path(temporary).resolve()
            home = root / "home"
            ssh = home / ".ssh"
            ssh.mkdir(parents=True, mode=0o700)
            host_public = public_line("ssh-rsa", 41, "host-rsa-public-only")
            (ssh / "id_rsa.pub").write_bytes(host_public)
            self.assertFalse((ssh / "id_rsa").exists())
            template = root / "template"
            template.mkdir()
            # A stale, nonempty template key must not become a project's laptop key.
            (template / "laptop.pub").write_bytes(public_line("ssh-ed25519", 42, "template"))
            project = root / "new-project"
            args = argparse.Namespace(project=str(project), create=True,
                                      csv_dir=None, p2p_file=None)
            with mock.patch.dict(os.environ, {"HOME": str(home)}), \
                 mock.patch.object(setup, "TEMPLATE_DIR", str(template)), \
                 mock.patch.object(setup, "HERE", str(root)), \
                 mock.patch.object(setup, "_DRY_RUN", False), \
                 mock.patch("ssh_key_preparation.ensure_public_key", wraps=__import__("ssh_key_preparation").ensure_public_key) as selection, \
                 mock.patch("ssh_key_preparation.prepare_project_public_key", wraps=__import__("ssh_key_preparation").prepare_project_public_key) as publication, \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(0, setup._main_locked(args))
            selection.assert_called_once_with(ssh, comment="operator@laptop")
            self.assertEqual("laptop.pub", publication.call_args.args[1])
            self.assertEqual(host_public, (project / "laptop.pub").read_bytes())
            self.assertFalse((ssh / "id_ed25519").exists())

    def test_server_rsa_only_fails_closed_without_private_read_or_wrong_home_key(self):
        """RSA-only server HOME must not trigger an unproved key publication.

        A public-only RSA fallback is valid for laptop setup, but the server's
        management path cannot silently generate/publish a different Ed25519
        identity when RSA is present and RSA pair proof is out of scope.
        """
        loader = load_script("r16_server_rsa_only", LOAD_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-server-rsa-only-") as temporary:
            root = Path(temporary).resolve()
            laptop_home = root / "laptop-home"
            laptop_ssh = laptop_home / ".ssh"
            laptop_ssh.mkdir(parents=True, mode=0o700)
            laptop_key = public_line("ssh-ed25519", 91, "laptop-home")
            (laptop_ssh / "id_ed25519.pub").write_bytes(laptop_key)

            for allow_generation in (False, True):
                with self.subTest(allow_generation=allow_generation):
                    server_home = root / f"server-home-{allow_generation}"
                    server_ssh = server_home / ".ssh"
                    server_ssh.mkdir(parents=True, mode=0o700)
                    rsa_public = public_line("ssh-rsa", 92, "server-home")
                    (server_ssh / "id_rsa.pub").write_bytes(rsa_public)
                    rsa_private = server_ssh / "id_rsa"
                    rsa_private.write_bytes(b"synthetic-private-do-not-read")
                    rsa_private.chmod(0o600)
                    private_stat = rsa_private.stat()
                    private_identity = private_stat.st_dev, private_stat.st_ino
                    project = project_with_marker(
                        root / f"project-{allow_generation}", laptop_key, b"",
                    )
                    laptop_target = project / "laptop.pub"
                    management_target = project / "mgmt-server.pub"
                    laptop_stat = laptop_target.stat()
                    management_stat = management_target.stat()
                    original_os_open = os.open
                    original_path_open = Path.open
                    original_run = subprocess.run
                    original_popen = loader._popen_subprocess
                    original_bounded = loader._run_bounded_management_command
                    private_open_attempts: list[str] = []

                    def reject_rsa_private_path(path):
                        if isinstance(path, (str, bytes, os.PathLike)) and Path(path).name == "id_rsa":
                            private_open_attempts.append(os.fspath(path))
                            raise AssertionError("server RSA private key must not be opened")

                    def reject_rsa_private_command(argv, pass_fds=()):
                        if isinstance(argv, (list, tuple)) and any(
                            str(rsa_private) == os.fspath(item) for item in argv
                        ):
                            private_open_attempts.append(str(rsa_private))
                            raise AssertionError("server RSA private key must not reach a child")
                        for descriptor in pass_fds:
                            held = os.fstat(descriptor)
                            if (held.st_dev, held.st_ino) == private_identity:
                                private_open_attempts.append(f"held-fd:{descriptor}")
                                raise AssertionError("server RSA private FD must not reach a child")

                    def guarded_os_open(path, *args, **kwargs):
                        reject_rsa_private_path(path)
                        return original_os_open(path, *args, **kwargs)

                    def guarded_path_open(path, *args, **kwargs):
                        reject_rsa_private_path(path)
                        return original_path_open(path, *args, **kwargs)

                    def guarded_run(argv, *args, **kwargs):
                        reject_rsa_private_command(argv, kwargs.get("pass_fds", ()))
                        return original_run(argv, *args, **kwargs)

                    def guarded_popen(argv, *args, **kwargs):
                        reject_rsa_private_command(argv, kwargs.get("pass_fds", ()))
                        return original_popen(argv, *args, **kwargs)

                    def guarded_bounded(argv, *args, **kwargs):
                        reject_rsa_private_command(argv, kwargs.get("pass_fds", ()))
                        return original_bounded(argv, *args, **kwargs)

                    failure = None
                    with mock.patch.dict(os.environ, {"HOME": str(server_home)}), \
                         mock.patch("os.open", side_effect=guarded_os_open), \
                         mock.patch.object(Path, "open", guarded_path_open), \
                         mock.patch("subprocess.run", side_effect=guarded_run), \
                         mock.patch.object(loader, "_popen_subprocess", side_effect=guarded_popen), \
                         mock.patch.object(loader, "_run_bounded_management_command", side_effect=guarded_bounded), \
                         redirect_stdout(io.StringIO()):
                        try:
                            loader.prepare_pubkeys(
                                project, ssh_dir=server_ssh, dry_run=False,
                                inject_management_key=True,
                                allow_management_key_generation=allow_generation,
                            )
                        except loader.LoadError as exc:
                            failure = exc

                    self.assertEqual([], private_open_attempts)
                    self.assertEqual(laptop_key, laptop_target.read_bytes())
                    self.assertEqual(
                        (laptop_stat.st_dev, laptop_stat.st_ino),
                        (laptop_target.stat().st_dev, laptop_target.stat().st_ino),
                    )
                    self.assertEqual(b"", management_target.read_bytes())
                    self.assertEqual(
                        (management_stat.st_dev, management_stat.st_ino),
                        (management_target.stat().st_dev, management_target.stat().st_ino),
                    )
                    self.assertFalse((server_ssh / "id_ed25519").exists())
                    self.assertFalse((server_ssh / "id_ed25519.pub").exists())
                    self.assertEqual(rsa_public, (server_ssh / "id_rsa.pub").read_bytes())
                    after_private = rsa_private.stat()
                    self.assertEqual(
                        (private_stat.st_dev, private_stat.st_ino,
                         private_stat.st_size, private_stat.st_mtime_ns),
                        (after_private.st_dev, after_private.st_ino,
                         after_private.st_size, after_private.st_mtime_ns),
                    )
                    self.assertIsNotNone(failure, "RSA-only server must fail closed")

    def test_load_mismatch_refuses_existing_real_management_key_without_write(self):
        loader = load_script("r16_load_mismatch", LOAD_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-load-") as temporary:
            root = Path(temporary).resolve()
            service = root / "service-ssh"
            service.mkdir(mode=0o700)
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                 "root@management-server", "-f", str(service / "id_ed25519")],
                check=True, capture_output=True,
            )
            (service / "id_ed25519.pub").chmod(0o644)
            self.assertEqual(0o644, stat.S_IMODE((service / "id_ed25519.pub").stat().st_mode))
            service_public = (service / "id_ed25519.pub").read_bytes()
            old = public_line("ssh-ed25519", 51, "old-server")
            project = project_with_marker(
                root / "project", public_line("ssh-ed25519", 52, "laptop"), old,
            )
            target = project / "mgmt-server.pub"
            before = target.stat()
            output = io.StringIO()
            with mock.patch("ssh_key_preparation.prepare_project_public_key", wraps=__import__("ssh_key_preparation").prepare_project_public_key) as publication, redirect_stdout(output):
                with self.assertRaisesRegex(loader.LoadError, "management public key mismatch"):
                    loader.prepare_pubkeys(
                        project, ssh_dir=service, dry_run=False,
                        inject_management_key=True, allow_management_key_generation=False,
                    )
            publication.assert_not_called()
            self.assertEqual(old, target.read_bytes())
            self.assertEqual((before.st_dev, before.st_ino),
                             (target.stat().st_dev, target.stat().st_ino))
            self.assertIn(str(service / "id_ed25519.pub"), output.getvalue())
            self.assertIn(fingerprint(old), output.getvalue())
            self.assertIn(fingerprint(service_public), output.getvalue())

    def test_load_revalidates_held_project_leaf_before_mismatch_publication(self):
        loader = load_script("r16_load_rebinding", LOAD_PATH)
        with tempfile.TemporaryDirectory(prefix="r16-race-") as temporary:
            root = Path(temporary).resolve()
            service = root / "service-ssh"
            service.mkdir(mode=0o700)
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                 "root@management-server", "-f", str(service / "id_ed25519")],
                check=True, capture_output=True,
            )
            (service / "id_ed25519.pub").chmod(0o644)
            self.assertEqual(0o644, stat.S_IMODE((service / "id_ed25519.pub").stat().st_mode))
            old = public_line("ssh-ed25519", 61, "old-server")
            project = project_with_marker(
                root / "project", public_line("ssh-ed25519", 62, "laptop"), old,
            )
            target = project / "mgmt-server.pub"
            outside = root / "outside.pub"
            outside.write_bytes(old)
            stages: list[str] = []

            def rebind(stage: str) -> None:
                stages.append(stage)
                if stage == "project-placeholder-held":
                    target.rename(project / "held-original.pub")
                    target.symlink_to(outside)

            with mock.patch.object(loader, "_management_key_checkpoint", side_effect=rebind):
                with self.assertRaises(loader.LoadError):
                    loader.prepare_pubkeys(
                        project, ssh_dir=service, dry_run=False,
                        inject_management_key=True, allow_management_key_generation=False,
                    )
            # A pre-existing mismatch error cannot satisfy this race contract.
            self.assertIn("project-placeholder-held", stages)
            self.assertEqual(old, outside.read_bytes())
            self.assertTrue(target.is_symlink())


class NativeNoLaptopKeyLifecycleWorkflow(unittest.TestCase):
    """R-035/P053 lifecycle (v3.1.6 guide WP-NS2 workflow 2 :790-792): real load key gate, real setup links.

    two keys -> laptop.pub becomes 0 bytes -> rerun: the tool's old laptop links go, the management links stay,
    a laptop link this tool did not make (its text is not the pointer target) stays with a WARN -> a valid
    laptop key returns -> rerun restores all four directories -> a third rerun changes nothing.
    """

    DIRECTORIES = ("ztp/config/publickey", "ethernet/publickey", "infiniband/publickey", "nvlink/publickey")

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory(prefix="ns2-key-lifecycle-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        (self.root / "DAY0-Prepare").mkdir()
        self.laptop_key = public_line("ssh-ed25519", 131, "laptop")
        self.project = native_project(self.root / "DAY0-Prepare/demo", laptop=self.laptop_key)
        self.pointer = self.root / "DAY0-Prepare/activate-project"
        self.pointer.symlink_to("demo")
        self.ssh = self.root / "server-home/.ssh"
        self.server = disposable_server_pair(self.ssh)
        self.loader = load_script("ns2_lifecycle_load", LOAD_PATH)
        self.setup = load_script("ns2_lifecycle_setup", SETUP_PATH)

    def rerun(self) -> tuple[tuple[Path, ...], str]:
        """One load key gate (Native policy) followed by setup's real four-directory publication."""
        narration = io.StringIO()
        with redirect_stdout(narration):
            pubkeys = self.loader.prepare_pubkeys(
                self.project, ssh_dir=self.ssh, dry_run=False, inject_management_key=True,
                allow_management_key_generation=False, laptop_key_optional=True,
            )
            with mock.patch.multiple(self.setup, HTTP_BASE=str(self.root), ZTP=str(self.root / "ztp"),
                                     _DRY_RUN=False, _AUTO_YES=True, _LINK_ERRORS=0):
                self.setup._process_pubkeys(str(self.project))
        return pubkeys, narration.getvalue()

    def links(self) -> dict[str, tuple[str, int]]:
        found = {}
        for directory in self.DIRECTORIES:
            for item in sorted((self.root / directory).iterdir()):
                found[f"{directory}/{item.name}"] = (os.readlink(item), os.lstat(item).st_ino)
        return found

    def canonical(self, directory: str, name: str) -> str:
        # R-016 §3.2: relpath(DAY0-Prepare/activate-project/<key>, the key directory)
        return os.path.relpath(self.pointer / name, self.root / directory)

    def test_laptop_key_removed_then_restored_across_reruns(self):
        pubkeys, _ = self.rerun()
        self.assertEqual((self.project / "laptop.pub", self.project / "mgmt-server.pub"), pubkeys)
        first = self.links()
        self.assertEqual(
            {f"{directory}/{name}" for directory in self.DIRECTORIES for name in ("laptop.pub", "mgmt-server.pub")},
            set(first),
        )
        for key, (text, _inode) in first.items():
            directory, name = key.rsplit("/", 1)
            self.assertEqual(self.canonical(directory, name), text)

        # laptop.pub becomes 0 bytes; one directory holds a laptop link this tool did not make
        (self.project / "laptop.pub").write_bytes(b"")
        foreign = self.root / "ethernet/publickey/laptop.pub"
        foreign.unlink()
        foreign.symlink_to("../../operator-keys/laptop.pub")
        pubkeys, narration = self.rerun()
        self.assertEqual((self.project / "mgmt-server.pub",), pubkeys)
        self.assertIn(NATIVE_NO_LAPTOP_LOAD_LINE, narration)
        second = self.links()
        for directory in self.DIRECTORIES:
            management = f"{directory}/mgmt-server.pub"
            self.assertEqual(first[management], second[management], "the management link is untouched")
        self.assertEqual(
            {"ethernet/publickey/laptop.pub"},
            {key for key in second if key.endswith("/laptop.pub")},
            "only the foreign laptop link survives",
        )
        self.assertEqual("../../operator-keys/laptop.pub", os.readlink(foreign))
        warned = [line for line in narration.splitlines() if "ethernet/publickey/laptop.pub" in line]
        self.assertTrue(any("WARN" in line for line in warned), narration)

        # a valid laptop key returns: the four directories are restored, then a rerun changes nothing
        (self.project / "laptop.pub").write_bytes(self.laptop_key)
        pubkeys, _ = self.rerun()
        self.assertEqual((self.project / "laptop.pub", self.project / "mgmt-server.pub"), pubkeys)
        third = self.links()
        self.assertEqual(set(first), set(third))
        for key, (text, _inode) in third.items():
            directory, name = key.rsplit("/", 1)
            self.assertEqual(self.canonical(directory, name), text)
        for directory in self.DIRECTORIES:
            management = f"{directory}/mgmt-server.pub"
            self.assertEqual(first[management], third[management])
        self.rerun()
        self.assertEqual(third, self.links(), "the third rerun is a no-op")
        self.assertEqual(self.server, (self.project / "mgmt-server.pub").read_bytes())


if __name__ == "__main__":
    unittest.main()
