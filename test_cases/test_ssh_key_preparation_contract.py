#!/usr/bin/env python3
"""REQ-16 direct contracts, specified independently of the new shared helper."""

from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
import fcntl
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
HELPER_PATH = ROOT / "tools/ssh_key_preparation.py"
SETUP_PATH = ROOT / "DAY0-Prepare/01-a-setup.py"
LOAD_PATH = ROOT / "DAY0-Prepare/11-load.py"


def public_line(algorithm: str, seed: int, comment: str = "fixture") -> bytes:
    """Make a valid OpenSSH public line without generating or reading a private key."""
    def field(value: bytes) -> bytes:
        return struct.pack(">I", len(value)) + value

    if algorithm == "ssh-ed25519":
        blob = field(b"ssh-ed25519") + field(bytes([seed]) * 32)
    elif algorithm == "ssh-rsa":
        blob = (
            field(b"ssh-rsa") + field(b"\x01\x00\x01")
            + field(b"\x00\x80" + bytes([seed]) * 255)
        )
    else:
        raise ValueError(algorithm)
    return algorithm.encode() + b" " + base64.b64encode(blob) + b" " + comment.encode() + b"\n"


def fingerprint(line: bytes) -> str:
    blob = base64.b64decode(line.split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode()


def extended_public_line(algorithm: bytes, *fields: bytes) -> bytes:
    """Independent SSH-wire fixture for existing static ECDSA/SK support."""
    values = (algorithm, *fields)
    blob = b"".join(struct.pack(">I", len(value)) + value for value in values)
    return algorithm + b" " + base64.b64encode(blob) + b" fixture\n"


def helper_module():
    if not HELPER_PATH.is_file():
        raise AssertionError("REQ-16 shared helper tools/ssh_key_preparation.py is absent")
    spec = importlib.util.spec_from_file_location("r16_ssh_key_preparation", HELPER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def setup_module(name: str):
    spec = importlib.util.spec_from_file_location(name, SETUP_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_module(name: str):
    spec = importlib.util.spec_from_file_location(name, LOAD_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class ConfigOnlyLaptopLoadContract(unittest.TestCase):
    def test_linux_service_helpers_reject_unknown_role_before_runtime_access(self):
        """Internal service helpers cannot reinterpret missing role as server."""
        loader = load_module("r16_linux_service_helper_role")
        for helper in (loader.active_managed_services, loader.quiesce_services):
            with self.subTest(helper=helper.__name__), \
                 mock.patch.object(loader, "runtime_os", return_value="Linux"), \
                 mock.patch.object(loader, "service_runtime_backend") as backend, \
                 mock.patch.object(loader, "stop_native_ztp_monitors") as stop, \
                 mock.patch.object(loader, "_run_subprocess") as child, \
                 mock.patch.object(loader.shutil, "which", return_value=None):
                backend.return_value = SimpleNamespace(name="systemd")
                with self.assertRaisesRegex(loader.LoadError, "role|角色|身份"):
                    helper(host_role=None)
                backend.assert_not_called()
                stop.assert_not_called()
                child.assert_not_called()

    def test_linux_missing_role_in_minimal_parser_namespace_reports_role_before_write(self):
        """A sparse embedding must fail with the role gate, not AttributeError."""
        loader = load_module("r16_linux_sparse_namespace")
        with tempfile.TemporaryDirectory(prefix="r16-linux-sparse-role-") as temporary:
            root = Path(temporary).resolve()
            laptop = root / "laptop.pub"
            management = root / "mgmt-server.pub"
            laptop.write_bytes(public_line("ssh-ed25519", 131, "synthetic-laptop"))
            management.write_bytes(b"")
            before = {
                path: (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
                for path in (laptop, management)
            }
            error = io.StringIO()
            with mock.patch.object(loader, "parse_args", return_value=SimpleNamespace()), \
                 mock.patch.object(loader, "runtime_os", return_value="Linux"), \
                 mock.patch.object(loader, "acquire_deployment_lock") as lock, \
                 mock.patch.object(loader, "prepare_pubkeys") as keys, \
                 redirect_stderr(error):
                result = loader.main([])
            self.assertEqual(1, result)
            self.assertIn("requires explicit --host-role", error.getvalue())
            self.assertNotIn("AttributeError", error.getvalue())
            lock.assert_not_called()
            keys.assert_not_called()
            for path in (laptop, management):
                self.assertEqual(before[path], (
                    path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns,
                ))

    @unittest.skipUnless(Path("/usr/bin/ssh-keygen").is_file(),
                         "requires pinned synthetic Ed25519 key generator")
    def test_ambiguous_linux_input_gate_stops_before_project_pub_write(self):
        """Linux by itself is not authority to inject a management key.

        This directly exercises the real input/key gate, with no host-role
        declaration and an otherwise valid synthetic server HOME pair. A role
        error must precede any project public-key mutation; a generic parsing
        failure is not an acceptable substitute for that decision.
        """
        loader = load_module("r16_ambiguous_linux_direct")
        with tempfile.TemporaryDirectory(prefix="r16-ambiguous-linux-direct-") as temporary:
            root = Path(temporary).resolve()
            ssh = root / "synthetic-home/.ssh"
            ssh.mkdir(parents=True, mode=0o700)
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                 "-C", "synthetic@ambiguous", "-f", str(ssh / "id_ed25519")],
                check=True, capture_output=True,
            )
            project = root / "project"
            project.mkdir(mode=0o700)
            for name in (
                "01-global.yaml", "02-devices_config.csv",
                "02-dhcp-subnet_config.csv", "p2p.xlsx",
            ):
                (project / name).write_bytes(name.encode("ascii") + b"\n")
            laptop = project / "laptop.pub"
            management = project / "mgmt-server.pub"
            laptop.write_bytes(public_line("ssh-ed25519", 111, "synthetic-laptop"))
            management.write_bytes(b"")
            (project / ".management-pubkeys").write_bytes(b"mgmt-server.pub\n")
            before = {
                path: (path.read_bytes(), path.stat().st_dev, path.stat().st_ino,
                       path.stat().st_mtime_ns)
                for path in (laptop, management)
            }
            args = SimpleNamespace(
                mini=None, no_upgrade=True, p2p_file=None,
                deployment_scope="all", switch_scope="all",
                ssh_dir=ssh, dry_run=False,
            )
            settings = SimpleNamespace(schema_version=1)
            with mock.patch.object(loader, "_load_global_document", return_value={}), \
                 mock.patch.object(loader, "load_global", return_value=settings), \
                 mock.patch.object(loader, "find_placeholder_password_sections", return_value=()), \
                 mock.patch.object(loader, "apply_subnet_service_ips", return_value=settings), \
                 mock.patch.object(loader, "load_device_types", return_value=frozenset()), \
                 mock.patch.object(loader, "select_p2p", return_value=project / "p2p.xlsx"), \
                 mock.patch.object(loader, "validate_subnet_file"), \
                 mock.patch.object(loader, "project_air_topology_policy", return_value=None), \
                 mock.patch.object(loader, "project_mini_air_devices", return_value=(None, None)), \
                 mock.patch.object(loader, "validate_shared_artifact_receipts"), \
                 mock.patch.object(loader, "runtime_os", return_value="Linux"), \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(loader.LoadError, "role|角色|身份"):
                    loader.validate_inputs(
                        project, args, allow_management_key_generation=False,
                    )
            for path in (laptop, management):
                self.assertEqual(before[path], (
                    path.read_bytes(), path.stat().st_dev, path.stat().st_ino,
                    path.stat().st_mtime_ns,
                ))

    def test_macos_input_prevalidation_preserves_two_empty_template_keys_for_setup(self):
        """The real input/key gate plans empty template keys before laptop setup.

        Unrelated customer inputs are synthetic and independently validated by
        their own suites; the REQ-16 key selector itself is not mocked here.
        """
        loader = load_module("r16_macos_empty_input_gate")
        with tempfile.TemporaryDirectory(prefix="r16-macos-empty-input-") as temporary:
            root = Path(temporary).resolve()
            ssh = root / "laptop-home/.ssh"
            ssh.mkdir(parents=True, mode=0o700)
            # A new laptop need not have a HOME key yet. Only the later setup
            # step may generate one; load's input preflight remains read-only.
            project = root / "project"
            project.mkdir(mode=0o700)
            for name in (
                "01-global.yaml", "02-devices_config.csv",
                "02-dhcp-subnet_config.csv", "p2p.xlsx",
            ):
                (project / name).write_bytes(name.encode("ascii") + b"\n")
            laptop = project / "laptop.pub"
            management = project / "mgmt-server.pub"
            laptop.write_bytes(b"")
            management.write_bytes(b"")
            (project / ".management-pubkeys").write_bytes(b"mgmt-server.pub\n")
            before = {
                path: (path.stat().st_dev, path.stat().st_ino, path.stat().st_mtime_ns)
                for path in (laptop, management)
            }
            settings = SimpleNamespace(schema_version=1, versions={})
            args = SimpleNamespace(
                mini=None, no_upgrade=True, p2p_file=None,
                deployment_scope="all", switch_scope="all",
                ssh_dir=ssh, dry_run=False,
            )
            with mock.patch.object(loader, "_load_global_document", return_value={}), \
                 mock.patch.object(loader, "load_global", return_value=settings), \
                 mock.patch.object(loader, "find_placeholder_password_sections", return_value=()), \
                 mock.patch.object(loader, "apply_subnet_service_ips", return_value=settings), \
                 mock.patch.object(loader, "load_device_types", return_value=frozenset()), \
                 mock.patch.object(loader, "select_p2p", return_value=project / "p2p.xlsx"), \
                 mock.patch.object(loader, "validate_subnet_file"), \
                 mock.patch.object(loader, "project_air_topology_policy", return_value=None), \
                 mock.patch.object(loader, "project_mini_air_devices", return_value=(None, None)), \
                 mock.patch.object(loader, "validate_shared_artifact_receipts"), \
                 mock.patch.object(loader, "supports_local_ztp_services", return_value=False), \
                 mock.patch.object(loader, "ensure_management_key", side_effect=AssertionError("not a laptop key")), \
                 redirect_stdout(io.StringIO()):
                inputs, images = loader.validate_inputs(
                    project, args, allow_management_key_generation=False,
                    host_role="workstation",
                )

            self.assertEqual({}, images)
            self.assertEqual((laptop, management), inputs.pubkeys)
            for path in (laptop, management):
                self.assertEqual(b"", path.read_bytes())
                self.assertEqual(before[path], (
                    path.stat().st_dev, path.stat().st_ino, path.stat().st_mtime_ns,
                ))
            self.assertFalse((ssh / "id_ed25519.pub").exists())
            self.assertFalse((ssh / "id_ed25519").exists())

    def test_empty_project_pub_placeholders_reach_setup_without_preflight_write(self):
        """Config-only preflight plans the named empty laptop key for setup."""
        loader = load_module("r16_config_only_empty_laptop")
        with tempfile.TemporaryDirectory(prefix="r16-config-empty-") as temporary:
            root = Path(temporary).resolve()
            ssh = root / "laptop-home/.ssh"
            ssh.mkdir(parents=True, mode=0o700)
            public = public_line("ssh-ed25519", 83, "laptop")
            (ssh / "id_ed25519.pub").write_bytes(public)
            project = root / "project"
            project.mkdir(mode=0o700)
            laptop = project / "laptop.pub"
            management = project / "mgmt-server.pub"
            laptop.write_bytes(b"")
            management.write_bytes(b"")
            laptop_before = laptop.stat()
            management_before = management.stat()

            for dry_run in (True, False):
                with redirect_stdout(io.StringIO()):
                    selected = loader.prepare_pubkeys(
                        project, ssh_dir=ssh, dry_run=dry_run,
                        inject_management_key=False,
                        allow_management_key_generation=False,
                    )
                self.assertIn(laptop, selected)
                self.assertIn(management, selected)
                self.assertEqual(b"", laptop.read_bytes())
                self.assertEqual(b"", management.read_bytes())
                self.assertEqual(
                    (laptop_before.st_dev, laptop_before.st_ino, laptop_before.st_mtime_ns),
                    (laptop.stat().st_dev, laptop.stat().st_ino, laptop.stat().st_mtime_ns),
                )
                self.assertEqual(
                    (management_before.st_dev, management_before.st_ino, management_before.st_mtime_ns),
                    (management.stat().st_dev, management.stat().st_ino, management.stat().st_mtime_ns),
                )
            self.assertEqual(public, (ssh / "id_ed25519.pub").read_bytes())
            self.assertFalse((ssh / "id_ed25519").exists())

    def test_malformed_nonempty_project_laptop_key_is_not_treated_as_empty(self):
        loader = load_module("r16_config_only_malformed_laptop")
        with tempfile.TemporaryDirectory(prefix="r16-config-malformed-") as temporary:
            root = Path(temporary).resolve()
            ssh = root / "laptop-home/.ssh"
            ssh.mkdir(parents=True, mode=0o700)
            (ssh / "id_ed25519.pub").write_bytes(public_line("ssh-ed25519", 84))
            project = root / "project"
            project.mkdir(mode=0o700)
            laptop = project / "laptop.pub"
            malformed = b"not-an-openssh-public-key\n"
            laptop.write_bytes(malformed)
            (project / "mgmt-server.pub").write_bytes(b"")

            with self.assertRaises(loader.LoadError):
                loader.prepare_pubkeys(
                    project, ssh_dir=ssh, dry_run=False,
                    inject_management_key=False,
                    allow_management_key_generation=False,
                )
            self.assertEqual(malformed, laptop.read_bytes())
            self.assertFalse((ssh / "id_ed25519").exists())


class ExistingProjectKeyNoTouchContract(unittest.TestCase):
    """An existing valid but foreign project key is not silently rotated."""

    def test_standalone_setup_refuses_foreign_real_laptop_key_without_write(self):
        setup = setup_module("r16_no_touch_laptop_setup")
        with tempfile.TemporaryDirectory(prefix="r16-no-touch-laptop-") as temporary:
            root = Path(temporary).resolve()
            home = root / "laptop-home"
            ssh = home / ".ssh"
            ssh.mkdir(parents=True, mode=0o700)
            selected = public_line("ssh-ed25519", 101, "current-laptop")
            foreign = public_line("ssh-ed25519", 102, "other-laptop")
            (ssh / "id_ed25519.pub").write_bytes(selected)
            project = root / "project"
            project.mkdir(mode=0o700)
            target = project / "laptop.pub"
            target.write_bytes(foreign)
            before = target.stat()
            narration = io.StringIO()
            with mock.patch.dict(os.environ, {"HOME": str(home)}), \
                 mock.patch.object(setup, "_DRY_RUN", False), \
                 redirect_stdout(narration):
                with self.assertRaises(SystemExit) as refusal:
                    setup._prepare_laptop_public_key(project)
            self.assertEqual(1, refusal.exception.code)
            self.assertEqual(foreign, target.read_bytes())
            after = target.stat()
            self.assertEqual((before.st_dev, before.st_ino, before.st_size),
                             (after.st_dev, after.st_ino, after.st_size))
            self.assertIn("laptop.pub", narration.getvalue())
            self.assertIn("mismatch", narration.getvalue().casefold())
            self.assertFalse((ssh / "id_ed25519").exists())

    @unittest.skipUnless(Path("/usr/bin/ssh-keygen").is_file(),
                         "requires pinned synthetic Ed25519 key generator")
    def test_server_load_refuses_foreign_real_management_key_without_write(self):
        loader = load_module("r16_no_touch_server_load")
        with tempfile.TemporaryDirectory(prefix="r16-no-touch-server-") as temporary:
            root = Path(temporary).resolve()
            ssh = root / "server-home/.ssh"
            ssh.mkdir(parents=True, mode=0o700)
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                 "-C", "root@management-server", "-f", str(ssh / "id_ed25519")],
                check=True, capture_output=True,
            )
            (ssh / "id_ed25519.pub").chmod(0o644)
            self.assertEqual(0o644, stat.S_IMODE((ssh / "id_ed25519.pub").stat().st_mode))
            selected = (ssh / "id_ed25519.pub").read_bytes()
            laptop = public_line("ssh-ed25519", 103, "laptop")
            foreign = public_line("ssh-ed25519", 104, "other-server")
            self.assertNotEqual(selected, foreign)
            project = root / "project"
            project.mkdir(mode=0o700)
            marker = project / ".management-pubkeys"
            marker.write_bytes(b"mgmt-server.pub\n")
            marker.chmod(0o644)
            laptop_target = project / "laptop.pub"
            laptop_target.write_bytes(laptop)
            laptop_target.chmod(0o644)
            target = project / "mgmt-server.pub"
            target.write_bytes(foreign)
            target.chmod(0o644)
            before = {path: path.stat() for path in (laptop_target, target)}
            narration = io.StringIO()
            with redirect_stdout(narration):
                with self.assertRaises(loader.LoadError):
                    loader.prepare_pubkeys(
                        project, ssh_dir=ssh, dry_run=False,
                        inject_management_key=True,
                        allow_management_key_generation=False,
                    )
            for path, contents in ((laptop_target, laptop), (target, foreign)):
                after = path.stat()
                self.assertEqual(contents, path.read_bytes())
                self.assertEqual((before[path].st_dev, before[path].st_ino, before[path].st_size),
                                 (after.st_dev, after.st_ino, after.st_size))
            self.assertIn("mgmt-server.pub", narration.getvalue())
            self.assertIn("mismatch", narration.getvalue().casefold())


class SharedSshKeyPreparationContract(unittest.TestCase):
    def _assert_staged_private_rebind_is_rejected(self, *, as_symlink: bool):
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-staged-private-race-") as temporary:
            root = Path(temporary)
            fake_keygen = root / "ssh-keygen"
            fake_keygen.write_bytes(b"synthetic-keygen-fixture")
            ssh_dir = root / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            private = ssh_dir / "id_ed25519"
            public = ssh_dir / "id_ed25519.pub"
            outside = root / "outside-sentinel"
            outside.write_bytes(b"synthetic-outside-sentinel")
            outside.chmod(0o600)
            outside_before = outside.stat()
            held_original = root / "held-generated-private"
            injected = False
            original_link = os.link

            def generate_staged_pair(argv, **kwargs):
                staged_private = Path(argv[argv.index("-f") + 1])
                self.assertEqual(str(fake_keygen), argv[0])
                self.assertTrue(staged_private.parent.is_relative_to(ssh_dir))
                staged_private.write_bytes(b"synthetic-generated-private")
                staged_private.with_suffix(".pub").write_bytes(
                    public_line("ssh-ed25519", 151, "operator@laptop")
                )
                return SimpleNamespace(returncode=0)

            def rebind_private_before_link(source, destination, **kwargs):
                nonlocal injected
                if Path(destination) == private:
                    self.assertFalse(injected)
                    staged_private = Path(source)
                    staged_private.rename(held_original)
                    if as_symlink:
                        staged_private.symlink_to(outside)
                    else:
                        original_link(outside, staged_private)
                    injected = True
                return original_link(source, destination, **kwargs)

            with mock.patch.object(helper, "KEYGEN", fake_keygen), \
                 mock.patch.object(helper.subprocess, "run", side_effect=generate_staged_pair), \
                 mock.patch.object(helper.os, "link", side_effect=rebind_private_before_link):
                with self.assertRaisesRegex(
                    helper.SshKeyPreparationError, "staged private|private key",
                ):
                    helper.generate_ed25519_pair(ssh_dir, comment="operator@laptop")

            self.assertTrue(injected, "the private install boundary must be exercised")
            self.assertEqual(b"synthetic-generated-private", held_original.read_bytes())
            self.assertEqual(
                (outside_before.st_dev, outside_before.st_ino, outside_before.st_size),
                (outside.stat().st_dev, outside.stat().st_ino, outside.stat().st_size),
            )
            self.assertEqual(b"synthetic-outside-sentinel", outside.read_bytes())
            self.assertFalse(private.exists() or private.is_symlink())
            self.assertFalse(public.exists() or public.is_symlink())
            self.assertEqual([], list(ssh_dir.glob(".ssh-key-prep-*")))

    def test_staged_private_symlink_rebind_cannot_install_pair(self):
        self._assert_staged_private_rebind_is_rejected(as_symlink=True)

    def test_staged_private_regular_inode_rebind_cannot_install_pair(self):
        self._assert_staged_private_rebind_is_rejected(as_symlink=False)

    def test_staged_private_chmod_rebind_preserves_external_inode(self):
        """A stage-name replacement must not chmod a foreign private inode."""
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-staged-chmod-race-") as temporary:
            root = Path(temporary)
            fake_keygen = root / "ssh-keygen"
            fake_keygen.write_bytes(b"synthetic-keygen-fixture")
            ssh_dir = root / ".ssh"
            ssh_dir.mkdir(mode=0o700)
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
                staged_private.with_suffix(".pub").write_bytes(
                    public_line("ssh-ed25519", 154, "operator@laptop")
                )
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

            with mock.patch.object(helper, "KEYGEN", fake_keygen), \
                 mock.patch.object(helper.subprocess, "run", side_effect=generate_staged_pair), \
                 mock.patch.object(helper.os, "chmod", side_effect=path_chmod), \
                 mock.patch.object(helper.os, "fchmod", side_effect=fd_chmod):
                with self.assertRaisesRegex(
                    helper.SshKeyPreparationError, "staged private|private key",
                ):
                    helper.generate_ed25519_pair(ssh_dir, comment="operator@laptop")

            self.assertTrue(injected, "the stage-private mode boundary must be exercised")
            outside_after = outside.stat()
            self.assertEqual(
                (outside_before.st_dev, outside_before.st_ino, outside_before.st_size,
                 stat.S_IMODE(outside_before.st_mode), outside_before.st_mtime_ns),
                (outside_after.st_dev, outside_after.st_ino, outside_after.st_size,
                 stat.S_IMODE(outside_after.st_mode), outside_after.st_mtime_ns),
            )
            self.assertEqual(b"synthetic-foreign-private", outside.read_bytes())
            self.assertEqual(b"synthetic-generated-private", held_original.read_bytes())
            self.assertFalse((ssh_dir / "id_ed25519").exists())
            self.assertFalse((ssh_dir / "id_ed25519.pub").exists())
            self.assertEqual([], list(ssh_dir.glob(".ssh-key-prep-*")))

    def _assert_staged_public_rebind_is_rejected(self, *, at_mode_update: bool):
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-staged-public-race-") as temporary:
            root = Path(temporary)
            fake_keygen = root / "ssh-keygen"
            fake_keygen.write_bytes(b"synthetic-keygen-fixture")
            ssh_dir = root / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            private = ssh_dir / "id_ed25519"
            public = ssh_dir / "id_ed25519.pub"
            generated_line = public_line("ssh-ed25519", 157, "operator@laptop")
            foreign_line = public_line("ssh-ed25519", 158, "foreign-operator")
            outside = root / "outside-public-sentinel"
            outside.write_bytes(foreign_line)
            outside.chmod(0o600 if at_mode_update else 0o644)
            outside_before = outside.stat()
            held_original = root / "held-generated-public"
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
                staged_public.write_bytes(generated_line)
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
            with mock.patch.object(helper, "KEYGEN", fake_keygen), \
                 mock.patch.object(helper.subprocess, "run", side_effect=generate_staged_pair), \
                 mock.patch.object(helper.os, "chmod", side_effect=path_chmod), \
                 mock.patch.object(helper.os, "fchmod", side_effect=fd_chmod), \
                 mock.patch.object(helper.os, "link", side_effect=link_at_publish):
                try:
                    helper.generate_ed25519_pair(ssh_dir, comment="operator@laptop")
                except helper.SshKeyPreparationError as exc:
                    self.assertRegex(str(exc), "staged public|public key")
                    rejected = True

            self.assertTrue(injected, "the selected public-key boundary must be exercised")
            outside_after = outside.stat()
            self.assertEqual(
                (outside_before.st_dev, outside_before.st_ino, outside_before.st_size,
                 stat.S_IMODE(outside_before.st_mode), outside_before.st_mtime_ns),
                (outside_after.st_dev, outside_after.st_ino, outside_after.st_size,
                 stat.S_IMODE(outside_after.st_mode), outside_after.st_mtime_ns),
            )
            self.assertEqual(foreign_line, outside.read_bytes())
            self.assertTrue(rejected, "a foreign public inode must not be accepted")
            self.assertEqual(generated_line, held_original.read_bytes())
            self.assertFalse(private.exists() or private.is_symlink())
            self.assertFalse(public.exists() or public.is_symlink())
            self.assertEqual([], list(ssh_dir.glob(".ssh-key-prep-*")))

    def test_staged_public_chmod_rebind_preserves_external_inode(self):
        self._assert_staged_public_rebind_is_rejected(at_mode_update=True)

    def test_staged_public_link_rebind_cannot_publish_foreign_key(self):
        self._assert_staged_public_rebind_is_rejected(at_mode_update=False)

    def test_existing_static_public_types_share_one_identity_parser(self):
        helper = helper_module()
        cases = (
            extended_public_line(b"ecdsa-sha2-nistp256", b"nistp256", b"\x04" + b"\x11" * 64),
            extended_public_line(b"sk-ssh-ed25519@openssh.com", b"\x22" * 32, b"ssh:fixture"),
            extended_public_line(b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", b"\x04" + b"\x33" * 64, b"ssh:fixture"),
        )
        for line in cases:
            with self.subTest(key_type=line.split(b" ", 1)[0]):
                identity = helper.public_key_identity_bytes(line)
                self.assertEqual(line.split(b" ", 1)[0], identity[0])
                self.assertEqual(base64.b64decode(line.split(b" ", 2)[1]), identity[1])
                self.assertEqual(identity, helper.public_key_identity_bytes(line.replace(b"fixture\n", b"second\n")))
                with self.assertRaises(helper.SshKeyPreparationError):
                    helper.public_key_identity_bytes(line + b"extra\n")

    def test_ed25519_priority_then_rsa_public_only_fallback(self):
        with tempfile.TemporaryDirectory(prefix="r16-choice-") as temporary:
            ssh_dir = Path(temporary) / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            ed = ssh_dir / "id_ed25519.pub"
            rsa = ssh_dir / "id_rsa.pub"
            ed.write_bytes(public_line("ssh-ed25519", 17))
            rsa.write_bytes(public_line("ssh-rsa", 19))
            helper = helper_module()
            self.assertEqual(ed, helper.select_public_key(ssh_dir))
            ed.unlink()
            # No id_rsa private file exists: public selection is not possession proof.
            self.assertFalse((ssh_dir / "id_rsa").exists())
            self.assertEqual(rsa, helper.select_public_key(ssh_dir))

    def test_identity_ignores_comment_but_not_key_type_or_blob(self):
        with tempfile.TemporaryDirectory(prefix="r16-identity-") as temporary:
            root = Path(temporary)
            first = root / "first.pub"
            comment_only = root / "comment.pub"
            other_blob = root / "other.pub"
            other_type = root / "rsa.pub"
            first.write_bytes(public_line("ssh-ed25519", 21, "alice"))
            comment_only.write_bytes(public_line("ssh-ed25519", 21, "另一台笔记本"))
            other_blob.write_bytes(public_line("ssh-ed25519", 22, "alice"))
            other_type.write_bytes(public_line("ssh-rsa", 21, "alice"))
            helper = helper_module()
            self.assertEqual(helper.public_key_identity(first), helper.public_key_identity(comment_only))
            self.assertNotEqual(helper.public_key_identity(first), helper.public_key_identity(other_blob))
            self.assertNotEqual(helper.public_key_identity(first), helper.public_key_identity(other_type))

    def test_public_source_same_size_rewrite_with_restored_mtime_is_rejected(self):
        """A held public FD must not return a pre-rewrite key identity."""
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-public-rewrite-") as temporary:
            source = Path(temporary) / "id_ed25519.pub"
            original = public_line("ssh-ed25519", 141, "stable")
            replacement = public_line("ssh-ed25519", 142, "stable")
            self.assertNotEqual(original, replacement)
            self.assertEqual(len(original), len(replacement))
            source.write_bytes(original)
            before = source.stat()
            original_read = os.read
            mutated = False

            def rewrite_after_first_read(descriptor, limit):
                nonlocal mutated
                chunk = original_read(descriptor, limit)
                if chunk and not mutated:
                    self.assertEqual((before.st_dev, before.st_ino),
                                     (os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino))
                    time.sleep(0.02)
                    with source.open("r+b") as writer:
                        self.assertEqual(len(replacement), writer.write(replacement))
                        writer.flush()
                        os.fsync(writer.fileno())
                    os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))
                    after = source.stat()
                    self.assertEqual((before.st_dev, before.st_ino, before.st_size,
                                      before.st_mtime_ns),
                                     (after.st_dev, after.st_ino, after.st_size,
                                      after.st_mtime_ns))
                    self.assertNotEqual(before.st_ctime_ns, after.st_ctime_ns)
                    mutated = True
                return chunk

            with mock.patch.object(helper.os, "read", side_effect=rewrite_after_first_read):
                with self.assertRaisesRegex(
                    helper.SshKeyPreparationError, "public key changed during read",
                ):
                    helper.public_key_identity(source)
            self.assertTrue(mutated)
            self.assertEqual(replacement, source.read_bytes())

    def test_project_leaf_same_size_rewrite_with_restored_mtime_is_rejected(self):
        """A held project leaf cannot return bytes from before an in-place rewrite."""
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-project-rewrite-") as temporary:
            project = Path(temporary) / "project"
            project.mkdir(mode=0o700)
            leaf = project / "laptop.pub"
            original = public_line("ssh-ed25519", 143, "stable")
            replacement = public_line("ssh-ed25519", 144, "stable")
            self.assertEqual(len(original), len(replacement))
            leaf.write_bytes(original)
            before = leaf.stat()
            original_read = os.read
            mutated = False
            directory_fd = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                def rewrite_after_first_read(descriptor, limit):
                    nonlocal mutated
                    chunk = original_read(descriptor, limit)
                    if chunk and not mutated:
                        self.assertEqual(
                            (before.st_dev, before.st_ino),
                            (os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino),
                        )
                        time.sleep(0.02)
                        with leaf.open("r+b") as writer:
                            self.assertEqual(len(replacement), writer.write(replacement))
                            writer.flush()
                            os.fsync(writer.fileno())
                        os.utime(leaf, ns=(before.st_atime_ns, before.st_mtime_ns))
                        after = leaf.stat()
                        self.assertEqual(
                            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
                            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
                        )
                        self.assertNotEqual(before.st_ctime_ns, after.st_ctime_ns)
                        mutated = True
                    return chunk

                with mock.patch.object(helper.os, "read", side_effect=rewrite_after_first_read):
                    with self.assertRaisesRegex(
                        helper.SshKeyPreparationError, "project public key changed during read",
                    ):
                        helper._read_project_leaf(directory_fd, "laptop.pub")
            finally:
                os.close(directory_fd)
            self.assertTrue(mutated)
            self.assertEqual(replacement, leaf.read_bytes())

    def test_generation_conflict_is_fail_closed_and_comment_is_literal_allowlist(self):
        with tempfile.TemporaryDirectory(prefix="r16-generate-") as temporary:
            root = Path(temporary)
            ssh_dir = root / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            private = ssh_dir / "id_ed25519"
            private.write_bytes(b"private-sentinel-do-not-read-or-overwrite")
            private.chmod(0o600)
            before = private.stat()
            helper = helper_module()
            with self.assertRaises(Exception):
                helper.ensure_public_key(ssh_dir, comment="operator@laptop")
            after = private.stat()
            self.assertEqual((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
                             (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns))
            self.assertFalse((ssh_dir / "id_ed25519.pub").exists())

            empty = root / "empty-ssh"
            empty.mkdir(mode=0o700)
            with self.assertRaises(Exception):
                helper.ensure_public_key(empty, comment="dynamic@hostname")
            self.assertEqual([], list(empty.iterdir()))

            generated = helper.ensure_public_key(empty, comment="operator@laptop")
            self.assertEqual(empty / "id_ed25519.pub", generated)
            self.assertTrue((empty / "id_ed25519").is_file())
            self.assertEqual(0o600, stat.S_IMODE((empty / "id_ed25519").stat().st_mode))
            self.assertEqual(0o644, stat.S_IMODE(generated.stat().st_mode))
            self.assertEqual(b"ssh-ed25519", generated.read_bytes().split()[0])
            self.assertTrue(generated.read_bytes().rstrip().endswith(b"operator@laptop"))

            rsa_only = root / "rsa-private-only"
            rsa_only.mkdir(mode=0o700)
            rsa_private = rsa_only / "id_rsa"
            rsa_private.write_bytes(b"unpaired-rsa-private-sentinel")
            rsa_private.chmod(0o600)
            rsa_before = rsa_private.stat()
            self.assertEqual(rsa_only / "id_ed25519.pub",
                             helper.ensure_public_key(rsa_only, comment="operator@laptop"))
            rsa_after = rsa_private.stat()
            self.assertEqual((rsa_before.st_dev, rsa_before.st_ino, rsa_before.st_size),
                             (rsa_after.st_dev, rsa_after.st_ino, rsa_after.st_size))

    def test_generated_pair_public_link_race_rolls_back_only_installed_private(self):
        """A rival public leaf cannot strand our newly installed private half."""
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-public-link-race-") as temporary:
            root = Path(temporary)
            fake_keygen = root / "ssh-keygen"
            fake_keygen.write_bytes(b"synthetic-keygen-fixture")
            ssh_dir = root / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            other_private = ssh_dir / "id_rsa"
            other_private.write_bytes(b"synthetic-rsa-private-do-not-read")
            other_private.chmod(0o600)
            other_before = other_private.stat()
            private = ssh_dir / "id_ed25519"
            public = ssh_dir / "id_ed25519.pub"
            rival = public_line("ssh-ed25519", 131, "rival")
            original_link = os.link
            calls = []
            rival_before = None

            def generate_staged_pair(argv, **kwargs):
                self.assertEqual(str(fake_keygen), argv[0])
                self.assertEqual("operator@laptop", argv[argv.index("-C") + 1])
                staged_private = Path(argv[argv.index("-f") + 1])
                self.assertTrue(staged_private.parent.is_relative_to(ssh_dir))
                staged_private.write_bytes(b"synthetic-generated-private-do-not-read")
                staged_private.with_suffix(".pub").write_bytes(
                    public_line("ssh-ed25519", 132, "operator@laptop")
                )
                return SimpleNamespace(returncode=0)

            def insert_rival_before_public_link(source, destination, **kwargs):
                nonlocal rival_before
                calls.append(Path(destination).name)
                if Path(destination) == public:
                    self.assertTrue(private.is_file())
                    public.write_bytes(rival)
                    rival_before = public.stat()
                return original_link(source, destination, **kwargs)

            with mock.patch.object(helper, "KEYGEN", fake_keygen), \
                 mock.patch.object(helper.subprocess, "run", side_effect=generate_staged_pair), \
                 mock.patch.object(helper.os, "link", side_effect=insert_rival_before_public_link):
                with self.assertRaisesRegex(
                    helper.SshKeyPreparationError, "cannot safely install generated key",
                ):
                    helper.generate_ed25519_pair(ssh_dir, comment="operator@laptop")

            self.assertEqual(["id_ed25519", "id_ed25519.pub"], calls)
            self.assertIsNotNone(rival_before)
            self.assertEqual(rival, public.read_bytes())
            rival_after = public.stat()
            self.assertEqual(
                (rival_before.st_dev, rival_before.st_ino, rival_before.st_size,
                 rival_before.st_mtime_ns),
                (rival_after.st_dev, rival_after.st_ino, rival_after.st_size,
                 rival_after.st_mtime_ns),
            )
            self.assertFalse(private.exists(), "the failed pair must not leave our private half")
            self.assertEqual([], list(ssh_dir.glob(".ssh-key-prep-*")))
            other_after = other_private.stat()
            self.assertEqual(
                (other_before.st_dev, other_before.st_ino, other_before.st_size,
                 other_before.st_mtime_ns),
                (other_after.st_dev, other_after.st_ino, other_after.st_size,
                 other_after.st_mtime_ns),
            )

    def test_mismatch_publication_is_atomic_no_follow_and_reports_both_fingerprints(self):
        with tempfile.TemporaryDirectory(prefix="r16-publish-") as temporary:
            root = Path(temporary)
            project = root / "project"
            project.mkdir(mode=0o700)
            source = root / "source.pub"
            source.write_bytes(public_line("ssh-ed25519", 31))
            destination = project / "laptop.pub"
            old = public_line("ssh-ed25519", 32)
            destination.write_bytes(old)
            before = destination.stat()
            helper = helper_module()
            source_stat = source.stat()
            with self.assertRaises(helper.SshKeyPreparationError):
                helper.prepare_project_public_key(
                    project, "laptop.pub", source,
                    expected_source_identity=(source_stat.st_dev, source_stat.st_ino + 1),
                )
            self.assertEqual(old, destination.read_bytes())
            self.assertEqual(before.st_ino, destination.stat().st_ino)
            output = io.StringIO()
            with redirect_stdout(output):
                helper.prepare_project_public_key(
                    project, "laptop.pub", source, on_mismatch="replace",
                )
            after = destination.stat()
            self.assertEqual(source.read_bytes(), destination.read_bytes())
            self.assertNotEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
            self.assertEqual(0o644, stat.S_IMODE(after.st_mode))
            self.assertIn(str(source), output.getvalue())
            self.assertIn(fingerprint(old), output.getvalue())
            self.assertIn(fingerprint(source.read_bytes()), output.getvalue())

            alternate_comment = root / "alternate-comment.pub"
            alternate_comment.write_bytes(public_line("ssh-ed25519", 31, "different-comment"))
            matching = destination.stat()
            helper.prepare_project_public_key(project, "laptop.pub", alternate_comment)
            self.assertEqual((matching.st_dev, matching.st_ino),
                             (destination.stat().st_dev, destination.stat().st_ino))
            self.assertEqual(source.read_bytes(), destination.read_bytes())

            outside = root / "outside.pub"
            outside.write_bytes(old)
            symlink = project / "mgmt-server.pub"
            symlink.symlink_to(outside)
            with self.assertRaises(Exception):
                helper.prepare_project_public_key(project, "mgmt-server.pub", source)
            self.assertEqual(old, outside.read_bytes())
            self.assertTrue(symlink.is_symlink())

            source_link = root / "source-link.pub"
            source_link.symlink_to(source)
            with self.assertRaises(Exception):
                helper.prepare_project_public_key(project, "laptop.pub", source_link)
            self.assertEqual(source.read_bytes(), destination.read_bytes())

            with self.assertRaises(Exception):
                helper.prepare_project_public_key(project, "../outside.pub", source)
            self.assertEqual(old, outside.read_bytes())

    def test_source_same_size_rewrite_before_publication_rejects_stale_key(self):
        """Publication must not succeed from a key that changed after its first read."""
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-source-republish-") as temporary:
            root = Path(temporary)
            project = root / "project"
            project.mkdir(mode=0o700)
            source = root / "source.pub"
            original = public_line("ssh-ed25519", 145, "stable")
            replacement = public_line("ssh-ed25519", 146, "stable")
            self.assertEqual(len(original), len(replacement))
            source.write_bytes(original)
            before = source.stat()
            destination = project / "laptop.pub"
            destination.write_bytes(b"")
            destination_inode = destination.stat().st_ino
            original_lstat = os.lstat
            source_probes = 0
            mutated = False

            def rewrite_before_source_revalidation(path, *args, **kwargs):
                nonlocal source_probes, mutated
                if os.fspath(path) == str(source):
                    source_probes += 1
                    if source_probes == 3:
                        time.sleep(0.02)
                        with source.open("r+b") as writer:
                            self.assertEqual(len(replacement), writer.write(replacement))
                            writer.flush()
                            os.fsync(writer.fileno())
                        os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))
                        after = source.stat()
                        self.assertEqual(
                            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
                            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
                        )
                        self.assertNotEqual(before.st_ctime_ns, after.st_ctime_ns)
                        mutated = True
                return original_lstat(path, *args, **kwargs)

            with mock.patch.object(helper.os, "lstat", side_effect=rewrite_before_source_revalidation):
                with self.assertRaisesRegex(
                    helper.SshKeyPreparationError, "source public key changed before publication",
                ):
                    helper.prepare_project_public_key(project, "laptop.pub", source)
            self.assertEqual(3, source_probes)
            self.assertTrue(mutated)
            self.assertEqual(replacement, source.read_bytes())
            self.assertEqual(b"", destination.read_bytes())
            self.assertEqual(destination_inode, destination.stat().st_ino)
            self.assertEqual([], list(project.glob(".laptop.pub.*.tmp")))

    def test_explicit_rotation_rejects_target_rebind_without_touching_outside(self):
        """The retained explicit rotation primitive still detects a leaf race."""
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-rotate-rebind-") as temporary:
            root = Path(temporary).resolve()
            project = root / "project"
            project.mkdir(mode=0o700)
            source = root / "source.pub"
            source.write_bytes(public_line("ssh-ed25519", 111, "new"))
            old = public_line("ssh-ed25519", 112, "old")
            target = project / "laptop.pub"
            target.write_bytes(old)
            outside = root / "outside.pub"
            outside.write_bytes(old)
            original_read = helper._read_project_leaf
            calls = 0

            def rebind_before_second_read(directory_fd, name):
                nonlocal calls
                if name == "laptop.pub":
                    calls += 1
                    if calls == 2:
                        target.rename(project / "held-original.pub")
                        target.symlink_to(outside)
                return original_read(directory_fd, name)

            with mock.patch.object(helper, "_read_project_leaf", side_effect=rebind_before_second_read):
                with self.assertRaises(helper.SshKeyPreparationError):
                    helper.prepare_project_public_key(
                        project, "laptop.pub", source, on_mismatch="replace",
                    )
            self.assertEqual(2, calls)
            self.assertTrue(target.is_symlink())
            self.assertEqual(old, outside.read_bytes())
            self.assertEqual(old, (project / "held-original.pub").read_bytes())
            self.assertEqual([], list(project.glob(".laptop.pub.*.tmp")))

    def test_empty_placeholder_fill_on_same_inode_is_never_overwritten(self):
        """A real key arriving in the old leaf before publish wins the race."""
        helper = helper_module()
        with tempfile.TemporaryDirectory(prefix="r16-same-inode-fill-") as temporary:
            root = Path(temporary).resolve()
            project = root / "project"
            project.mkdir(mode=0o700)
            source = root / "source.pub"
            source.write_bytes(public_line("ssh-ed25519", 121, "generated"))
            injected = public_line("ssh-ed25519", 122, "owner-arrived")
            target = project / "laptop.pub"
            target.write_bytes(b"")
            original_identity = target.stat().st_dev, target.stat().st_ino
            original_read = helper._read_project_leaf
            calls = 0

            def fill_before_second_read(directory_fd, name):
                nonlocal calls
                if name == "laptop.pub":
                    calls += 1
                    if calls == 2:
                        fd = os.open(target, os.O_WRONLY | os.O_NOFOLLOW)
                        try:
                            os.ftruncate(fd, 0)
                            self.assertEqual(len(injected), os.write(fd, injected))
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                        self.assertEqual(
                            original_identity,
                            (target.stat().st_dev, target.stat().st_ino),
                        )
                return original_read(directory_fd, name)

            narration = io.StringIO()
            with mock.patch.object(
                helper, "_read_project_leaf", side_effect=fill_before_second_read,
            ), redirect_stdout(narration):
                with self.assertRaises(helper.SshKeyPreparationError):
                    helper.prepare_project_public_key(project, "laptop.pub", source)
            self.assertEqual(2, calls)
            self.assertEqual(injected, target.read_bytes())
            self.assertEqual(
                original_identity, (target.stat().st_dev, target.stat().st_ino),
            )
            self.assertEqual([], list(project.glob(".laptop.pub.*.tmp")))
            self.assertNotIn("[CHANGE]", narration.getvalue())

    @unittest.skipUnless(
        os.name == "posix" and Path("/usr/bin/ssh-keygen").is_file(),
        "requires the pinned POSIX /usr/bin/ssh-keygen -lf external oracle",
    )
    def test_reported_sha256_matches_ssh_keygen_lf_external_oracle(self):
        def oracle(path: Path) -> str:
            result = subprocess.run(
                ["/usr/bin/ssh-keygen", "-lf", str(path)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            fields = result.stdout.strip().split()
            self.assertGreaterEqual(len(fields), 2, result.stdout)
            self.assertTrue(fields[1].startswith("SHA256:"), result.stdout)
            return fields[1]

        with tempfile.TemporaryDirectory(prefix="r16-fingerprint-oracle-") as temporary:
            root = Path(temporary)
            project = root / "project"
            project.mkdir(mode=0o700)
            source = root / "source.pub"
            source.write_bytes(public_line("ssh-ed25519", 71, "new"))
            destination = project / "laptop.pub"
            destination.write_bytes(public_line("ssh-ed25519", 72, "old"))
            # Both expectations come from the pinned external OpenSSH binary,
            # not this test's fingerprint recipe or the helper under test.
            old_expected, new_expected = oracle(destination), oracle(source)
            self.assertNotEqual(old_expected, new_expected)
            helper = helper_module()
            output = io.StringIO()
            with redirect_stdout(output):
                helper.prepare_project_public_key(
                    project, "laptop.pub", source, on_mismatch="replace",
                )
            self.assertIn(f"old={old_expected}", output.getvalue())
            self.assertIn(f"new={new_expected}", output.getvalue())


class DelegatedSetupPublicKeyContract(unittest.TestCase):
    """Direct setup key gate; every HOME, project, and lock is private."""

    def _invoke(self, setup, root: Path, project: Path, home: Path,
                *, delegated: bool, inherited_fd: bool, standalone_step_2: bool = False) -> tuple[str, int]:
        """standalone_step_2 (D4, R-016 §4.2): step 1 plans the P2P source without writing and its validation is
        inert; the stop is step 2's real selection, after laptop.pub; only real selections are counted."""
        class BeforeP2p(Exception):
            pass

        def select(_project, *, plan_only=False):
            if plan_only:
                return str(project / "p2p.xlsx")
            raise BeforeP2p()

        lock_path = root / ".deployment.lock"
        lock_path.touch(mode=0o600)
        parent_fd = child_fd = None
        if inherited_fd:
            parent_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
            fcntl.flock(parent_fd, fcntl.LOCK_EX)
            child_fd = os.dup(parent_fd)
        environment = {"HOME": str(home)}
        if delegated:
            environment["HTTP_SETUP_KEY_MODE"] = "server-delegated"
        if child_fd is not None:
            environment["HTTP_DEPLOYMENT_LOCK_FD"] = str(child_fd)
        try:
            with mock.patch.dict(os.environ, environment), \
                 mock.patch("platform.system", return_value="Linux"), \
                 mock.patch.object(setup, "HTTP_BASE", str(root)), \
                 mock.patch.object(setup, "HERE", str(root)), \
                 mock.patch.object(setup, "stop_native_ztp_monitors"), \
                 mock.patch.object(setup, "_initialize_project_from_template"), \
                 mock.patch.object(setup, "_select_p2p_source",
                                   side_effect=select if standalone_step_2 else BeforeP2p) as p2p, \
                 mock.patch.object(setup, "_validate_project", return_value=True) if standalone_step_2 \
                 else mock.patch.object(setup, "_validate_project", wraps=setup._validate_project), \
                 mock.patch.dict(setup.deployment_lock.__globals__, {"assert_writer_allowed": lambda **_kw: None}), \
                 redirect_stdout(io.StringIO()):
                if child_fd is None:
                    os.environ.pop("HTTP_DEPLOYMENT_LOCK_FD", None)
                if not delegated:
                    os.environ.pop("HTTP_SETUP_KEY_MODE", None)
                try:
                    declared_role = "management-server" if delegated else "workstation"
                    result = setup.main(["-y", "--strict", "--confirm-project-switch",
                                         f"--host-role={declared_role}", str(project)])
                except BeforeP2p:
                    outcome = "before-p2p"
                except SystemExit as exc:
                    outcome = f"exit:{exc.code}"
                else:
                    outcome = f"return:{result}"
            calls = [call for call in p2p.call_args_list
                     if not (standalone_step_2 and call.kwargs.get("plan_only"))]
            return outcome, len(calls)
        finally:
            if child_fd is not None:
                try:
                    os.close(child_fd)
                except OSError:
                    pass  # A real child closes its own copy of the lock FD.
            if parent_fd is not None:
                fcntl.flock(parent_fd, fcntl.LOCK_UN)
                os.close(parent_fd)

    def _fixture(self, root: Path, *, laptop: bytes | None):
        # setup's log-root lock requires the real infra parent present in a
        # checkout; create it instead of mocking the lock out of the test.
        (root / "infra").mkdir()
        home = root / "server-home"
        (home / ".ssh").mkdir(parents=True, mode=0o700)
        server = public_line("ssh-ed25519", 82, "server")
        (home / ".ssh/id_ed25519.pub").write_bytes(server)
        project = root / "project"
        project.mkdir(mode=0o700)
        # This fixture exercises the REQ16 key boundary after setup's R22
        # preflight, so provide independently valid disabled-mode inputs.
        (project / "01-global.yaml").write_text(
            "common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n"
            "    ztp:\n      status: disabled\n", encoding="utf-8",
        )
        (project / "02-dhcp-subnet_config.csv").write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,"
            "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
        )
        (project / "mgmt-server.pub").write_bytes(server)
        if laptop is not None:
            (project / "laptop.pub").write_bytes(laptop)
        return home, project, server

    def test_delegated_setup_preserves_real_laptop_without_reading_server_home(self):
        setup = setup_module("r16_direct_delegated_valid")
        with tempfile.TemporaryDirectory(prefix="r16-direct-delegated-") as temporary:
            root = Path(temporary).resolve()
            laptop_key = public_line("ssh-ed25519", 81, "laptop")
            home, project, server = self._fixture(root, laptop=laptop_key)
            target = project / "laptop.pub"
            before = target.stat()
            outcome, p2p_calls = self._invoke(
                setup, root, project, home, delegated=True, inherited_fd=True,
            )
            self.assertEqual("before-p2p", outcome)
            self.assertEqual(1, p2p_calls)
            self.assertEqual(laptop_key, target.read_bytes())
            self.assertEqual((before.st_dev, before.st_ino),
                             (target.stat().st_dev, target.stat().st_ino))
            self.assertEqual(server, (project / "mgmt-server.pub").read_bytes())
            self.assertFalse((home / ".ssh/id_ed25519").exists())

    def test_delegated_setup_rejects_invalid_laptop_before_p2p(self):
        setup = setup_module("r16_direct_delegated_invalid")
        cases = {
            "missing": None,
            "empty": b"",
            "malformed": b"ssh-ed25519 invalid!!!\n",
            "same-as-management": public_line("ssh-ed25519", 82, "server"),
        }
        for label, payload in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix=f"r16-{label}-") as temporary:
                root = Path(temporary).resolve()
                home, project, server = self._fixture(root, laptop=payload)
                target = project / "laptop.pub"
                before_ino = target.stat().st_ino if target.exists() else None
                outcome, p2p_calls = self._invoke(
                    setup, root, project, home, delegated=True, inherited_fd=True,
                )
                self.assertIn(outcome, ("exit:1", "return:1"))
                self.assertEqual(0, p2p_calls)
                self.assertEqual(payload, target.read_bytes() if target.exists() else None)
                self.assertEqual(before_ino, target.stat().st_ino if target.exists() else None)
                self.assertEqual(server, (project / "mgmt-server.pub").read_bytes())

    def test_delegated_mode_without_inherited_lock_fd_fails_before_key_write(self):
        setup = setup_module("r16_direct_delegated_no_fd")
        with tempfile.TemporaryDirectory(prefix="r16-delegated-no-fd-") as temporary:
            root = Path(temporary).resolve()
            laptop_key = public_line("ssh-ed25519", 81, "laptop")
            home, project, _server = self._fixture(root, laptop=laptop_key)
            target = project / "laptop.pub"
            before = target.stat()
            outcome, p2p_calls = self._invoke(
                setup, root, project, home, delegated=True, inherited_fd=False,
            )
            self.assertIn(outcome, ("exit:1", "return:1"))
            self.assertEqual(0, p2p_calls)
            self.assertEqual(laptop_key, target.read_bytes())
            self.assertEqual(before.st_ino, target.stat().st_ino)

    def test_standalone_setup_still_prepares_laptop_key_from_own_home(self):
        setup = setup_module("r16_direct_standalone")
        with tempfile.TemporaryDirectory(prefix="r16-standalone-") as temporary:
            root = Path(temporary).resolve()
            home, project, _server = self._fixture(root, laptop=b"")
            local_key = public_line("ssh-ed25519", 81, "laptop")
            (home / ".ssh/id_ed25519.pub").write_bytes(local_key)
            outcome, p2p_calls = self._invoke(
                setup, root, project, home, delegated=False, inherited_fd=False, standalone_step_2=True,
            )
            self.assertEqual("before-p2p", outcome)
            self.assertEqual(1, p2p_calls)
            self.assertEqual(local_key, (project / "laptop.pub").read_bytes())


class LPLinkedLaptopKeyConfigOnlyPreflightContract(unittest.TestCase):
    """The workstation load key preflight accepts the operator's own laptop.pub link.

    Expectations (independent of the implementation):
    - 需求文档 R-014 第 3 条 (owner 2026-11-02): users may make ``laptop.pub`` a link to their own
      key; "setup、load 读取时跟随链接，按真实文件校验（普通文件、非空、格式正确）"; setup and load
      only read, never write through it (第 2 条).
    - agentWP11.report.md §7 D1 option (a), assigned by http dev on 2026-11-08: the entry of
      ``11-load.py::_prepare_pubkeys_without_management_injection`` resolves the project's input
      links once with ``tools/_package_common.py::read_project_input_links`` and the key identity
      is computed from the bytes read there; downstream no-follow readers are not relaxed.
    - The existing preflight rule "项目中的管理服务器公钥与项目电脑公钥相同" is refused (load
      ``LoadError``); a dangling, non-regular or oversized link target is still refused.
    """

    MARKED_MANAGEMENT = b"mgmt-server.pub\n"

    def fixture(self, root: Path, *, management: bytes = b"") -> tuple[Path, Path, Path]:
        ssh = root / "laptop-home/.ssh"
        ssh.mkdir(parents=True, mode=0o700)
        project = root / "project"
        project.mkdir(mode=0o700)
        (project / "mgmt-server.pub").write_bytes(management)
        (project / ".management-pubkeys").write_bytes(self.MARKED_MANAGEMENT)
        work = root / "Work"
        work.mkdir()
        return ssh, project, work

    def preflight(self, loader, project: Path, ssh: Path, *, dry_run: bool = True):
        """Return (selected keys, None) or (None, LoadError text); never lets the error escape."""
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                selected = loader.prepare_pubkeys(
                    project, ssh_dir=ssh, dry_run=dry_run,
                    inject_management_key=False,
                    allow_management_key_generation=False,
                )
        except loader.LoadError as exc:
            return None, str(exc)
        return selected, None

    @staticmethod
    def snapshot(*paths: Path) -> dict[Path, tuple]:
        return {
            path: (os.readlink(path) if path.is_symlink() else None,
                   path.read_bytes() if path.is_file() else None)
            for path in paths
        }

    def test_link_outside_the_project_passes_and_nothing_is_written(self):
        loader = load_module("lp_linked_laptop_key_passes")
        with tempfile.TemporaryDirectory(prefix="lp-linked-laptop-") as temporary:
            root = Path(temporary).resolve()
            ssh, project, work = self.fixture(root)
            key = public_line("ssh-ed25519", 121, "operator@desk")
            external = work / "operator.pub"
            external.write_bytes(key)
            laptop = project / "laptop.pub"
            laptop.symlink_to(external)
            before = self.snapshot(laptop, external, project / "mgmt-server.pub")

            for dry_run in (True, False):
                with self.subTest(dry_run=dry_run):
                    selected, error = self.preflight(loader, project, ssh, dry_run=dry_run)
                    self.assertIsNone(error)
                    self.assertEqual((laptop, project / "mgmt-server.pub"), selected)
                    self.assertEqual(before, self.snapshot(
                        laptop, external, project / "mgmt-server.pub",
                    ))
            self.assertEqual([], sorted(ssh.iterdir()))
            self.assertEqual(["operator.pub"], sorted(item.name for item in work.iterdir()))

    def test_identity_is_computed_from_the_bytes_read_once_at_the_entry(self):
        """The duplicate-key rule sees the key read at the entry, not a later re-read."""
        laptop_key = public_line("ssh-ed25519", 122, "operator@desk")
        management_key = public_line("ssh-ed25519", 123, "root@management-server")
        # The same management identity under another comment (identity ignores the comment).
        management_alias = public_line("ssh-ed25519", 123, "renamed")
        cases = (
            # (bytes at the entry read, bytes after it, expected LoadError pattern or None)
            ("distinct-at-entry", laptop_key, management_alias, None),
            ("duplicate-at-entry", management_alias, laptop_key, "相同"),
        )
        for label, at_entry, afterwards, expected in cases:
            with self.subTest(case=label), \
                 tempfile.TemporaryDirectory(prefix="lp-linked-identity-") as temporary:
                loader = load_module(f"lp_linked_identity_{label.replace('-', '_')}")
                package_common = sys.modules["_package_common"]
                real_reader = package_common.read_project_input_links
                root = Path(temporary).resolve()
                ssh, project, work = self.fixture(root, management=management_key)
                external = work / "operator.pub"
                external.write_bytes(at_entry)
                (project / "laptop.pub").symlink_to(external)
                calls = []

                def read_then_rewrite_target(project_dir, **options):
                    result = real_reader(project_dir, **options)
                    calls.append({item.name: item.payload for item in result})
                    external.write_bytes(afterwards)
                    return result

                with mock.patch.object(
                    loader, "read_project_input_links", read_then_rewrite_target, create=True,
                ):
                    selected, error = self.preflight(loader, project, ssh)
                self.assertEqual([{"laptop.pub": at_entry}], calls)
                if expected is None:
                    self.assertIsNone(error)
                    self.assertIn(project / "laptop.pub", selected)
                else:
                    self.assertIsNotNone(error)
                    self.assertRegex(error, expected)
                self.assertEqual(management_key, (project / "mgmt-server.pub").read_bytes())

    def test_dangling_non_regular_and_oversized_targets_are_still_refused(self):
        oversized = public_line("ssh-ed25519", 124, "operator@desk") + b"# padding\n" * 7000
        self.assertGreater(len(oversized), 64 * 1024)
        cases = ("dangling", "directory", "fifo", "empty", "oversized")
        for label in cases:
            with self.subTest(target=label), \
                 tempfile.TemporaryDirectory(prefix="lp-linked-refused-") as temporary:
                loader = load_module(f"lp_linked_refused_{label}")
                root = Path(temporary).resolve()
                ssh, project, work = self.fixture(root)
                target = work / "operator.pub"
                if label == "directory":
                    target.mkdir()
                elif label == "fifo":
                    os.mkfifo(target)
                elif label == "empty":
                    target.write_bytes(b"")
                elif label == "oversized":
                    target.write_bytes(oversized)
                laptop = project / "laptop.pub"
                laptop.symlink_to(target)
                before = self.snapshot(laptop, project / "mgmt-server.pub")
                work_before = sorted(item.name for item in work.iterdir())

                selected, error = self.preflight(loader, project, ssh)
                self.assertIsNone(selected)
                self.assertIsNotNone(error)
                self.assertEqual(before, self.snapshot(laptop, project / "mgmt-server.pub"))
                self.assertEqual(work_before, sorted(item.name for item in work.iterdir()))
                if label == "oversized":
                    self.assertEqual(oversized, target.read_bytes())
                self.assertEqual([], sorted(ssh.iterdir()))


# R-035/P053 (v3.1.6 guide WP-NS2 :752-755): the exact operator line when a Native load has no laptop key.
NATIVE_NO_LAPTOP_LOAD_LINE = (
    "[KEY] 本项目没有电脑公钥 laptop.pub：本次只发布管理服务器公钥；"
    "之后放入有效的电脑公钥并重跑 load 即会发布"
)
# R-035/P053 (guide :764): the strict-setup warning for a missing or 0-byte laptop.pub in the Native mode.
NATIVE_NO_LAPTOP_SETUP_WARNING = "未提供电脑公钥，本次只发布管理服务器公钥"


def disposable_server_pair(ssh: Path) -> bytes:
    """A throwaway Ed25519 pair in a private ssh dir (the original fixture shape); returns its public line."""
    ssh.mkdir(parents=True, mode=0o700)
    subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
         "-C", "root@management-server", "-f", str(ssh / "id_ed25519")],
        check=True, capture_output=True,
    )
    (ssh / "id_ed25519.pub").chmod(0o644)
    return (ssh / "id_ed25519.pub").read_bytes()


def native_project(path: Path, *, laptop: bytes | None, management: bytes = b"") -> Path:
    """Project keys as a management-server clone has them: marker, management placeholder, maybe laptop."""
    path.mkdir(mode=0o700)
    marker = path / ".management-pubkeys"
    marker.write_bytes(b"mgmt-server.pub\n")
    marker.chmod(0o644)
    placeholder = path / "mgmt-server.pub"
    placeholder.write_bytes(management)
    placeholder.chmod(0o644)
    if laptop is not None:
        leaf = path / "laptop.pub"
        leaf.write_bytes(laptop)
        leaf.chmod(0o644)
    return path


class NativeLaptopOptionalLoadContract(unittest.TestCase):
    """R-035/P053: only the explicit Native management policy may load without a laptop key.

    Expectations: guide WP-NS2 改什么 1-2 (:743-755) and 先写的测试 (:770-774).  Missing, or a qualified
    0-byte laptop.pub, publishes the management key alone; every other refusal stays as it was, and the
    policy is False for every other caller.  Public keys are hand-made vectors; the management pair is
    a disposable private fixture; no real HOME is read.
    """

    def run_prepare(self, loader, project: Path, ssh: Path, **policy):
        narration = io.StringIO()
        with redirect_stdout(narration):
            result = loader.prepare_pubkeys(
                project, ssh_dir=ssh, dry_run=False, inject_management_key=True,
                allow_management_key_generation=False, **policy,
            )
        return result, narration.getvalue()

    def test_missing_or_empty_laptop_publishes_only_the_management_key(self):
        loader = load_module("ns2_native_policy_accept")
        for label, payload in (("missing", None), ("empty", b"")):
            with self.subTest(laptop=label), tempfile.TemporaryDirectory(prefix=f"ns2-{label}-") as temporary:
                root = Path(temporary).resolve()
                server = disposable_server_pair(root / "server-home/.ssh")
                project = native_project(root / "project", laptop=payload)
                laptop = project / "laptop.pub"
                before = laptop.stat() if payload is not None else None
                result, narration = self.run_prepare(
                    loader, project, root / "server-home/.ssh", laptop_key_optional=True,
                )
                # guide :753 返回名单只含合格的非空 key（至少有 management）
                self.assertEqual((project / "mgmt-server.pub",), result)
                self.assertEqual(server, (project / "mgmt-server.pub").read_bytes())
                # guide :755 the exact operator line
                self.assertIn(NATIVE_NO_LAPTOP_LOAD_LINE, narration)
                self.assertNotIn("设备只接受", narration)
                if before is None:
                    self.assertFalse(os.path.lexists(laptop))
                else:
                    after = laptop.stat()
                    self.assertEqual(b"", laptop.read_bytes())
                    self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))

    def test_valid_distinct_laptop_still_publishes_both_keys(self):
        loader = load_module("ns2_native_policy_two")
        with tempfile.TemporaryDirectory(prefix="ns2-two-") as temporary:
            root = Path(temporary).resolve()
            disposable_server_pair(root / "server-home/.ssh")
            laptop_key = public_line("ssh-ed25519", 121, "laptop")
            project = native_project(root / "project", laptop=laptop_key)
            result, narration = self.run_prepare(
                loader, project, root / "server-home/.ssh", laptop_key_optional=True,
            )
            self.assertEqual((project / "laptop.pub", project / "mgmt-server.pub"), result)
            self.assertEqual(laptop_key, (project / "laptop.pub").read_bytes())
            self.assertNotIn(NATIVE_NO_LAPTOP_LOAD_LINE, narration)

    def test_policy_keeps_every_other_refusal(self):
        """guide :751-752, :771: bad laptop/other *.pub, management half/marker/placeholder, unsafe leaves."""
        loader = load_module("ns2_native_policy_refusals")

        def same_blob(root, project, server):
            fields = server.split()
            (project / "laptop.pub").write_bytes(fields[0] + b" " + fields[1] + b" another-comment\n")

        def laptop_bytes(payload):
            return lambda root, project, server: (project / "laptop.pub").write_bytes(payload)

        def extra(payload):
            return lambda root, project, server: (project / "extra.pub").write_bytes(payload)

        def marker(root, project, server):
            (project / ".management-pubkeys").write_bytes(b"other.pub\n")

        def foreign_placeholder(root, project, server):
            (project / "mgmt-server.pub").write_bytes(public_line("ssh-ed25519", 122, "other-server"))

        def placeholder_mode(root, project, server):
            (project / "mgmt-server.pub").chmod(0o600)

        def half_pair(root, project, server):
            (root / "server-home/.ssh/id_ed25519.pub").unlink()

        def laptop_mode(root, project, server):
            (project / "laptop.pub").write_bytes(b"")
            (project / "laptop.pub").chmod(0o600)

        def laptop_symlink(root, project, server):
            (root / "elsewhere.pub").write_bytes(b"")
            (project / "laptop.pub").symlink_to(root / "elsewhere.pub")

        def laptop_hardlink(root, project, server):
            (project / "laptop.pub").write_bytes(b"")
            (project / "laptop.pub").chmod(0o644)
            os.link(project / "laptop.pub", root / "second-name")

        def laptop_fifo(root, project, server):
            os.mkfifo(project / "laptop.pub", 0o644)

        def laptop_directory(root, project, server):
            (project / "laptop.pub").mkdir(mode=0o755)

        cases = {
            "same-blob-other-comment": same_blob,
            "malformed-nonempty": laptop_bytes(b"ssh-ed25519 invalid!!!\n"),
            "whitespace-only": laptop_bytes(b" \n"),
            "other-pub-malformed": extra(b"ssh-ed25519 invalid!!!\n"),
            "other-pub-empty": extra(b""),
            "management-marker": marker,
            "management-placeholder-foreign": foreign_placeholder,
            "management-placeholder-mode": placeholder_mode,
            "management-half-pair": half_pair,
            "laptop-mode": laptop_mode,
            "laptop-symlink": laptop_symlink,
            "laptop-hardlink": laptop_hardlink,
            "laptop-fifo": laptop_fifo,
            "laptop-directory": laptop_directory,
        }
        for label, mutate in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix=f"ns2-{label}-") as temporary:
                root = Path(temporary).resolve()
                server = disposable_server_pair(root / "server-home/.ssh")
                project = native_project(root / "project", laptop=None)
                mutate(root, project, server)
                for leaf in project.glob("*.pub"):
                    if leaf.is_file() and not leaf.is_symlink() and label not in (
                            "laptop-mode", "management-placeholder-mode"):
                        leaf.chmod(0o644)
                placeholder_before = (project / "mgmt-server.pub").read_bytes()
                with self.assertRaises(loader.LoadError):
                    self.run_prepare(loader, project, root / "server-home/.ssh", laptop_key_optional=True)
                # zero publication: the management placeholder is never written on a refusal
                self.assertEqual(placeholder_before, (project / "mgmt-server.pub").read_bytes())

    def test_policy_false_callers_keep_the_original_missing_or_empty_refusal(self):
        """guide :745: workstation, configuration preflight, Supervisor and direct callers default to False."""
        loader = load_module("ns2_native_policy_false")
        for label, payload in (("missing", None), ("empty", b"")):
            for policy in ({}, {"laptop_key_optional": False}):
                with self.subTest(laptop=label, policy=policy), \
                        tempfile.TemporaryDirectory(prefix=f"ns2-false-{label}-") as temporary:
                    root = Path(temporary).resolve()
                    disposable_server_pair(root / "server-home/.ssh")
                    project = native_project(root / "project", laptop=payload)
                    with self.assertRaises(loader.LoadError):
                        self.run_prepare(loader, project, root / "server-home/.ssh", **policy)
                    self.assertEqual(b"", (project / "mgmt-server.pub").read_bytes())
        # The configuration-only preflight keeps its own rule (guide :745 _prepare_pubkeys_without_management_
        # injection): a missing laptop.pub with an empty management placeholder stays refused, policy or not.
        with self.subTest(path="configuration-only"), \
                tempfile.TemporaryDirectory(prefix="ns2-config-missing-") as temporary:
            root = Path(temporary).resolve()
            project = native_project(root / "project", laptop=None)
            with redirect_stdout(io.StringIO()), self.assertRaises(loader.LoadError):
                loader.prepare_pubkeys(
                    project, ssh_dir=root / "absent", dry_run=False, inject_management_key=False,
                    allow_management_key_generation=False, laptop_key_optional=True,
                )

    def test_native_validate_inputs_hands_the_policy_to_the_key_gate(self):
        """guide :743-744: validate_inputs carries the policy to prepare_pubkeys; the key gate is not mocked."""
        loader = load_module("ns2_native_validate_inputs")
        with tempfile.TemporaryDirectory(prefix="ns2-validate-inputs-") as temporary:
            root = Path(temporary).resolve()
            ssh = root / "server-home/.ssh"
            server = disposable_server_pair(ssh)
            project = native_project(root / "project", laptop=b"")
            for name in ("01-global.yaml", "02-devices_config.csv", "02-dhcp-subnet_config.csv", "p2p.xlsx"):
                (project / name).write_bytes(name.encode("ascii") + b"\n")
            settings = SimpleNamespace(schema_version=1, http_enabled=False, versions={})
            args = SimpleNamespace(
                mini=None, no_upgrade=True, p2p_file=None, deployment_scope="all", switch_scope="all",
                ssh_dir=ssh, dry_run=False,
            )
            outcomes = {}
            for policy in ({"laptop_key_optional": True}, {}):
                with mock.patch.object(loader, "_load_global_document", return_value={}), \
                     mock.patch.object(loader, "load_global", return_value=settings), \
                     mock.patch.object(loader, "find_placeholder_password_sections", return_value=()), \
                     mock.patch.object(loader, "apply_subnet_service_ips", return_value=settings), \
                     mock.patch.object(loader, "load_device_types", return_value=frozenset()), \
                     mock.patch.object(loader, "select_p2p", return_value=project / "p2p.xlsx"), \
                     mock.patch.object(loader, "validate_subnet_file"), \
                     mock.patch.object(loader, "project_air_topology_policy", return_value=None), \
                     mock.patch.object(loader, "project_mini_air_devices", return_value=(None, None)), \
                     mock.patch.object(loader, "validate_shared_artifact_receipts"), \
                     mock.patch.object(loader, "runtime_os", return_value="Linux"), \
                     redirect_stdout(io.StringIO()):
                    try:
                        inputs, _images = loader.validate_inputs(
                            project, args, allow_management_key_generation=False,
                            host_role="management-server", **policy,
                        )
                    except loader.LoadError as exc:
                        outcomes[bool(policy)] = exc
                    else:
                        outcomes[bool(policy)] = inputs.pubkeys
            self.assertEqual((project / "mgmt-server.pub",), outcomes[True])
            self.assertEqual(server, (project / "mgmt-server.pub").read_bytes())
            self.assertIsInstance(outcomes[False], loader.LoadError)


class NativeDelegatedSetupContract(unittest.TestCase):
    """R-035/P053 setup side (guide WP-NS2 改什么 3-4 :756-764, 先写的测试 :775-778).

    A new exact HTTP_SETUP_KEY_MODE value ``server-delegated-native`` lets load's Native child go on
    without a laptop key; ``server-delegated`` stays as it is; an unknown value, a contradicting role or
    no inherited lock is refused as before.  Every HOME, project and lock is private.
    """

    def invoke(self, setup, root: Path, project: Path, home: Path, *, key_mode: str | None,
               role: str = "management-server", inherited_fd: bool = True,
               strict_inputs: bool = False) -> tuple[str, int, str]:
        """Real setup.main; the first P2P selection is the sentinel unless strict_inputs lets step 1 run."""
        class BeforeP2p(Exception):
            pass

        def select(_project, *, plan_only=False):
            if strict_inputs and plan_only:
                return str(project / "p2p.xlsx")
            raise BeforeP2p()

        lock_path = root / ".deployment.lock"
        lock_path.touch(mode=0o600)
        parent_fd = child_fd = None
        if inherited_fd:
            parent_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
            fcntl.flock(parent_fd, fcntl.LOCK_EX)
            child_fd = os.dup(parent_fd)
        environment = {"HOME": str(home)}
        if key_mode is not None:
            environment["HTTP_SETUP_KEY_MODE"] = key_mode
        if child_fd is not None:
            environment["HTTP_DEPLOYMENT_LOCK_FD"] = str(child_fd)
        narration = io.StringIO()
        try:
            with mock.patch.dict(os.environ, environment), \
                 mock.patch("platform.system", return_value="Linux"), \
                 mock.patch.object(setup, "HTTP_BASE", str(root)), \
                 mock.patch.object(setup, "HERE", str(root)), \
                 mock.patch.object(setup, "stop_native_ztp_monitors"), \
                 mock.patch.object(setup, "_initialize_project_from_template"), \
                 mock.patch.object(setup, "_prepare_laptop_public_key",
                                   side_effect=AssertionError("a delegated child never reads its own HOME key")), \
                 mock.patch.object(setup, "_select_p2p_source", side_effect=select) as p2p, \
                 mock.patch.object(setup, "_validate_xlsx", return_value=([], [])), \
                 mock.patch.dict(setup.deployment_lock.__globals__, {"assert_writer_allowed": lambda **_kw: None}), \
                 redirect_stdout(narration):
                if child_fd is None:
                    os.environ.pop("HTTP_DEPLOYMENT_LOCK_FD", None)
                if key_mode is None:
                    os.environ.pop("HTTP_SETUP_KEY_MODE", None)
                try:
                    result = setup.main(["-y", "--strict", "--no-upgrade", "--confirm-project-switch",
                                         f"--host-role={role}", str(project)])
                except BeforeP2p:
                    outcome = "before-p2p"
                except SystemExit as exc:
                    outcome = f"exit:{exc.code}"
                else:
                    outcome = f"return:{result}"
            calls = [call for call in p2p.call_args_list if not (strict_inputs and call.kwargs.get("plan_only"))]
            return outcome, len(calls), narration.getvalue()
        finally:
            if child_fd is not None:
                try:
                    os.close(child_fd)
                except OSError:
                    pass  # A real child closes its own copy of the lock FD.
            if parent_fd is not None:
                fcntl.flock(parent_fd, fcntl.LOCK_UN)
                os.close(parent_fd)

    def fixture(self, root: Path, *, laptop: bytes | None):
        (root / "infra").mkdir()
        home = root / "server-home"
        (home / ".ssh").mkdir(parents=True, mode=0o700)
        server = public_line("ssh-ed25519", 82, "server")
        project = root / "project"
        project.mkdir(mode=0o700)
        # strict step 1 also checks the common section, so the URL prefix is declared (template shape)
        (project / "01-global.yaml").write_text(
            "common:\n  mgmt:\n    dhcp-server:\n      status: disabled\n"
            "    ztp:\n      status: disabled\n      ztp_url_prefix: /ztp\n", encoding="utf-8",
        )
        (project / "02-dhcp-subnet_config.csv").write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,"
            "ztp_service_ip,cumulus_profile,nvos_ztp\n", encoding="utf-8",
        )
        (project / "p2p.xlsx").write_bytes(b"synthetic workbook placeholder\n")
        (project / ".management-pubkeys").write_bytes(b"mgmt-server.pub\n")
        (project / "mgmt-server.pub").write_bytes(server)
        if laptop is not None:
            (project / "laptop.pub").write_bytes(laptop)
        return home, project, server

    def test_native_mode_reaches_p2p_once_without_a_laptop_key(self):
        setup = setup_module("ns2_native_setup_accept")
        for label, payload in (("missing", None), ("empty", b""),
                               ("valid-distinct", public_line("ssh-ed25519", 81, "laptop"))):
            with self.subTest(laptop=label), tempfile.TemporaryDirectory(prefix=f"ns2-setup-{label}-") as temporary:
                root = Path(temporary).resolve()
                home, project, server = self.fixture(root, laptop=payload)
                outcome, p2p_calls, _narration = self.invoke(
                    setup, root, project, home, key_mode="server-delegated-native",
                )
                self.assertEqual("before-p2p", outcome)
                self.assertEqual(1, p2p_calls)
                self.assertEqual(payload, (project / "laptop.pub").read_bytes()
                                 if (project / "laptop.pub").exists() else None)
                self.assertEqual(server, (project / "mgmt-server.pub").read_bytes())

    def test_native_mode_keeps_management_and_nonempty_laptop_checks(self):
        setup = setup_module("ns2_native_setup_refuse")
        cases = {
            "malformed": (b"ssh-ed25519 invalid!!!\n", None),
            "whitespace-only": (b" \n", None),
            "same-as-management": (public_line("ssh-ed25519", 82, "server"), None),
            "management-missing": (None, "missing"),
            "management-malformed": (None, b"ssh-ed25519 invalid!!!\n"),
        }
        for label, (laptop, management) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix=f"ns2-setup-{label}-") as temporary:
                root = Path(temporary).resolve()
                home, project, _server = self.fixture(root, laptop=laptop)
                if management == "missing":
                    (project / "mgmt-server.pub").unlink()
                elif management is not None:
                    (project / "mgmt-server.pub").write_bytes(management)
                outcome, p2p_calls, _narration = self.invoke(
                    setup, root, project, home, key_mode="server-delegated-native",
                )
                self.assertIn(outcome, ("exit:1", "return:1"))
                self.assertEqual(0, p2p_calls)

    def test_original_mode_unchanged_and_new_mode_needs_role_and_lock(self):
        setup = setup_module("ns2_native_setup_modes")
        cases = (
            ("server-delegated", "management-server", True, b""),
            ("server-delegated", "management-server", True, None),
            ("server-delegated-native", "workstation", True, b""),
            ("server-delegated-native", "management-server", False, b""),
            ("server-delegated-nativ", "management-server", True, b""),
            ("SERVER-DELEGATED-NATIVE", "management-server", True, b""),
        )
        for key_mode, role, inherited_fd, laptop in cases:
            with self.subTest(mode=key_mode, role=role, lock=inherited_fd, laptop=laptop), \
                    tempfile.TemporaryDirectory(prefix="ns2-setup-mode-") as temporary:
                root = Path(temporary).resolve()
                home, project, _server = self.fixture(root, laptop=laptop)
                outcome, p2p_calls, _narration = self.invoke(
                    setup, root, project, home, key_mode=key_mode, role=role, inherited_fd=inherited_fd,
                )
                self.assertIn(outcome, ("exit:1", "return:1"))
                self.assertEqual(0, p2p_calls)

    def test_native_strict_step_one_warns_instead_of_counting_an_error(self):
        """guide :764: strict records the missing/0-byte laptop.pub as a warning, not an error."""
        setup = setup_module("ns2_native_setup_strict")
        for label, payload in (("missing", None), ("empty", b"")):
            with self.subTest(laptop=label), tempfile.TemporaryDirectory(prefix=f"ns2-strict-{label}-") as temporary:
                root = Path(temporary).resolve()
                home, project, _server = self.fixture(root, laptop=payload)
                outcome, p2p_calls, narration = self.invoke(
                    setup, root, project, home, key_mode="server-delegated-native", strict_inputs=True,
                )
                # step 1 passed strict validation and reached step 2's real P2P selection
                self.assertEqual("before-p2p", outcome, narration)
                self.assertEqual(1, p2p_calls)
                self.assertIn(NATIVE_NO_LAPTOP_SETUP_WARNING, narration)
                self.assertNotIn("laptop.pub 大小为 0（占位文件）", narration)
        with tempfile.TemporaryDirectory(prefix="ns2-strict-other-empty-") as temporary:
            root = Path(temporary).resolve()
            home, project, _server = self.fixture(root, laptop=b"")
            (project / "extra.pub").write_bytes(b"")
            outcome, p2p_calls, narration = self.invoke(
                setup, root, project, home, key_mode="server-delegated-native", strict_inputs=True,
            )
            # other empty *.pub keep the original strict rule (guide :764 其它空 *.pub 的规则不变)
            self.assertEqual("exit:2", outcome, narration)
            self.assertIn("extra.pub 大小为 0（占位文件）", narration)


if __name__ == "__main__":
    unittest.main()
