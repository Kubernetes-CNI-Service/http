#!/usr/bin/env python3
"""Contracts for the relay-safe server-side upload archive installer."""

from __future__ import annotations

import argparse
import ast
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases.public_project_fixture import materialized_public_project, public_archive_workspace


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _package_common as package


INSTALLER_PATH = ROOT / "tools/deploy-upload-archive.py"
GUARD_PATH = ROOT / "tools/deployment_prewrite_guard.py"

UPLOAD_SPEC = importlib.util.spec_from_file_location(
    "relay_bundle_upload_contract", ROOT / "tools/tar-for-upload.py",
)
assert UPLOAD_SPEC is not None and UPLOAD_SPEC.loader is not None
UPLOAD = importlib.util.module_from_spec(UPLOAD_SPEC)
UPLOAD_SPEC.loader.exec_module(UPLOAD)


def load_installer():
    if not INSTALLER_PATH.is_file():
        raise AssertionError("server-side relay archive installer is missing")
    spec = importlib.util.spec_from_file_location(
        "deploy_upload_archive_contract", INSTALLER_PATH,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get(spec.name)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            sys.modules.pop(spec.name, None)
        else:
            sys.modules[spec.name] = previous
    return module


def add_bytes(archive: tarfile.TarFile, name: str, payload: bytes, mode: int = 0o644):
    info = tarfile.TarInfo(name)
    info.size = len(payload)
    info.mode = mode
    archive.addfile(info, io.BytesIO(payload))


def make_archive(
    path: Path, installer_bytes: bytes, *, guard_bytes: bytes | None = None,
    project: str = "customer", mutate_manifest=None, extra_members=(), stage_carrier=None,
) -> bytes:
    guard = GUARD_PATH.read_bytes() if guard_bytes is None else guard_bytes
    records = [
        {
            "path": "tools/deploy-upload-archive.py", "type": "file",
            "target": None, "sha256": hashlib.sha256(installer_bytes).hexdigest(),
        },
        {
            "path": "tools/deployment_prewrite_guard.py", "type": "file",
            "target": None, "sha256": hashlib.sha256(guard).hexdigest(),
        },
    ]
    if mutate_manifest is not None:
        mutate_manifest(records)
    manifest = json.dumps(
        {"schema_version": 1, "files": records},
        ensure_ascii=True, sort_keys=True,
    ).encode("ascii") + b"\n"
    members = {
        "./tools/deploy-upload-archive.py": installer_bytes,
        "./tools/deployment_prewrite_guard.py": guard,
        "./infra/docker/deployment-source-manifest.json": manifest,
        f"./DAY0-Prepare/{project}/01-global.yaml": b"schema_version: 2\n",
        f"./DAY0-Prepare/{project}/02-devices_config.csv": b"hostname,type\nleaf01,eth\n",
        f"./DAY0-Prepare/{project}/02-dhcp-subnet_config.csv": b"subnet,netmask\n192.0.2.0,255.255.255.0\n",
    }
    with tarfile.open(path, "w:gz") as archive:
        for name, payload in members.items():
            add_bytes(archive, name, payload, 0o500 if name.endswith("deploy-upload-archive.py") else 0o644)
        for item in extra_members:
            if isinstance(item, tarfile.TarInfo):
                archive.addfile(item)
            else:
                name, payload = item
                add_bytes(archive, name, payload)
        if stage_carrier is not None:
            stage_carrier(archive, manifest)
    return manifest


class PrivateNativeUploadCarrierTests(unittest.TestCase):
    # This is a diagnostic using only inert synthetic script text in a tiny
    # owned tar, not an archive of the checkout or an accepted release proof.
    installer_bytes = b"#!/usr/bin/env python3\n# public synthetic installer fixture; never executed\n"
    guard_bytes = b"#!/usr/bin/env python3\n# public synthetic guard fixture; never executed\n"
    carrier_member = "deployment-source-provenance.json"
    manifest_member = "infra/docker/deployment-source-manifest.json"

    def released_fixture_facts(self):
        records = [{
            "path": name, "type": "file", "target": None,
            "sha256": hashlib.sha256(raw).hexdigest(),
        } for name, raw in (
            ("tools/deploy-upload-archive.py", self.installer_bytes),
            ("tools/deployment_prewrite_guard.py", self.guard_bytes),
        )]
        original_manifest = (
            json.dumps({"schema_version": 1, "files": records}, sort_keys=True).encode("ascii")
            + b"\n"
        )
        fields = {
            "release_id": "synthetic-h7-upload-release",
            "source_commit": "35" * 20,
            "source_manifest_sha256": hashlib.sha256(original_manifest).hexdigest(),
            "project": "public-customer",
        }
        expected_body = (
            json.dumps({"schema_version": 1, **fields}, sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode("ascii")
        return fields, original_manifest, expected_body

    def make_synthetic_upload(
        self, output, *, facts, runtime="native", artifact_kind="upload", extra_members=(),
    ):
        fields, frozen_manifest, _expected_body = self.released_fixture_facts()
        no_live = AssertionError("private staging must not invoke gates, packaging or child processes")

        def stage_carrier(archive, actual_manifest):
            self.assertEqual(frozen_manifest, actual_manifest)
            with (
                mock.patch.object(UPLOAD.package_core, "create_package", side_effect=no_live),
                mock.patch.object(UPLOAD, "run_predeploy_test_gate", side_effect=no_live),
                mock.patch.object(UPLOAD.subprocess, "Popen", side_effect=no_live),
            ):
                UPLOAD._stage_private_native_upload_carrier(
                    archive, runtime=runtime, artifact_kind=artifact_kind,
                    release=facts, frozen_manifest=actual_manifest,
                )

        make_archive(
            output, self.installer_bytes, guard_bytes=self.guard_bytes, project=fields["project"],
            extra_members=extra_members, stage_carrier=stage_carrier,
        )
        with tarfile.open(output, "r:gz") as archive:
            shared = archive.extractfile(f"./{self.manifest_member}")
            self.assertIsNotNone(shared)
            with shared:
                self.assertEqual(frozen_manifest, shared.read())

    def installer_options(self, base):
        installer_file = base / "synthetic-installer-source"
        installer_file.write_bytes(self.installer_bytes)
        installer_file.chmod(0o500)
        live = base / "synthetic-untouched-root"
        live.mkdir(mode=0o700)
        sentinel = live / "preserve.txt"
        sentinel.write_bytes(b"untouched owned fixture\n")
        return (
            dict(root=live, installer_path=installer_file, required_uid=os.geteuid()),
            sentinel,
        )

    def test_private_native_upload_carrier_reaches_independent_relay_verify_only(self):
        installer = load_installer()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve(strict=True)
            sender, receiver = base / "publisher", base / "receiver"
            sender.mkdir(mode=0o700)
            receiver.mkdir(mode=0o700)
            fields, _manifest, expected_body = self.released_fixture_facts()
            facts = UPLOAD._PrivateNativeUploadCarrierFacts(**fields)
            created = sender / "tiny-native-upload.tar.gz"
            self.make_synthetic_upload(created, facts=facts)
            with tarfile.open(created, "r:gz") as archive:
                carriers = [
                    item for item in archive.getmembers()
                    if item.name.removeprefix("./") == self.carrier_member
                ]
                self.assertEqual(1, len(carriers), "private native upload must stage one root carrier")
                member = carriers[0]
                self.assertTrue(member.isfile(), "native provenance must be one regular member")
                self.assertEqual(len(expected_body), member.size)
                payload = archive.extractfile(member)
                self.assertIsNotNone(payload)
                with payload:
                    self.assertEqual(expected_body, payload.read())

            # Freeze publisher bytes and expectation independently before the
            # received artifact even exists. No bundle checksum is trusted.
            fd = os.open(created, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as publisher_copy:
                released_bytes = publisher_copy.read()
            witness = installer._NativeReleaseAuthority(
                archive_sha256=hashlib.sha256(released_bytes).hexdigest(), **fields,
            )
            incoming = receiver / "relay-selected-by-independent-facts.tar.gz"
            incoming.write_bytes(released_bytes)
            options, sentinel = self.installer_options(base)
            forbidden = AssertionError("relay verification must not stage or invoke an installation")
            held = []
            real_hash = installer._hash_descriptor
            real_inspect = installer._inspect_open_archive
            received = incoming.stat()

            def observe(label, descriptor):
                info = os.fstat(descriptor)
                self.assertEqual(os.O_RDONLY, fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ACCMODE)
                self.assertEqual((received.st_dev, received.st_ino), (info.st_dev, info.st_ino))
                held.append((label, descriptor))

            def hash_archive(descriptor, size, label):
                if label == "upload archive":
                    observe("digest", descriptor)
                return real_hash(descriptor, size, label)

            def inspect_archive(descriptor, *args, **kwargs):
                observe("parse", descriptor)
                return real_inspect(descriptor, *args, **kwargs)

            with (
                mock.patch.object(installer, "run_guard", side_effect=forbidden),
                mock.patch.object(installer, "_private_archive_snapshot", side_effect=forbidden),
                mock.patch.object(installer.subprocess, "Popen", side_effect=forbidden),
            ):
                with (mock.patch.object(installer, "_hash_descriptor", side_effect=hash_archive),
                      mock.patch.object(installer, "_inspect_open_archive", side_effect=inspect_archive)):
                    result = installer.deploy_archive(
                        incoming, runtime="native", verify_only=True, expected_native_release=witness,
                        **options,
                    )
                self.assertEqual(["digest", "parse"], [event for event, _fd in held])
                self.assertEqual(held[0][1], held[1][1], "hash and parser must hold the same archive FD")
                self.assertEqual(witness.archive_sha256, result.archive_sha256)
                self.assertEqual(fields["source_manifest_sha256"], result.source_manifest_sha256)
                self.assertEqual(fields["project"], result.project)
                self.assertIsNone(result.next_runtime)
                with mock.patch.object(installer, "_preflight_live_root", side_effect=forbidden):
                    with self.assertRaisesRegex(installer.InstallError, "independent release authority"):
                        installer.deploy_archive(incoming, runtime="native", verify_only=True, **options)
                    changed = receiver / "different-tiny-archive.tar.gz"
                    self.make_synthetic_upload(
                        changed, facts=facts,
                        extra_members=(("./public-synthetic-variant.txt", b"changed public fixture\n"),),
                    )
                    with self.assertRaisesRegex(installer.InstallError, "archive SHA-256"):
                        installer.deploy_archive(
                            changed, runtime="native", verify_only=True,
                            expected_native_release=witness, **options,
                        )
                    for verify_only in (True, False):
                        with self.subTest(docker_verify_only=verify_only), self.assertRaisesRegex(
                            installer.InstallError, "native source provenance is not allowed in Docker",
                        ):
                            installer.deploy_archive(
                                incoming, runtime="docker", verify_only=verify_only, **options,
                            )
            self.assertEqual([sentinel], list(sentinel.parent.iterdir()))
            self.assertEqual(b"untouched owned fixture\n", sentinel.read_bytes())

    def test_relay_refuses_implicit_native_provenance_subtree_before_live_preflight(self):
        installer = load_installer()
        owned = Path(os.environ["HTTP_TEST_OWNED_ROOT"]).resolve(strict=True)
        fields, frozen_manifest, _body = self.released_fixture_facts()
        with tempfile.TemporaryDirectory(dir=owned, prefix="h7-relay-implicit-root-") as folder:
            base = Path(folder).resolve(strict=True)
            self.assertEqual(owned, base.parent)
            sender, receiver = base / "publisher", base / "receiver"
            sender.mkdir(mode=0o700)
            receiver.mkdir(mode=0o700)
            publish = sender / "tiny-public-fixture.tar.gz"
            self.assertEqual(frozen_manifest, make_archive(
                publish, self.installer_bytes, guard_bytes=self.guard_bytes, project=fields["project"],
                extra_members=((f"./{self.carrier_member}/public-child", b"public inert data\n"),),
            ))
            authorized = publish.read_bytes()
            witness = installer._NativeReleaseAuthority(archive_sha256=hashlib.sha256(authorized).hexdigest(), **fields)
            incoming = receiver / "opaque-fixture.tar.gz"
            incoming.write_bytes(authorized)
            options, sentinel = self.installer_options(base)
            fail = AssertionError("reserved carrier subtree reached live preflight or staging")
            with (mock.patch.object(installer, "_preflight_live_root", side_effect=fail),
                  mock.patch.object(installer, "_private_archive_snapshot", side_effect=fail),
                  mock.patch.object(installer, "run_guard", side_effect=fail),
                  mock.patch.object(installer.subprocess, "Popen", side_effect=fail)):
                cases = [(runtime, verify_only, None) for runtime in ("native", "docker")
                         for verify_only in (True, False)]
                cases.append(("native", True, witness))
                for runtime, verify_only, expected in cases:
                    with self.subTest(runtime=runtime, verify_only=verify_only, independent=expected is not None):
                        with self.assertRaisesRegex(installer.InstallError, "native source provenance reserved root slot"):
                            installer.deploy_archive(incoming, runtime=runtime, verify_only=verify_only,
                                                     expected_native_release=expected, **options)
            self.assertEqual([sentinel], list(sentinel.parent.iterdir()))
            self.assertEqual(b"untouched owned fixture\n", sentinel.read_bytes())
            self.assertEqual([incoming], list(receiver.iterdir()))

    def test_archive_cannot_supply_native_install_type_in_either_runtime(self):
        installer = load_installer()
        owned = Path(os.environ["HTTP_TEST_OWNED_ROOT"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(dir=owned, prefix="h7-forged-install-type-") as folder:
            base = Path(folder)
            archive = base / "public-fixture.tar.gz"
            make_archive(archive, self.installer_bytes, guard_bytes=self.guard_bytes,
                         extra_members=(("./.native-source-installed.lock", b""),))
            options, sentinel = self.installer_options(base)
            fail = AssertionError("archive-supplied native install type reached the deployment root")
            with (mock.patch.object(installer, "_preflight_live_root", side_effect=fail),
                  mock.patch.object(installer, "_private_archive_snapshot", side_effect=fail),
                  mock.patch.object(installer, "run_guard", side_effect=fail)):
                for runtime in ("native", "docker"):
                    for verify in (True, False):
                        with self.subTest(runtime=runtime, verify_only=verify):
                            with self.assertRaisesRegex(installer.InstallError, "reserved native install type"):
                                installer.deploy_archive(archive, runtime=runtime, verify_only=verify, **options)
            self.assertEqual([sentinel], list(sentinel.parent.iterdir()))
            self.assertEqual(b"untouched owned fixture\n", sentinel.read_bytes())

    def test_private_upload_carrier_leaves_legacy_and_non_native_modes_unchanged(self):
        installer = load_installer()
        fields, _manifest, _body = self.released_fixture_facts()
        facts = UPLOAD._PrivateNativeUploadCarrierFacts(**fields)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve(strict=True)
            for role, runtime, artifact_kind, release in (
                ("legacy", "native", "upload", None),
                ("docker", "docker", "upload", facts),
                ("preview", "native", "preview", facts),
                ("download", "native", "download", facts),
            ):
                with self.subTest(role=role):
                    path = base / f"{role}.tar.gz"
                    self.make_synthetic_upload(
                        path, facts=release, artifact_kind=artifact_kind, runtime=runtime,
                    )
                    with tarfile.open(path, "r:gz") as archive:
                        self.assertNotIn(
                            self.carrier_member, [item.removeprefix("./") for item in archive.getnames()],
                        )
            options, sentinel = self.installer_options(base)
            forbidden = AssertionError("legacy verify-only must not invoke an installation")
            with (
                mock.patch.object(installer, "run_guard", side_effect=forbidden),
                mock.patch.object(installer, "_private_archive_snapshot", side_effect=forbidden),
                mock.patch.object(installer.subprocess, "Popen", side_effect=forbidden),
            ):
                for runtime in ("native", "docker"):
                    with self.subTest(runtime=runtime):
                        result = installer.deploy_archive(
                            base / "legacy.tar.gz", runtime=runtime, verify_only=True, **options,
                        )
                        self.assertEqual(fields["project"], result.project)
                        self.assertIsNone(result.next_runtime)
            self.assertEqual([sentinel], list(sentinel.parent.iterdir()))

    def test_private_native_upload_carrier_refuses_duplicate_or_inconsistent_facts(self):
        fields, _manifest, _body = self.released_fixture_facts()
        facts = UPLOAD._PrivateNativeUploadCarrierFacts(**fields)
        wrong = facts._replace(source_manifest_sha256="0" * 64)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            with self.assertRaisesRegex(ValueError, "inconsistent.*release facts"):
                self.make_synthetic_upload(root / "wrong.tar.gz", facts=wrong)
            with self.assertRaisesRegex(ValueError, "provenance member already present"):
                self.make_synthetic_upload(
                    root / "duplicate.tar.gz", facts=facts,
                    extra_members=((f"./{self.carrier_member}", b"prior synthetic member\n"),),
                )

    def test_private_upload_carrier_refuses_prepopulated_root_slot_in_non_emitting_modes(self):
        fields, _manifest, _body = self.released_fixture_facts()
        facts = UPLOAD._PrivateNativeUploadCarrierFacts(**fields)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve(strict=True)
            for role, runtime, artifact_kind, release in (
                ("legacy", "native", "upload", None),
                ("docker", "docker", "upload", facts),
                ("preview", "native", "preview", facts),
                ("download", "native", "download", facts),
            ):
                for shape, slot in (
                    ("exact-root", f"./{self.carrier_member}"),
                    ("implicit-subtree", f"./{self.carrier_member}/public-fixture.txt"),
                ):
                    with self.subTest(role=role, shape=shape), self.assertRaisesRegex(
                        ValueError, "provenance member already present",
                    ):
                        self.make_synthetic_upload(
                            base / f"{role}-{shape}.tar.gz", facts=release,
                            artifact_kind=artifact_kind, runtime=runtime,
                            extra_members=((slot, b"prepopulated synthetic archive slot\n"),),
                        )


class NativeInstalledSnapshotTests(unittest.TestCase):
    @contextmanager
    def owned_snapshot(self):
        installer = load_installer()
        with tempfile.TemporaryDirectory() as directory, ExitStack() as held:
            base = Path(directory).resolve(strict=True)
            self.assertEqual(os.geteuid(), base.stat().st_uid)
            self.assertEqual(0o700, stat.S_IMODE(base.stat().st_mode))
            root = base / "html"
            state = base / "state"
            project = "public-customer"
            project_path = root / "DAY0-Prepare" / project
            project_path.mkdir(parents=True, mode=0o700)
            state.mkdir(mode=0o700)
            source = root / "tools/source.py"
            source.parent.mkdir()
            source_bytes = b"# public synthetic installed source\n"
            source.write_bytes(source_bytes)
            manifest = root / "infra/docker/deployment-source-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest_bytes = (json.dumps({
                "schema_version": 1,
                "files": [{
                    "path": "tools/source.py", "type": "file", "target": None,
                    "sha256": hashlib.sha256(source_bytes).hexdigest(),
                }],
            }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            manifest.write_bytes(manifest_bytes)
            fields = {
                "source_commit": "35" * 20,
                "source_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "release_id": "v3.1.9", "project": project,
            }
            expected_body = (json.dumps({
                "schema_version": 1, **fields,
            }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            # This synthetic leaf stands for a verified committed location, not
            # an approved public path or the transport carrier's archive name.
            receipt = state / "owned-snapshot-receipt"
            receipt.write_bytes(expected_body)
            receipt.chmod(0o600)
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            root_fd = os.open(root, flags)
            held.callback(os.close, root_fd)
            state_fd = os.open(state, flags)
            held.callback(os.close, state_fd)
            root_stat, state_stat = os.fstat(root_fd), os.fstat(state_fd)
            self.assertTrue(os.path.samestat(root.lstat(), root_stat))
            self.assertTrue(os.path.samestat(state.lstat(), state_stat))
            # Expected bytes are fixed by the independent fixture publisher,
            # never taken from the installed file after test mutations.
            receipt_stat = receipt.lstat()
            witness = installer._NativeInstalledProvenanceWitness(
                root_identity=(root_stat.st_dev, root_stat.st_ino),
                state_identity=(state_stat.st_dev, state_stat.st_ino),
                receipt_name=receipt.name,
                receipt_identity=(receipt_stat.st_dev, receipt_stat.st_ino),
                receipt_sha256=hashlib.sha256(expected_body).hexdigest(),
                **fields,
            )
            yield SimpleNamespace(
                installer=installer, base=base, root=root, root_fd=root_fd,
                state=state, state_fd=state_fd, receipt=receipt,
                marker=root / ".sync-code-in-progress", project_path=project_path,
                manifest=manifest, manifest_bytes=manifest_bytes,
                expected_body=expected_body, witness=witness,
            )

    def read_snapshot(self, snapshot, witness):
        original_open = os.open
        original_stream_open = io.open

        def read_only_open(path, flags, *args, **kwargs):
            self.assertFalse(
                flags & (os.O_RDWR | os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_APPEND),
                "private installed snapshot reader attempted a writable fd",
            )
            self.assertTrue(flags & os.O_NOFOLLOW, "snapshot reader must not follow a leaf")
            if os.path.isabs(path):
                self.assertTrue(Path(path).is_relative_to(snapshot.base))
            else:
                self.assertIsNotNone(kwargs.get("dir_fd"), "ambient relative read attempted")
            return original_open(path, flags, *args, **kwargs)

        def read_only_stream(file, mode="r", *args, **kwargs):
            self.assertIsInstance(file, int, "reader must use an already-held fd")
            self.assertFalse(set(mode) & set("wax+"), "private reader attempted a write")
            return original_stream_open(file, mode, *args, **kwargs)

        def forbidden(*_args, **_kwargs):
            self.fail("private read-only snapshot attempted an operational side effect")

        mutations = dict.fromkeys((
            "write", "unlink", "remove", "rename", "replace", "mkdir", "rmdir", "link",
            "symlink", "chmod", "fchmod", "utime", "ftruncate", "fsync", "system", "kill",
        ), forbidden)
        with (
            mock.patch.multiple(os, **mutations),
            mock.patch.object(os, "open", side_effect=read_only_open),
            mock.patch.object(io, "open", side_effect=read_only_stream),
            mock.patch("builtins.open", side_effect=read_only_stream),
            mock.patch.object(Path, "home", side_effect=forbidden),
            mock.patch.object(subprocess, "Popen", side_effect=forbidden),
            mock.patch.object(fcntl, "flock", side_effect=forbidden),
            mock.patch.object(snapshot.installer, "run_guard", side_effect=forbidden),
        ):
            return snapshot.installer._read_native_installed_source_commit(
                root_path=snapshot.root, root_fd=snapshot.root_fd,
                state_path=snapshot.state, state_fd=snapshot.state_fd,
                receipt_name=snapshot.receipt.name, witness=witness,
            )

    def test_private_installed_snapshot_returns_only_trusted_committed_source(self):
        with self.owned_snapshot() as snapshot:
            self.assertEqual(
                snapshot.witness.source_commit,
                self.read_snapshot(snapshot, snapshot.witness),
                "trusted committed fixture must yield its bound commit",
            )
            self.assertEqual(snapshot.expected_body, snapshot.receipt.read_bytes())
            self.assertEqual(snapshot.manifest_bytes, snapshot.manifest.read_bytes())

    def test_private_installed_snapshot_refuses_untrusted_or_drifted_claim(self):
        for condition in (
            "legacy without receipt", "loose staged carrier", "pending commit", "no witness",
            "manifest bytes drift", "receipt bytes drift", "project missing",
            "receipt symlink", "receipt hardlink", "detached state directory", "wrong release",
        ):
            with self.subTest(condition=condition), self.owned_snapshot() as snapshot:
                witness = snapshot.witness
                if condition == "legacy without receipt":
                    snapshot.receipt.unlink()
                elif condition == "loose staged carrier":
                    snapshot.receipt.unlink()
                    (snapshot.root / "deployment-source-provenance.json").write_bytes(
                        snapshot.expected_body,
                    )
                elif condition == "pending commit":
                    snapshot.marker.touch()
                elif condition == "no witness":
                    witness = None
                elif condition == "manifest bytes drift":
                    snapshot.manifest.write_bytes(snapshot.manifest_bytes + b"\n")
                elif condition == "receipt bytes drift":
                    snapshot.receipt.write_bytes(snapshot.expected_body + b"\n")
                elif condition == "project missing":
                    snapshot.project_path.rmdir()
                elif condition == "receipt symlink":
                    saved = snapshot.state / "received-not-committed"
                    snapshot.receipt.rename(saved)
                    snapshot.receipt.symlink_to(saved)
                elif condition == "receipt hardlink":
                    os.link(snapshot.receipt, snapshot.state / "extra-link")
                elif condition == "detached state directory":
                    snapshot.state.rename(snapshot.base / "detached-state")
                    snapshot.state.mkdir(mode=0o700)
                elif condition == "wrong release":
                    witness = replace(witness, release_id="different-local-release")
                self.assertIsNone(self.read_snapshot(snapshot, witness))

    def test_private_installed_snapshot_rejects_same_bytes_at_uncommitted_state_leaf(self):
        with self.owned_snapshot() as snapshot:
            witness = snapshot.witness
            self.assertEqual(witness.source_commit, self.read_snapshot(snapshot, witness))
            staged = snapshot.state / "owned-uncommitted-copy"
            staged.write_bytes(snapshot.expected_body)
            staged.chmod(0o600)
            self.assertEqual(witness.receipt_sha256, hashlib.sha256(staged.read_bytes()).hexdigest())
            self.assertFalse(os.path.samestat(snapshot.receipt.lstat(), staged.lstat()))
            selected_copy = SimpleNamespace(**{**vars(snapshot), "receipt": staged})
            self.assertIsNone(self.read_snapshot(selected_copy, witness),
                              "a witness for the committed leaf cannot authorize an unstamped copy")
            snapshot.receipt.replace(snapshot.state / "previous-committed-leaf")
            staged.replace(snapshot.receipt)
            self.assertEqual(witness.receipt_sha256, hashlib.sha256(snapshot.receipt.read_bytes()).hexdigest())
            self.assertIsNone(self.read_snapshot(snapshot, witness),
                              "copying identical bytes back to the committed name cannot replace its identity")

    def test_private_installed_snapshot_rejects_same_inode_drift_after_member_read(self):
        for kind in ("receipt", "manifest"):
            with self.subTest(member=kind), self.owned_snapshot() as snapshot:
                member = getattr(snapshot, kind)
                old_times = member.lstat()
                # Give the synthetic file a known earlier mtime before the
                # observation; the in-place update will have a distinct time
                # even on filesystems with coarse timestamp resolution.
                os.utime(member, ns=(old_times.st_atime_ns, 1_000_000_000))
                self.assertEqual(snapshot.witness.source_commit, self.read_snapshot(snapshot, snapshot.witness))
                parent_before = member.parent.lstat()
                parse = snapshot.installer._manifest_records
                with member.open("r+b", buffering=0) as synthetic_writer:
                    fd = synthetic_writer.fileno()
                    before = os.fstat(fd)

                    def read_then_replace_one_byte(manifest):
                        result = parse(manifest)
                        # Called after both held members have been read and
                        # matched by digest. Do not rename or touch a parent.
                        self.assertEqual(b"{", os.pread(fd, 1, 0))
                        self.assertEqual(1, os.pwrite(fd, b"!", 0))
                        return result

                    with mock.patch.object(snapshot.installer, "_manifest_records",
                                           side_effect=read_then_replace_one_byte) as changed:
                        result = self.read_snapshot(snapshot, snapshot.witness)
                    changed.assert_called_once_with(snapshot.manifest_bytes)
                    after = os.fstat(fd)
                    self.assertEqual((before.st_dev, before.st_ino, before.st_size),
                                     (after.st_dev, after.st_ino, after.st_size))
                    self.assertNotEqual(before.st_mtime_ns, after.st_mtime_ns)
                    self.assertEqual(b"!", os.pread(fd, 1, 0))
                parent_after = member.parent.lstat()
                self.assertEqual((parent_before.st_ino, parent_before.st_mtime_ns, parent_before.st_ctime_ns),
                                 (parent_after.st_ino, parent_after.st_mtime_ns, parent_after.st_ctime_ns))
                self.assertIsNone(result, "a stable directory does not make changed leaf bytes current")

    def test_private_installed_snapshot_refuses_pending_at_final_custody_check(self):
        with self.owned_snapshot() as snapshot:
            self.assertEqual(snapshot.witness.source_commit, self.read_snapshot(snapshot, snapshot.witness))
            saved_lstat, saved_stat = Path.lstat, os.stat
            fixture_pending_status = snapshot.receipt.lstat()
            parent_checks = []
            marker_observations = []
            pending = False

            def revalidate_parent(path, *args, **kwargs):
                nonlocal pending
                real_status = saved_lstat(path, *args, **kwargs)
                if path == snapshot.base:
                    parent_checks.append(real_status)
                    # The first parent check opens the observation; the final
                    # one follows the receipt/manifest and root/state checks.
                    if len(parent_checks) == 2:
                        pending = True
                return real_status

            def observe_pending(path, *args, **kwargs):
                if (path == snapshot.marker.name and kwargs.get("dir_fd") == snapshot.root_fd
                        and kwargs.get("follow_symlinks") is False):
                    marker_observations.append(pending)
                    if pending:
                        # This models only the receiver's existence result;
                        # there is no concurrent process, marker write or lock.
                        return fixture_pending_status
                return saved_stat(path, *args, **kwargs)

            with (
                mock.patch.object(Path, "lstat", autospec=True, side_effect=revalidate_parent),
                mock.patch.object(os, "stat", side_effect=observe_pending),
            ):
                observed = self.read_snapshot(snapshot, snapshot.witness)

            self.assertEqual(2, len(parent_checks), "fixture must reach final parent custody")
            self.assertTrue(pending)
            self.assertIn(False, marker_observations, "fixture must begin with no pending transaction")
            self.assertIsNone(observed, "a pending transaction at final custody must not claim a commit")
            self.assertTrue(marker_observations[-1], "reader must observe the simulated pending result")
            self.assertFalse(snapshot.marker.exists(), "fixture must never create a real marker")


class RelayArchiveInstallerTests(unittest.TestCase):
    def setUp(self):
        self.installer = load_installer()

    def test_native_installer_next_command_declares_server_role(self):
        result = self.installer.DeployResult(
            "customer", "native", "native", 0, "a" * 64, "b" * 64,
            b"", b"",
        )
        commands = self.installer.next_commands(result, Path("/var/www/html"))
        self.assertEqual("cd /var/www/html", commands[0])
        requested = shlex.split(commands[1])
        self.assertEqual(
            ["sudo", "python3", "DAY0-Prepare/11-load.py", "DAY0-Prepare/customer"],
            requested[:4],
        )
        self.assertEqual(
            ["--host-role=management-server"], requested[4:],
        )

    def _load_verified_guard(self, archive: Path, base: Path, module_name: str):
        verified = self.installer.verify_inputs(
            archive, INSTALLER_PATH, required_uid=os.getuid(),
        )
        embedded_path = base / f"{module_name}.py"
        embedded_path.write_text(verified.guard_source, encoding="utf-8")
        spec = importlib.util.spec_from_file_location(module_name, embedded_path)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        embedded_guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(embedded_guard)
        return embedded_guard

    def test_cli_has_one_required_archive_and_safe_defaults(self):
        with self.assertRaises(SystemExit):
            self.installer.parser().parse_args([])
        args = self.installer.parser().parse_args(["/tmp/project-upload.tar.gz"])
        self.assertEqual(Path("/tmp/project-upload.tar.gz"), args.archive)
        self.assertEqual(self.installer._default_installation_root(), args.root)
        self.assertEqual("native", args.runtime)
        self.assertFalse(args.verify_only)
        docker = self.installer.parser().parse_args([
            "/tmp/project-upload.tar.gz", "--runtime", "docker", "--verify-only",
        ])
        self.assertEqual("docker", docker.runtime)
        self.assertTrue(docker.verify_only)
        help_text = self.installer.parser().format_help()
        self.assertNotIn("--archive-sha256", help_text)
        self.assertNotIn("--force", help_text)
        self.assertNotIn("--skip-verify", help_text)

    def test_public_cli_options_explain_their_effects(self):
        parser = self.installer.parser()
        actions = {
            option: action
            for action in parser._actions
            for option in action.option_strings
        }
        archive = next(action for action in parser._actions if action.dest == "archive")
        self.assertIn("upload archive", archive.help or "")
        expected = {
            "--root": "installation root",
            "--runtime": "runtime",
            "--verify-only": "without installing",
        }
        for option, phrase in expected.items():
            with self.subTest(option=option):
                self.assertIn(option, actions)
                self.assertIn(phrase, actions[option].help or "")

    def test_archive_and_installer_are_hash_bound_before_guard(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "upload.tar.gz"
            manifest = make_archive(archive, installer_bytes)
            verified = self.installer.verify_inputs(
                archive, INSTALLER_PATH, required_uid=os.getuid(),
            )
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), verified.archive_sha256)
            self.assertEqual(hashlib.sha256(manifest).hexdigest(), verified.source_manifest_sha256)
            self.assertEqual("customer", verified.project)
            self.assertEqual(GUARD_PATH.read_text(encoding="utf-8"), verified.guard_source)

            make_archive(archive, b"different installer\n")
            with self.assertRaisesRegex(self.installer.InstallError, "installer.*match"):
                self.installer.verify_inputs(
                    archive, INSTALLER_PATH, required_uid=os.getuid(),
                )

    def test_user_relay_bundle_contains_only_upload_release_authorities(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "source-upload.tar.gz"
            make_archive(archive, installer_bytes, project="customer")
            archive.chmod(0o600)
            destination = base / "customer-release"
            published = UPLOAD.publish_relay_bundle(
                destination,
                archive,
                project_name="customer",
                runtime="docker",
                expected_archive_sha256=hashlib.sha256(
                    archive.read_bytes(),
                ).hexdigest(),
                installer_path=INSTALLER_PATH,
            )

            self.assertEqual(destination.resolve(), published)
            self.assertEqual(
                {
                    "customer-upload.tar.gz",
                    "deploy-upload-archive.py",
                    "upload-metadata.json",
                    "SHA256SUMS",
                },
                {item.name for item in destination.iterdir()},
            )
            self.assertEqual(0o700, stat.S_IMODE(destination.stat().st_mode))
            expected_modes = {
                "customer-upload.tar.gz": 0o600,
                "deploy-upload-archive.py": 0o500,
                "upload-metadata.json": 0o600,
                "SHA256SUMS": 0o600,
            }
            for name, expected_mode in expected_modes.items():
                item = destination / name
                with self.subTest(name=name):
                    self.assertTrue(item.is_file())
                    self.assertFalse(item.is_symlink())
                    self.assertEqual(1, item.stat().st_nlink)
                    self.assertEqual(expected_mode, stat.S_IMODE(item.stat().st_mode))

            metadata = json.loads(
                (destination / "upload-metadata.json").read_text(encoding="ascii"),
            )
            self.assertEqual("http-ztp-upload-release", metadata["artifact_type"])
            self.assertEqual("customer", metadata["project"])
            self.assertEqual("docker", metadata["runtime"])
            self.assertNotIn("image_id", metadata)
            self.assertNotIn("image", metadata)
            self.assertNotIn("shared_artifacts", metadata)
            copied_archive = destination / "customer-upload.tar.gz"
            verified = self.installer.verify_inputs(
                copied_archive,
                destination / "deploy-upload-archive.py",
                required_uid=os.getuid(),
            )
            self.assertEqual("customer", verified.project)
            self.assertEqual(
                verified.source_manifest_sha256,
                metadata["source_manifest_sha256"],
            )
            checksums = {}
            for line in (destination / "SHA256SUMS").read_text(
                encoding="ascii",
            ).splitlines():
                digest, name = line.split("  ", 1)
                checksums[name] = digest
            self.assertEqual(
                {
                    "customer-upload.tar.gz",
                    "deploy-upload-archive.py",
                    "upload-metadata.json",
                },
                set(checksums),
            )
            for name, expected in checksums.items():
                self.assertEqual(
                    expected,
                    hashlib.sha256((destination / name).read_bytes()).hexdigest(),
                )

    def test_relay_bundle_rejects_a_symlink_in_the_output_parent(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "source-upload.tar.gz"
            make_archive(archive, installer_bytes, project="customer")
            archive.chmod(0o600)
            real_parent = base / "real-parent"
            real_parent.mkdir(mode=0o700)
            linked_parent = base / "linked-parent"
            linked_parent.symlink_to(real_parent, target_is_directory=True)
            destination = linked_parent / "customer-release"

            with self.assertRaisesRegex(RuntimeError, "symlink"):
                UPLOAD.publish_relay_bundle(
                    destination,
                    archive,
                    project_name="customer",
                    runtime="docker",
                    expected_archive_sha256=hashlib.sha256(
                        archive.read_bytes(),
                    ).hexdigest(),
                    installer_path=INSTALLER_PATH,
                )
            self.assertFalse((real_parent / destination.name).exists())

    def test_relay_bundle_parent_swap_cannot_redirect_publish_or_leak_stage(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "source-upload.tar.gz"
            make_archive(archive, installer_bytes, project="customer")
            archive.chmod(0o600)
            parent = base / "owner-parent"
            parent.mkdir(mode=0o700)
            displaced = base / "displaced-parent"
            outside = base / "outside"
            outside.mkdir(mode=0o700)
            destination = parent / "customer-release"
            real_fsync = os.fsync
            swapped = False

            def swap_parent_after_staging_sync(descriptor):
                nonlocal swapped
                real_fsync(descriptor)
                if swapped or not stat.S_ISDIR(os.fstat(descriptor).st_mode):
                    return
                swapped = True
                os.rename(parent, displaced)
                parent.symlink_to(outside, target_is_directory=True)
                stages = [
                    item for item in displaced.iterdir()
                    if item.name.startswith(f".{destination.name}.tmp.")
                ]
                self.assertEqual(1, len(stages))
                attacker_stage = outside / stages[0].name
                attacker_stage.mkdir(mode=0o700)
                (attacker_stage / "attacker-marker").write_text(
                    "must not publish\n", encoding="ascii",
                )

            try:
                with mock.patch.object(
                    UPLOAD.os, "fsync", side_effect=swap_parent_after_staging_sync,
                ), self.assertRaisesRegex(RuntimeError, "parent.*changed"):
                    UPLOAD.publish_relay_bundle(
                        destination,
                        archive,
                        project_name="customer",
                        runtime="docker",
                        expected_archive_sha256=hashlib.sha256(
                            archive.read_bytes(),
                        ).hexdigest(),
                        installer_path=INSTALLER_PATH,
                    )
                self.assertFalse((outside / destination.name).exists())
                self.assertFalse(any(
                    item.name.startswith(f".{destination.name}.tmp.")
                    for item in displaced.iterdir()
                ))
            finally:
                if parent.is_symlink():
                    parent.unlink()
                if displaced.exists():
                    os.rename(displaced, parent)

    def test_relay_bundle_destination_directory_race_is_not_clobbered(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "source-upload.tar.gz"
            make_archive(archive, installer_bytes, project="customer")
            archive.chmod(0o600)
            parent = base / "owner-parent"
            parent.mkdir(mode=0o700)
            destination = parent / "customer-release"
            real_lexists = os.path.lexists
            real_stat = os.stat
            destination_checks = 0
            injected = False
            raced_identity = None

            def inject_after_legacy_check(path):
                nonlocal destination_checks, injected, raced_identity
                exists = real_lexists(path)
                if Path(path) == destination:
                    destination_checks += 1
                    if destination_checks == 2 and not exists and not injected:
                        destination.mkdir(mode=0o700)
                        raced_identity = destination.lstat()
                        injected = True
                        return False
                return exists

            def inject_after_descriptor_check(path, *args, **kwargs):
                nonlocal injected, raced_identity
                try:
                    return real_stat(path, *args, **kwargs)
                except FileNotFoundError:
                    descriptor = kwargs.get("dir_fd")
                    if (
                        not injected
                        and descriptor is not None
                        and os.fspath(path) == destination.name
                    ):
                        os.mkdir(destination.name, mode=0o700, dir_fd=descriptor)
                        raced_identity = real_stat(
                            destination.name,
                            dir_fd=descriptor,
                            follow_symlinks=False,
                        )
                        injected = True
                    raise

            with mock.patch.object(
                UPLOAD.os.path, "lexists", side_effect=inject_after_legacy_check,
            ), mock.patch.object(
                UPLOAD.os, "stat", side_effect=inject_after_descriptor_check,
            ), self.assertRaises(FileExistsError):
                UPLOAD.publish_relay_bundle(
                    destination,
                    archive,
                    project_name="customer",
                    runtime="docker",
                    expected_archive_sha256=hashlib.sha256(
                        archive.read_bytes(),
                    ).hexdigest(),
                    installer_path=INSTALLER_PATH,
                )
            self.assertTrue(injected, "destination race was not exercised")
            current = destination.lstat()
            self.assertTrue(stat.S_ISDIR(current.st_mode))
            self.assertEqual(
                (raced_identity.st_dev, raced_identity.st_ino),
                (current.st_dev, current.st_ino),
            )

    def test_archive_verification_never_requests_a_global_size_allocation(self):
        """Small members must not trigger one read sized from the 8 GiB ceiling."""
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "bounded-reads.tar.gz"
            make_archive(archive_path, installer_bytes)
            real_extractfile = self.installer.tarfile.TarFile.extractfile
            requests = []

            class BoundedReader:
                def __init__(self, stream, member):
                    self.stream = stream
                    self.member = member

                def read(self, size=-1):
                    requests.append((self.member.name, size, self.member.size))
                    if size < 0 or size > self.member.size + 1:
                        raise AssertionError(
                            "archive verifier requested memory from a global bound: "
                            f"{self.member.name} read={size} member={self.member.size}"
                        )
                    return self.stream.read(size)

            def bounded_extractfile(open_archive, member):
                stream = real_extractfile(open_archive, member)
                if stream is None:
                    return None
                return BoundedReader(stream, member)

            with mock.patch.object(
                self.installer.tarfile.TarFile,
                "extractfile",
                new=bounded_extractfile,
            ):
                verified = self.installer.verify_inputs(
                    archive_path, INSTALLER_PATH, required_uid=os.getuid(),
                )
            self.assertEqual("customer", verified.project)
            self.assertTrue(requests)

    def test_archive_member_memory_failure_is_reported_as_install_error(self):
        member = tarfile.TarInfo("./small")
        member.size = 1
        record = self.installer.MemberRecord(member, ("small",), "file")

        class FailingReader:
            def read(self, _size=-1):
                raise MemoryError("simulated constrained verifier")

        archive = SimpleNamespace(extractfile=lambda _member: FailingReader())
        with self.assertRaisesRegex(
            self.installer.InstallError, "cannot read.*memory",
        ):
            self.installer._extract_bytes(
                archive, record, "small authority", maximum_size=16,
            )

    def test_manifest_missing_duplicate_and_hash_mismatch_fail_closed(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        mutations = {
            "missing": lambda records: records.pop(0),
            "duplicate": lambda records: records.append(dict(records[0])),
            "hash": lambda records: records[1].update(sha256="0" * 64),
        }
        with tempfile.TemporaryDirectory() as directory:
            for label, mutation in mutations.items():
                with self.subTest(label=label):
                    archive = Path(directory) / f"{label}.tar.gz"
                    make_archive(archive, installer_bytes, mutate_manifest=mutation)
                    with self.assertRaises(self.installer.InstallError):
                        self.installer.verify_inputs(
                            archive, INSTALLER_PATH, required_uid=os.getuid(),
                        )

    def test_archive_identity_permissions_and_project_shape_fail_closed(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            alias = base / "alias.tar.gz"
            alias.symlink_to(archive.name)
            with self.assertRaises(self.installer.InstallError):
                self.installer.verify_inputs(
                    alias, INSTALLER_PATH, required_uid=os.getuid(),
                )
            hard = base / "hard.tar.gz"
            os.link(archive, hard)
            with self.assertRaises(self.installer.InstallError):
                self.installer.verify_inputs(
                    archive, INSTALLER_PATH, required_uid=os.getuid(),
                )
            hard.unlink()
            archive.chmod(0o620)
            with self.assertRaises(self.installer.InstallError):
                self.installer.verify_inputs(
                    archive, INSTALLER_PATH, required_uid=os.getuid(),
                )
            archive.chmod(0o600)
            with self.assertRaises(self.installer.InstallError):
                self.installer.verify_inputs(
                    archive, INSTALLER_PATH, required_uid=os.getuid() + 1,
                )

            multiple = base / "multiple.tar.gz"
            make_archive(
                multiple, installer_bytes,
                extra_members=(
                    ("./DAY0-Prepare/other/01-global.yaml", b"global\n"),
                    ("./DAY0-Prepare/other/02-devices_config.csv", b"devices\n"),
                    ("./DAY0-Prepare/other/02-dhcp-subnet_config.csv", b"subnet\n"),
                ),
            )
            with self.assertRaisesRegex(self.installer.InstallError, "exactly one"):
                self.installer.verify_inputs(
                    multiple, INSTALLER_PATH, required_uid=os.getuid(),
                )

            missing = base / "missing.tar.gz"
            make_archive(missing, installer_bytes, project="template")
            with self.assertRaisesRegex(self.installer.InstallError, "exactly one"):
                self.installer.verify_inputs(
                    missing, INSTALLER_PATH, required_uid=os.getuid(),
                )

    def test_archive_change_during_stable_read_is_rejected(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory).resolve() / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            real_hash = self.installer._hash_descriptor

            def mutate_after_hash(descriptor, size, label):
                digest = real_hash(descriptor, size, label)
                with archive.open("ab") as stream:
                    stream.write(b"changed")
                return digest

            with mock.patch.object(
                self.installer, "_hash_descriptor", side_effect=mutate_after_hash,
            ), self.assertRaisesRegex(self.installer.InstallError, "changed"):
                self.installer.verify_inputs(
                    archive, INSTALLER_PATH, required_uid=os.getuid(),
                )

    def test_unsafe_member_types_paths_and_symlinks_are_rejected(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        bad_members = []
        absolute = tarfile.TarInfo("/absolute")
        absolute.size = 0
        bad_members.append(("absolute", absolute))
        traversal = tarfile.TarInfo("./safe/../escape")
        traversal.size = 0
        bad_members.append(("traversal", traversal))
        hardlink = tarfile.TarInfo("./hard")
        hardlink.type = tarfile.LNKTYPE
        hardlink.linkname = "./tools/deploy-upload-archive.py"
        bad_members.append(("hardlink", hardlink))
        fifo = tarfile.TarInfo("./fifo")
        fifo.type = tarfile.FIFOTYPE
        bad_members.append(("fifo", fifo))
        escaping = tarfile.TarInfo("./links/out")
        escaping.type = tarfile.SYMTYPE
        escaping.linkname = "../../outside"
        bad_members.append(("escaping-symlink", escaping))
        missing = tarfile.TarInfo("./links/missing")
        missing.type = tarfile.SYMTYPE
        missing.linkname = "../absent"
        bad_members.append(("missing-symlink", missing))
        with tempfile.TemporaryDirectory() as directory:
            for label, member in bad_members:
                with self.subTest(label=label):
                    archive = Path(directory) / f"{label}.tar.gz"
                    make_archive(archive, installer_bytes, extra_members=(member,))
                    with self.assertRaises(self.installer.InstallError):
                        self.installer.verify_inputs(
                            archive, INSTALLER_PATH, required_uid=os.getuid(),
                        )

    def test_dangling_archive_symlink_reports_only_the_original_member(self):
        # WP-9: reject the whole archive and identify the original dangling member.
        installer_bytes = INSTALLER_PATH.read_bytes()
        original_name = "./links/operator's alias"
        absent = "../PUBLIC-never-created-member"
        hop_name = "./links/PUBLIC-intermediate-member"
        with tempfile.TemporaryDirectory(prefix="public-dangling-archive-") as directory:
            for chained in (False, True):
                with self.subTest(chained=chained):
                    original = tarfile.TarInfo(original_name)
                    original.type = tarfile.SYMTYPE
                    original.linkname = "PUBLIC-intermediate-member" if chained else absent
                    members = [original]
                    if chained:
                        intermediate = tarfile.TarInfo(hop_name)
                        intermediate.type = tarfile.SYMTYPE
                        intermediate.linkname = absent
                        members.append(intermediate)
                    archive = Path(directory) / ("chain.tar.gz" if chained else "direct.tar.gz")
                    make_archive(archive, installer_bytes, extra_members=members)
                    with mock.patch.object(
                        self.installer, "_extract_bytes",
                        side_effect=AssertionError("dangling member must refuse before archive payload reads"),
                    ) as extract, self.assertRaises(self.installer.InstallError) as caught:
                        self.installer.verify_inputs(archive, INSTALLER_PATH, required_uid=os.getuid())
                    self.assertEqual(f"archive symlink target is missing: {original_name!r}", str(caught.exception))
                    self.assertNotIn("PUBLIC-never-created-member", str(caught.exception))
                    self.assertNotIn("PUBLIC-intermediate-member", str(caught.exception))
                    extract.assert_not_called()

    def test_q117_helper_created_output_links_do_not_break_native_relay_verify_only(self):
        # 04 Q-117(a), WP-9: helper links must not break native verify-only.
        # Local composition diagnostic, not the guarded tar-for-upload CLI or
        # a release proof. Use only the helper's local output resolver as a
        # fixture producer; never import/call the standalone collection entry.
        helper_source = TOOLS / "helper-info-collect.py"
        parsed = ast.parse(helper_source.read_bytes(), filename=os.fspath(helper_source))
        resolver, = (
            node for node in parsed.body if isinstance(node, ast.FunctionDef) and node.name == "output_root"
        )
        constants = {
            target.id: node.value
            for node in parsed.body if isinstance(node, ast.Assign)
            for target in node.targets if isinstance(target, ast.Name)
            if target.id in {"OUTPUT_LINK", "OUTPUT_TARGET"}
        }
        self.assertEqual({"OUTPUT_LINK", "OUTPUT_TARGET"}, constants.keys())
        target_call = constants["OUTPUT_TARGET"]
        self.assertIsInstance(target_call, ast.Call)
        self.assertIsInstance(target_call.func, ast.Name)
        self.assertEqual("Path", target_call.func.id)
        self.assertFalse(target_call.keywords)
        target_arg, = target_call.args
        output_target = Path(ast.literal_eval(target_arg))
        output_link = ast.literal_eval(constants["OUTPUT_LINK"])
        self.assertEqual(Path("DAY0-Prepare/activate-project/99-output-info"), output_target)
        self.assertEqual("99-output-info", output_link)
        self.assertFalse(resolver.decorator_list)
        self.assertFalse(resolver.args.defaults)
        self.assertEqual([], resolver.args.kwonlyargs)
        trap = AssertionError("Q117 local fixture must not execute, connect, stage or deploy")
        with tempfile.TemporaryDirectory(prefix="q117-helper-relay-") as directory, ExitStack() as stack:
            base = Path(directory).resolve(strict=True)
            self.assertEqual(os.geteuid(), base.stat().st_uid)
            self.assertEqual(0o700, stat.S_IMODE(base.stat().st_mode))
            source, live = base / "source", base / "receiver"
            live.mkdir()
            sentinel = live / "public-unchanged"
            sentinel.write_bytes(b"keep\n")
            before = (live.stat().st_ino, sentinel.stat().st_ino, sentinel.read_bytes())
            day0 = source / "DAY0-Prepare"
            project = day0 / "synthetic"
            project.mkdir(parents=True)
            active = day0 / "activate-project"
            active.symlink_to("synthetic", target_is_directory=True)
            installer_payload = b"# public inert relay installer fixture; never executed\n"
            guard_payload = b"# public inert relay guard fixture; never executed\n"
            authority_files = {
                "tools/deploy-upload-archive.py": installer_payload,
                "tools/deployment_prewrite_guard.py": guard_payload,
            }
            for path, payload in {
                **authority_files,
                "DAY0-Prepare/synthetic/01-global.yaml": b"schema_version: 2\n",
                "DAY0-Prepare/synthetic/02-devices_config.csv": b"hostname,type\nleaf01,eth\n",
                "DAY0-Prepare/synthetic/02-dhcp-subnet_config.csv": b"subnet,netmask\n192.0.2.0,255.255.255.0\n",
                "ethernet/monitor/99-output-info-kept": b"unrelated regular file\n",
            }.items():
                destination = source / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(payload)
            installer_fixture = base / "installed-relay-fixture.py"
            installer_fixture.write_bytes(installer_payload)
            installer_fixture.chmod(0o500)
            # Only the small fixture's independently known schema-1 bytes;
            # this test does not generate a governance or native release receipt.
            manifest_name = "infra/docker/deployment-source-manifest.json"
            manifest = json.dumps({"schema_version": 1, "files": [
                {"path": path, "type": "file", "target": None, "sha256": hashlib.sha256(payload).hexdigest()}
                for path, payload in authority_files.items()
            ]}, ensure_ascii=True, sort_keys=True).encode("ascii") + b"\n"
            for module, member in (
                (subprocess, "Popen"), (subprocess, "run"), (os, "system"),
                (self.installer, "run_guard"), (self.installer, "_private_archive_snapshot"),
            ):
                stack.enter_context(mock.patch.object(module, member, side_effect=trap))
            for dotted in ("socket.socket", "socket.create_connection"):
                stack.enter_context(mock.patch(dotted, side_effect=trap))
            stack.enter_context(mock.patch.multiple(package, ROOT=source, DAY0=day0))
            scope = {
                "__builtins__": {"SystemExit": SystemExit},
                "__file__": os.fspath(source / "tools/helper-info-collect.py"),
                "Path": Path, "OUTPUT_LINK": output_link, "OUTPUT_TARGET": output_target,
                "os": SimpleNamespace(geteuid=os.geteuid, path=SimpleNamespace(relpath=os.path.relpath)),
            }
            exec(compile(ast.Module(body=[resolver], type_ignores=[]), os.fspath(helper_source), "exec"), scope)
            helper_links = set()
            for family in ("ethernet", "infiniband", "nvlink"):
                entry = source / family / "monitor"
                entry.mkdir(parents=True, exist_ok=True)
                scope["output_root"](entry)
                helper_links.add(f"{family}/monitor/99-output-info")
            (project / "99-output-info" / "public-result").write_bytes(b"local only\n")
            # Simulate a stale active selection by removing only our fixture's
            # pointer. The real helper's now-dangling links remain in source.
            active.unlink()
            for relative in helper_links:
                link = source / relative
                self.assertEqual("../../DAY0-Prepare/activate-project/99-output-info", os.readlink(link))
                self.assertFalse(link.exists())

            def build(path):
                member_filter = package.PackageFilter(
                    project, path, include_images=False, include_apps=False, include_firmware=False,
                    max_file_size=4096, day0_all=False, artifact_kind="upload",
                )
                with tarfile.open(path, mode="w:gz", dereference=False, format=tarfile.PAX_FORMAT) as archive:
                    for child in sorted(source.iterdir()):
                        package._add_reproducible_source(
                            archive, child, f"./{child.name}", package_filter=member_filter, recursive=True,
                        )
                    add_bytes(archive, f"./{manifest_name}", manifest)
                path.chmod(0o600)
                self.assertEqual(3, member_filter.reasons.get("local helper-info-collect output link", 0))
                with tarfile.open(path, mode="r:gz") as archive:
                    return {member.name.removeprefix("./"): member for member in archive.getmembers()}

            positive, negative = base / "good.tar.gz", base / "bad.tar.gz"
            members = build(positive)
            self.assertFalse(helper_links & members.keys())
            self.assertTrue(members["ethernet/monitor/99-output-info-kept"].isfile())
            self.assertNotIn("DAY0-Prepare/synthetic/99-output-info/public-result", members)
            options = {
                "root": live, "runtime": "native", "verify_only": True,
                "installer_path": installer_fixture, "required_uid": os.geteuid(),
            }
            result = self.installer.deploy_archive(positive, **options)
            self.assertEqual(("synthetic", "native", None), (result.project, result.runtime, result.next_runtime))
            self.assertEqual(hashlib.sha256(positive.read_bytes()).hexdigest(), result.archive_sha256)
            self.assertEqual(hashlib.sha256(manifest).hexdigest(), result.source_manifest_sha256)

            kept_link = "ethernet/monitor/99-output-info-unrelated"
            (source / kept_link).symlink_to("../../PUBLIC-never-created-target")
            self.assertTrue(build(negative)[kept_link].issym())
            with mock.patch.object(self.installer, "_extract_bytes", side_effect=trap) as extract, \
                    mock.patch.object(self.installer, "_preflight_live_root", side_effect=trap) as preflight, \
                    self.assertRaises(self.installer.InstallError) as caught:
                self.installer.deploy_archive(negative, **options)
            self.assertEqual(f"archive symlink target is missing: './{kept_link}'", str(caught.exception))
            extract.assert_not_called()
            preflight.assert_not_called()
            self.assertEqual([sentinel], list(live.iterdir()))
            self.assertEqual(before, (live.stat().st_ino, sentinel.stat().st_ino, sentinel.read_bytes()))

    def test_in_archive_relative_symlink_may_resolve_to_a_verified_directory(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        tool_directory = tarfile.TarInfo("./tools/lldp-analyze-tool/")
        tool_directory.type = tarfile.DIRTYPE
        tool_directory.mode = 0o755
        directory_link = tarfile.TarInfo(
            "./ztp/config/cumulus/template/P2P/lldp-analyze-tool"
        )
        directory_link.type = tarfile.SYMTYPE
        directory_link.mode = 0o777
        directory_link.linkname = "../../../../../tools/lldp-analyze-tool"
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "directory-link.tar.gz"
            make_archive(
                archive,
                installer_bytes,
                extra_members=(
                    tool_directory,
                    ("./tools/lldp-analyze-tool/analyze_lldp.py", b"# runtime\n"),
                    directory_link,
                ),
            )
            verified = self.installer.verify_inputs(
                archive, INSTALLER_PATH, required_uid=os.getuid(),
            )
            records = {record.parts: record for record in verified.members}
            resolved = self.installer._resolve_archive_target(
                tuple(directory_link.name.removeprefix("./").split("/")),
                records,
                set(),
            )
            self.assertEqual("dir", resolved.kind)
            self.assertEqual(("tools", "lldp-analyze-tool"), resolved.parts)

    def test_native_verify_requires_real_selected_project_p2p_rule_members(self):
        """WP-7's Native project rule shape must survive the receiving boundary."""
        from test_cases.native_cpld_physical_io import owned_test_root

        root = owned_test_root()
        installer_bytes = b"# inert synthetic installer identity only\n"
        guard_bytes = b"# inert synthetic guard; verification must never run it\n"
        project = "customer"
        basename = "01-inventory.log"
        selected = f"DAY0-Prepare/{project}/p2p-rules"
        template = "DAY0-Prepare/template/p2p-rules"
        regular = b"# synthetic user-maintained rule bytes\n"

        def directory(name):
            entry = tarfile.TarInfo("./" + name)
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o755
            return entry

        def link(name, target):
            entry = tarfile.TarInfo("./" + name)
            entry.type = tarfile.SYMTYPE
            entry.mode = 0o777
            entry.linkname = target
            return entry

        def forbidden(*_args, **_kwargs):
            self.fail("synthetic receiver verification crossed the apply boundary")

        for case in ("absent", "regular", "full-air", "regular-cvt", "unlisted", "air-alias",
                     "leaf-alias", "root-alias", "leaf-directory"):
            with self.subTest(case=case), tempfile.TemporaryDirectory(
                prefix="p10-native-receiver-rules-", dir=root,
            ) as name:
                owned = Path(name)
                self.assertEqual((owned.parent, owned.resolve(strict=True)), (root, owned))
                info = owned.lstat()
                self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode)), (os.geteuid(), 0o700))
                live = owned / "unused-synthetic-target"
                live.mkdir(mode=0o700)
                installer_file = owned / "never-executed-installer.py"
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                with os.fdopen(os.open(installer_file, flags, 0o600), "wb") as stream:
                    stream.write(installer_bytes)
                extras = [directory(template), ("./" + template + "/" + basename, b"# neutral template\n")]
                if case == "root-alias":
                    extras.append(link(selected, "../template/p2p-rules"))
                elif case != "absent":
                    extras.append(directory(selected))
                    leaf = {"regular-cvt": "cvt-template.xlsx", "full-air": "air-template.json", "air-alias": "air-template.json",
                            "unlisted": "unlisted-seventh.json"}.get(case, basename)
                    selected_leaf = selected + "/" + leaf
                    if case in {"regular", "full-air", "regular-cvt", "unlisted"}:
                        extras.append(("./" + selected_leaf, regular))
                    elif case in {"leaf-alias", "air-alias"}:
                        extras.append(link(selected_leaf, "../../template/p2p-rules/" + basename))
                    else:
                        extras.append(directory(selected_leaf))
                archive = owned / "synthetic.tar.gz"
                make_archive(archive, installer_bytes, guard_bytes=guard_bytes,
                             project=project, extra_members=extras)
                archive.chmod(0o600)
                options = dict(root=live, verify_only=True, installer_path=installer_file,
                               required_uid=os.geteuid())

                # These are valid archives under the existing generic grammar.
                # Do not introduce a blanket symlink ban or change Docker.
                with mock.patch.object(self.installer, "_private_archive_snapshot", new=forbidden), \
                        mock.patch.object(self.installer, "run_guard", new=forbidden), \
                        mock.patch.object(self.installer, "_preflight_live_root", return_value=None) as target:
                    generic = self.installer.verify_inputs(
                        archive, installer_file, required_uid=os.geteuid())
                    self.assertEqual(generic.project, project)
                    target.assert_not_called()
                    docker = self.installer.deploy_archive(archive, runtime="docker", **options)
                    self.assertEqual((docker.project, docker.runtime, docker.archive_sha256),
                                     (project, "docker", generic.archive_sha256))
                    target.assert_called_once()
                    target.reset_mock()

                    if case in ("absent", "regular", "full-air", "regular-cvt"):
                        native = self.installer.deploy_archive(archive, runtime="native", **options)
                        self.assertEqual((native.project, native.runtime, native.archive_sha256),
                                         (project, "native", generic.archive_sha256))
                        target.assert_called_once()
                    else:
                        with self.assertRaisesRegex(self.installer.InstallError, r"(?i)(p2p-rules|p2p rule)"):
                            self.installer.deploy_archive(archive, runtime="native", **options)
                        target.assert_not_called()
                self.assertEqual(list(live.iterdir()), [])

    def test_source_manifest_may_bind_an_intentional_empty_regular_placeholder(self):
        installer_bytes = INSTALLER_PATH.read_bytes()

        def bind_placeholder(records):
            records.append({
                "path": "DAY0-Prepare/template/switch-image.bin",
                "type": "file",
                "target": None,
                "sha256": hashlib.sha256(b"").hexdigest(),
            })

        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "empty-placeholder.tar.gz"
            make_archive(
                archive,
                installer_bytes,
                mutate_manifest=bind_placeholder,
                extra_members=((
                    "./DAY0-Prepare/template/switch-image.bin", b"",
                ),),
            )
            verified = self.installer.verify_inputs(
                archive, INSTALLER_PATH, required_uid=os.getuid(),
            )
            self.assertEqual("customer", verified.project)

    def test_guard_argv_uses_automatic_digests_and_no_shell(self):
        verified = SimpleNamespace(
            archive_sha256="a" * 64, source_manifest_sha256="b" * 64,
            guard_source="verified guard", project="customer",
        )
        command = self.installer.guard_argv(
            verified, 37, Path("/var/www/html"),
            "docker", python_executable="/usr/bin/python3",
        )
        self.assertEqual(["/usr/bin/python3", "-"], command[:2])
        self.assertNotIn("verified guard", command)
        self.assertEqual("a" * 64, command[command.index("--archive-sha256") + 1])
        self.assertEqual("b" * 64, command[command.index("--source-manifest-sha256") + 1])
        self.assertEqual("docker", command[command.index("--runtime") + 1])
        self.assertEqual("37", command[command.index("--archive-fd") + 1])
        self.assertNotIn("--archive", command)
        self.assertNotIn("/private/staged.tar.gz", command)
        self.assertNotIn("sh", command[:3])

    def test_manifest_bound_large_guard_executes_only_after_verify_only(self):
        code = (
            "import hashlib, os, sys\n"
            "fd = int(sys.argv[sys.argv.index('--archive-fd') + 1])\n"
            "expected = sys.argv[sys.argv.index('--archive-sha256') + 1]\n"
            "os.lseek(fd, 0, os.SEEK_SET)\n"
            "digest = hashlib.sha256()\n"
            "while True:\n"
            "    block = os.read(fd, 65536)\n"
            "    if not block: break\n"
            "    digest.update(block)\n"
            "assert digest.hexdigest() == expected\n"
            "print('large guard started')\n"
            + "# padding\n" * 14000
        ).encode("utf-8")
        self.assertGreater(len(code), 131072)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, INSTALLER_PATH.read_bytes(), guard_bytes=code)
            live = base / "live"
            live.mkdir()
            with mock.patch.object(
                self.installer, "run_guard",
                side_effect=AssertionError("verify-only must not start the guard"),
            ):
                preview = self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=True,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                )
            self.assertIsNone(preview.next_runtime)
            self.assertEqual([], list(live.iterdir()))
            deployed = self.installer.deploy_archive(
                archive, root=live, runtime="native", verify_only=False,
                installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                staging_parent=base, python_executable=sys.executable,
            )
            self.assertEqual(b"large guard started\n", deployed.guard_stdout)
            self.assertEqual("native", deployed.next_runtime)
            self.assertEqual([], list(live.iterdir()))

    def test_stdin_guard_command_without_verified_source_fails_closed(self):
        with self.assertRaisesRegex(
            self.installer.InstallError, "verified guard source is required",
        ):
            self.installer.run_guard([sys.executable, "-"])

    def test_run_guard_inherits_the_exact_archive_descriptor(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "snapshot.tar.gz"
            archive.write_bytes(b"descriptor-bound-snapshot")
            descriptor = os.open(archive, os.O_RDWR)
            try:
                completed = self.installer.run_guard(
                    [
                        sys.executable, "-c",
                        (
                            "import os,sys; fd=int(sys.argv[1]); "
                            "os.lseek(fd,0,0); sys.stdout.buffer.write(os.read(fd,4096))"
                        ),
                        str(descriptor),
                    ],
                    archive_fd=descriptor,
                )
            finally:
                os.close(descriptor)
        self.assertEqual(0, completed.returncode)
        self.assertEqual(b"descriptor-bound-snapshot", completed.stdout)

    def test_run_guard_derives_and_validates_the_descriptor_declared_in_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "snapshot.tar.gz"
            archive.write_bytes(b"argv-bound-snapshot")
            descriptor = os.open(archive, os.O_RDWR)
            try:
                command = [
                    sys.executable, "-c",
                    (
                        "import os,sys; "
                        "fd=int(sys.argv[sys.argv.index('--archive-fd')+1]); "
                        "os.lseek(fd,0,0); sys.stdout.buffer.write(os.read(fd,4096))"
                    ),
                    "--archive-fd", str(descriptor),
                ]
                completed = self.installer.run_guard(command)
                self.assertEqual(0, completed.returncode)
                self.assertEqual(b"argv-bound-snapshot", completed.stdout)

                invalid_cases = (
                    (command[:-1], None),
                    (command[:-1] + ["not-an-fd"], None),
                    (command + ["--archive-fd", str(descriptor)], None),
                    (command[:-1] + [str(descriptor + 1)], descriptor),
                )
                for invalid_command, explicit_fd in invalid_cases:
                    with self.subTest(
                        command=invalid_command, explicit_fd=explicit_fd,
                    ), self.assertRaisesRegex(
                        self.installer.InstallError,
                        "archive descriptor|archive-fd|does not match",
                    ):
                        self.installer.run_guard(
                            invalid_command, archive_fd=explicit_fd,
                        )
            finally:
                os.close(descriptor)

    def test_authenticated_deploy_passes_the_open_snapshot_fd_not_its_path(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            live = base / "live"
            live.mkdir()
            observed = {}

            def inspect_handoff(command, *, archive_fd, **_kwargs):
                observed["fd"] = archive_fd
                observed["command"] = list(command)
                status = os.fstat(archive_fd)
                self.assertTrue(stat.S_ISREG(status.st_mode))
                self.assertEqual(0o600, stat.S_IMODE(status.st_mode))
                self.assertEqual(1, status.st_nlink)
                os.lseek(archive_fd, 0, os.SEEK_SET)
                digest = hashlib.sha256()
                while True:
                    block = os.read(archive_fd, 1024 * 1024)
                    if not block:
                        break
                    digest.update(block)
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), digest.hexdigest())
                self.assertEqual(str(archive_fd), command[command.index("--archive-fd") + 1])
                self.assertNotIn("--archive", command)
                self.assertNotIn(os.fspath(archive), command)
                return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

            with mock.patch.object(
                self.installer, "run_guard", side_effect=inspect_handoff,
            ):
                self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=False,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    staging_parent=base,
                    python_executable=sys.executable,
                )
            self.assertIn("fd", observed)

    def test_guard_timeout_signal_and_output_overflow_fail_closed(self):
        with self.assertRaisesRegex(self.installer.InstallError, "timed out"):
            self.installer.run_guard(
                [sys.executable, "-c", "import time; time.sleep(2)"],
                timeout=1,
            )
        signaled = self.installer.run_guard([
            sys.executable, "-c", "import os,signal; os.kill(os.getpid(), signal.SIGTERM)",
        ])
        self.assertLess(signaled.returncode, 0)
        with self.assertRaisesRegex(self.installer.InstallError, "exceeded"):
            self.installer.run_guard([
                sys.executable, "-c",
                "import sys; sys.stdout.write('x' * (1024 * 1024 + 1))",
            ])

    def test_verify_only_never_runs_guard_or_touches_live_root(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            root = base / "live"
            root.mkdir()
            make_archive(archive, installer_bytes)
            before = tuple(root.iterdir())
            with mock.patch.object(self.installer, "run_guard") as runner:
                result = self.installer.deploy_archive(
                    archive, root=root, runtime="native", verify_only=True,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                )
            runner.assert_not_called()
            self.assertEqual(before, tuple(root.iterdir()))
            self.assertEqual("customer", result.project)
            self.assertEqual(archive.stat().st_size, result.archive_size)

    def test_verify_only_rejects_live_symlink_and_hardlink_conflicts(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            live = base / "live"
            outside = base / "outside"
            live.mkdir()
            outside.mkdir()
            (live / "tools").symlink_to(outside)
            with self.assertRaisesRegex(self.installer.InstallError, "ancestor"):
                self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=True,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                )
            (live / "tools").unlink()
            (live / "tools").mkdir()
            target = live / "tools/deploy-upload-archive.py"
            target.write_bytes(b"old")
            os.link(target, base / "second-link")
            with self.assertRaisesRegex(self.installer.InstallError, "unsafe live"):
                self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=True,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                )

    def test_real_embedded_guard_workflow_overlays_only_inside_temp_root(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            live = base / "live"
            live.mkdir()
            make_archive(archive, installer_bytes)
            result = self.installer.deploy_archive(
                archive, root=live, runtime="native", verify_only=False,
                installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                python_executable=sys.executable, staging_parent=base,
                guard_environment={"PATH": "/nonexistent", "TMPDIR": str(base)},
            )
            self.assertEqual("customer", result.project)
            self.assertTrue((live / "DAY0-Prepare/customer/01-global.yaml").is_file())
            manifest = json.loads((live / "infra/docker/deployment-source-manifest.json").read_text())
            for record in manifest["files"]:
                target = live / record["path"]
                self.assertEqual(record["sha256"], hashlib.sha256(target.read_bytes()).hexdigest())
            self.assertFalse((live / ".sync-code-in-progress").exists())

    def test_native_verify_only_rejects_provenance_without_required_bindings(self):
        # H7 WP-5: absence in a legacy archive is not the same as an
        # explicitly present object missing the commit/manifest/release/project.
        # The latter must fail archive verification without invoking the guard.
        installer = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            old_archive = base / "old.tar.gz"
            incomplete_archive = base / "incomplete-provenance.tar.gz"
            live = base / "live"
            live.mkdir()
            manifest = make_archive(old_archive, installer)
            self.assertEqual(manifest, make_archive(
                incomplete_archive, installer,
                extra_members=(("./deployment-source-provenance.json", b"{}\n"),),
            ))
            options = dict(
                root=live, runtime="native", verify_only=True,
                installer_path=INSTALLER_PATH, required_uid=os.getuid(),
            )
            with mock.patch.object(
                self.installer, "run_guard",
                side_effect=AssertionError("verify-only must not start the embedded guard"),
            ) as guard:
                verified = self.installer.deploy_archive(old_archive, **options)
                self.assertEqual("customer", verified.project)
                self.assertEqual(hashlib.sha256(manifest).hexdigest(),
                                 verified.source_manifest_sha256)
                with self.assertRaisesRegex(
                    self.installer.InstallError, "native source provenance schema is invalid",
                ):
                    self.installer.deploy_archive(incomplete_archive, **options)
                guard.assert_not_called()
            self.assertEqual([], list(live.iterdir()))

    def test_native_verify_only_rejects_provenance_without_release_authority(self):
        installer = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "without-release-authority.tar.gz"
            live = base / "live"
            live.mkdir()
            sentinel = live / "preserve.txt"
            sentinel.write_bytes(b"unchanged\n")
            manifest = make_archive(base / "legacy.tar.gz", installer)
            payload = json.dumps({
                "schema_version": 1,
                "source_commit": "0123456789abcdef0123456789abcdef01234567",
                "source_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                "release_id": "release-fixture-001",
                "project": "customer",
            }).encode("utf-8")
            self.assertEqual(manifest, make_archive(
                archive, installer,
                extra_members=(("./deployment-source-provenance.json", payload),),
            ))
            with mock.patch.object(
                self.installer, "run_guard",
                side_effect=AssertionError("untrusted provenance must not start the guard"),
            ) as guard:
                with self.assertRaisesRegex(
                    self.installer.InstallError, "independent release authority is required",
                ):
                    self.installer.deploy_archive(
                        archive, root=live, runtime="native", verify_only=True,
                        installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    )
                guard.assert_not_called()
            self.assertEqual([sentinel], list(live.iterdir()))
            self.assertEqual(b"unchanged\n", sentinel.read_bytes())

    def _external_authority_archive_case(self, base):
        # A trusted synthetic producer pins its own output before it is copied
        # to the receiver. This is not a release receipt, a signer, or proof
        # that the real producer ran its full-test approval gate.
        publisher, received = base / "publisher", base / "received"
        publisher.mkdir()
        received.mkdir()
        installer = INSTALLER_PATH.read_bytes()
        legacy, current = publisher / "legacy.tar.gz", publisher / "current.tar.gz"
        manifest = make_archive(legacy, installer)
        manifest_sha = hashlib.sha256(manifest).hexdigest()
        payload = json.dumps({
            "schema_version": 1,
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "source_manifest_sha256": manifest_sha,
            "release_id": "release-fixture-001",
            "project": "customer",
        }).encode("utf-8")
        self.assertEqual(manifest, make_archive(
            current, installer,
            extra_members=(("./deployment-source-provenance.json", payload),),
        ))
        authority = self.installer._NativeReleaseAuthority(
            archive_sha256=hashlib.sha256(current.read_bytes()).hexdigest(),
            source_commit="0123456789abcdef0123456789abcdef01234567",
            source_manifest_sha256=manifest_sha,
            release_id="release-fixture-001",
            project="customer",
        )
        missing_carrier = replace(authority, archive_sha256=hashlib.sha256(legacy.read_bytes()).hexdigest())
        received_current = received / "opaque-current.tar.gz"
        received_legacy = received / "opaque-legacy.tar.gz"
        shutil.copyfile(current, received_current)
        shutil.copyfile(legacy, received_legacy)
        live = base / "live"
        live.mkdir()
        sentinel = live / "preserve.txt"
        sentinel.write_bytes(b"unchanged\n")
        options = dict(root=live, installer_path=INSTALLER_PATH, required_uid=os.getuid())
        return received_current, received_legacy, authority, missing_carrier, options, sentinel

    def test_native_verify_only_accepts_exact_independent_archive_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, _, authority, _, options, sentinel = self._external_authority_archive_case(
                Path(directory).resolve(),
            )
            fail = AssertionError("verify-only must not stage or launch a guard")
            with mock.patch.object(self.installer, "run_guard", side_effect=fail), \
                    mock.patch.object(self.installer, "_private_archive_snapshot", side_effect=fail):
                verified = self.installer.deploy_archive(
                    archive, runtime="native", verify_only=True,
                    expected_native_release=authority, **options,
                )
            self.assertIsNone(verified.next_runtime)
            self.assertEqual("native", verified.runtime)
            self.assertEqual(authority.project, verified.project)
            self.assertEqual(authority.archive_sha256, verified.archive_sha256)
            self.assertEqual(authority.source_manifest_sha256, verified.source_manifest_sha256)
            self.assertEqual([sentinel], list(sentinel.parent.iterdir()))
            self.assertEqual(b"unchanged\n", sentinel.read_bytes())

    def test_native_verify_only_rejects_each_external_identity_mismatch_before_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, _, authority, _, options, sentinel = self._external_authority_archive_case(
                Path(directory).resolve(),
            )
            different = (
                ("archive_sha256", "f" * 64, r"archive.*(?:SHA-256|sha256|digest)"),
                ("source_commit", "1123456789abcdef0123456789abcdef01234567", r"source_commit|commit identity"),
                ("source_manifest_sha256", "e" * 64, r"source_manifest_sha256|manifest.*(?:SHA-256|sha256|digest)"),
                ("release_id", "release-fixture-002", r"release_id|release identity"),
                ("project", "other-customer", r"project.*(?:does not match|mismatch)"),
            )
            fail = AssertionError("an authority mismatch must not reach the target root")
            with mock.patch.object(self.installer, "_preflight_live_root", side_effect=fail), \
                    mock.patch.object(self.installer, "_private_archive_snapshot", side_effect=fail), \
                    mock.patch.object(self.installer, "run_guard", side_effect=fail):
                for field, value, reason in different:
                    with self.subTest(field=field), self.assertRaisesRegex(self.installer.InstallError, reason):
                        self.installer.deploy_archive(
                            archive, runtime="native", verify_only=True,
                            expected_native_release=replace(authority, **{field: value}), **options,
                        )
            self.assertEqual([sentinel], list(sentinel.parent.iterdir()))

    def test_native_authority_requires_carrier_without_changing_unbound_legacy_verify(self):
        with tempfile.TemporaryDirectory() as directory:
            _, legacy, _, missing_carrier, options, sentinel = self._external_authority_archive_case(
                Path(directory).resolve(),
            )
            fail = AssertionError("verify-only must not stage or launch a guard")
            with mock.patch.object(self.installer, "_private_archive_snapshot", side_effect=fail), \
                    mock.patch.object(self.installer, "run_guard", side_effect=fail):
                for runtime in ("native", "docker"):
                    with self.subTest(runtime=runtime):
                        self.assertEqual("customer", self.installer.deploy_archive(
                            legacy, runtime=runtime, verify_only=True, **options,
                        ).project)
                # The outside expected archive digest matches even in this
                # case. Only the missing carrier differentiates it.
                with mock.patch.object(
                    self.installer, "_preflight_live_root",
                    wraps=self.installer._preflight_live_root,
                ) as preflight:
                    with self.assertRaisesRegex(
                        self.installer.InstallError, r"provenance.*(?:missing|required)",
                    ):
                        self.installer.deploy_archive(
                            legacy, runtime="native", verify_only=True,
                            expected_native_release=missing_carrier, **options,
                        )
                    preflight.assert_not_called()
            self.assertEqual([sentinel], list(sentinel.parent.iterdir()))

    def test_native_install_rejects_missing_or_wrong_authority_and_docker_rejects_matching_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, _, authority, _, options, sentinel = self._external_authority_archive_case(
                Path(directory).resolve(),
            )
            fail = AssertionError("rejected authority must not reach preflight, stage or launch")
            with mock.patch.object(self.installer, "_preflight_live_root", side_effect=fail), \
                    mock.patch.object(self.installer, "_private_archive_snapshot", side_effect=fail), \
                    mock.patch.object(self.installer, "run_guard", side_effect=fail):
                for runtime, verify_only, expected, reason in (
                    ("native", False, None, "independent release authority is required"),
                    ("native", False, replace(authority, archive_sha256="f" * 64),
                     "archive SHA-256 does not match independent release authority"),
                    ("docker", False, authority, "requires native runtime"),
                    ("docker", True, authority, "requires native runtime"),
                ):
                    with self.subTest(runtime=runtime, verify_only=verify_only, reason=reason), \
                            self.assertRaisesRegex(self.installer.InstallError, reason):
                        self.installer.deploy_archive(
                            archive, runtime=runtime, verify_only=verify_only,
                            expected_native_release=expected, **options,
                        )
            self.assertEqual([sentinel], list(sentinel.parent.iterdir()))
            self.assertEqual(b"unchanged\n", sentinel.read_bytes())

    def _proposed_native_provenance_fixture(self):
        # H7 WP-5 approves the four identity roles, not these wire keys or the
        # private parser API. This proposal pins neither the published schema
        # nor a production attestation. The wire and expected inputs are separate.
        payload = (
            b'{"schema_version":1,'
            b'"source_commit":"0123456789abcdef0123456789abcdef01234567",'
            b'"source_manifest_sha256":'
            b'"519cbf8b62e13ddf4242a456054c3719c5e6a3aa602406413223446549222bfc",'
            b'"release_id":"release-fixture-001","project":"project-fixture"}'
        )
        expected = {
            "expected_source_commit": "0123456789abcdef0123456789abcdef01234567",
            "expected_source_manifest_sha256": hashlib.sha256(
                b'{"files":[],"schema_version":1}\n',
            ).hexdigest(),
            "expected_release_id": "release-fixture-001",
            "expected_project": "project-fixture",
        }
        return payload, expected

    def test_proposed_native_provenance_rejects_wrong_or_absent_external_bindings(self):
        payload, expected = self._proposed_native_provenance_fixture()
        validate = self.installer._validate_native_source_provenance
        validate(payload, **expected)
        differences = {
            "expected_source_commit": "1123456789abcdef0123456789abcdef01234567",
            # Same JSON structure, different exact shared manifest bytes.
            "expected_source_manifest_sha256": hashlib.sha256(
                b'{"files": [],"schema_version":1}\n',
            ).hexdigest(),
            "expected_release_id": "release-fixture-002",
            "expected_project": "other-project-fixture",
        }
        for field, other in differences.items():
            for replacement in (other, None):
                with self.subTest(field=field, absent=replacement is None), \
                        self.assertRaises(self.installer.InstallError):
                    validate(payload, **(expected | {field: replacement}))

    def test_proposed_native_provenance_rejects_invalid_wire_schema(self):
        payload, expected = self._proposed_native_provenance_fixture()
        validate = self.installer._validate_native_source_provenance
        fields = json.loads(payload)
        invalid_utf8 = payload.replace(
            b"release-fixture-001", b"release-fixture-00\xff", 1,
        )
        # Decoding with errors="replace" would otherwise make both identities agree.
        lossy_expected = expected | {"expected_release_id": "release-fixture-00\ufffd"}
        with self.assertRaisesRegex(self.installer.InstallError, "invalid UTF-8 JSON"):
            validate(invalid_utf8, **lossy_expected)
        cases = {
            "utf16": payload.decode("ascii").encode("utf-16"),
            "malformed-json": payload[:-1],
            "non-object": b"[]",
            "duplicate-same-value": payload[:-1] + b',"project":"project-fixture"}',
            "extra-field": json.dumps(fields | {"unexpected": True}).encode("utf-8"),
            "boolean-version": json.dumps(fields | {"schema_version": True}).encode("utf-8"),
            "unsupported-version": json.dumps(fields | {"schema_version": 2}).encode("utf-8"),
        }
        for field in fields:
            missing = {key: value for key, value in fields.items() if key != field}
            cases[f"missing-{field}"] = json.dumps(missing).encode("utf-8")
        for description, invalid in cases.items():
            with self.subTest(description=description), \
                    self.assertRaises(self.installer.InstallError):
                validate(invalid, **expected)
        for field, shortened in (
            ("source_commit", "0123456"),
            ("source_manifest_sha256", "519cbf8"),
        ):
            invalid = json.dumps(fields | {field: shortened}).encode("utf-8")
            # Agreement alone cannot turn a truncated commit or hash into authority.
            with self.subTest(truncated=field), self.assertRaises(self.installer.InstallError):
                validate(invalid, **(expected | {f"expected_{field}": shortened}))

    def test_docker_verify_only_rejects_native_provenance_member_without_live_write(self):
        # H7 WP-5: the Docker path must reject the native-only member by
        # presence, including verify-only. No assumptions about its JSON schema.
        installer = INSTALLER_PATH.read_bytes()
        carrier = "deployment-source-provenance.json"
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            old_archive = base / "old.tar.gz"
            native_archive = base / "with-native-member.tar.gz"
            live = base / "live"
            live.mkdir()
            sentinel = live / "preserve.txt"
            sentinel.write_bytes(b"unchanged\n")
            expected_manifest = make_archive(old_archive, installer)
            self.assertEqual(expected_manifest, make_archive(
                native_archive, installer,
                extra_members=((f"./{carrier}", b"{}\n"),),
            ))
            manifest = json.loads(expected_manifest)
            self.assertEqual({"schema_version", "files"}, set(manifest))
            self.assertEqual(1, manifest["schema_version"])

            options = dict(
                root=live, runtime="docker", verify_only=True,
                installer_path=INSTALLER_PATH, required_uid=os.getuid(),
            )
            with mock.patch.object(
                self.installer, "run_guard",
                side_effect=AssertionError("verify-only must not start the embedded guard"),
            ) as guard:
                verified = self.installer.deploy_archive(old_archive, **options)
                self.assertEqual("customer", verified.project)
                self.assertEqual(hashlib.sha256(expected_manifest).hexdigest(),
                                 verified.source_manifest_sha256)
                with self.assertRaises(self.installer.InstallError):
                    self.installer.deploy_archive(native_archive, **options)
                guard.assert_not_called()
            self.assertEqual([sentinel], list(live.iterdir()))
            self.assertEqual(b"unchanged\n", sentinel.read_bytes())

    def test_authenticated_upload_workflow_rejects_archive_lock_member_without_live_write(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload-with-control-path.tar.gz"
            live = base / "live"
            live.mkdir()
            make_archive(
                archive, installer_bytes,
                extra_members=(("./.deployment.lock", b"attacker-lock-inode\n"),),
            )
            with self.assertRaisesRegex(
                self.installer.InstallError, "reserved|control|guard.*74",
            ):
                self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=False,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    python_executable=sys.executable, staging_parent=base,
                    guard_environment={"PATH": "/nonexistent"},
                )
            self.assertEqual([], list(live.iterdir()))

    def test_verified_embedded_guard_contains_live_root_swap_at_publish(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            verified = self.installer.verify_inputs(
                archive, INSTALLER_PATH, required_uid=os.getuid(),
            )
            embedded_path = base / "verified-embedded-guard.py"
            embedded_path.write_text(verified.guard_source, encoding="utf-8")
            spec = importlib.util.spec_from_file_location(
                "verified_embedded_guard_root_swap", embedded_path,
            )
            self.assertIsNotNone(spec)
            self.assertIsNotNone(spec.loader)
            embedded_guard = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(embedded_guard)

            live = base / "live"
            live.mkdir()
            displaced = base / "live.displaced"
            attacker = base / "attacker"
            (attacker / "tools").mkdir(parents=True)
            (attacker / "infra" / "docker").mkdir(parents=True)
            (attacker / "DAY0-Prepare" / "customer").mkdir(parents=True)
            real_mkstemp = embedded_guard.tempfile.mkstemp
            real_replace = embedded_guard.os.replace
            swapped = False

            def swap_root_once():
                nonlocal swapped
                if not swapped:
                    live.rename(displaced)
                    live.symlink_to(attacker, target_is_directory=True)
                    swapped = True

            def swap_root_then_mkstemp(*args, **kwargs):
                swap_root_once()
                return real_mkstemp(*args, **kwargs)

            def swap_root_then_replace(*args, **kwargs):
                swap_root_once()
                return real_replace(*args, **kwargs)

            try:
                with mock.patch.object(
                    embedded_guard.tempfile,
                    "mkstemp",
                    side_effect=swap_root_then_mkstemp,
                ), mock.patch.object(
                    embedded_guard.os,
                    "replace",
                    side_effect=swap_root_then_replace,
                ):
                    with self.assertRaisesRegex(
                        embedded_guard.GuardError,
                        "root.*(changed|identity)",
                    ):
                        embedded_guard.apply_archive_overlay(
                            live,
                            archive,
                            hashlib.sha256(archive.read_bytes()).hexdigest(),
                            lock_path=live / ".deployment.lock",
                        )
            finally:
                if live.is_symlink():
                    live.unlink()
                if displaced.exists():
                    displaced.rename(live)

            self.assertTrue(swapped)
            self.assertEqual(
                [],
                [
                    path.relative_to(attacker).as_posix()
                    for path in attacker.rglob("*")
                    if path.is_file() or path.is_symlink()
                ],
            )
            self.assertFalse((live / "tools" / "deploy-upload-archive.py").exists())
            self.assertFalse((live / "tools" / "deployment_prewrite_guard.py").exists())

    def test_wrapper_snapshot_capacity_does_not_duplicate_expanded_payload_budget(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(
                archive,
                installer_bytes,
                extra_members=((
                    "DAY0-Prepare/customer/highly-compressible.bin",
                    b"0" * (2 * 1024 * 1024),
                ),),
            )
            live = base / "live"
            live.mkdir()
            staging_parent = base / "staging"
            staging_parent.mkdir()
            available = archive.stat().st_size + 65 * 1024 * 1024
            filesystem = SimpleNamespace(
                f_bavail=available, f_frsize=1,
                f_files=1_000_000, f_favail=1_000_000,
            )
            self.assertGreater(available, archive.stat().st_size + 16 * 1024 * 1024)

            with mock.patch.object(
                self.installer.os, "fstatvfs", return_value=filesystem,
            ), mock.patch.object(
                self.installer, "run_guard",
            ) as guard:
                guard.return_value = subprocess.CompletedProcess(
                    [], 0, stdout=b"", stderr=b"",
                )
                result = self.installer.deploy_archive(
                    archive,
                    root=live,
                    runtime="docker",
                    verify_only=False,
                    installer_path=INSTALLER_PATH,
                    required_uid=os.getuid(),
                    staging_parent=staging_parent,
                )

            guard.assert_called_once()
            self.assertEqual("docker", result.next_runtime)
            self.assertEqual([], list(live.iterdir()))
            self.assertEqual([], list(staging_parent.iterdir()))

    def test_wrapper_snapshot_inode_exhaustion_precedes_guard_start(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            live = base / "live"
            live.mkdir()
            staging_parent = base / "staging"
            staging_parent.mkdir()
            filesystem = SimpleNamespace(
                f_bavail=1024 * 1024 * 1024, f_frsize=1,
                f_files=1_000_000, f_favail=4097,
            )
            with mock.patch.object(
                self.installer.os, "fstatvfs", return_value=filesystem,
            ), mock.patch.object(
                self.installer, "run_guard",
            ) as guard, self.assertRaisesRegex(
                self.installer.InstallError, "inode",
            ):
                self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=False,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    staging_parent=staging_parent,
                )
            guard.assert_not_called()
            self.assertEqual([], list(staging_parent.iterdir()))

    def test_wrapper_snapshot_block_exhaustion_precedes_guard_start(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            live = base / "live"
            live.mkdir()
            staging_parent = base / "staging"
            staging_parent.mkdir()
            filesystem = SimpleNamespace(
                f_bavail=1, f_frsize=4096,
                f_files=1_000_000, f_favail=1_000_000,
            )
            with mock.patch.object(
                self.installer.os, "fstatvfs", return_value=filesystem,
            ), mock.patch.object(
                self.installer, "run_guard",
            ) as guard, self.assertRaisesRegex(
                self.installer.InstallError, "space|snapshot|capacity",
            ):
                self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=False,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    staging_parent=staging_parent,
                )
            guard.assert_not_called()
            self.assertEqual([], list(staging_parent.iterdir()))

    def test_wrapper_zero_zero_inode_accounting_skips_inode_only(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            live = base / "live"
            live.mkdir()
            staging_parent = base / "staging"
            staging_parent.mkdir()
            filesystem = SimpleNamespace(
                f_bavail=1024 * 1024 * 1024, f_frsize=1,
                f_files=0, f_favail=0,
            )
            completed = subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")
            output = io.StringIO()
            with mock.patch.object(
                self.installer.os, "fstatvfs", return_value=filesystem,
            ), mock.patch.object(
                self.installer, "run_guard", return_value=completed,
            ) as guard, mock.patch("sys.stdout", output):
                self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=False,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    staging_parent=staging_parent,
                )
            guard.assert_called_once()
            self.assertRegex(output.getvalue(), "inode.*(unreported|skip)")

    def test_snapshot_enospc_and_edquot_cleanup_before_guard(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        for error_number in (__import__("errno").ENOSPC, __import__("errno").EDQUOT):
            with self.subTest(error_number=error_number), tempfile.TemporaryDirectory() as directory:
                base = Path(directory).resolve()
                archive = base / "upload.tar.gz"
                make_archive(archive, installer_bytes)
                live = base / "live"
                live.mkdir()
                staging_parent = base / "staging"
                staging_parent.mkdir()
                with mock.patch.object(
                    self.installer.os, "write",
                    side_effect=OSError(error_number, "injected snapshot allocation failure"),
                ), mock.patch.object(
                    self.installer, "run_guard",
                ) as guard, self.assertRaises(self.installer.InstallError):
                    self.installer.deploy_archive(
                        archive, root=live, runtime="native", verify_only=False,
                        installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                        staging_parent=staging_parent,
                    )
                guard.assert_not_called()
                self.assertEqual([], list(staging_parent.iterdir()))

    def test_verified_embedded_guard_checks_expanded_capacity_before_overlay(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(
                archive,
                installer_bytes,
                extra_members=((
                    "DAY0-Prepare/customer/highly-compressible.bin",
                    b"0" * (2 * 1024 * 1024),
                ),),
            )
            verified = self.installer.verify_inputs(
                archive, INSTALLER_PATH, required_uid=os.getuid(),
            )
            embedded_path = base / "verified-capacity-guard.py"
            embedded_path.write_text(verified.guard_source, encoding="utf-8")
            spec = importlib.util.spec_from_file_location(
                "verified_embedded_guard_capacity", embedded_path,
            )
            self.assertIsNotNone(spec)
            self.assertIsNotNone(spec.loader)
            embedded_guard = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(embedded_guard)

            live = base / "live"
            live.mkdir()
            staging_parent = base / "staging"
            staging_parent.mkdir()
            filesystem = SimpleNamespace(
                f_bavail=65 * 1024 * 1024, f_frsize=1,
                f_files=1_000_000, f_favail=1_000_000,
            )
            real_mkdtemp = tempfile.mkdtemp

            def private_stage(*, prefix):
                return real_mkdtemp(prefix=prefix, dir=staging_parent)

            with mock.patch.object(
                embedded_guard.tempfile, "mkdtemp", side_effect=private_stage,
            ), mock.patch.object(
                embedded_guard.os, "fstatvfs", return_value=filesystem,
            ), self.assertRaisesRegex(
                embedded_guard.GuardError, "expanded.*(space|capacity)",
            ):
                embedded_guard.apply_archive_overlay(
                    live,
                    archive,
                    hashlib.sha256(archive.read_bytes()).hexdigest(),
                    lock_path=live / ".deployment.lock",
                )

            self.assertEqual([], list(live.iterdir()))
            self.assertEqual([], list(staging_parent.iterdir()))

    def test_authenticated_embedded_guard_enforces_tiny_inode_and_live_budgets(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()

            tiny_archive = base / "tiny-upload.tar.gz"
            make_archive(
                tiny_archive, installer_bytes,
                extra_members=tuple(
                    (f"tiny/{index:05d}", b"x") for index in range(20_001)
                ),
            )
            tiny_guard = self._load_verified_guard(
                tiny_archive, base, "authenticated_tiny_guard",
            )
            live = base / "tiny-live"
            live.mkdir()
            tiny_filesystem = SimpleNamespace(
                f_bavail=67_129_344 // 4096, f_frsize=4096,
                f_files=1_000_000, f_favail=1_000_000,
            )
            with mock.patch.object(
                tiny_guard.os, "fstatvfs", return_value=tiny_filesystem,
            ), self.assertRaisesRegex(tiny_guard.GuardError, "capacity|blocks"):
                tiny_guard.apply_archive_overlay(
                    live, tiny_archive,
                    hashlib.sha256(tiny_archive.read_bytes()).hexdigest(),
                    lock_path=live / ".deployment.lock",
                )
            self.assertEqual([], list(live.iterdir()))

            ordinary_archive = base / "ordinary-upload.tar.gz"
            make_archive(ordinary_archive, installer_bytes)
            ordinary_guard = self._load_verified_guard(
                ordinary_archive, base, "authenticated_domain_guard",
            )
            inode_live = base / "inode-live"
            inode_live.mkdir()
            inode_filesystem = SimpleNamespace(
                f_bavail=2 * 1024 * 1024 * 1024, f_frsize=1,
                f_files=1_000_000, f_favail=4096,
            )
            with mock.patch.object(
                ordinary_guard.os, "fstatvfs", return_value=inode_filesystem,
            ), self.assertRaisesRegex(ordinary_guard.GuardError, "inode"):
                ordinary_guard.apply_archive_overlay(
                    inode_live, ordinary_archive,
                    hashlib.sha256(ordinary_archive.read_bytes()).hexdigest(),
                    lock_path=inode_live / ".deployment.lock",
                )
            self.assertEqual([], list(inode_live.iterdir()))

            capacity_live = base / "capacity-live"
            capacity_live.mkdir()
            capacity_sequence = [
                SimpleNamespace(
                    f_bavail=2 * 1024 * 1024 * 1024, f_frsize=1,
                    f_files=1_000_000, f_favail=1_000_000,
                ),
                SimpleNamespace(
                    f_bavail=1024, f_frsize=1,
                    f_files=1_000_000, f_favail=1_000_000,
                ),
            ]
            with mock.patch.object(
                ordinary_guard.os, "fstatvfs", side_effect=capacity_sequence,
            ) as capacity_check, self.assertRaisesRegex(
                ordinary_guard.GuardError, "live-root.*(capacity|blocks)",
            ):
                ordinary_guard.apply_archive_overlay(
                    capacity_live, ordinary_archive,
                    hashlib.sha256(ordinary_archive.read_bytes()).hexdigest(),
                    lock_path=capacity_live / ".deployment.lock",
                )
            self.assertEqual(2, capacity_check.call_count)
            self.assertEqual([], list(capacity_live.iterdir()))

    def test_staging_parent_swap_cannot_redirect_private_archive_snapshot(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            live = base / "live"
            live.mkdir()
            parent = base / "private-parent"
            parent.mkdir(mode=0o700)
            displaced = base / "displaced-parent"
            attacker = base / "attacker-parent"
            attacker.mkdir(mode=0o700)
            real_mkdir = os.mkdir
            swapped_name = None

            def swap_after_private_stage_creation(path, mode=0o777, *args, **kwargs):
                nonlocal swapped_name
                result = real_mkdir(path, mode, *args, **kwargs)
                name = Path(os.fspath(path)).name
                if swapped_name is None and name.startswith("http-upload-archive."):
                    swapped_name = name
                    os.rename(parent, displaced)
                    parent.symlink_to(attacker, target_is_directory=True)
                    real_mkdir(attacker / name, 0o700)
                    (attacker / name / "attacker-marker").write_bytes(b"preserve")
                return result

            completed = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            try:
                with mock.patch.object(
                    self.installer.os, "mkdir",
                    side_effect=swap_after_private_stage_creation,
                ), mock.patch.object(
                    self.installer, "run_guard", return_value=completed,
                ) as guard, self.assertRaisesRegex(
                    self.installer.InstallError, "parent.*changed|identity",
                ):
                    self.installer.deploy_archive(
                        archive, root=live, runtime="native", verify_only=False,
                        installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                        staging_parent=parent,
                    )
                guard.assert_not_called()
                self.assertIsNotNone(swapped_name, "private stage race was not exercised")
                attacker_stage = attacker / swapped_name
                self.assertEqual(
                    ["attacker-marker"],
                    sorted(item.name for item in attacker_stage.iterdir()),
                )
                self.assertEqual(b"preserve", (attacker_stage / "attacker-marker").read_bytes())
                self.assertFalse(any(
                    item.name.startswith("http-upload-archive.")
                    for item in displaced.iterdir()
                ))
            finally:
                if parent.is_symlink():
                    parent.unlink()
                if displaced.exists():
                    os.rename(displaced, parent)

    def test_snapshot_cleanup_is_bound_to_the_opened_directory_inode(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            make_archive(archive, installer_bytes)
            live = base / "live"
            live.mkdir()
            parent = base / "private-parent"
            parent.mkdir(mode=0o700)
            moved_stage = base / "moved-private-stage"
            real_fsync = os.fsync
            original_stage = None

            def replace_stage_after_snapshot_sync(descriptor):
                nonlocal original_stage
                real_fsync(descriptor)
                if original_stage is not None:
                    return
                metadata = os.fstat(descriptor)
                if not stat.S_ISREG(metadata.st_mode):
                    return
                stages = [
                    item for item in parent.iterdir()
                    if item.name.startswith("http-upload-archive.")
                ]
                if len(stages) != 1:
                    return
                original_stage = stages[0]
                os.rename(original_stage, moved_stage)
                original_stage.mkdir(mode=0o700)
                (original_stage / "attacker-marker").write_bytes(b"preserve")

            completed = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            with mock.patch.object(
                self.installer.os, "fsync",
                side_effect=replace_stage_after_snapshot_sync,
            ), mock.patch.object(
                self.installer, "run_guard", return_value=completed,
            ) as guard, self.assertRaisesRegex(
                self.installer.InstallError, "staging.*identity|identity.*staging",
            ):
                self.installer.deploy_archive(
                    archive, root=live, runtime="native", verify_only=False,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    staging_parent=parent,
                )
            guard.assert_not_called()
            self.assertIsNotNone(original_stage, "staging replacement was not exercised")
            self.assertEqual(
                ["attacker-marker"],
                sorted(item.name for item in original_stage.iterdir()),
            )
            self.assertEqual(b"preserve", (original_stage / "attacker-marker").read_bytes())
            self.assertFalse(
                any(item.is_file() for item in moved_stage.rglob("*")),
                "verified archive bytes remained in the displaced staging inode",
            )

    def test_real_packager_relay_copy_installer_and_embedded_guard_workflow(self):
        workspace = public_archive_workspace(ROOT, package)
        root = workspace.__enter__()
        self.addCleanup(workspace.__exit__, None, None, None)
        fixture = materialized_public_project(ROOT, project_parent=root / "DAY0-Prepare")
        project = fixture.__enter__()
        self.addCleanup(fixture.__exit__, None, None, None)
        selected_p2p = project / "p2p.xlsx"
        selected_p2p.symlink_to("public-p2p.xlsx")
        self.assertEqual("public-p2p.xlsx", os.readlink(selected_p2p))
        self.assertEqual(project / "public-p2p.xlsx", selected_p2p.resolve(strict=True))
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            built = base / "built-upload.tar.gz"
            args = argparse.Namespace(
                project=str(project), output=built, force=False,
                max_file_size_mib=50, include_images=False,
                include_apps=False, apps_platform=None, apps_platforms=set(),
                include_firmware=False,
            )
            package.create_package(
                args, day0_all=False, artifact_kind="upload",
            )
            with tarfile.open(built, "r:gz") as upload:
                names = {item.name.removeprefix("./") for item in upload.getmembers()}
            for setup_bridge in (
                "infiniband/bringup/xdr-initial-setup/01-global.yaml",
                "infiniband/bringup/xdr-initial-setup/publickey",
            ):
                with self.subTest(setup_bridge=setup_bridge):
                    self.assertNotIn(setup_bridge, names)

            relayed = base / "relayed-upload.tar.gz"
            installer_copy = base / "deploy-upload-archive.py"
            shutil.copyfile(built, relayed)
            shutil.copyfile(INSTALLER_PATH, installer_copy)
            relayed.chmod(0o600)
            installer_copy.chmod(0o500)
            live = base / "live"
            live.mkdir()

            result = self.installer.deploy_archive(
                relayed, root=live, runtime="native", verify_only=False,
                installer_path=installer_copy, required_uid=os.getuid(),
                python_executable=sys.executable, staging_parent=base,
                guard_environment={"PATH": "/nonexistent", "TMPDIR": str(base)},
            )
            self.assertEqual(project.name, result.project)
            manifest_path = live / "infra/docker/deployment-source-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="ascii"))
            for record in manifest["files"]:
                target = live / record["path"]
                self.assertTrue(target.exists() or target.is_symlink(), record["path"])
                if record["type"] == "file":
                    payload = target.read_bytes()
                else:
                    self.assertEqual(record["target"], os.readlink(target))
                    payload = target.resolve(strict=True).read_bytes()
                self.assertEqual(record["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertFalse((live / ".sync-code-in-progress").exists())

    def test_legacy_native_install_reports_unknown_source_in_both_version_entries(self):
        """WP-5: a genuine installed legacy tree reports unknown, not checkout output."""
        from contextlib import redirect_stdout
        import socket

        from test_cases.module_loader import load_script
        from test_cases.native_cpld_physical_io import owned_test_root

        entries = (
            ("infiniband/bringup/xdr-upgrade/upgrade.py", "main", "VERSION"),
            ("infiniband/bringup/xdr-initial-setup/initial-setup.py", "_guarded_main", "_REPOSITORY_REVISION"),
        )
        paths = tuple(relative for relative, _, _ in entries) + (
            "tools/fleet_ssh.py", "tools/operator_identity.py", "tools/ssh_key_preparation.py",
        )
        sources = {relative: (ROOT / relative).read_bytes() for relative in paths}

        def bind_scripts(records):
            records.extend({
                "path": relative, "type": "file", "target": None,
                "sha256": hashlib.sha256(payload).hexdigest(),
            } for relative, payload in sources.items())

        def forbidden(*_args, **_kwargs):
            self.fail("the owned legacy install/--version attempted host process, service, or network access")

        owned = owned_test_root()
        with tempfile.TemporaryDirectory(prefix="h7-legacy-installed-version-", dir=owned) as directory, \
                ExitStack() as fence:
            base = Path(directory)
            self.assertEqual((base.parent, base.resolve(strict=True)), (owned, base))
            self.assertEqual((base.lstat().st_uid, stat.S_IMODE(base.lstat().st_mode)),
                             (os.geteuid(), 0o700))
            root = base / "installed"
            local_tmp = base / "tmp"
            root.mkdir(mode=0o700)
            local_tmp.mkdir(mode=0o700)
            archive = base / "legacy.tar.gz"
            manifest = make_archive(
                archive, INSTALLER_PATH.read_bytes(), mutate_manifest=bind_scripts,
                extra_members=tuple(("./" + path, payload) for path, payload in sources.items()),
            )
            archive.chmod(0o600)
            fence.enter_context(mock.patch.dict(os.environ, {"TMPDIR": os.fspath(local_tmp)}))
            fence.enter_context(mock.patch.object(tempfile, "tempdir", os.fspath(local_tmp)))
            fence.enter_context(mock.patch.object(sys, "dont_write_bytecode", True))
            for namespace, names in (
                (subprocess, ("Popen", "run", "check_output")),
                (os, ("system", "popen", "execv", "execve", "execvp", "fork", "posix_spawn", "posix_spawnp")),
                (socket, ("create_connection", "getaddrinfo")),
                (socket.socket, ("connect", "connect_ex", "bind", "sendto")),
            ):
                for name in names:
                    if hasattr(namespace, name):
                        fence.enter_context(mock.patch.object(namespace, name, side_effect=forbidden))

            verified = self.installer.verify_inputs(archive, INSTALLER_PATH, required_uid=os.geteuid())
            guard = load_script("h7_owned_legacy_archive_guard", GUARD_PATH)
            self.assertEqual(hashlib.sha256(GUARD_PATH.read_bytes()).digest(),
                             hashlib.sha256(verified.guard_source.encode("utf-8")).digest())
            # Keep process/service discovery fenced; exercise the real runtime
            # selection, locked finalization, and the same tree switching to Docker.
            quiesce = guard.quiesce_for_source_update
            fence.enter_context(mock.patch.object(guard, "stop_native_ztp_monitors", return_value=()))
            fence.enter_context(mock.patch.object(guard, "quiesce_for_source_update",
                side_effect=lambda *args, **kw: quiesce(*args, **kw, which=lambda _: None, runner=forbidden)))
            for runtime in ("native", "docker"):
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(guard.run_locked_archive(
                        root / ".deployment.lock", root, archive, verified.archive_sha256,
                        verified.source_manifest_sha256, runtime=runtime, state_root=base / "state",
                        _ownership_target=(os.geteuid(), os.getegid()),
                    ), 0)
                self.assertEqual((root / guard.SOURCE_MANIFEST_NAME).read_bytes(), manifest)
                self.assertFalse((root / "deployment-source-provenance.json").exists())
                self.assertFalse((root / guard.SYNC_MARKER_NAME).exists())
                for index, (relative, entry, version) in enumerate(entries):
                    with self.subTest(runtime=runtime, entry=relative):
                        target = root / relative
                        self.assertTrue(target.read_bytes() == sources[relative])
                        with mock.patch.object(sys, "path", list(sys.path)):
                            installed = load_script(f"h7_owned_legacy_version_{index}", target)
                            self.addCleanup(sys.modules.pop, installed.__name__, None)
                            output = io.StringIO()
                            with mock.patch.object(sys, "argv", [os.fspath(target), "--version"]), \
                                    redirect_stdout(output), self.assertRaises(SystemExit) as exit_status:
                                getattr(installed, entry)()
                        self.assertEqual(exit_status.exception.code, 0)
                        displayed = output.getvalue().strip()
                        expected = getattr(installed, version)
                        if runtime == "native":
                            self.assertTrue(displayed.startswith(expected))
                            self.assertRegex(displayed, r"(?i)(?:\bunknown\b|未知)")
                            self.assertNotRegex(displayed, r"(?i)\b[0-9a-f]{40}\b")
                        else:
                            self.assertEqual(displayed, expected)

    def test_guard_failure_or_docker_marker_controls_next_step(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            root = base / "live"
            root.mkdir()
            make_archive(archive, installer_bytes)
            failed = SimpleNamespace(returncode=74, stdout=b"", stderr=b"refused")
            with mock.patch.object(self.installer, "run_guard", return_value=failed):
                with self.assertRaisesRegex(self.installer.InstallError, "guard.*74"):
                    self.installer.deploy_archive(
                        archive, root=root, runtime="native", verify_only=False,
                        installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                        staging_parent=base,
                    )
            docker = SimpleNamespace(
                returncode=0,
                stdout=b"HTTP_ZTP_DOCKER_REBUILD_REQUIRED\n", stderr=b"",
            )
            with mock.patch.object(self.installer, "run_guard", return_value=docker):
                result = self.installer.deploy_archive(
                    archive, root=root, runtime="native", verify_only=False,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    staging_parent=base,
                )
            self.assertEqual("docker", result.next_runtime)
            self.assertEqual(
                ("cd /var/www/html", "sudo ./infra/docker/deploy.sh deploy"),
                self.installer.next_commands(result, Path("/var/www/html")),
            )

            busy = SimpleNamespace(returncode=75, stdout=b"", stderr=b"busy")
            with mock.patch.object(self.installer, "run_guard", return_value=busy):
                with self.assertRaisesRegex(self.installer.InstallError, "75"):
                    self.installer.deploy_archive(
                        archive, root=root, runtime="native", verify_only=False,
                        installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                        staging_parent=base,
                    )

    def test_archive_identity_is_rechecked_when_guard_fails(self):
        installer_bytes = INSTALLER_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            archive = base / "upload.tar.gz"
            root = base / "live"
            root.mkdir()
            make_archive(archive, installer_bytes)

            def mutate_then_fail(_command, **_kwargs):
                with archive.open("ab") as stream:
                    stream.write(b"changed-during-guard")
                return SimpleNamespace(returncode=74, stdout=b"", stderr=b"refused")

            with mock.patch.object(
                self.installer, "run_guard", side_effect=mutate_then_fail,
            ), self.assertRaisesRegex(
                self.installer.InstallError, "changed while being read",
            ):
                self.installer.deploy_archive(
                    archive, root=root, runtime="native", verify_only=False,
                    installer_path=INSTALLER_PATH, required_uid=os.getuid(),
                    staging_parent=base,
                )

    def test_cli_requires_root_before_archive_or_subprocess_work(self):
        with mock.patch.object(self.installer.os, "geteuid", return_value=501), \
                mock.patch.object(self.installer, "deploy_archive") as deploy:
            stderr = io.StringIO()
            with mock.patch("sys.stderr", stderr):
                self.assertEqual(1, self.installer.main(["/tmp/archive.tar.gz"]))
        deploy.assert_not_called()
        self.assertIn("root", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
