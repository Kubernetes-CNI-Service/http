#!/usr/bin/env python3
"""Verify and safely apply one relayed HTTP ZTP upload archive on a server."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import selectors
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Iterator, Optional, Sequence


INSTALLER_MEMBER = "tools/deploy-upload-archive.py"
GUARD_MEMBER = "tools/deployment_prewrite_guard.py"
MANIFEST_MEMBER = "infra/docker/deployment-source-manifest.json"
NATIVE_PROVENANCE_MEMBER = ("deployment-source-provenance.json",)
CORE_INPUTS = (
    "01-global.yaml", "02-devices_config.csv", "02-dhcp-subnet_config.csv",
)
RESERVED_PROJECTS = frozenset({"template", "tests", "test_cases"})
NATIVE_PROJECT_RULE_FILES = frozenset({
    "01-inventory.log", "02-port-mapping.log", "03-splitter.log",
    "lldpq-template.dot", "air-template-no-oob.json", "air-template.json",
    "cvt-template.xlsx",
})
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024 * 1024
MAX_MEMBER_BYTES = 8 * 1024 * 1024 * 1024
MAX_EXPANDED_BYTES = 64 * 1024 * 1024 * 1024
STAGING_RESERVE_BYTES = 64 * 1024 * 1024
NAMESPACE_MINIMUM_BYTES = 16 * 1024
INODE_RESERVE = 4096
MAX_MEMBER_COUNT = 200_000
MAX_AUTHORITY_BYTES = 16 * 1024 * 1024
MAX_NATIVE_PROVENANCE_BYTES = 4096
MAX_GUARD_OUTPUT = 1024 * 1024
GUARD_TIMEOUT = 900
DOCKER_REBUILD_REQUIRED = b"HTTP_ZTP_DOCKER_REBUILD_REQUIRED"
SYSTEM_DEPLOYMENT_LOCK_PATH = Path("/run/http-ztp/deployment.lock")
DEPLOYMENT_LOCK_ENV = "HTTP_ZTP_DEPLOYMENT_LOCK"


def _default_installation_root(anchor: Path | str | None = None) -> Path:
    """Deduce <HTTP_ROOT> via operator_identity when inside a tree, else /srv/http-ztp."""
    target = Path(__file__).resolve() if anchor is None else Path(os.path.abspath(anchor))
    tools_dir = target.parent
    if tools_dir.is_dir() and (tools_dir / "operator_identity.py").is_file():
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        try:
            import operator_identity

            return Path(operator_identity.resolve_http_root(target))
        except Exception:
            pass
    start = target if target.is_dir() else target.parent
    for candidate in (start, *start.parents):
        if (candidate / "DAY0-Prepare").is_dir() or (candidate / "tools/operator_identity.py").is_file():
            return candidate
    return Path("/srv/http-ztp")


def _resolve_guard_lock_path(root: Path) -> Path:
    override = os.environ.get(DEPLOYMENT_LOCK_ENV, "").strip()
    if override:
        return Path(override)
    if SYSTEM_DEPLOYMENT_LOCK_PATH.parent.is_dir() or (
        sys.platform.startswith("linux") and os.geteuid() == 0
    ):
        return SYSTEM_DEPLOYMENT_LOCK_PATH
    return root / ".deployment.lock"


class InstallError(RuntimeError):
    """The relayed archive cannot be authenticated or safely applied."""


@dataclass(frozen=True)
class _NativeReleaseAuthority:
    """Local expected identities; constructing this value confers no authority."""

    archive_sha256: str
    source_commit: str
    source_manifest_sha256: str
    release_id: str
    project: str


@dataclass(frozen=True)
class _NativeInstalledProvenanceWitness:
    """Proposed private installed snapshot expectations, separate from the receipt."""

    root_identity: tuple[int, int]
    state_identity: tuple[int, int]
    receipt_name: str
    receipt_identity: tuple[int, int]
    receipt_sha256: str
    source_commit: str
    source_manifest_sha256: str
    release_id: str
    project: str


def _read_native_installed_source_commit(
    *, root_path: Path, root_fd: int, state_path: Path, state_fd: int,
    receipt_name: str, witness: Optional[_NativeInstalledProvenanceWitness],
) -> Optional[str]:
    """Read an explicitly witnessed snapshot without publishing a version or choosing a locator."""
    if type(witness) is not _NativeInstalledProvenanceWitness:
        return None

    def leaf(name):
        return (type(name) is str and 0 < len(name) <= 128
                and name not in {".", ".."}
                and all(c.isascii() and (c.isalnum() or c in "._-") for c in name))

    def hex_id(value, count):
        return (type(value) is str and len(value) == count
                and all(c in "0123456789abcdef" for c in value))

    marker = ".sync-code-in-progress"
    uid = os.geteuid()
    if (uid == 0 or root_path == state_path or not root_path.is_absolute()
            or root_path.parent != state_path.parent or not leaf(root_path.name)
            or not leaf(state_path.name) or not leaf(receipt_name)
            or receipt_name != witness.receipt_name
            or receipt_name in {marker, NATIVE_PROVENANCE_MEMBER[0]}
            or not leaf(witness.project) or not witness.project[0].isalnum()
            or witness.project.casefold() in RESERVED_PROJECTS
            or not hex_id(witness.receipt_sha256, 64)
            or not hex_id(witness.source_manifest_sha256, 64)
            or not hex_id(witness.source_commit, 40)
            or type(witness.release_id) is not str
            or not 0 < len(witness.release_id) <= 128
            or witness.release_id.strip() != witness.release_id
            or any(ord(c) < 32 for c in witness.release_id)):
        return None

    def identity(status):
        return (status.st_dev, status.st_ino)

    def signature(status):
        return (identity(status), status.st_uid, status.st_gid, status.st_mode,
                status.st_nlink, status.st_size, status.st_mtime_ns, status.st_ctime_ns)

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    def open_dir(stack, name, parent=None):
        child = os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)
        stack.append(child)
        return child

    def unchanged_entry(parent, name, fd, before):
        return (signature(os.fstat(fd)) == before
                and signature(os.stat(name, dir_fd=parent, follow_symlinks=False)) == before)

    def held_bytes(name, parent, maximum, exact_mode=None, expected_identity=None):
        status = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISREG(status.st_mode) or status.st_nlink != 1
                or status.st_uid != uid or status.st_mode & 0o022
                or (exact_mode is not None and stat.S_IMODE(status.st_mode) != exact_mode)
                or (expected_identity is not None and identity(status) != expected_identity)
                or not 0 < status.st_size <= maximum):
            raise InstallError("untrusted installed snapshot member")
        before = signature(status)
        fd = os.open(name, flags | os.O_NONBLOCK, dir_fd=parent)
        owned_fds.append(fd)
        if signature(os.fstat(fd)) != before:
            raise InstallError("installed snapshot member changed before read")
        payload = bytearray()
        while len(payload) <= status.st_size:
            chunk = os.read(fd, min(65536, status.st_size + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) != status.st_size or not unchanged_entry(parent, name, fd, before):
            raise InstallError("installed snapshot member changed while reading")
        members.append((parent, name, fd, before))
        return bytes(payload)

    def pending():
        try:
            os.stat(marker, dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def unique_members(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise InstallError("duplicate installed provenance key")
            result[key] = value
        return result

    owned_fds = []
    members = []
    try:
        parent = root_path.parent
        if parent.resolve(strict=True) != parent:
            return None
        parent_fd = open_dir(owned_fds, parent)
        top = os.fstat(parent_fd)
        root, state = os.fstat(root_fd), os.fstat(state_fd)
        if (top.st_uid != uid or stat.S_IMODE(top.st_mode) != 0o700
                or not os.path.samestat(parent.lstat(), top)
                or not stat.S_ISDIR(root.st_mode) or not stat.S_ISDIR(state.st_mode)
                or root.st_uid != uid or root.st_mode & 0o022 or state.st_uid != uid
                or stat.S_IMODE(state.st_mode) != 0o700
                or identity(root) == identity(state)
                or identity(root) != witness.root_identity or identity(state) != witness.state_identity
                or type(witness.receipt_identity) is not tuple
                or len(witness.receipt_identity) != 2
                or any(type(value) is not int or value < 0 for value in witness.receipt_identity)):
            return None
        root_before, state_before = signature(root), signature(state)
        if (not unchanged_entry(parent_fd, root_path.name, root_fd, root_before)
                or not unchanged_entry(parent_fd, state_path.name, state_fd, state_before)
                or pending()):
            return None
        day0 = open_dir(owned_fds, "DAY0-Prepare", root_fd)
        project = open_dir(owned_fds, witness.project, day0)
        infra = open_dir(owned_fds, "infra", root_fd)
        docker = open_dir(owned_fds, "docker", infra)
        directories = (
            (root_fd, "DAY0-Prepare", day0), (day0, witness.project, project),
            (root_fd, "infra", infra), (infra, "docker", docker),
        )
        snapshots = [(up, name, fd, signature(os.fstat(fd))) for up, name, fd in directories]
        payload = held_bytes(receipt_name, state_fd, MAX_NATIVE_PROVENANCE_BYTES,
                             exact_mode=0o600, expected_identity=witness.receipt_identity)
        manifest = held_bytes(Path(MANIFEST_MEMBER).name, docker, MAX_AUTHORITY_BYTES)
        if (hashlib.sha256(payload).hexdigest() != witness.receipt_sha256
                or hashlib.sha256(manifest).hexdigest() != witness.source_manifest_sha256):
            return None
        _manifest_records(manifest)
        actual = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_members)
        expected = {
            "schema_version": 1,
            "source_commit": witness.source_commit,
            "source_manifest_sha256": witness.source_manifest_sha256,
            "release_id": witness.release_id,
            "project": witness.project,
        }
        # Recheck pending after all held identities, not only before them.
        # This private observation is not a transaction guarantee; a production
        # reader also needs the producer's committed locator and stability rule.
        if (type(actual) is not dict or type(actual.get("schema_version")) is not int
                or actual != expected or pending()
                or not all(unchanged_entry(*item) for item in (*snapshots, *members))
                or not unchanged_entry(parent_fd, root_path.name, root_fd, root_before)
                or not unchanged_entry(parent_fd, state_path.name, state_fd, state_before)
                or not os.path.samestat(parent.lstat(), top) or pending()):
            return None
        return witness.source_commit
    except (OSError, ValueError, TypeError, OverflowError, RecursionError, InstallError):
        return None
    finally:
        for fd in reversed(owned_fds):
            os.close(fd)


@dataclass(frozen=True)
class MemberRecord:
    member: tarfile.TarInfo
    parts: tuple[str, ...]
    kind: str


@dataclass(frozen=True)
class Verification:
    archive_path: Path
    archive_size: int
    expanded_size: int
    archive_sha256: str
    source_manifest_sha256: str
    project: str
    guard_source: str
    members: tuple[MemberRecord, ...]


@dataclass(frozen=True)
class DeployResult:
    project: str
    runtime: str
    next_runtime: Optional[str]
    archive_size: int
    archive_sha256: str
    source_manifest_sha256: str
    guard_stdout: bytes = b""
    guard_stderr: bytes = b""


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description=(
            "Verify and safely apply one explicitly selected upload archive; "
            "never manually extract an upload tar into the live HTTP root."
        ),
    )
    result.add_argument(
        "archive", type=Path, metavar="ARCHIVE",
        help="Path to the selected upload archive",
    )
    result.add_argument(
        "--root", type=Path, default=_default_installation_root(),
        help="Live installation root (default: resolved <HTTP_ROOT> or /srv/http-ztp)",
    )
    result.add_argument(
        "--runtime", choices=("native", "docker"), default="native",
        help="Target runtime used for archive verification (default: native)",
    )
    result.add_argument(
        "--verify-only", action="store_true",
        help="Verify the archive without installing any files",
    )
    result.add_argument("--native-release", action="append", nargs=5,
                        metavar=("ARCHIVE_SHA256","TAG_COMMIT","MANIFEST_SHA256","RELEASE","PROJECT"),
                        help="Exact five values from the verified publisher command; never from the bundle itself")
    return result


def _absolute_unresolved(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path.expanduser())))


def _stable_fields(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev, value.st_ino, value.st_size,
        value.st_mtime_ns, value.st_ctime_ns,
    )


def _open_directory_nofollow(
    path: Path, label: str,
) -> tuple[int, os.stat_result]:
    path = _absolute_unresolved(path)
    flags = (
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = -1
    success = False
    try:
        descriptor = os.open("/", flags)
        for component in path.parts[1:]:
            next_descriptor = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        opened = os.fstat(descriptor)
        current = path.lstat()
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or opened.st_nlink < 2 or current.st_nlink < 2
            or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
        ):
            raise InstallError(f"{label} is not one NOFOLLOW directory identity")
        success = True
        return descriptor, opened
    except InstallError:
        raise
    except OSError as exc:
        raise InstallError(f"cannot safely open {label}: {exc}") from exc
    finally:
        if descriptor >= 0 and not success:
            os.close(descriptor)


def _assert_open_directory_path(
    path: Path, descriptor: int, expected: os.stat_result, label: str,
    required_uid: int, *, exact_mode: Optional[int] = None,
) -> None:
    try:
        opened = os.fstat(descriptor)
        current = path.lstat()
    except OSError as exc:
        raise InstallError(f"{label} path changed or disappeared: {exc}") from exc
    if (
        not stat.S_ISDIR(opened.st_mode)
        or not stat.S_ISDIR(current.st_mode)
        or opened.st_nlink < 2 or current.st_nlink < 2
        or (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino)
        or (current.st_dev, current.st_ino) != (expected.st_dev, expected.st_ino)
        or opened.st_uid != required_uid or current.st_uid != required_uid
        or opened.st_mode & 0o022 or current.st_mode & 0o022
        or exact_mode is not None and (
            stat.S_IMODE(opened.st_mode) != exact_mode
            or stat.S_IMODE(current.st_mode) != exact_mode
        )
    ):
        raise InstallError(f"{label} identity or permissions changed")


def _make_private_staging(
    parent_descriptor: int, *, prefix: str, required_uid: int,
) -> tuple[str, int, os.stat_result]:
    flags = (
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    for _attempt in range(128):
        name = prefix + secrets.token_hex(12)
        try:
            os.mkdir(name, 0o700, dir_fd=parent_descriptor)
        except FileExistsError:
            continue
        descriptor = -1
        try:
            descriptor = os.open(name, flags, dir_fd=parent_descriptor)
            opened = os.fstat(descriptor)
            named = os.stat(
                name, dir_fd=parent_descriptor, follow_symlinks=False,
            )
            if (
                not stat.S_ISDIR(opened.st_mode)
                or not stat.S_ISDIR(named.st_mode)
                or opened.st_nlink < 2 or named.st_nlink < 2
                or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)
                or opened.st_uid != required_uid or named.st_uid != required_uid
                or stat.S_IMODE(opened.st_mode) != 0o700
                or stat.S_IMODE(named.st_mode) != 0o700
            ):
                raise InstallError("private staging identity is unsafe")
            return name, descriptor, opened
        except BaseException:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.rmdir(name, dir_fd=parent_descriptor)
            except OSError:
                pass
            raise
    raise InstallError("cannot allocate one unique private staging directory")


def _clear_private_directory(descriptor: int) -> None:
    for name in os.listdir(descriptor):
        try:
            metadata = os.stat(
                name, dir_fd=descriptor, follow_symlinks=False,
            )
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(metadata.st_mode):
            flags = (
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
            )
            child = os.open(name, flags, dir_fd=descriptor)
            try:
                opened = os.fstat(child)
                if (
                    not stat.S_ISDIR(opened.st_mode)
                    or (opened.st_dev, opened.st_ino)
                    != (metadata.st_dev, metadata.st_ino)
                ):
                    raise InstallError(
                        "private staging child identity changed during cleanup"
                    )
                _clear_private_directory(child)
                current = os.stat(
                    name, dir_fd=descriptor, follow_symlinks=False,
                )
                if (
                    not stat.S_ISDIR(current.st_mode)
                    or (current.st_dev, current.st_ino)
                    != (opened.st_dev, opened.st_ino)
                ):
                    raise InstallError(
                        "private staging child identity changed during cleanup"
                    )
            finally:
                os.close(child)
            os.rmdir(name, dir_fd=descriptor)
        else:
            os.unlink(name, dir_fd=descriptor)


def _remove_staging(
    parent_descriptor: int, staging_name: str, staging_descriptor: int,
    expected: os.stat_result,
) -> None:
    opened = os.fstat(staging_descriptor)
    if (
        not stat.S_ISDIR(opened.st_mode)
        or (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino)
        or opened.st_uid != expected.st_uid
    ):
        raise InstallError("private staging descriptor identity changed")
    _clear_private_directory(staging_descriptor)
    os.fsync(staging_descriptor)
    try:
        named = os.stat(
            staging_name, dir_fd=parent_descriptor, follow_symlinks=False,
        )
    except FileNotFoundError as exc:
        raise InstallError(
            "private staging identity changed; opened contents were cleared"
        ) from exc
    if (
        not stat.S_ISDIR(named.st_mode)
        or (named.st_dev, named.st_ino) != (expected.st_dev, expected.st_ino)
    ):
        raise InstallError(
            "private staging identity changed; replacement was not touched"
        )
    os.rmdir(staging_name, dir_fd=parent_descriptor)
    os.fsync(parent_descriptor)


@contextmanager
def _open_stable_regular(
    path: Path, label: str, *, required_uid: int, maximum_size: int,
) -> Iterator[tuple[int, os.stat_result]]:
    path = _absolute_unresolved(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    try:
        before_path = path.lstat()
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before_path.st_mode)
            or not stat.S_ISREG(opened.st_mode)
            or before_path.st_nlink != 1
            or opened.st_nlink != 1
            or (before_path.st_dev, before_path.st_ino)
            != (opened.st_dev, opened.st_ino)
            or opened.st_uid != required_uid
            or opened.st_mode & 0o022
            or opened.st_size <= 0
            or opened.st_size > maximum_size
        ):
            raise InstallError(
                f"{label} must be a bounded, owner-controlled, single-link regular file"
            )
        try:
            yield descriptor, opened
        finally:
            after = os.fstat(descriptor)
            current = path.lstat()
            if _stable_fields(after) != _stable_fields(opened):
                raise InstallError(f"{label} changed while being read")
            if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
                raise InstallError(f"{label} path was replaced while being read")
    except InstallError:
        raise
    except OSError as exc:
        raise InstallError(f"cannot open or verify {label}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _read_descriptor(descriptor: int, size: int, label: str) -> bytes:
    if size > MAX_AUTHORITY_BYTES:
        raise InstallError(f"{label} is too large")
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        block = os.read(descriptor, min(remaining, 1024 * 1024))
        if not block:
            raise InstallError(f"{label} was truncated while reading")
        chunks.append(block)
        remaining -= len(block)
    if os.read(descriptor, 1):
        raise InstallError(f"{label} grew while reading")
    return b"".join(chunks)


def _hash_descriptor(descriptor: int, size: int, label: str) -> str:
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        block = os.read(descriptor, min(remaining, 4 * 1024 * 1024))
        if not block:
            raise InstallError(f"{label} was truncated while hashing")
        digest.update(block)
        remaining -= len(block)
    if os.read(descriptor, 1):
        raise InstallError(f"{label} grew while hashing")
    return digest.hexdigest()


def _member_parts(name: str) -> tuple[str, ...]:
    if not name or any(ord(character) < 32 or ord(character) == 127 for character in name):
        raise InstallError(f"archive member has an unsafe name: {name!r}")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        raise InstallError(f"archive member path is unsafe: {name!r}")
    parts = tuple(part for part in path.parts if part not in {"", "."})
    if not parts or any(part in {".", ".."} for part in parts):
        raise InstallError(f"archive member path is empty or non-canonical: {name!r}")
    canonical = "/".join(parts)
    if name not in {canonical, "./" + canonical, canonical + "/", "./" + canonical + "/"}:
        raise InstallError(f"archive member path is non-canonical: {name!r}")
    return parts


def _validated_members(archive: tarfile.TarFile) -> tuple[MemberRecord, ...]:
    try:
        raw = archive.getmembers()
    except tarfile.TarError as exc:
        raise InstallError(f"cannot enumerate archive: {exc}") from exc
    if not raw or len(raw) > MAX_MEMBER_COUNT:
        raise InstallError("archive member count is unsafe")
    seen: dict[tuple[str, ...], str] = {}
    records: list[MemberRecord] = []
    expanded = 0
    for member in raw:
        parts = _member_parts(member.name)
        if parts[:1] == (".native-source-installed.lock",):
            raise InstallError("archive contains the reserved native install type marker")
        if parts in seen:
            raise InstallError(f"duplicate archive member: {member.name!r}")
        if member.mode < 0 or member.mode & ~0o777:
            raise InstallError(f"archive member mode is unsafe: {member.name!r}")
        if member.isdir():
            kind = "dir"
        elif member.isfile():
            kind = "file"
            if member.size < 0 or member.size > MAX_MEMBER_BYTES:
                raise InstallError(f"archive member size is unsafe: {member.name!r}")
            expanded += member.size
            if expanded > MAX_EXPANDED_BYTES:
                raise InstallError("archive expanded size is unsafe")
        elif member.issym():
            kind = "symlink"
            target = PurePosixPath(member.linkname)
            if not member.linkname or target.is_absolute():
                raise InstallError(f"archive symlink target is unsafe: {member.name!r}")
        else:
            raise InstallError(f"archive member type is unsupported: {member.name!r}")
        seen[parts] = kind
        records.append(MemberRecord(member, parts, kind))
    for record in records:
        for length in range(1, len(record.parts)):
            parent_kind = seen.get(record.parts[:length])
            if parent_kind is not None and parent_kind != "dir":
                raise InstallError(
                    "archive member has a non-directory ancestor: "
                    + "/".join(record.parts[:length])
                )
    by_parts = {record.parts: record for record in records}
    for record in records:
        if record.kind == "symlink":
            _resolve_archive_target(record.parts, by_parts, set())
    return tuple(records)


def _resolve_archive_target(
    parts: tuple[str, ...], members: dict[tuple[str, ...], MemberRecord],
    visited: set[tuple[str, ...]], *, original_link: Optional[str] = None,
) -> MemberRecord:
    if parts in visited:
        raise InstallError("archive symlink cycle is unsafe")
    record = members.get(parts)
    if record is None:
        message = "archive symlink target is missing"
        if original_link is not None:
            message += f": {original_link!r}"
        raise InstallError(message)
    if record.kind in {"file", "dir"}:
        return record
    if record.kind != "symlink":
        raise InstallError("archive symlink target is not a supported member")
    target = PurePosixPath(record.member.linkname)
    target_parts = list(record.parts[:-1])
    for part in target.parts:
        if part in {"", "."}:
            continue
        if part == "..":
            if not target_parts:
                raise InstallError("archive symlink target escapes the archive root")
            target_parts.pop()
        else:
            target_parts.append(part)
    if not target_parts:
        raise InstallError("archive symlink target is unsafe")
    return _resolve_archive_target(
        tuple(target_parts), members, visited | {parts},
        original_link=record.member.name if original_link is None else original_link,
    )


def _extract_bytes(
    archive: tarfile.TarFile, record: MemberRecord, label: str,
    *, maximum_size: int = MAX_AUTHORITY_BYTES, allow_empty: bool = False,
) -> bytes:
    if (
        record.kind != "file"
        or record.member.size < 0
        or (not allow_empty and record.member.size == 0)
        or record.member.size > maximum_size
    ):
        requirement = "bounded regular member" if allow_empty else "non-empty bounded regular member"
        raise InstallError(f"{label} must be one {requirement}")
    stream = archive.extractfile(record.member)
    if stream is None:
        raise InstallError(f"{label} is unreadable")
    try:
        payload = stream.read(record.member.size + 1)
    except (MemoryError, OverflowError) as exc:
        raise InstallError(f"cannot read {label} within the memory bound") from exc
    if len(payload) != record.member.size or len(payload) > maximum_size:
        raise InstallError(f"{label} changed or exceeds its bound")
    return payload


def _hash_member(
    archive: tarfile.TarFile, record: MemberRecord, label: str,
    *, maximum_size: int = MAX_MEMBER_BYTES, allow_empty: bool = False,
) -> str:
    """Hash one declared member without allocating its global size ceiling."""
    if (
        record.kind != "file"
        or record.member.size < 0
        or (not allow_empty and record.member.size == 0)
        or record.member.size > maximum_size
    ):
        requirement = "bounded regular member" if allow_empty else "non-empty bounded regular member"
        raise InstallError(f"{label} must be one {requirement}")
    stream = archive.extractfile(record.member)
    if stream is None:
        raise InstallError(f"{label} is unreadable")
    digest = hashlib.sha256()
    remaining = record.member.size
    try:
        while remaining:
            block = stream.read(min(remaining, 1024 * 1024))
            if not block:
                raise InstallError(f"{label} was truncated while hashing")
            if len(block) > remaining:
                raise InstallError(f"{label} exceeds its declared size")
            digest.update(block)
            remaining -= len(block)
        if stream.read(1):
            raise InstallError(f"{label} exceeds its declared size")
    except (MemoryError, OverflowError) as exc:
        raise InstallError(f"cannot hash {label} within the memory bound") from exc
    return digest.hexdigest()


def _manifest_records(payload: bytes) -> dict[str, dict]:
    try:
        value = json.loads(payload.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise InstallError(f"source manifest is invalid: {exc}") from exc
    if (
        not isinstance(value, dict) or set(value) != {"schema_version", "files"}
        or value.get("schema_version") != 1 or not isinstance(value.get("files"), list)
    ):
        raise InstallError("source manifest schema is invalid")
    result: dict[str, dict] = {}
    for record in value["files"]:
        if (
            not isinstance(record, dict)
            or set(record) != {"path", "type", "target", "sha256"}
            or not isinstance(record.get("path"), str)
            or record["path"] in result
            or record.get("type") not in {"file", "symlink"}
            or not isinstance(record.get("sha256"), str)
            or len(record["sha256"]) != 64
            or any(character not in "0123456789abcdef" for character in record["sha256"])
            or (record["type"] == "file" and record.get("target") is not None)
            or (record["type"] == "symlink" and not isinstance(record.get("target"), str))
        ):
            raise InstallError("source manifest contains an invalid or duplicate record")
        if "/".join(_member_parts(record["path"])) != record["path"]:
            raise InstallError("source manifest path is not canonical")
        result[record["path"]] = record
    return result


def _project_name(members: dict[tuple[str, ...], MemberRecord]) -> str:
    projects: list[str] = []
    for parts, record in members.items():
        if len(parts) != 3 or parts[0] != "DAY0-Prepare" or parts[1] in RESERVED_PROJECTS:
            continue
        if parts[2] == CORE_INPUTS[0] and record.kind == "file":
            project = parts[1]
            if all(
                ("DAY0-Prepare", project, name) in members
                and members[("DAY0-Prepare", project, name)].kind == "file"
                and members[("DAY0-Prepare", project, name)].member.size > 0
                for name in CORE_INPUTS
            ):
                projects.append(project)
    projects = sorted(set(projects))
    if len(projects) != 1:
        raise InstallError("archive must contain exactly one deployable DAY0 project")
    return projects[0]


def _validate_native_source_provenance(
    payload: bytes, *,
    expected_source_commit: Optional[str],
    expected_source_manifest_sha256: Optional[str],
    expected_release_id: Optional[str],
    expected_project: Optional[str],
) -> None:
    """Check the proposed H7 carrier against authority supplied outside it."""
    if not 0 < len(payload) <= MAX_NATIVE_PROVENANCE_BYTES:
        raise InstallError("native source provenance size is invalid")

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise InstallError("native source provenance has duplicate keys")
            result[key] = value
        return result

    try:
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as exc:
        raise InstallError("native source provenance is invalid UTF-8 JSON") from exc
    expected = {
        "source_commit": expected_source_commit,
        "source_manifest_sha256": expected_source_manifest_sha256,
        "release_id": expected_release_id,
        "project": expected_project,
    }
    if (
        not isinstance(value, dict) or set(value) != {"schema_version", *expected}
        or type(value["schema_version"]) is not int or value["schema_version"] != 1
        or any(not isinstance(value[key], str) or not value[key].strip() for key in expected)
    ):
        raise InstallError("native source provenance schema is invalid")
    for field, length in (("source_commit", 40), ("source_manifest_sha256", 64)):
        if len(value[field]) != length or any(
            character not in "0123456789abcdef" for character in value[field]
        ):
            raise InstallError(f"native source provenance {field} must be a full lowercase hash")

    if any(not isinstance(identity, str) or not identity.strip() for identity in expected.values()):
        raise InstallError("independent release authority is required for native source provenance")
    for field, identity in expected.items():
        if value[field] != identity:
            raise InstallError(f"native source provenance {field} does not match independent authority")


def _inspect_open_archive(
    descriptor: int, archive_path: Path, archive_size: int,
    archive_sha256: str, installer_bytes: bytes, *, verify_native_provenance: bool = False,
    expected_native_release: Optional[_NativeReleaseAuthority] = None,
) -> Verification:
    os.lseek(descriptor, 0, os.SEEK_SET)
    try:
        with os.fdopen(os.dup(descriptor), "rb") as stream, \
                tarfile.open(fileobj=stream, mode="r:gz") as archive:
            members = _validated_members(archive)
            by_parts = {record.parts: record for record in members}
            # The native carrier owns one root slot, never an implicit subtree.
            # Reject it in both runtime modes while the input is still held,
            # before a legacy classification, live-root check or snapshot.
            slot_length = len(NATIVE_PROVENANCE_MEMBER)
            if any(len(parts) > slot_length and parts[:slot_length] == NATIVE_PROVENANCE_MEMBER
                   for parts in by_parts):
                raise InstallError("native source provenance reserved root slot cannot contain descendants")
            required = {
                INSTALLER_MEMBER: "installer", GUARD_MEMBER: "guard",
                MANIFEST_MEMBER: "source manifest",
            }
            extracted = {}
            for name, label in required.items():
                record = by_parts.get(tuple(name.split("/")))
                if record is None:
                    raise InstallError(f"archive is missing {label}")
                extracted[name] = _extract_bytes(archive, record, label)
            if extracted[INSTALLER_MEMBER] != installer_bytes:
                raise InstallError("running installer does not match archive installer")
            manifest_bytes = extracted[MANIFEST_MEMBER]
            manifest = _manifest_records(manifest_bytes)
            for authority in (INSTALLER_MEMBER, GUARD_MEMBER):
                matches = [record for path, record in manifest.items() if path == authority]
                if len(matches) != 1 or matches[0]["type"] != "file":
                    raise InstallError(f"source manifest does not bind exactly one {authority}")
                if hashlib.sha256(extracted[authority]).hexdigest() != matches[0]["sha256"]:
                    raise InstallError(f"source manifest hash mismatch for {authority}")
            for relative, expected in manifest.items():
                archived = by_parts.get(tuple(relative.split("/")))
                if archived is None or archived.kind != expected["type"]:
                    raise InstallError(f"source manifest member is missing or changed: {relative}")
                payload_record = archived
                if archived.kind == "symlink":
                    if archived.member.linkname != expected["target"]:
                        raise InstallError(f"source manifest symlink changed: {relative}")
                    payload_record = _resolve_archive_target(archived.parts, by_parts, set())
                digest = _hash_member(
                    archive, payload_record, f"source manifest member {relative}",
                    maximum_size=MAX_MEMBER_BYTES, allow_empty=True,
                )
                if digest != expected["sha256"]:
                    raise InstallError(f"source manifest member hash mismatch: {relative}")
            try:
                guard_source = extracted[GUARD_MEMBER].decode("utf-8")
            except UnicodeError as exc:
                raise InstallError(f"embedded guard is not UTF-8: {exc}") from exc
            project = _project_name(by_parts)
            manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
            carrier = by_parts.get(NATIVE_PROVENANCE_MEMBER) if verify_native_provenance else None
            if expected_native_release is not None:
                if carrier is None:
                    raise InstallError("native source provenance is missing from the expected archive")
                if manifest_sha256 != expected_native_release.source_manifest_sha256:
                    raise InstallError("source manifest SHA-256 does not match independent release authority")
                if project != expected_native_release.project:
                    raise InstallError("archive project does not match independent release authority")
            if carrier is not None:
                # Match the carrier to the independently checked archive facts
                # and the separately supplied commit and release identity.
                _validate_native_source_provenance(
                    _extract_bytes(
                        archive, carrier, "native source provenance",
                        maximum_size=MAX_NATIVE_PROVENANCE_BYTES,
                    ),
                    expected_source_commit=(expected_native_release.source_commit
                                            if expected_native_release is not None else None),
                    expected_source_manifest_sha256=manifest_sha256,
                    expected_release_id=(expected_native_release.release_id
                                         if expected_native_release is not None else None),
                    expected_project=project,
                )
    except InstallError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise InstallError(f"archive is unreadable: {exc}") from exc
    return Verification(
        archive_path=archive_path, archive_size=archive_size,
        expanded_size=sum(
            record.member.size for record in members if record.kind == "file"
        ),
        archive_sha256=archive_sha256,
        source_manifest_sha256=manifest_sha256,
        project=project, guard_source=guard_source, members=members,
    )


@contextmanager
def _verified_open_inputs(
    archive_path: Path, installer_path: Path, *, required_uid: int,
    verify_native_provenance: bool = False,
    expected_native_release: Optional[_NativeReleaseAuthority] = None,
) -> Iterator[tuple[Verification, int, os.stat_result]]:
    with _open_stable_regular(
        installer_path, "installer", required_uid=required_uid,
        maximum_size=MAX_AUTHORITY_BYTES,
    ) as (installer_fd, installer_stat):
        installer_bytes = _read_descriptor(
            installer_fd, installer_stat.st_size, "installer",
        )
        with _open_stable_regular(
            archive_path, "upload archive", required_uid=required_uid,
            maximum_size=MAX_ARCHIVE_BYTES,
        ) as (archive_fd, archive_stat):
            archive_digest = _hash_descriptor(
                archive_fd, archive_stat.st_size, "upload archive",
            )
            if (expected_native_release is not None
                    and archive_digest != expected_native_release.archive_sha256):
                raise InstallError("archive SHA-256 does not match independent release authority")
            verified = _inspect_open_archive(
                archive_fd, _absolute_unresolved(archive_path),
                archive_stat.st_size, archive_digest, installer_bytes,
                verify_native_provenance=verify_native_provenance,
                expected_native_release=expected_native_release,
            )
            yield verified, archive_fd, archive_stat


def verify_inputs(
    archive_path: Path, installer_path: Path, *, required_uid: int = 0,
) -> Verification:
    with _verified_open_inputs(
        archive_path, installer_path, required_uid=required_uid,
    ) as (verified, _descriptor, _status):
        return verified


def _preflight_live_root(
    root: Path, members: tuple[MemberRecord, ...],
) -> os.stat_result:
    root = _absolute_unresolved(root)
    if not root.is_absolute():
        raise InstallError("deployment root must be absolute")
    try:
        root_status = root.lstat()
        if not stat.S_ISDIR(root_status.st_mode) or root.resolve(strict=True) != root:
            raise InstallError("deployment root must be one canonical real directory")
    except (OSError, RuntimeError) as exc:
        raise InstallError(f"deployment root is unsafe: {exc}") from exc
    for record in members:
        for length in range(1, len(record.parts)):
            ancestor = root.joinpath(*record.parts[:length])
            try:
                metadata = ancestor.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise InstallError(f"cannot inspect live ancestor {ancestor}: {exc}") from exc
            if not stat.S_ISDIR(metadata.st_mode):
                raise InstallError(f"live ancestor is not a real directory: {ancestor}")
        destination = root.joinpath(*record.parts)
        try:
            metadata = destination.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise InstallError(f"cannot inspect live destination {destination}: {exc}") from exc
        if record.kind == "dir":
            if not stat.S_ISDIR(metadata.st_mode):
                raise InstallError(f"incoming directory conflicts with live path: {destination}")
        elif metadata.st_nlink != 1 or not (
            stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
        ):
            raise InstallError(f"incoming file conflicts with unsafe live path: {destination}")
    try:
        current = root.lstat()
    except OSError as exc:
        raise InstallError(f"deployment root changed during preflight: {exc}") from exc
    if (
        not stat.S_ISDIR(current.st_mode)
        or (current.st_dev, current.st_ino)
        != (root_status.st_dev, root_status.st_ino)
    ):
        raise InstallError("deployment root changed during preflight")
    return root_status


def guard_argv(
    verified: Verification, archive_fd: int, root: Path, runtime: str,
    *, python_executable: str = "/usr/bin/python3",
) -> list[str]:
    return [
        python_executable, "-",
        "--lock", os.fspath(_resolve_guard_lock_path(root)),
        "--root", os.fspath(root), "--runtime", runtime,
        "--archive-fd", str(archive_fd),
        "--archive-sha256", verified.archive_sha256,
        "--source-manifest-sha256", verified.source_manifest_sha256,
    ]


def _guard_archive_fd(
    command: Sequence[str], explicit_fd: Optional[int],
) -> Optional[int]:
    declared = []
    for index, argument in enumerate(command):
        if argument == "--archive-fd":
            if index + 1 >= len(command):
                raise InstallError("embedded guard --archive-fd is missing its value")
            declared.append(command[index + 1])
        elif isinstance(argument, str) and argument.startswith("--archive-fd="):
            declared.append(argument.partition("=")[2])
    if len(declared) > 1:
        raise InstallError("embedded guard declares more than one archive descriptor")
    declared_fd = None
    if declared:
        raw = declared[0]
        if (
            not isinstance(raw, str)
            or not raw
            or any(character < "0" or character > "9" for character in raw)
        ):
            raise InstallError("embedded guard --archive-fd is invalid")
        declared_fd = int(raw)
    if explicit_fd is not None and (
        isinstance(explicit_fd, bool)
        or not isinstance(explicit_fd, int)
        or explicit_fd < 0
    ):
        raise InstallError("embedded guard archive descriptor is invalid")
    if (
        declared_fd is not None
        and explicit_fd is not None
        and declared_fd != explicit_fd
    ):
        raise InstallError(
            "embedded guard declared archive descriptor does not match "
            "the inherited descriptor"
        )
    return explicit_fd if explicit_fd is not None else declared_fd


def run_guard(
    command: Sequence[str], *, timeout: int = GUARD_TIMEOUT,
    env: Optional[dict[str, str]] = None,
    archive_fd: Optional[int] = None,
    guard_source: Optional[str] = None,
):
    argv = list(command)
    inherited_fd = _guard_archive_fd(argv, archive_fd)
    pass_fds = () if inherited_fd is None else (inherited_fd,)
    if len(argv) >= 2 and argv[1] == "-" and guard_source is None:
        raise InstallError("verified guard source is required for stdin execution")
    if guard_source is not None and (len(argv) < 2 or argv[1] != "-"):
        raise InstallError("verified guard source requires stdin execution")
    guard_input = None
    try:
        if guard_source is not None:
            source_bytes = guard_source.encode("utf-8")
            if not source_bytes or len(source_bytes) > MAX_AUTHORITY_BYTES:
                raise InstallError("embedded guard source is outside its verified bound")
            # An anonymous descriptor transports the already-authenticated
            # source without a named live-root file or a pipe deadlock.
            guard_input = tempfile.TemporaryFile(mode="w+b")
            guard_input.write(source_bytes)
            guard_input.seek(0)
        process = subprocess.Popen(
            argv, stdin=guard_input if guard_input is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            shell=False, bufsize=0, env=env, pass_fds=pass_fds,
        )
    except OSError as exc:
        raise InstallError(f"cannot start embedded deployment guard: {exc}") from exc
    finally:
        if guard_input is not None:
            guard_input.close()
    assert process.stdout is not None and process.stderr is not None
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    captured = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.wait()
                raise InstallError("embedded deployment guard timed out")
            events = selector.select(min(remaining, 0.25))
            if not events and process.poll() is not None:
                events = [(key, selectors.EVENT_READ) for key in selector.get_map().values()]
            for key, _mask in events:
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                bucket = captured[key.data]
                bucket.extend(chunk)
                if len(bucket) > MAX_GUARD_OUTPUT:
                    process.kill()
                    process.wait()
                    raise InstallError(f"embedded deployment guard {key.data} exceeded its bound")
        returncode = process.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired as exc:
        process.kill()
        process.wait()
        raise InstallError("embedded deployment guard timed out") from exc
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()
    return subprocess.CompletedProcess(
        argv, returncode, bytes(captured["stdout"]), bytes(captured["stderr"]),
    )


@contextmanager
def _private_archive_snapshot(
    descriptor: int, verified: Verification, *, staging_parent: Optional[Path],
    live_root: Path, live_root_status: os.stat_result, required_uid: int,
    readonly_handoff: bool = False,
) -> Iterator[int]:
    parent = _absolute_unresolved(staging_parent or live_root)
    parent_descriptor, parent_status = _open_directory_nofollow(
        parent, "private staging parent",
    )
    if (
        parent_status.st_dev != live_root_status.st_dev
        or parent_status.st_uid != required_uid
        or parent_status.st_mode & 0o022
        or parent_status.st_nlink < 2
    ):
        os.close(parent_descriptor)
        raise InstallError(
            "private staging must be an owner-controlled real directory "
            "on the live filesystem"
        )
    try:
        filesystem = os.fstatvfs(parent_descriptor)
    except OSError as exc:
        os.close(parent_descriptor)
        raise InstallError(f"cannot inspect private staging capacity: {exc}") from exc
    available_blocks = getattr(filesystem, "f_bavail", None)
    fragment_size = getattr(filesystem, "f_frsize", None)
    total_inodes = getattr(filesystem, "f_files", None)
    available_inodes = getattr(filesystem, "f_favail", None)
    if (
        any(type(value) is not int for value in (
            available_blocks, fragment_size, total_inodes, available_inodes,
        ))
        or available_blocks < 0
        or fragment_size <= 0
        or total_inodes < 0
        or available_inodes < 0
        or (total_inodes == 0 and available_inodes != 0)
        or (total_inodes > 0 and available_inodes > total_inodes)
    ):
        os.close(parent_descriptor)
        raise InstallError("private staging capacity metadata is unsafe")
    available_bytes = available_blocks * fragment_size
    required_bytes = (
        ((verified.archive_size + fragment_size - 1) // fragment_size) * fragment_size
        + 2 * max(fragment_size, NAMESPACE_MINIMUM_BYTES)
        + STAGING_RESERVE_BYTES
    )
    if available_bytes < required_bytes:
        os.close(parent_descriptor)
        raise InstallError(
            "private staging filesystem lacks space for the compressed snapshot "
            "and its namespace reserve"
        )
    required_inodes = 2 + INODE_RESERVE
    if total_inodes == 0 and available_inodes == 0:
        print(
            "[INFO] private staging inode budget skipped: filesystem reports "
            "unreported/dynamic inode limits (f_files=0, f_favail=0)",
            flush=True,
        )
    elif available_inodes < required_inodes:
        os.close(parent_descriptor)
        raise InstallError(
            "private staging filesystem lacks inodes: "
            f"required={required_inodes} available={available_inodes}"
        )
    staging_descriptor = -1
    output = -1
    staging_name = ""
    staging_status: Optional[os.stat_result] = None
    try:
        staging_name, staging_descriptor, staging_status = _make_private_staging(
            parent_descriptor, prefix="http-upload-archive.",
            required_uid=required_uid,
        )
        directory = parent / staging_name
        destination = directory / "upload.tar.gz"
        _assert_open_directory_path(
            parent, parent_descriptor, parent_status,
            "private staging parent", required_uid,
        )
        _assert_open_directory_path(
            directory, staging_descriptor, staging_status,
            "private staging", required_uid, exact_mode=0o700,
        )
        output = os.open(
            "upload.tar.gz",
            os.O_RDWR | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            0o600, dir_fd=staging_descriptor,
        )
        os.lseek(descriptor, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        remaining = verified.archive_size
        while remaining:
            block = os.read(descriptor, min(remaining, 4 * 1024 * 1024))
            if not block:
                raise InstallError("upload archive was truncated while staging")
            view = memoryview(block)
            while view:
                written = os.write(output, view)
                if written <= 0:
                    raise InstallError("short write while staging upload archive")
                view = view[written:]
            digest.update(block)
            remaining -= len(block)
        if os.read(descriptor, 1):
            raise InstallError("upload archive grew while staging")
        os.fchmod(output, 0o600)
        os.fsync(output)
        opened = os.fstat(output)
        named = os.stat(
            "upload.tar.gz", dir_fd=staging_descriptor,
            follow_symlinks=False,
        )
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(named.st_mode)
            or opened.st_nlink != 1 or named.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)
            or opened.st_uid != required_uid or named.st_uid != required_uid
            or stat.S_IMODE(opened.st_mode) != 0o600
            or stat.S_IMODE(named.st_mode) != 0o600
            or opened.st_size != verified.archive_size
            or named.st_size != verified.archive_size
        ):
            raise InstallError("private archive snapshot identity is unsafe")
        if digest.hexdigest() != verified.archive_sha256:
            raise InstallError("private archive snapshot digest mismatch")
        os.fsync(staging_descriptor)
        _assert_open_directory_path(
            parent, parent_descriptor, parent_status,
            "private staging parent", required_uid,
        )
        _assert_open_directory_path(
            directory, staging_descriptor, staging_status,
            "private staging", required_uid, exact_mode=0o700,
        )
        # This is an intentional digest-bound trust transfer from the original
        # upload fd to one private snapshot fd.  Snapshot-copy admission is a
        # wrapper-only concern; expansion and live-copy admission belong to the
        # embedded guard.
        os.lseek(output, 0, os.SEEK_SET)
        if readonly_handoff:
            # Supply a new read-only description of the same private inode,
            # not a dup of the writer and never a second open of the upload.
            reader = os.open("upload.tar.gz", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                             dir_fd=staging_descriptor)
            try:
                if _stable_fields(os.fstat(reader)) != _stable_fields(opened):
                    raise InstallError("read-only private archive snapshot identity changed")
                yield reader
            finally:
                os.close(reader)
        else:
            yield output
        after_guard = os.fstat(output)
        named_after_guard = os.stat(
            "upload.tar.gz", dir_fd=staging_descriptor,
            follow_symlinks=False,
        )
        if (
            _stable_fields(after_guard) != _stable_fields(opened)
            or (named_after_guard.st_dev, named_after_guard.st_ino)
            != (opened.st_dev, opened.st_ino)
            or named_after_guard.st_nlink != 1
            or stat.S_IMODE(named_after_guard.st_mode) != 0o600
            or _hash_descriptor(
                output, verified.archive_size, "private archive snapshot",
            ) != verified.archive_sha256
        ):
            raise InstallError("private archive snapshot changed during guard execution")
    except InstallError:
        raise
    except OSError as exc:
        raise InstallError(
            f"cannot allocate or validate private archive snapshot: {exc}"
        ) from exc
    finally:
        if output >= 0:
            os.close(output)
        validation_error = None
        cleanup_error = None
        if staging_descriptor >= 0 and staging_status is not None:
            directory = parent / staging_name
            try:
                _assert_open_directory_path(
                    parent, parent_descriptor, parent_status,
                    "private staging parent", required_uid,
                )
                _assert_open_directory_path(
                    directory, staging_descriptor, staging_status,
                    "private staging", required_uid, exact_mode=0o700,
                )
            except BaseException as exc:
                validation_error = exc
            try:
                _remove_staging(
                    parent_descriptor, staging_name, staging_descriptor,
                    staging_status,
                )
            except BaseException as exc:
                cleanup_error = exc
            os.close(staging_descriptor)
        os.close(parent_descriptor)
        if cleanup_error is not None:
            raise cleanup_error
        if validation_error is not None:
            raise validation_error


def deploy_archive(
    archive: Path, *, root: Path, runtime: str, verify_only: bool,
    installer_path: Optional[Path] = None, required_uid: int = 0,
    python_executable: str = "/usr/bin/python3",
    staging_parent: Optional[Path] = None,
    guard_environment: Optional[dict[str, str]] = None,
    expected_native_release: Optional[_NativeReleaseAuthority] = None,
    owned_native_state: Optional[Path] = None,
) -> DeployResult:
    if runtime not in {"native", "docker"}:
        raise InstallError(f"unsupported runtime: {runtime}")
    if owned_native_state is not None and (
        verify_only is not False or runtime != "native" or expected_native_release is None
        or os.geteuid() == 0 or required_uid != os.geteuid()
        or not root.is_absolute() or not owned_native_state.is_absolute()
        or owned_native_state == root or owned_native_state.parent != root.parent
        or staging_parent is not None
    ):
        raise InstallError("owned native install requires a non-root receiver, sibling state and independent release authority")
    if expected_native_release is not None:
        if runtime != "native":
            raise InstallError("independent native release authority requires native runtime")
        if type(expected_native_release) is not _NativeReleaseAuthority or any(
            type(identity) is not str or not identity.strip() for identity in (
                expected_native_release.archive_sha256,
                expected_native_release.source_commit,
                expected_native_release.source_manifest_sha256,
                expected_native_release.release_id,
                expected_native_release.project,
            )
        ):
            raise InstallError("independent native release authority must supply exact text identities")
    if installer_path is None:
        installer_path = Path(os.path.abspath(__file__))
    root = _absolute_unresolved(root)
    with _verified_open_inputs(
        archive, installer_path, required_uid=required_uid,
        verify_native_provenance=runtime == "native",
        expected_native_release=expected_native_release,
    ) as (verified, archive_fd, _archive_status):
        if runtime == "native":
            rule_root = ("DAY0-Prepare", verified.project, "p2p-rules")
            for record in verified.members:
                if record.parts[:3] != rule_root:
                    continue
                leaf = record.parts[3:]
                if (not leaf and record.kind != "dir") or (
                    leaf and (len(leaf) != 1 or leaf[0] not in NATIVE_PROJECT_RULE_FILES
                              or record.kind != "file")
                ):
                    raise InstallError("invalid project p2p-rules member: " + "/".join(record.parts))
        if runtime == "docker" and any(
            record.parts == NATIVE_PROVENANCE_MEMBER for record in verified.members
        ):
            raise InstallError("native source provenance is not allowed in Docker archives")
        live_root_status = _preflight_live_root(root, verified.members)
        if verify_only:
            return DeployResult(
                verified.project, runtime, None,
                verified.archive_size,
                verified.archive_sha256, verified.source_manifest_sha256,
            )
        with _private_archive_snapshot(
            archive_fd, verified, staging_parent=root.parent if owned_native_state is not None else staging_parent,
            live_root=root, live_root_status=live_root_status,
            required_uid=required_uid,
            **({"readonly_handoff": True} if expected_native_release is not None else {}),
        ) as snapshot_fd:
            argv = guard_argv(verified, snapshot_fd, root, runtime, python_executable=python_executable)
            if owned_native_state is not None:
                # These facts came from the calling publisher, never a tar
                # member or transport label. The child independently rechecks the FD.
                argv.extend(["--owned-native-install", os.fspath(owned_native_state),
                             expected_native_release.source_commit, expected_native_release.project,
                             json.dumps(expected_native_release.release_id, ensure_ascii=True)])
            elif expected_native_release is not None:
                argv.extend(["--selected-native-archive", expected_native_release.source_commit,
                             expected_native_release.project, expected_native_release.release_id])
            completed = run_guard(
                argv,
                env=guard_environment,
                archive_fd=snapshot_fd,
                guard_source=verified.guard_source,
            )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).decode(
                "utf-8", errors="replace",
            ).strip()
            raise InstallError(
                f"embedded deployment guard failed (exit={completed.returncode})"
                + (f": {detail}" if detail else "")
            )
        next_runtime = (
            "docker" if runtime == "docker"
            or DOCKER_REBUILD_REQUIRED in completed.stdout else "native"
        )
        return DeployResult(
            verified.project, runtime, next_runtime,
            verified.archive_size,
            verified.archive_sha256, verified.source_manifest_sha256,
            completed.stdout, completed.stderr,
        )


def next_commands(result: DeployResult, root: Path) -> tuple[str, str]:
    root_text = os.fspath(root)
    if result.next_runtime == "docker":
        return (f"cd {root_text}", "sudo ./infra/docker/deploy.sh deploy")
    return (
        f"cd {root_text}",
        "sudo python3 DAY0-Prepare/11-load.py "
        f"DAY0-Prepare/{result.project} --host-role=management-server",
    )


def _replay(label: str, payload: bytes, stream) -> None:
    if not payload:
        return
    text = payload.decode("utf-8", errors="replace").rstrip("\n")
    if text:
        print(f"[{label}]", file=stream)
        print(text, file=stream)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parser().parse_args(argv)
    if os.geteuid() != 0:
        print("[ERROR] run deploy-upload-archive.py as root", file=sys.stderr)
        return 1
    try:
        selection = {}
        if args.native_release is not None:
            if len(args.native_release) != 1:
                raise InstallError("supply exactly one publisher release identity")
            selection["expected_native_release"] = _NativeReleaseAuthority(*args.native_release[0])
        result = deploy_archive(
            args.archive, root=args.root, runtime=args.runtime,
            verify_only=args.verify_only, **selection,
        )
        print(f"[OK] archive: {_absolute_unresolved(args.archive)}")
        print(f"[OK] archive bytes: {result.archive_size}")
        print(f"[OK] archive SHA-256: {result.archive_sha256}")
        print(f"[OK] source manifest SHA-256: {result.source_manifest_sha256}")
        print("[OK] installer and embedded guard match the source manifest")
        print(f"[OK] project: {result.project}")
        print(f"[OK] requested runtime: {result.runtime}")
        if args.verify_only:
            print("[OK] verify-only completed; no lock, quiesce, or live write occurred")
            return 0
        _replay("GUARD STDOUT", result.guard_stdout, sys.stdout)
        _replay("GUARD STDERR", result.guard_stderr, sys.stderr)
        print(f"[OK] source overlay completed; next runtime: {result.next_runtime}")
        print("[NEXT] Run these commands; this installer does not execute them:")
        for command in next_commands(result, _absolute_unresolved(args.root)):
            print(f"       {command}")
        return 0
    except (InstallError, OSError, tarfile.TarError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
