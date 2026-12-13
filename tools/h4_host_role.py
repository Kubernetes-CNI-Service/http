"""Read the fixed, administrator-controlled local H4 declaration.

This verifies a declaration, not execution location or write authority.
No role is inferred from CLI options, process environment, or project files.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import stat
import sys


_APPLICATION_DIRECTORY = "http-ztp-native"
_DECLARATION = "h4-host-role.json"
_MAX_BYTES = 4096


@dataclass(frozen=True)
class _RoleDeclarationSnapshot:
    directories: tuple[tuple[int, ...], ...]
    leaf: tuple[int, ...]
    sha256: str


def _matches_declaration(raw: bytes) -> bool:
    def unique_object(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate H4 declaration key")
            result[key] = value
        return result

    decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    return (type(decoded) is dict
            and decoded.keys() == {"schema_version", "runtime", "host_role"}
            and type(decoded["schema_version"]) is int and decoded["schema_version"] == 1
            and decoded["runtime"] == "native"
            and decoded["host_role"] == "management-server")


def _owned(metadata, administrator_uid: int, is_expected_kind) -> bool:
    return (type(administrator_uid) is int and administrator_uid >= 0
            and metadata.st_uid == administrator_uid and not metadata.st_mode & 0o022
            and is_expected_kind(metadata.st_mode))


def _identity(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode,
            metadata.st_uid, metadata.st_gid, metadata.st_ctime_ns)


def _file_identity(metadata):
    return (*_identity(metadata), metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns)


def _read_flags(*required):
    flags = os.O_RDONLY
    for name in required:
        value = getattr(os, name, 0)
        if not value:
            raise ValueError("H4 declaration requires native no-follow descriptor access")
        flags |= value
    return flags


def _named(parent_fd, name):
    return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)


@contextmanager
def _owned_child_directory(parent_fd, name, administrator_uid):
    named = _named(parent_fd, name)
    if not _owned(named, administrator_uid, stat.S_ISDIR):
        raise ValueError("H4 declaration directory is not administrator-controlled")
    expected = _identity(named)
    flags = _read_flags("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC")
    descriptor = os.open(name, flags, dir_fd=parent_fd)
    try:
        if (_identity(os.fstat(descriptor)) != expected
                or _identity(_named(parent_fd, name)) != expected):
            raise ValueError("H4 declaration directory changed before access")
        yield descriptor
        if (_identity(os.fstat(descriptor)) != expected
                or _identity(_named(parent_fd, name)) != expected):
            raise ValueError("H4 declaration directory changed during access")
    finally:
        os.close(descriptor)


def _capture_role_declaration_at(directory_fd: int, *, administrator_uid: int):
    """Capture one fixed leaf; the caller owns the supplied directory FD."""
    try:
        directory = os.fstat(directory_fd)
        if not _owned(directory, administrator_uid, stat.S_ISDIR):
            return None
        before = _named(directory_fd, _DECLARATION)
        if (not _owned(before, administrator_uid, stat.S_ISREG)
                or before.st_nlink != 1 or not 0 < before.st_size <= _MAX_BYTES):
            return None
        expected = _file_identity(before)
        flags = _read_flags("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC")
        descriptor = os.open(_DECLARATION, flags, dir_fd=directory_fd)
        try:
            if (_file_identity(os.fstat(descriptor)) != expected
                    or _file_identity(_named(directory_fd, _DECLARATION)) != expected):
                return None
            data = bytearray()
            while len(data) <= before.st_size:
                chunk = os.read(descriptor, before.st_size + 1 - len(data))
                if not chunk:
                    break
                data.extend(chunk)
            if (len(data) != before.st_size
                    or _file_identity(os.fstat(descriptor)) != expected
                    or _file_identity(_named(directory_fd, _DECLARATION)) != expected
                    or _identity(os.fstat(directory_fd)) != _identity(directory)):
                return None
            if not _matches_declaration(bytes(data)):
                return None
            return expected, hashlib.sha256(data).hexdigest()
        finally:
            os.close(descriptor)
    except (OSError, ValueError, RecursionError):
        return None


def _read_role_declaration_at(directory_fd: int, *, administrator_uid: int) -> bool:
    return _capture_role_declaration_at(directory_fd, administrator_uid=administrator_uid) is not None


def _capture_role_declaration_below(
    root_fd: int, *, administrator_uid: int,
) -> _RoleDeclarationSnapshot | None:
    """Capture fixed-path identity and bytes for a later independent recheck."""
    try:
        root = os.fstat(root_fd)
        if not _owned(root, administrator_uid, stat.S_ISDIR):
            return None
        with _owned_child_directory(root_fd, "etc", administrator_uid) as etc:
            with _owned_child_directory(etc, _APPLICATION_DIRECTORY, administrator_uid) as app:
                directories = (_identity(root), _identity(os.fstat(etc)), _identity(os.fstat(app)))
                leaf = _capture_role_declaration_at(app, administrator_uid=administrator_uid)
        if leaf is None or _identity(os.fstat(root_fd)) != directories[0]:
            return None
        return _RoleDeclarationSnapshot(directories, *leaf)
    except (OSError, ValueError):
        return None


def _read_role_declaration_below(root_fd: int, *, administrator_uid: int) -> bool:
    return _capture_role_declaration_below(root_fd, administrator_uid=administrator_uid) is not None


def _role_declaration_is_current_below(
    root_fd: int, expected: _RoleDeclarationSnapshot, *, administrator_uid: int,
) -> bool:
    """Require a fresh valid declaration exactly matching the earlier capture."""
    if type(expected) is not _RoleDeclarationSnapshot:
        return False
    current = _capture_role_declaration_below(root_fd, administrator_uid=administrator_uid)
    return current is not None and current == expected


def _from_system_root(read, refused):
    if sys.platform != "linux":
        return refused
    try:
        uid = os.geteuid()
        if type(uid) is not int or uid != 0:
            return refused
        flags = _read_flags("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC")
        root_fd = os.open("/", flags)
        try:
            return read(root_fd, administrator_uid=0)
        finally:
            os.close(root_fd)
    except (OSError, ValueError):
        return refused


def has_administrator_native_management_declaration() -> bool:
    """Read the fixed declaration as Linux root, without proving native runtime."""
    return _from_system_root(_read_role_declaration_below, False)


def capture_administrator_native_management_declaration() -> _RoleDeclarationSnapshot | None:
    """Bind the fixed local role at admission. This alone does not authorize a write."""
    return _from_system_root(_capture_role_declaration_below, None)


def administrator_native_management_declaration_is_current(snapshot) -> bool:
    """Reopen the literal root and require the same declaration at commit."""
    if type(snapshot) is not _RoleDeclarationSnapshot:
        return False
    return capture_administrator_native_management_declaration() == snapshot
