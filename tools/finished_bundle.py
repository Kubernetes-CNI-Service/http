#!/usr/bin/env python3
"""Deterministic, fail-closed finished-project bundle construction.

A finished bundle carries only the locked project's managed inputs and the
necessary code (N30, v3.1.10 WP-5).  The project side is a per-path whitelist
with a per-path rejection table checked first; the code side is exactly the
deployment source manifest that tar-for-upload and sync-code generate with
``infra/docker/activate.py build-source-manifest``.  Members are hashed and
archived in chunks, free space is checked against every controlled target
before anything is written, and a failed write leaves no partial output.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import fnmatch
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import secrets
import stat
import tarfile
import tempfile
from typing import Any

from tools.project_contract import is_image_credential_name


BUNDLE_ROOT = "http-ztp-finished"
FINAL_STATE = "FINISHED_BACKUP_VERIFIED_RUNTIME_STOPPED"
TRANSACTION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
PROJECT_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
CREATED_PATTERN = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z\Z"
)
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
RECORD_PATTERN = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\Z")
REQUIRED_COMPONENTS = frozenset({
    "pre-stop/project.tar.gz",
    "pre-stop/deployment-source.tar.gz",
    "final-delta/delta.tar.gz",
    "final-delta/delta-manifest.json",
    "host-state/runtime.json",
    "deployment-footprint.json",
    "deletion-plan.json",
    "deletion-plan.md",
})
CONTROL_PAYLOAD_LIMIT = 4 * 1024 * 1024
MAX_OUTER_MEMBERS = 64
CHUNK_SIZE = 1024 * 1024
# The generated receipt rides inside the code component at the same path
# tar-for-upload injects it (DEPLOYMENT_SOURCE_MANIFEST_RELATIVE).
SOURCE_MANIFEST_MEMBER = "infra/docker/deployment-source-manifest.json"
SOURCE_MANIFEST_LIMIT = 16 * 1024 * 1024
MANAGEMENT_PUBKEY_MARKER = ".management-pubkeys"
MANAGEMENT_PUBKEY_MARKER_LIMIT = 64 * 1024

# Locked-project whitelist (guide v3.1.10 WP-5 step 1).  Both tables match
# fnmatch patterns against the project-relative POSIX path of one entry; a
# pattern ending in "/" names a whole directory tree.  The rejection table is
# checked first, per path, and a rejected directory is never walked.  LR adds
# its "99-output-ztp/load-records/" row here (R4-2); P1-0 adds "p2p-rules/"
# to the allowed table.  Because rejection wins, a selected original output
# group ("99-output-* except selected groups", guide :475) needs its later
# package to narrow the "99-output-*" rejection row as well; an allowed row
# alone stays shadowed.
PROJECT_REJECTED_PATHS: tuple[tuple[str, str], ...] = (
    ("99-output-ztp/load-records/", "private native load records"),
    ("99-output-*", "unselected project output group"),
    ("99-backup-all", "project backup output"),
    (MANAGEMENT_PUBKEY_MARKER, "management-server public key marker"),
    ("*.bin", "switch image"),
    ("~$*", "office lock file"),
    ("._*", "metadata"),
    (".DS_Store", "metadata"),
)
PROJECT_ALLOWED_PATHS: tuple[tuple[str, str], ...] = (
    ("01-global.yaml", "global input"),
    ("02-*.csv", "device and subnet inputs"),
    ("p2p.xlsx", "selected P2P workbook"),
    ("p2p-rules/", "selected-project P2P rules"),
    ("*[Pp]2[Pp]*.[Xx][Ll][Ss][Xx]", "original P2P workbook"),
    ("ib.csv", "IB inventory input"),
    ("03-air-topology-policy.json", "AIR topology policy"),
    ("04-air-mini-devices.txt", "AIR mini device list"),
    ("04-device-aliases.csv", "manual device alias table (I-033, G14-1)"),
    ("*.pub", "operator public key"),
)
NOT_WHITELISTED = "not in the finish whitelist"

# Code-side rejections.  The manifest builder never selects these; a
# manifest that lists one is refused instead of being trusted.
SOURCE_REJECTED_PREFIXES: tuple[tuple[str, str], ...] = (
    ("image/", "switch image tree"),
    ("apps/", "offline package cache"),
    ("firmware/", "firmware payload"),
    ("Finished-projects/", "finished project records"),
)

TAR_BLOCK = 512
TAR_RECORD = 10240
FILESYSTEM_BLOCK = 4096
# host-state, footprint, deletion plan and the outer control files.
CONTROL_ALLOWANCE = 1024 * 1024


class BundleError(RuntimeError):
    """A source tree or bundle publication boundary is unsafe."""


@dataclass(frozen=True)
class BundleResult:
    path: Path
    record_id: str
    content_sha256: str


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _canonical_json(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def _json_object(payload: bytes, label: str) -> dict[str, Any]:
    def reject_duplicates(pairs):
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise BundleError(f"{label} contains duplicate key: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8"), object_pairs_hook=reject_duplicates,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise BundleError(f"{label} is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise BundleError(f"{label} must be a JSON object")
    return value


def _file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_mode,
        metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns,
    )


def verify_finished_bundle(
    path: Path, *, expected_project: str, expected_transaction_id: str,
    expected_runtime: str, expected_created_at: str,
) -> BundleResult:
    """Re-derive a published bundle identity from its bytes and fixed schema."""
    path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise BundleError(f"published bundle is unsafe or unreadable: {path}") from exc
    try:
        before = os.fstat(descriptor)
        lexical = path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or not stat.S_ISREG(lexical.st_mode)
            or before.st_nlink != 1
            or lexical.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != 0o600
            or (before.st_dev, before.st_ino) != (lexical.st_dev, lexical.st_ino)
        ):
            raise BundleError("published bundle identity is unsafe")

        file_rows: dict[str, dict[str, Any]] = {}
        control: dict[str, bytes] = {}
        directories: set[str] = set()
        names: set[str] = set()
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            try:
                with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                    members = archive.getmembers()
                    if len(members) > MAX_OUTER_MEMBERS:
                        raise BundleError("published bundle has too many members")
                    for member in members:
                        raw_name = member.name
                        candidate = PurePosixPath(raw_name)
                        if (
                            not raw_name
                            or candidate.is_absolute()
                            or ".." in candidate.parts
                            or candidate.as_posix() != raw_name
                            or not candidate.parts
                            or candidate.parts[0] != BUNDLE_ROOT
                        ):
                            raise BundleError(f"unsafe published bundle path: {raw_name!r}")
                        if raw_name in names:
                            raise BundleError(f"duplicate published bundle path: {raw_name}")
                        names.add(raw_name)
                        if member.uid != 0 or member.gid != 0 or member.mtime != 0:
                            raise BundleError(f"non-canonical metadata: {raw_name}")
                        if member.isdir():
                            if stat.S_IMODE(member.mode) != 0o700:
                                raise BundleError(f"directory mode is not 0700: {raw_name}")
                            directories.add(raw_name)
                            continue
                        if not member.isfile() or stat.S_IMODE(member.mode) != 0o600:
                            raise BundleError(f"unsafe published bundle member: {raw_name}")
                        relative = PurePosixPath(*candidate.parts[1:]).as_posix()
                        source = archive.extractfile(member)
                        if source is None:
                            raise BundleError(f"published bundle member is unreadable: {raw_name}")
                        digest = hashlib.sha256()
                        size = 0
                        retained = bytearray()
                        with source:
                            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                                size += len(chunk)
                                if relative in {"bundle-manifest.json", "SHA256SUMS"}:
                                    if size > CONTROL_PAYLOAD_LIMIT:
                                        raise BundleError(f"control payload is too large: {relative}")
                                    retained.extend(chunk)
                                digest.update(chunk)
                        if size != member.size:
                            raise BundleError(f"published bundle member size changed: {relative}")
                        file_rows[relative] = {
                            "size": size,
                            "sha256": digest.hexdigest(),
                        }
                        if retained:
                            control[relative] = bytes(retained)
                stream.seek(0)
                with gzip.GzipFile(fileobj=stream, mode="rb") as compressed:
                    for _chunk in iter(lambda: compressed.read(1024 * 1024), b""):
                        pass
            except (OSError, EOFError, gzip.BadGzipFile, tarfile.TarError) as exc:
                raise BundleError("published bundle archive is invalid") from exc

        expected_directories = {
            BUNDLE_ROOT,
            f"{BUNDLE_ROOT}/pre-stop",
            f"{BUNDLE_ROOT}/final-delta",
            f"{BUNDLE_ROOT}/host-state",
        }
        if directories != expected_directories:
            raise BundleError("published bundle directory set is not canonical")
        expected_files = REQUIRED_COMPONENTS | {"bundle-manifest.json", "SHA256SUMS"}
        if set(file_rows) != expected_files:
            raise BundleError("published bundle file set is not canonical")
        try:
            manifest_payload = control["bundle-manifest.json"]
            checksum_payload = control["SHA256SUMS"]
        except KeyError as exc:
            raise BundleError("published bundle control payload is missing") from exc

        manifest = _json_object(manifest_payload, "bundle-manifest.json")
        if set(manifest) != {
            "schema_version", "bundle_type", "project", "record_id",
            "transaction_id", "runtime", "state", "created_at",
            "content_sha256", "components",
        }:
            raise BundleError("bundle manifest schema is invalid")
        if manifest.get("schema_version") != 1 or manifest.get("bundle_type") != BUNDLE_ROOT:
            raise BundleError("bundle manifest type is invalid")
        if (
            manifest.get("project") != expected_project
            or manifest.get("transaction_id") != expected_transaction_id
            or manifest.get("runtime") != expected_runtime
            or manifest.get("created_at") != expected_created_at
            or manifest.get("state") != FINAL_STATE
        ):
            raise BundleError("bundle manifest identity does not match transaction")
        if (
            not PROJECT_PATTERN.fullmatch(expected_project)
            or not TRANSACTION_PATTERN.fullmatch(expected_transaction_id)
            or expected_runtime not in {"native", "docker"}
            or not CREATED_PATTERN.fullmatch(expected_created_at)
            or not SHA256_PATTERN.fullmatch(str(manifest.get("content_sha256", "")))
            or not RECORD_PATTERN.fullmatch(str(manifest.get("record_id", "")))
        ):
            raise BundleError("bundle manifest identity format is invalid")

        rows = manifest.get("components")
        if not isinstance(rows, list):
            raise BundleError("bundle components must be an array")
        normalized_rows: list[dict[str, Any]] = []
        component_paths: set[str] = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {
                "path", "size", "sha256", "mode", "schema_version", "stage",
            }:
                raise BundleError("bundle component schema is invalid")
            component_path = row.get("path")
            if (
                not isinstance(component_path, str)
                or PurePosixPath(component_path).as_posix() != component_path
                or PurePosixPath(component_path).is_absolute()
                or ".." in PurePosixPath(component_path).parts
                or component_path in component_paths
                or component_path not in REQUIRED_COMPONENTS
            ):
                raise BundleError("bundle component path is unsafe or unexpected")
            component_paths.add(component_path)
            actual = file_rows[component_path]
            if (
                isinstance(row.get("size"), bool)
                or not isinstance(row.get("size"), int)
                or row.get("size") != actual["size"]
                or row.get("sha256") != actual["sha256"]
                or row.get("mode") != 0o600
                or row.get("schema_version") != 1
                or row.get("stage") != _stage(component_path)
            ):
                raise BundleError(f"bundle component identity is invalid: {component_path}")
            normalized_rows.append(dict(row))
        if component_paths != REQUIRED_COMPONENTS:
            raise BundleError("bundle required component set is incomplete")
        if normalized_rows != sorted(normalized_rows, key=lambda row: row["path"]):
            raise BundleError("bundle components are not sorted")

        identity = {
            "schema_version": 1,
            "project": expected_project,
            "transaction_id": expected_transaction_id,
            "runtime": expected_runtime,
            "state": FINAL_STATE,
            "components": normalized_rows,
        }
        content_sha256 = _sha256(json.dumps(
            identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii"))
        if manifest["content_sha256"] != content_sha256:
            raise BundleError("bundle content identity does not match components")
        created = CREATED_PATTERN.fullmatch(expected_created_at)
        assert created is not None
        year, month, day, hour, minute, second = created.groups()
        timestamp = f"{year}{month}{day}T{hour}{minute}{second}Z"
        record_id = f"{timestamp}-{content_sha256[:12]}"
        if manifest["record_id"] != record_id:
            raise BundleError("bundle record identity does not match content")

        try:
            checksum_text = checksum_payload.decode("ascii")
        except UnicodeError as exc:
            raise BundleError("bundle checksums are not ASCII") from exc
        if not checksum_text.endswith("\n"):
            raise BundleError("bundle checksums are not newline terminated")
        checksum_rows: dict[str, str] = {}
        raw_lines = checksum_text.splitlines()
        for line in raw_lines:
            match = re.fullmatch(r"([0-9a-f]{64})  ([^\x00-\x1f\x7f]+)", line)
            if match is None:
                raise BundleError("bundle checksum line is not canonical")
            checksum, relative = match.groups()
            if relative in checksum_rows or relative not in set(file_rows) - {"SHA256SUMS"}:
                raise BundleError("bundle checksum path is duplicate or unexpected")
            checksum_rows[relative] = checksum
        if raw_lines != sorted(raw_lines, key=lambda line: line[66:]):
            raise BundleError("bundle checksum lines are not sorted")
        if set(checksum_rows) != set(file_rows) - {"SHA256SUMS"}:
            raise BundleError("bundle checksum set is incomplete")
        for relative, checksum in checksum_rows.items():
            if checksum != file_rows[relative]["sha256"]:
                raise BundleError(f"bundle checksum failed: {relative}")

        after = os.fstat(descriptor)
        lexical_after = path.lstat()
        if (
            _file_identity(before) != _file_identity(after)
            or _file_identity(before) != _file_identity(lexical_after)
        ):
            raise BundleError("published bundle changed while verifying")
        return BundleResult(path, record_id, content_sha256)
    finally:
        os.close(descriptor)


def _hash_descriptor(descriptor: int) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    while chunk := os.read(descriptor, CHUNK_SIZE):
        size += len(chunk)
        digest.update(chunk)
    return size, digest.hexdigest()


def _read_regular(path: Path, expected: os.stat_result, label: str) -> tuple[int, str]:
    """Hash one regular file in chunks; any identity change fails closed."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
            raise BundleError(f"file changed while reading: {label}")
        size, digest = _hash_descriptor(descriptor)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (
        (expected.st_size, expected.st_mtime_ns) != (after.st_size, after.st_mtime_ns)
        or size != expected.st_size
    ):
        raise BundleError(f"file changed while reading: {label}")
    return size, digest


def inventory_tree(root: Path) -> dict[str, dict[str, Any]]:
    root = Path(root)
    root_metadata = root.lstat()
    if root.is_symlink() or not stat.S_ISDIR(root_metadata.st_mode):
        raise BundleError(f"tree root must be a real directory: {root}")
    canonical = root.resolve(strict=True)
    result: dict[str, dict[str, Any]] = {}
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        metadata = path.lstat()
        mode = stat.S_IMODE(metadata.st_mode)
        if stat.S_ISDIR(metadata.st_mode):
            if path.is_symlink():
                raise BundleError(f"unsafe symlink directory: {relative}")
            result[relative] = {"type": "directory", "mode": mode}
            continue
        if stat.S_ISREG(metadata.st_mode):
            if metadata.st_nlink != 1:
                raise BundleError(f"hard link is not allowed: {relative}")
            size, digest = _read_regular(path, metadata, relative)
            result[relative] = {
                "type": "file", "mode": mode, "size": size, "sha256": digest,
            }
            continue
        if stat.S_ISLNK(metadata.st_mode):
            target = os.readlink(path)
            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(canonical)
            except (OSError, ValueError) as exc:
                raise BundleError(f"escaping or dangling symlink is not allowed: {relative}") from exc
            result[relative] = {
                "type": "symlink", "mode": mode, "target": target,
            }
            continue
        raise BundleError(f"special file is not allowed: {relative}")
    return result


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _matches(relative: str, is_directory: bool, rows: tuple[tuple[str, str], ...],
             *, plain_matches_directories: bool) -> str | None:
    """A row ending in "/" matches a directory; a plain row matches a file or link,
    and also a directory when plain_matches_directories (the rejection table)."""
    for pattern, note in rows:
        if pattern.endswith("/"):
            if is_directory and fnmatch.fnmatchcase(relative, pattern[:-1]):
                return note
        elif (plain_matches_directories or not is_directory) and fnmatch.fnmatchcase(relative, pattern):
            return note
    return None


def _managed_public_keys(root_fd: int) -> frozenset[str]:
    """Names listed in the runtime-injected key marker (current contract)."""
    try:
        metadata = os.stat(MANAGEMENT_PUBKEY_MARKER, dir_fd=root_fd, follow_symlinks=False)
    except FileNotFoundError:
        return frozenset()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MANAGEMENT_PUBKEY_MARKER_LIMIT:
        raise BundleError("management public key marker is unsafe")
    descriptor = os.open(
        MANAGEMENT_PUBKEY_MARKER, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
        dir_fd=root_fd,
    )
    try:
        payload = os.read(descriptor, MANAGEMENT_PUBKEY_MARKER_LIMIT + 1)
    finally:
        os.close(descriptor)
    names = (line.strip() for line in payload.decode("utf-8", "replace").splitlines())
    return frozenset(
        name for name in names
        if name.endswith(".pub") and PurePosixPath(name).name == name
    )


def project_member_rejection(relative: str, *, is_directory: bool,
                             managed_keys: frozenset[str] = frozenset()) -> str | None:
    """Return why one project-relative path is not carried, or None if allowed."""
    reason = _matches(relative, is_directory, PROJECT_REJECTED_PATHS, plain_matches_directories=True)
    if reason is not None:
        return reason
    name = PurePosixPath(relative).name
    if is_image_credential_name(name):
        return "credential"
    if relative in managed_keys:
        return "management-server public key"
    parts = PurePosixPath(relative).parts
    # Carry rule inputs, not unselected outputs below the newly admitted tree.
    if parts[:1] == ("p2p-rules",) and any(
        part.startswith("99-output-") for part in parts[1:]
    ):
        return "unselected project output group"
    for depth in range(1, len(parts)):
        if _matches("/".join(parts[:depth]), True, PROJECT_ALLOWED_PATHS,
                    plain_matches_directories=False) is not None:
            return None
    if _matches(relative, is_directory, PROJECT_ALLOWED_PATHS,
                plain_matches_directories=False) is not None:
        return None
    return NOT_WHITELISTED


def _project_row(parent_fd: int, name: str, relative: str,
                 metadata: os.stat_result) -> dict[str, Any] | str:
    """Describe one allowed entry, or return why it does not qualify."""
    mode = stat.S_IMODE(metadata.st_mode)
    if stat.S_ISLNK(metadata.st_mode):
        return {"type": "symlink", "mode": mode,
                "target": os.readlink(name, dir_fd=parent_fd)}
    if stat.S_ISDIR(metadata.st_mode):
        return {"type": "directory", "mode": mode}
    if not stat.S_ISREG(metadata.st_mode):
        return "special file"
    if metadata.st_nlink != 1:
        return "unqualified hard link"
    descriptor = os.open(
        name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=parent_fd,
    )
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise BundleError(f"project file changed while reading: {relative}")
        size, digest = _hash_descriptor(descriptor)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (size, metadata.st_mtime_ns) != (after.st_size, after.st_mtime_ns) or size != metadata.st_size:
        raise BundleError(f"project file changed while reading: {relative}")
    return {"type": "file", "mode": mode, "size": size, "sha256": digest}


def project_inventory_fd(root_fd: int) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Select the locked project's whitelisted members through one held descriptor.

    Returns (selected rows in inventory_tree format, rejected path -> reason).
    Rejected directories are recorded once and never walked.  A link is
    carried only when its relative target stays in the project and names a
    selected regular file; a regular file only when it has one link.
    """
    managed = _managed_public_keys(root_fd)
    selected: dict[str, dict[str, Any]] = {}
    rejected: dict[str, str] = {}

    def visit(parent_fd: int, prefix: str) -> None:
        for name in sorted(os.listdir(parent_fd)):
            relative = f"{prefix}/{name}" if prefix else name
            metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            directory = stat.S_ISDIR(metadata.st_mode)
            reason = project_member_rejection(
                relative, is_directory=directory, managed_keys=managed,
            )
            if reason is not None:
                rejected[relative] = reason
                continue
            row = _project_row(parent_fd, name, relative, metadata)
            if isinstance(row, str):
                rejected[relative] = row
                continue
            selected[relative] = row
            if directory:
                child = os.open(name, _directory_flags(), dir_fd=parent_fd)
                try:
                    opened = os.fstat(child)
                    if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
                        raise BundleError(f"project directory changed while reading: {relative}")
                    visit(child, relative)
                finally:
                    os.close(child)

    visit(root_fd, "")

    # R-014 item 3: the user's own p2p.xlsx -> p2p/<workbook> link keeps exactly
    # that workbook; the rest of p2p/ stays out.
    link = selected.get("p2p.xlsx")
    parts = PurePosixPath(link["target"]).parts if link and link["type"] == "symlink" else ()
    if len(parts) == 2 and parts[0] == "p2p" and rejected.get("p2p") == NOT_WHITELISTED:
        try:
            metadata = os.stat("p2p", dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            metadata = None
        if metadata is not None and stat.S_ISDIR(metadata.st_mode):
            p2p_fd = os.open("p2p", _directory_flags(), dir_fd=root_fd)
            try:
                opened = os.fstat(p2p_fd)
                if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
                    raise BundleError("project directory changed while reading: p2p")
                rows: dict[str, dict[str, Any]] = {}
                for name in sorted(os.listdir(p2p_fd)):
                    relative = f"p2p/{name}"
                    child = os.stat(name, dir_fd=p2p_fd, follow_symlinks=False)
                    reason = project_member_rejection(
                        name, is_directory=stat.S_ISDIR(child.st_mode), managed_keys=managed,
                    ) if name == parts[1] else NOT_WHITELISTED
                    row = _project_row(p2p_fd, name, relative, child) if reason is None else reason
                    if isinstance(row, dict) and row["type"] == "file":
                        rows[relative] = row
                    else:
                        rejected[relative] = row if isinstance(row, str) else NOT_WHITELISTED
            finally:
                os.close(p2p_fd)
            if rows:
                del rejected["p2p"]
                selected["p2p"] = {"type": "directory", "mode": stat.S_IMODE(metadata.st_mode)}
                selected.update(rows)

    # A qualified link is carried as a regular copy of its target, the way
    # upload carries linked managed inputs (R-014 item 3); rehydrate accepts
    # no working-input links.
    # Judge every link against the rows as walked, before any is rewritten, so
    # a link to a link is refused whatever the name order.
    walked = {relative: row["type"] for relative, row in selected.items()}
    for relative, row in list(selected.items()):
        if row["type"] != "symlink":
            continue
        target = row["target"]
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(relative), target))
        # Absolute, escaping and dangling targets never name a selected row.
        target_row = selected.get(resolved, {})
        if walked.get(resolved) != "file":
            del selected[relative]
            rejected[relative] = "unqualified link"
            continue
        selected[relative] = dict(target_row)
    return (
        dict(sorted(selected.items())),
        dict(sorted(rejected.items())),
    )


def project_inventory(root: Path) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Select the finish whitelist of one real project directory (see project_inventory_fd)."""
    try:
        descriptor = os.open(Path(root), _directory_flags())
    except OSError as exc:
        raise BundleError(f"project root must be a real directory: {root}") from exc
    try:
        return project_inventory_fd(descriptor)
    finally:
        os.close(descriptor)


def _source_rejection(path: str) -> str | None:
    for prefix, reason in SOURCE_REJECTED_PREFIXES:
        if path.startswith(prefix):
            return reason
    parts = PurePosixPath(path).parts
    if parts[0] == "DAY0-Prepare" and len(parts) > 2 and parts[1] != "template":
        return "DAY0 project directory"
    if any(part.startswith("99-output") or part == "finished-history" for part in parts):
        return "project output or history"
    if any(is_image_credential_name(part) for part in parts):
        return "credential"
    return None


def read_deployment_source_manifest(
    source_root: Path, manifest: Path,
) -> tuple[list[dict[str, Any]], bytes]:
    """Validate the deployment source manifest against the code tree once.

    Returns its rows (with the on-disk size of each regular member) and the
    exact manifest bytes.  The manifest is the only source of code members.
    """
    source_root = Path(source_root)
    descriptor = os.open(Path(manifest), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > SOURCE_MANIFEST_LIMIT:
            raise BundleError("deployment source manifest is not a bounded regular file")
        chunks = []
        while chunk := os.read(descriptor, CHUNK_SIZE):
            chunks.append(chunk)
    finally:
        os.close(descriptor)
    payload = b"".join(chunks)
    document = _json_object(payload, "deployment source manifest")
    files = document.get("files")
    if (
        set(document) != {"schema_version", "files"}
        or document.get("schema_version") != 1
        or not isinstance(files, list) or not files
    ):
        raise BundleError("deployment source manifest schema is invalid")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in files:
        if not isinstance(row, dict) or set(row) != {"path", "type", "target", "sha256"}:
            raise BundleError("deployment source manifest row is invalid")
        path, kind, target = row["path"], row["type"], row["target"]
        candidate = PurePosixPath(path) if isinstance(path, str) else None
        if (
            candidate is None or not path or candidate.is_absolute()
            or candidate.as_posix() != path
            or any(part in {".", ".."} for part in path.split("/"))
            or path in seen or path == SOURCE_MANIFEST_MEMBER
            or not isinstance(row["sha256"], str)
            or not SHA256_PATTERN.fullmatch(row["sha256"])
            or kind not in {"file", "symlink"}
            or (kind == "file" and target is not None)
            or (kind == "symlink" and (
                not isinstance(target, str) or not target or posixpath.isabs(target)
            ))
        ):
            raise BundleError(f"deployment source manifest path is unsafe: {path!r}")
        reason = _source_rejection(path)
        if reason is not None:
            raise BundleError(f"deployment source manifest lists a rejected path: {path} ({reason})")
        seen.add(path)
        try:
            on_disk = (source_root / path).lstat()
        except OSError as exc:
            raise BundleError(f"deployment source member is missing: {path}") from exc
        if kind == "file":
            if not stat.S_ISREG(on_disk.st_mode) or on_disk.st_nlink != 1:
                raise BundleError(f"deployment source member is not one regular file: {path}")
        elif not stat.S_ISLNK(on_disk.st_mode) or os.readlink(source_root / path) != target:
            raise BundleError(f"deployment source link changed: {path}")
        rows.append({
            "path": path, "type": kind, "target": target, "sha256": row["sha256"],
            "mode": stat.S_IMODE(on_disk.st_mode),
            "size": on_disk.st_size if kind == "file" else 0,
        })
    files_by_path = {row["path"]: row for row in rows}
    for row in rows:
        if row["type"] != "symlink":
            continue
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(row["path"]), row["target"]))
        target_row = files_by_path.get(resolved)
        if target_row is None or target_row["type"] != "file" or target_row["sha256"] != row["sha256"]:
            raise BundleError(f"deployment source link is not a listed member: {row['path']}")
    return sorted(rows, key=lambda row: row["path"]), payload


class _VerifiedReader:
    """Feed tarfile from a held descriptor and prove the bytes match a digest."""

    def __init__(self, descriptor: int, size: int, sha256: str, label: str) -> None:
        self._descriptor = descriptor
        self._remaining = size
        self._sha256 = sha256
        self._label = label
        self._digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        if size < 0 or size > CHUNK_SIZE:
            size = CHUNK_SIZE
        chunk = os.read(self._descriptor, min(size, self._remaining)) if self._remaining else b""
        self._remaining -= len(chunk)
        self._digest.update(chunk)
        return chunk

    def finish(self) -> None:
        if self._remaining or os.read(self._descriptor, 1) or self._digest.hexdigest() != self._sha256:
            raise BundleError(f"file changed before archive: {self._label}")


def _tar_info(name: str, *, mode: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.uid = info.gid = 0
    info.mtime = 0
    info.mode = mode
    return info


def _add_verified_file(archive: tarfile.TarFile, info: tarfile.TarInfo, path: Path,
                       size: int, sha256: str, label: str, *, follow: bool = True) -> None:
    # A carried project link was qualified to one selected regular file and is
    # stored as that file's bytes; the digest check binds whatever is opened.
    # Code members (follow=False) are regular files in the manifest and are
    # never opened through a link.
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | (0 if follow else os.O_NOFOLLOW)
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size != size:
            raise BundleError(f"file changed before archive: {label}")
        reader = _VerifiedReader(descriptor, size, sha256, label)
        info.size = size
        archive.addfile(info, reader)
        reader.finish()
    finally:
        os.close(descriptor)


def _open_gzip_tar(destination: Path):
    """Create one private output and a deterministic gzip tar writer on it."""
    descriptor = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    stream = os.fdopen(descriptor, "wb")
    compressed = gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0)
    return stream, compressed


def _close_gzip_tar(stream, compressed, archive: tarfile.TarFile) -> None:
    archive.close()
    compressed.close()
    stream.flush()
    os.fsync(stream.fileno())
    stream.close()


def _write_tar(root: Path, archive_root: str, inventory: Mapping[str, Mapping[str, Any]],
               destination: Path, *, allow_symlinks: bool) -> None:
    stream, compressed = _open_gzip_tar(destination)
    with stream, compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
        top = _tar_info(archive_root, mode=0o700)
        top.type = tarfile.DIRTYPE
        archive.addfile(top)
        for relative, record in inventory.items():
            info = _tar_info(f"{archive_root}/{relative}", mode=int(record["mode"]))
            if record["type"] == "directory":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif record["type"] == "symlink":
                if not allow_symlinks:
                    raise BundleError(f"symlink is not allowed in {archive_root}: {relative}")
                info.type = tarfile.SYMTYPE
                info.linkname = str(record["target"])
                archive.addfile(info)
            else:
                _add_verified_file(
                    archive, info, root / relative, int(record["size"]),
                    str(record["sha256"]), relative,
                )
        _close_gzip_tar(stream, compressed, archive)


def _write_source_tar(source_root: Path, rows: list[dict[str, Any]], manifest_payload: bytes,
                      destination: Path) -> None:
    directories: dict[str, int] = {}
    for row in rows:
        parents = PurePosixPath(row["path"]).parents
        for parent in list(parents)[:-1]:
            name = parent.as_posix()
            if name in directories:
                continue
            metadata = (source_root / name).lstat()
            if not stat.S_ISDIR(metadata.st_mode):
                raise BundleError(f"deployment source parent is not a directory: {name}")
            directories[name] = stat.S_IMODE(metadata.st_mode)
    for parent in list(PurePosixPath(SOURCE_MANIFEST_MEMBER).parents)[:-1]:
        directories.setdefault(parent.as_posix(), 0o700)
    entries: dict[str, dict[str, Any]] = {
        name: {"type": "directory", "mode": mode} for name, mode in directories.items()
    }
    entries.update({row["path"]: row for row in rows})
    stream, compressed = _open_gzip_tar(destination)
    with stream, compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
        top = _tar_info("source", mode=0o700)
        top.type = tarfile.DIRTYPE
        archive.addfile(top)
        for name in sorted(entries):
            record = entries[name]
            info = _tar_info(f"source/{name}", mode=int(record["mode"]))
            if record["type"] == "directory":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif record["type"] == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = str(record["target"])
                archive.addfile(info)
            else:
                _add_verified_file(
                    archive, info, source_root / name, int(record["size"]),
                    str(record["sha256"]), name, follow=False,
                )
        carrier = _tar_info(f"source/{SOURCE_MANIFEST_MEMBER}", mode=0o600)
        carrier.size = len(manifest_payload)
        archive.addfile(carrier, io.BytesIO(manifest_payload))
        _close_gzip_tar(stream, compressed, archive)


def _write_private(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise BundleError(f"published component identity is unsafe: {path}")
    finally:
        os.close(descriptor)


def _copy_verified(source: Path, destination: Path, size: int, sha256: str, label: str) -> None:
    descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        reader = _VerifiedReader(descriptor, size, sha256, label)
        output = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        try:
            while chunk := reader.read(CHUNK_SIZE):
                view = memoryview(chunk)
                while view:
                    view = view[os.write(output, view):]
            os.fsync(output)
        finally:
            os.close(output)
        reader.finish()
    finally:
        os.close(descriptor)


def build_final_delta(
    before_root: Path, after_root: Path, output: Path, *,
    before: Mapping[str, Mapping[str, Any]] | None = None,
    after: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[Path, Path]:
    """Record the window's changes; callers may pass already selected inventories."""
    before = inventory_tree(before_root) if before is None else before
    after = inventory_tree(after_root) if after is None else after
    output = Path(output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    payload_root = output / ".payload"
    payload_root.mkdir(mode=0o700)
    changes: list[dict[str, Any]] = []
    for relative in sorted(set(before) | set(after)):
        old = before.get(relative)
        new = after.get(relative)
        if old == new:
            continue
        if (old and old["type"] != "file") or (new and new["type"] != "file"):
            raise BundleError(
                f"final delta cannot safely express non-file change: {relative}"
            )
        if old is None:
            action = "create"
        elif new is None:
            action = "delete"
        else:
            action = "replace"
        row = {
            "path": relative,
            "action": action,
            "before_sha256": old.get("sha256") if old else None,
            "sha256": new.get("sha256") if new else None,
            "size": new.get("size") if new else None,
        }
        changes.append(row)
        if new is not None:
            destination = payload_root / PurePosixPath(relative)
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            _copy_verified(
                Path(after_root) / relative, destination, int(new["size"]),
                str(new["sha256"]), relative,
            )
    manifest = {
        "schema_version": 1,
        "base_component": "pre-stop/project.tar.gz",
        "changes": changes,
    }
    manifest_path = output / "delta-manifest.json"
    _write_private(manifest_path, _canonical_json(manifest))
    archive_path = output / "delta.tar.gz"
    _write_tar(
        payload_root, "delta", inventory_tree(payload_root), archive_path,
        allow_symlinks=False,
    )
    for child in sorted(payload_root.rglob("*"), reverse=True):
        child.unlink() if child.is_file() else child.rmdir()
    payload_root.rmdir()
    return manifest_path, archive_path


def _stage(path: str) -> str:
    if path.startswith("pre-stop/"):
        return "pre-stop"
    if path.startswith("final-delta/"):
        return "final-delta"
    if path.startswith("host-state/"):
        return "host-state"
    if path == "deployment-footprint.json":
        return "footprint"
    if path.startswith("deletion-plan."):
        return "deletion-plan"
    raise BundleError(f"unknown finished component stage: {path}")


def _round_up(size: int, block: int) -> int:
    return -(-size // block) * block


def _gzip_tar_bound(sizes: list[int]) -> int:
    """Upper bound of a gzip tar holding members of these sizes (incl. names)."""
    tar = 2 * TAR_RECORD + sum(4 * TAR_BLOCK + _round_up(size, TAR_BLOCK) for size in sizes)
    return tar + tar // 1000 + 1024


def tree_copy_bytes(rows: Mapping[str, Mapping[str, Any]]) -> int:
    """Disk bytes one copy of these selected rows can occupy."""
    return sum(
        _round_up(int(row.get("size", 0)), FILESYSTEM_BLOCK) + FILESYSTEM_BLOCK
        for row in rows.values()
    )


def bundle_capacity(*, pre: Mapping[str, Mapping[str, Any]],
                    post: Mapping[str, Mapping[str, Any]],
                    source_rows: list[dict[str, Any]], manifest_size: int) -> dict[str, int]:
    """Bytes create_finished_bundle needs: temporary components and the output."""
    def sizes(rows) -> list[int]:
        return [int(row.get("size", 0)) for row in rows]

    project_tar = _gzip_tar_bound(sizes(pre.values()))
    source_tar = _gzip_tar_bound(sizes(source_rows) + [manifest_size])
    delta_payload = tree_copy_bytes(post)
    delta_tar = _gzip_tar_bound(sizes(post.values()))
    outer = _gzip_tar_bound([project_tar, source_tar, delta_tar, CONTROL_ALLOWANCE])
    return {
        "temporary": project_tar + source_tar + delta_payload + delta_tar + CONTROL_ALLOWANCE,
        "output": outer,
    }


def free_space_targets(requirements: Mapping[Path, int]) -> list[dict[str, Any]]:
    """Group byte requirements by filesystem and read what is available there."""
    grouped: dict[int, dict[str, Any]] = {}
    for path, required in requirements.items():
        anchor = Path(path)
        while not os.path.lexists(anchor) and anchor != anchor.parent:
            anchor = anchor.parent
        device = os.stat(anchor).st_dev
        row = grouped.setdefault(device, {"path": str(anchor), "required_bytes": 0})
        row["required_bytes"] += int(required)
    for row in grouped.values():
        info = os.statvfs(row["path"])
        row["available_bytes"] = int(info.f_bavail) * int(info.f_frsize)
    return [grouped[device] for device in sorted(grouped)]


def require_free_space(targets: list[dict[str, Any]]) -> None:
    for row in targets:
        if row["available_bytes"] < row["required_bytes"]:
            raise BundleError(
                f"insufficient free space on {row['path']}: need {row['required_bytes']} "
                f"bytes, {row['available_bytes']} available"
            )


def _link_no_replace(partial: Path, output: Path) -> None:
    """Link a finished private partial in at output without replacing, then drop the partial name."""
    try:
        os.link(partial, output, follow_symlinks=False)
    finally:
        os.unlink(partial)
    metadata = output.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise BundleError(f"published component identity is unsafe: {output}")


def _sha256_path(path: Path) -> tuple[int, str]:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    try:
        return _hash_descriptor(descriptor)
    finally:
        os.close(descriptor)


def create_finished_bundle(
    *, project: str, transaction_id: str, runtime: str, created_at: str,
    pre_stop_project: Path, post_stop_project: Path, deployment_source: Path,
    deployment_source_manifest: Path,
    host_state: dict[str, Any], deployment_footprint: dict[str, Any],
    deletion_plan: dict[str, Any], output: Path,
) -> BundleResult:
    if not PROJECT_PATTERN.fullmatch(project):
        raise BundleError("project name is unsafe")
    if not TRANSACTION_PATTERN.fullmatch(transaction_id):
        raise BundleError("transaction ID is unsafe")
    if runtime not in {"native", "docker"}:
        raise BundleError("runtime must be native or docker")
    created_match = CREATED_PATTERN.fullmatch(created_at)
    if created_match is None:
        raise BundleError("created_at must be UTC RFC3339 seconds")
    output = Path(output)
    pre, _pre_rejected = project_inventory(Path(pre_stop_project))
    post, _post_rejected = project_inventory(Path(post_stop_project))
    source_rows, manifest_payload = read_deployment_source_manifest(
        Path(deployment_source), Path(deployment_source_manifest),
    )
    need = bundle_capacity(
        pre=pre, post=post, source_rows=source_rows, manifest_size=len(manifest_payload),
    )
    require_free_space(free_space_targets({
        Path(tempfile.gettempdir()): need["temporary"],
        output.parent: need["output"],
    }))
    with tempfile.TemporaryDirectory(prefix="http-finished-") as temporary_name:
        temporary = Path(temporary_name)
        delta_manifest, delta_archive = build_final_delta(
            Path(pre_stop_project), Path(post_stop_project), temporary / "delta",
            before=pre, after=post,
        )
        components_dir = temporary / "components"
        components_dir.mkdir(mode=0o700)
        component_files: dict[str, Path] = {
            "pre-stop/project.tar.gz": components_dir / "project.tar.gz",
            "pre-stop/deployment-source.tar.gz": components_dir / "deployment-source.tar.gz",
            "final-delta/delta.tar.gz": delta_archive,
            "final-delta/delta-manifest.json": delta_manifest,
        }
        _write_tar(
            Path(pre_stop_project), "project", pre,
            component_files["pre-stop/project.tar.gz"], allow_symlinks=True,
        )
        _write_source_tar(
            Path(deployment_source), source_rows, manifest_payload,
            component_files["pre-stop/deployment-source.tar.gz"],
        )
        small: dict[str, bytes] = {
            "host-state/runtime.json": _canonical_json(host_state),
            "deployment-footprint.json": _canonical_json(deployment_footprint),
            "deletion-plan.json": _canonical_json(deletion_plan),
            "deletion-plan.md": (
                "# Deletion plan\n\nNo automatic deletion. Review JSON categories.\n"
            ).encode("utf-8"),
        }
        identities: dict[str, tuple[int, str]] = {
            path: _sha256_path(file) for path, file in component_files.items()
        }
        identities.update({
            path: (len(payload), _sha256(payload)) for path, payload in small.items()
        })
        rows = [
            {
                "path": path,
                "size": identities[path][0],
                "sha256": identities[path][1],
                "mode": 0o600,
                "schema_version": 1,
                "stage": _stage(path),
            }
            for path in sorted(identities)
        ]
        identity = {
            "schema_version": 1,
            "project": project,
            "transaction_id": transaction_id,
            "runtime": runtime,
            "state": FINAL_STATE,
            "components": rows,
        }
        content_sha256 = _sha256(json.dumps(
            identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii"))
        year, month, day, hour, minute, second = created_match.groups()
        timestamp = f"{year}{month}{day}T{hour}{minute}{second}Z"
        record_id = f"{timestamp}-{content_sha256[:12]}"
        manifest = {
            **identity,
            "bundle_type": BUNDLE_ROOT,
            "created_at": created_at,
            "record_id": record_id,
            "content_sha256": content_sha256,
        }
        manifest_payload_outer = _canonical_json(manifest)
        small["bundle-manifest.json"] = manifest_payload_outer
        checksums = {
            **{path: digest for path, (_size, digest) in identities.items()},
            "bundle-manifest.json": _sha256(manifest_payload_outer),
        }
        small["SHA256SUMS"] = "".join(
            f"{digest}  {path}\n" for path, digest in sorted(checksums.items())
        ).encode("ascii")
        directories = {
            BUNDLE_ROOT,
            f"{BUNDLE_ROOT}/pre-stop",
            f"{BUNDLE_ROOT}/final-delta",
            f"{BUNDLE_ROOT}/host-state",
        }
        # The outer bundle is written once, straight to a private partial name
        # beside output (counted in need["output"]); a failure removes it.
        outer = output.with_name(f".{output.name}.partial-{secrets.token_hex(8)}")
        stream, compressed = _open_gzip_tar(outer)
        published = False
        try:
            with stream, compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
                for directory in sorted(directories):
                    info = _tar_info(directory, mode=0o700)
                    info.type = tarfile.DIRTYPE
                    archive.addfile(info)
                for relative in sorted({*component_files, *small}):
                    info = _tar_info(f"{BUNDLE_ROOT}/{relative}", mode=0o600)
                    if relative in component_files:
                        size, digest = identities[relative]
                        _add_verified_file(
                            archive, info, component_files[relative], size, digest, relative,
                        )
                    else:
                        info.size = len(small[relative])
                        archive.addfile(info, io.BytesIO(small[relative]))
                _close_gzip_tar(stream, compressed, archive)
            published = True
            _link_no_replace(outer, output)
        finally:
            if not published:
                os.unlink(outer)
        return BundleResult(output, record_id, content_sha256)
