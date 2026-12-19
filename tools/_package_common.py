#!/usr/bin/env python3
"""Internal shared archive implementation for tar-for-upload/download.

This module is deliberately not a command-line entry point.  User-facing
packaging workflows live in tools/tar-for-upload.py and tools/tar-for-download.py.
"""

from __future__ import annotations

import argparse
import csv
from datetime import date
import fnmatch
import gzip
import hashlib
import ipaddress
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import secrets
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import NamedTuple
import xml.etree.ElementTree as ET
import zipfile

import yaml

from project_pointer import (
    P2PSelectionError, _p2p_regular_xlsx, assert_p2p_source_snapshot,
    p2p_source_relative, p2p_source_snapshot, project_p2p_root_link,
    project_p2p_user_link,
)

from project_contract import (
    DEPLOYABLE_TOOL_SUBTREES,
    active_project_dir,
    FINISHED_HISTORY_DIR_NAME,
    REHYDRATE_COMMIT_NAME,
    REHYDRATE_READY_NAME,
    REHYDRATE_RECEIPT_NAME,
    is_manual_backup_name,
    is_tools_deployable_file,
    path_disposition,
    require_project_eligible,
    safe_load_global_yaml,
    PRIVATE_B_PRIMARY_ESCROW_EXCLUDE_REASON,
    RETIRED_SETUP_LINKS,
    SETUP_LINK_SPECS,
    SHARED_LINK_SPECS,
    TRACKED_SETUP_BRIDGES,
    setup_dynamic_link_patterns,
    is_private_b_primary_escrow_path,
    validate_optional_ib_upgrade,
    transfer_exclude_reason,
    validate_service_endpoint,
    ztp_prefix_publication_relative,
)


if __package__:
    from . import operator_identity as _operator_identity
else:
    import operator_identity as _operator_identity

TOOLS_DIR = Path(__file__).resolve().parent
ROOT = _operator_identity.resolve_http_root(__file__)
DAY0 = ROOT / "DAY0-Prepare"
# setup's derived record (R-016 Q5).  Packaging reads neither its project line nor its links (R16-14).
MANIFEST = ROOT / "ztp/.setup_manifest"
RESERVED_UPGRADE_GLOBAL_ALIAS = "infiniband/bringup/xdr-upgrade/01-global.yaml"
DEPLOYMENT_PREWRITE_GUARD = TOOLS_DIR / "deployment_prewrite_guard.py"
DEPLOYMENT_SOURCE_MANIFEST_RELATIVE = PurePosixPath(
    "infra/docker/deployment-source-manifest.json"
)
NATIVE_UPLOAD_PROVENANCE_NAME = "deployment-source-provenance.json"


def _excluded_workspace_slot(relative: PurePosixPath) -> bool:
    # Provenance is generated from the current approved context, never harvested.
    return (relative.parts[:1] == (NATIVE_UPLOAD_PROVENANCE_NAME,)
            or is_private_b_primary_escrow_path(relative))


DEPLOYMENT_AUTHORITY_RELATIVES = frozenset({
    DEPLOYMENT_SOURCE_MANIFEST_RELATIVE,
    PurePosixPath("tools/deployment_prewrite_guard.py"),
    PurePosixPath("tools/deploy-upload-archive.py"),
})
ARTIFACT_KINDS = frozenset({"upload", "preview", "download"})
CONTAINER_TOPLEVEL_LOCK_RELATIVE = PurePosixPath(
    "requirements-container-top-level.lock"
)
DEPLOYMENT_SOURCE_MANIFEST_BUILDER = ROOT / "infra/docker/activate.py"
DEFAULT_MAX_FILE_MIB = 50
MANAGEMENT_PUBKEY_MARKER = ".management-pubkeys"
PROJECT_RESULT_PREFIX = "99-output-"
PROJECT_RESULT_DIRS = {"99-backup-all"}
PROJECT_LEGACY_DIRS = {"old", "staging"}
CODE_TREE_NAMES = {"infra", "ztp", "monitor", "ethernet", "infiniband", "nvlink"}
PROJECT_DEPLOYMENT_INPUTS = {
    "01-global.yaml",
    "02-devices_config.csv",
    "02-dhcp-subnet_config.csv",
}
# WP-7 selected-project rule inputs, separate from the shipped template tree.
PROJECT_P2P_RULE_UPLOAD_NAMES = frozenset({
    "01-inventory.log",
    "02-port-mapping.log",
    "03-splitter.log",
    "lldpq-template.dot",
    "air-template-no-oob.json",
    "air-template.json",
})
AIR_TOPOLOGY_POLICY_NAME = "03-air-topology-policy.json"
MINI_AIR_DEVICES_NAME = "04-air-mini-devices.txt"
# R-014 第 3 条（owner 2026-11-02「同意你的建议。」）：项目根目录里匹配这些 fnmatch 模式的输入
# 可以是用户建的链接。setup、打包、sync 各在入口用 read_project_input_links 解析一次并按真实
# 文件校验；打包和 sync 把内容作为同名普通文件带走，打包在 LINKED_INPUTS_RECEIPT_NAME 里记下
# 来源链接、真实路径和 sha256。R22 的两个必需输入（01-global.yaml、02-dhcp-subnet_config.csv）
# 不在名单里，本身仍不接受链接。p2p.xlsx 不在名单里，它走自己的选择与去图注入
# （project_p2p_user_link、select_upload_p2p）。
# ib.csv（v3.1.1 WP-12；R-016 §10.2，owner 2026-11-04 决定 E）：模板默认是指向 02 的链接，用户可换成自己的
# 文件或链接；普通文件和链接都作为普通文件进包。它不并进 PROJECT_DEPLOYMENT_INPUTS，也不是包的必需成员
# （R22 必需输入不接受链接的合同不变）；R22 只绑它的字节（_read_package_ib_inventory）。
PROJECT_MATERIALIZED_INPUTS = frozenset({"02-devices_config.csv", "*.pub", "ib.csv"})
LINKED_INPUTS_RECEIPT_NAME = "03-linked-inputs.json"
REPRODUCIBLE_ARCHIVE_MTIME = 0

P2P_VERSION_TOKEN = re.compile(r"(?<![A-Za-z0-9])v?\d+(?:\.\d+)+", re.IGNORECASE)
P2P_DATE_TOKEN = re.compile(r"(?<!\d)(\d{4})-(\d{2})-?(\d{2})(?!\d)")
P2P_RECEIPT_NAME = "03-selected-p2p.json"
P2P_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def project_p2p_candidates(project: Path) -> tuple[Path, ...]:
    """Scan project root and optional 1-level p2p/ directory for real non-empty P2P XLSX files."""
    project = project.resolve()
    nested = project / "p2p"
    directories = [project]
    if os.path.lexists(nested):
        if not nested.is_dir():
            raise P2PSelectionError(f"项目 p2p/ 不可读取或不是目录：{nested}")
        try:
            os.listdir(nested)
        except OSError as exc:
            raise P2PSelectionError(f"项目 p2p/ 不可读取或不是目录：{nested}") from exc
        directories.append(nested)
    candidates: list[Path] = []
    for directory in directories:
        try:
            entries = list(directory.iterdir())
        except OSError as exc:
            raise P2PSelectionError(f"项目候选目录不可读取：{directory}") from exc
        for path in entries:
            if directory == project and path.name.casefold() == "p2p.xlsx":
                continue
            if (
                not path.name.startswith(("~$", "._"))
                and "p2p" in path.name.casefold()
                and _p2p_regular_xlsx(path)
            ):
                candidates.append(path)
    return tuple(sorted(candidates, key=lambda item: item.relative_to(project).as_posix()))


def _p2p_rank(path: Path) -> tuple[tuple[int, ...], int, int]:
    stem = path.stem
    versions = P2P_VERSION_TOKEN.findall(stem)
    if len(versions) != 1:
        raise P2PSelectionError(
            f"P2P 版本号必须恰好一个：{path.name}"
        )
    version = tuple(int(part) for part in versions[0].lstrip("vV").split("."))
    dates = list(P2P_DATE_TOKEN.finditer(stem))
    if len(dates) > 1:
        raise P2PSelectionError(f"P2P 日期不唯一：{path.name}")
    calendar_day = 0
    if dates:
        year, month, day = map(int, dates[0].groups())
        try:
            calendar_day = date(year, month, day).toordinal()
        except ValueError as exc:
            raise P2PSelectionError(f"P2P 日期无效：{path.name}") from exc
    return version, calendar_day, path.stat().st_mtime_ns


def newest_project_p2p(project: Path) -> Path:
    project = project.resolve()
    candidates = project_p2p_candidates(project)
    if not candidates:
        raise P2PSelectionError("项目根目录或 p2p/ 没有文件名含 P2P 的非空 XLSX")
    if len(candidates) == 1:
        return candidates[0]
    ranked = sorted(
        ((_p2p_rank(path), path) for path in candidates),
        key=lambda item: (item[0], item[1].relative_to(project).as_posix()),
    )
    if ranked[-1][0] == ranked[-2][0]:
        raise P2PSelectionError(
            "P2P 版本、日期和 mtime 相同，无法裁决："
            f"{ranked[-2][1].relative_to(project).as_posix()}、"
            f"{ranked[-1][1].relative_to(project).as_posix()}"
        )
    return ranked[-1][1]


def select_project_p2p_source(project: Path, explicit: str | None = None) -> Path:
    """Select P2P XLSX by strict 3-tier precedence: explicit -> user link -> unified newest."""
    project = project.resolve()
    if explicit is not None:
        if (
            not explicit
            or "\x00" in explicit
            or "\\" in explicit
            or os.path.isabs(explicit)
            or explicit.startswith(("/", "./", "../"))
            or explicit.endswith("/")
            or "//" in explicit
        ):
            raise P2PSelectionError("--p2p-file 必须是项目根目录或 p2p/ 下的 XLSX 文件名")
        parts = PurePosixPath(explicit).parts
        if any(part in {"", ".", ".."} for part in parts) or len(parts) not in {1, 2}:
            raise P2PSelectionError("--p2p-file 必须是项目根目录或 p2p/ 下的 XLSX 文件名")
        if len(parts) == 1:
            if parts[0].casefold() == "p2p.xlsx":
                raise P2PSelectionError("--p2p-file 不能指向 p2p.xlsx 本身")
            path = project / parts[0]
        else:
            if parts[0] != "p2p":
                raise P2PSelectionError("--p2p-file 子目录仅允许 p2p/<工作簿>.xlsx")
            nested = project / "p2p"
            if not nested.is_dir():
                raise P2PSelectionError(f"项目 p2p/ 不可读取或不是目录：{nested}")
            path = nested / parts[1]
        if path.suffix.casefold() != ".xlsx":
            raise P2PSelectionError("--p2p-file 必须是 .xlsx 文件")
        if not _p2p_regular_xlsx(path):
            raise P2PSelectionError(
                f"--p2p-file 必须是项目根目录或 p2p/ 下的非空普通 XLSX：{explicit}"
            )
        return path
    user_linked = project_p2p_user_link(project)
    if user_linked is not None:
        return user_linked
    root_linked = project_p2p_root_link(project)
    candidates = project_p2p_candidates(project)
    if root_linked is not None and root_linked not in candidates:
        return root_linked
    try:
        return newest_project_p2p(project)
    except P2PSelectionError:
        if root_linked is not None:
            return root_linked
        raise


def p2p_receipt_bytes(basename: str, digest: str) -> bytes:
    if (Path(basename).name != basename or basename == "p2p.xlsx"
            or not basename.casefold().endswith(".xlsx")
            or not P2P_SHA256.fullmatch(digest)):
        raise P2PSelectionError("P2P 收据 basename/SHA-256 无效")
    return (json.dumps({"schema_version": 1, "basename": basename,
                        "sha256": digest}, sort_keys=True, separators=(",", ":"))
            + "\n").encode("ascii")


def read_p2p_receipt(project: Path) -> dict[str, str] | None:
    """Revalidate the transferred entity; a receipt is never a trust shortcut."""
    receipt = project / P2P_RECEIPT_NAME
    if not os.path.lexists(receipt):
        return None
    metadata = receipt.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > 4096:
        raise P2PSelectionError(f"P2P 收据不是安全的普通文件：{receipt}")
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise P2PSelectionError(f"P2P 收据重复 key：{key}")
            result[key] = value
        return result
    try:
        document = json.loads(receipt.read_bytes(), object_pairs_hook=unique_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise P2PSelectionError(f"P2P 收据格式无效：{receipt}") from exc
    if not isinstance(document, dict) or set(document) != {"schema_version", "basename", "sha256"} or document["schema_version"] != 1:
        raise P2PSelectionError("P2P 收据字段无效")
    basename, expected = document["basename"], document["sha256"]
    if not isinstance(basename, str) or not isinstance(expected, str):
        raise P2PSelectionError("P2P 收据 basename/SHA-256 类型无效")
    p2p_receipt_bytes(basename, expected)
    source = project / basename
    if not _p2p_regular_xlsx(source) or sha256(source) != expected:
        raise P2PSelectionError(f"P2P 收据与真实文件不一致：{source}")
    return {"basename": basename, "sha256": expected}


def _reproducible_tarinfo(info: tarfile.TarInfo) -> tarfile.TarInfo:
    """Remove host- and clock-specific metadata from one archive member."""
    info.mtime = REPRODUCIBLE_ARCHIVE_MTIME
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    if info.islnk():
        # A tar hardlink is an inode-layout optimization, not source content
        # authority.  Emit the member as an independent regular file so two
        # byte-identical trees do not produce different archives merely
        # because one filesystem happened to share an inode.
        info.type = tarfile.REGTYPE
        info.linkname = ""
        info.mode = 0o755 if info.mode & 0o111 else 0o644
    elif info.isdir():
        info.mode = 0o755
    elif info.issym():
        info.mode = 0o777
    elif info.isfile():
        # Preserve the semantic executable bit, not host umask particulars.
        info.mode = 0o755 if info.mode & 0o111 else 0o644
    else:
        raise ValueError(f"unsupported archive source type: {info.name!r}")
    return info


def _materialize_reproducible_tarinfo(
    info: tarfile.TarInfo, metadata: os.stat_result,
) -> tarfile.TarInfo:
    """Materialize a held regular source independently of host inode layout."""
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError(
            f"archive source is not a regular file: {info.name!r}",
        )
    if info.islnk():
        info.type = tarfile.REGTYPE
        info.linkname = ""
    elif not info.isfile():
        raise ValueError(
            f"archive source type changed before read: {info.name!r}",
        )
    info.size = metadata.st_size
    info.mode = metadata.st_mode
    return _reproducible_tarinfo(info)


def _source_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Return the fields that bind one selected source filesystem object."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _require_source_identity(
    source: Path, expected: os.stat_result, *, label: str,
) -> os.stat_result:
    """Require the lexical source still names the exact expected object."""
    try:
        current = source.lstat()
    except OSError as exc:
        raise ValueError(
            f"archive source changed {label}: {source}",
        ) from exc
    if _source_identity(current) != _source_identity(expected):
        raise ValueError(f"archive source changed {label}: {source}")
    return current


def _entry_lstat(
    source: Path, *, parent_fd: int | None, entry_name: str | None,
) -> os.stat_result:
    """Inspect an entry without following it or falling back from a dirfd."""
    if parent_fd is None:
        return source.lstat()
    if not entry_name:
        raise ValueError(f"archive child name is missing: {source}")
    return os.stat(entry_name, dir_fd=parent_fd, follow_symlinks=False)


def _require_entry_identity(
    source: Path,
    expected: os.stat_result,
    *,
    parent_fd: int | None,
    entry_name: str | None,
    label: str,
) -> os.stat_result:
    """Require the same entry through its held parent authority."""
    try:
        current = _entry_lstat(
            source, parent_fd=parent_fd, entry_name=entry_name,
        )
    except OSError as exc:
        raise ValueError(
            f"archive source changed {label}: {source}",
        ) from exc
    if _source_identity(current) != _source_identity(expected):
        raise ValueError(f"archive source changed {label}: {source}")
    return current


def _entry_open(
    source: Path,
    flags: int,
    *,
    parent_fd: int | None,
    entry_name: str | None,
) -> int:
    """Open a top-level path or a child relative to its held parent."""
    if parent_fd is None:
        return os.open(source, flags)
    if not entry_name:
        raise ValueError(f"archive child name is missing: {source}")
    return os.open(entry_name, flags, dir_fd=parent_fd)


def _entry_readlink(
    source: Path, *, parent_fd: int | None, entry_name: str | None,
) -> str:
    """Read a symlink only through the same authority used for lstat."""
    if parent_fd is None:
        return os.readlink(source)
    if not entry_name:
        raise ValueError(f"archive child name is missing: {source}")
    return os.readlink(entry_name, dir_fd=parent_fd)


def _tarinfo_from_metadata(
    metadata: os.stat_result, arcname: str, *, linkname: str = "",
) -> tarfile.TarInfo:
    """Build one TarInfo solely from metadata bound by lstat/fstat."""
    info = tarfile.TarInfo(arcname)
    info.mode = metadata.st_mode
    info.uid = metadata.st_uid
    info.gid = metadata.st_gid
    info.mtime = metadata.st_mtime
    if stat.S_ISREG(metadata.st_mode):
        info.type = tarfile.REGTYPE
        info.size = metadata.st_size
    elif stat.S_ISDIR(metadata.st_mode):
        info.type = tarfile.DIRTYPE
    elif stat.S_ISLNK(metadata.st_mode):
        info.type = tarfile.SYMTYPE
        info.linkname = linkname
    elif stat.S_ISFIFO(metadata.st_mode):
        info.type = tarfile.FIFOTYPE
    elif stat.S_ISCHR(metadata.st_mode):
        info.type = tarfile.CHRTYPE
    elif stat.S_ISBLK(metadata.st_mode):
        info.type = tarfile.BLKTYPE
    else:
        raise ValueError(f"unsupported archive source type: {arcname!r}")
    return info


def _digest_held_regular(stream, expected_size: int) -> tuple[int, str]:
    """Hash exactly one bounded held-file snapshot without buffering it."""
    if expected_size < 0:
        raise ValueError("archive source size cannot be negative")
    stream.seek(0)
    digest = hashlib.sha256()
    total = 0
    while total < expected_size:
        chunk = stream.read(min(1024 * 1024, expected_size - total))
        if not chunk:
            raise ValueError("archive source ended before its bound size")
        total += len(chunk)
        digest.update(chunk)
    if stream.read(1):
        raise ValueError("archive source exceeded its bound size")
    return total, digest.hexdigest()


class _HashingBoundedReader:
    """Expose at most the bound bytes while hashing what tar actually reads."""

    def __init__(self, stream, expected_size: int) -> None:
        self._stream = stream
        self._expected_size = expected_size
        self._total = 0
        self._digest = hashlib.sha256()

    def fileno(self) -> int:
        return self._stream.fileno()

    def read(self, size: int = -1) -> bytes:
        remaining = self._expected_size - self._total
        if remaining <= 0:
            return b""
        if size is None or size < 0:
            bounded_size = remaining
        else:
            bounded_size = min(size, remaining)
        chunk = self._stream.read(bounded_size)
        if len(chunk) > bounded_size:
            raise ValueError("archive source reader exceeded its bound")
        self._total += len(chunk)
        self._digest.update(chunk)
        return chunk

    @property
    def result(self) -> tuple[int, str]:
        return self._total, self._digest.hexdigest()


def _add_reproducible_source(
    archive: tarfile.TarFile,
    source: Path,
    arcname: str,
    package_filter: "PackageFilter",
    *,
    recursive: bool = True,
    parent_fd: int | None = None,
    entry_name: str | None = None,
) -> None:
    """Add one entry while retaining its parent/entry filesystem authority."""
    if _excluded_workspace_slot(PurePosixPath(arcname)):
        return
    try:
        initial = _entry_lstat(
            source, parent_fd=parent_fd, entry_name=entry_name,
        )
    except OSError as exc:
        raise ValueError(f"cannot inspect archive source: {source}") from exc
    linkname = ""
    if stat.S_ISLNK(initial.st_mode):
        try:
            linkname = _entry_readlink(
                source, parent_fd=parent_fd, entry_name=entry_name,
            )
        except OSError as exc:
            raise ValueError(f"cannot inspect archive symlink: {source}") from exc
    _require_entry_identity(
        source, initial, parent_fd=parent_fd, entry_name=entry_name,
        label="during inspection",
    )
    info = _tarinfo_from_metadata(initial, arcname, linkname=linkname)
    selected = package_filter(info)
    bound_input = getattr(package_filter, "bound_inputs_by_member", {}).get(arcname)
    if selected is None:
        if bound_input is not None:
            raise ValueError(f"bound package input was excluded: {arcname}")
        if package_filter.artifact_kind == "upload":
            member = PurePosixPath(arcname)
            rule_parts = package_filter._selected_project_p2p_rule_suffix(member)
            if rule_parts == () or (
                member.name in package_filter.project_rule_upload_names and rule_parts == (member.name,)
            ):
                # This entry was observed, not absent. Do not silently
                # substitute a template on the receiving side.
                raise ValueError(f"invalid selected project p2p-rules archive source: {arcname}")
        return

    if stat.S_ISREG(initial.st_mode) and initial.st_nlink != 1:
        member = PurePosixPath(arcname)
        if (
            member.name in package_filter.project_rule_upload_names
            and package_filter._selected_project_p2p_rule_suffix(member) == (member.name,)
        ):
            # Archive metadata normalizes filesystem hardlinks to regular
            # headers; require a single link on the held source before opening.
            raise ValueError(f"selected project P2P rule must be a single-link regular file: {arcname}")

    if bound_input is not None:
        if (not stat.S_ISREG(initial.st_mode)
                or _source_identity(initial) != bound_input.identity
                or initial.st_size != len(bound_input.payload)):
            raise ValueError(f"bound package input changed before archive: {source}")
        held_info = _materialize_reproducible_tarinfo(
            _tarinfo_from_metadata(initial, arcname), initial,
        )
        selected_held = package_filter(held_info)
        if selected_held is None:
            raise ValueError(f"bound package input was excluded: {arcname}")
        archive.addfile(selected_held, fileobj=io.BytesIO(bound_input.payload))
        _require_entry_identity(
            source, initial, parent_fd=parent_fd, entry_name=entry_name,
            label="after bound-byte archive",
        )
        return

    if stat.S_ISREG(initial.st_mode):
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            descriptor = _entry_open(
                source, flags, parent_fd=parent_fd, entry_name=entry_name,
            )
        except OSError as exc:
            raise ValueError(f"cannot bind archive source: {source}") from exc
        try:
            stream = os.fdopen(descriptor, "rb", closefd=True)
        except BaseException:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise
        with stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or _source_identity(opened) != _source_identity(initial)
            ):
                raise ValueError(
                    f"archive source changed before read: {source}",
                )
            _require_entry_identity(
                source, opened,
                parent_fd=parent_fd, entry_name=entry_name,
                label="before read",
            )
            before_digest = _digest_held_regular(
                stream, opened.st_size,
            )
            before_add = os.fstat(stream.fileno())
            if _source_identity(before_add) != _source_identity(opened):
                raise ValueError(
                    f"archive source changed during pre-read: {source}",
                )
            _require_entry_identity(
                source, before_add,
                parent_fd=parent_fd, entry_name=entry_name,
                label="after pre-read",
            )
            stream.seek(0)
            held_info = _tarinfo_from_metadata(opened, arcname)
            held_info = _materialize_reproducible_tarinfo(held_info, opened)
            selected_held = package_filter(held_info)
            if selected_held is None:
                return

            archive_reader = _HashingBoundedReader(
                stream, opened.st_size,
            )
            archive.addfile(selected_held, fileobj=archive_reader)
            if archive_reader.result != before_digest:
                raise ValueError(
                    f"archive source content changed during read: {source}",
                )
            after_read = os.fstat(stream.fileno())
            if _source_identity(after_read) != _source_identity(opened):
                raise ValueError(
                    f"archive source changed during read: {source}",
                )
            _require_entry_identity(
                source, after_read,
                parent_fd=parent_fd, entry_name=entry_name,
                label="after read",
            )
            after_digest = _digest_held_regular(
                stream, opened.st_size,
            )
            final = os.fstat(stream.fileno())
            if (
                after_digest != before_digest
                or _source_identity(final) != _source_identity(opened)
            ):
                raise ValueError(
                    f"archive source changed during verification: {source}",
                )
            _require_entry_identity(
                source, final,
                parent_fd=parent_fd, entry_name=entry_name,
                label="after verification",
            )
        return

    normalized = _reproducible_tarinfo(selected)
    if normalized.isdir():
        flags = (
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW | os.O_NONBLOCK
        )
        try:
            descriptor = _entry_open(
                source, flags, parent_fd=parent_fd, entry_name=entry_name,
            )
        except OSError as exc:
            raise ValueError(
                f"cannot bind archive source directory: {source}",
            ) from exc
        try:
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISDIR(opened.st_mode)
                or _source_identity(opened) != _source_identity(initial)
            ):
                raise ValueError(
                    f"archive source directory changed before read: {source}",
                )
            _require_entry_identity(
                source, opened,
                parent_fd=parent_fd, entry_name=entry_name,
                label="before directory read",
            )
            archive.addfile(normalized)
            _require_entry_identity(
                source, opened,
                parent_fd=parent_fd, entry_name=entry_name,
                label="after directory header",
            )
            if recursive:
                try:
                    children = sorted(os.listdir(descriptor))
                except OSError as exc:
                    raise ValueError(
                        f"cannot enumerate archive source directory: {source}",
                    ) from exc
                for child in children:
                    _add_reproducible_source(
                        archive,
                        source / child,
                        os.path.join(arcname, child),
                        package_filter,
                        recursive=True,
                        parent_fd=descriptor,
                        entry_name=child,
                    )
            after = os.fstat(descriptor)
            if _source_identity(after) != _source_identity(opened):
                raise ValueError(
                    f"archive source directory changed during read: {source}",
                )
            _require_entry_identity(
                source, after,
                parent_fd=parent_fd, entry_name=entry_name,
                label="after directory read",
            )
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass
        return

    archive.addfile(normalized)
    _require_entry_identity(
        source, initial, parent_fd=parent_fd, entry_name=entry_name,
        label="after symlink read",
    )
    if normalized.issym():
        try:
            final_linkname = _entry_readlink(
                source, parent_fd=parent_fd, entry_name=entry_name,
            )
        except OSError as exc:
            raise ValueError(f"archive symlink changed: {source}") from exc
        if final_linkname != linkname:
            raise ValueError(f"archive symlink changed: {source}")


def _special_tarinfo(relative: str, metadata: os.stat_result) -> tarfile.TarInfo:
    """Build the minimal filter input for a non-regular filesystem object."""
    info = tarfile.TarInfo(f"./{relative}")
    info.mode = stat.S_IMODE(metadata.st_mode)
    info.size = metadata.st_size
    if stat.S_ISFIFO(metadata.st_mode):
        info.type = tarfile.FIFOTYPE
    elif stat.S_ISCHR(metadata.st_mode):
        info.type = tarfile.CHRTYPE
    elif stat.S_ISBLK(metadata.st_mode):
        info.type = tarfile.BLKTYPE
    else:
        info.type = b"?"
    return info


def _reject_selected_special_sources(package_filter: "PackageFilter") -> None:
    """Fail before creating an archive temp when policy selects a special node."""
    root = ROOT.resolve(strict=True)

    def walk_error(exc: OSError) -> None:
        raise ValueError(f"cannot inspect archive source tree: {exc}") from exc

    for directory, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=walk_error,
    ):
        parent = Path(directory)
        dirnames[:] = sorted(
            name for name in dirnames
            if not _excluded_workspace_slot(
                (parent / name).relative_to(root),
            )
        )
        filenames[:] = sorted(
            name for name in filenames
            if not _excluded_workspace_slot(
                (parent / name).relative_to(root),
            )
        )
        for name in (*dirnames, *filenames):
            source = parent / name
            try:
                metadata = source.lstat()
            except OSError as exc:
                raise ValueError(
                    f"cannot inspect archive source: {source}",
                ) from exc
            if (
                stat.S_ISREG(metadata.st_mode)
                or stat.S_ISDIR(metadata.st_mode)
                or stat.S_ISLNK(metadata.st_mode)
            ):
                continue
            relative = source.relative_to(root).as_posix()
            info = _special_tarinfo(relative, metadata)
            prior_files = package_filter.excluded_files
            prior_bytes = package_filter.excluded_bytes
            prior_reasons = dict(package_filter.reasons)
            try:
                selected = package_filter(info)
            finally:
                package_filter.excluded_files = prior_files
                package_filter.excluded_bytes = prior_bytes
                package_filter.reasons = prior_reasons
            if selected is not None:
                raise ValueError(
                    f"unsupported selected archive source type: {relative}",
                )


def _package_uses_stored_gzip(
    args: argparse.Namespace, project: Path, *, day0_all: bool,
) -> bool:
    """Return whether an included already-compressed payload forbids deflate.

    A gzip container with level-zero stored blocks preserves the established
    ``.tar.gz`` transport contract while avoiding minutes of futile deflate
    work for switch images, firmware, offline packages, and project ``.bin``
    images.
    """
    if args.include_images or args.include_apps or args.include_firmware:
        return True
    if getattr(args, "exclude_project_images", False):
        return False
    projects = (
        (item for item in DAY0.iterdir() if item.is_dir() and not item.is_symlink())
        if day0_all else (project,)
    )
    return any(
        any(
            candidate.is_file() and candidate.stat().st_size > 0
            for candidate in item.glob("*.bin")
        )
        for item in projects
    )


def _read_frozen_regular_bytes(
    path: Path, label: str, *, maximum_size: int = 4 * 1024 * 1024,
) -> bytes:
    """Read one local authority file from a single no-follow descriptor."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        before_path = path.lstat()
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"cannot open {label}: {exc}") from exc
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before_path.st_mode)
            or not stat.S_ISREG(before.st_mode)
            or before_path.st_nlink != 1
            or before.st_nlink != 1
            or (before_path.st_dev, before_path.st_ino)
            != (before.st_dev, before.st_ino)
            or before.st_size <= 0
            or before.st_size > maximum_size
        ):
            raise ValueError(f"{label} must be one bounded regular file")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 65536))
            if not chunk:
                raise ValueError(f"{label} changed while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ValueError(f"{label} grew while reading")
        after = os.fstat(descriptor)
        if (
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            != (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        ):
            raise ValueError(f"{label} changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def deployment_prewrite_guard_source(authority_manifest: Path) -> str:
    """Freeze the guard bytes and verify them against the release authority."""
    manifest_bytes = _read_frozen_regular_bytes(
        authority_manifest, "deployment source manifest",
    )
    try:
        payload = json.loads(manifest_bytes.decode("ascii"))
        records = payload["files"]
    except (UnicodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ValueError(f"deployment source manifest is invalid: {exc}") from exc
    matches = [
        record for record in records
        if isinstance(record, dict)
        and record.get("path") == "tools/deployment_prewrite_guard.py"
    ]
    if len(matches) != 1 or matches[0].get("type") != "file":
        raise ValueError("deployment source manifest does not bind the prewrite guard")
    source = _read_frozen_regular_bytes(
        DEPLOYMENT_PREWRITE_GUARD, "deployment prewrite guard",
    )
    if hashlib.sha256(source).hexdigest() != matches[0].get("sha256"):
        raise ValueError(
            "deployment prewrite guard changed after source manifest generation"
        )
    try:
        return source.decode("utf-8")
    except UnicodeError as exc:
        raise ValueError(f"deployment prewrite guard is not UTF-8: {exc}") from exc

RELATIONSHIP_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
DRAWING_NS = "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing"
VML_NS = "urn:schemas-microsoft-com:vml"


def write_deployment_source_manifest(destination: Path) -> Path:
    """Generate the local authority receipt that a remote image may verify.

    The remote overlay must never generate this receipt for itself: stale
    dynamically discovered source would otherwise become trusted at build
    time.  Both sync and tar call this helper before contacting the server.
    """
    if not DEPLOYMENT_SOURCE_MANIFEST_BUILDER.is_file():
        raise RuntimeError(
            f"deployment source manifest builder missing: "
            f"{DEPLOYMENT_SOURCE_MANIFEST_BUILDER}"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        [
            sys.executable, "-B", os.fspath(DEPLOYMENT_SOURCE_MANIFEST_BUILDER),
            "build-source-manifest", "--source-root", os.fspath(ROOT),
            "--manifest", os.fspath(destination),
        ],
        cwd=ROOT, capture_output=True, text=True, check=False,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    if result.returncode != 0:
        detail = str(result.stderr or result.stdout or "").strip()
        raise RuntimeError(
            "cannot generate local deployment source manifest"
            + (f": {detail}" if detail else f" (exit={result.returncode})")
        )
    try:
        metadata = destination.lstat()
    except OSError as exc:
        raise RuntimeError(f"deployment source manifest was not created: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size == 0:
        raise RuntimeError("deployment source manifest must be one non-empty regular file")
    return destination


def is_transport_archive_name(name: str) -> bool:
    return any(fnmatch.fnmatch(name, pattern) for pattern in (
        "http-air-simulation-*.tar.gz",
        "http-air-upload-*.tar.gz",
        "http-air-download-*.tar.gz",
        "*-????????-??????-upload.tar.gz",
        "*-????????-??????-download.tar.gz",
    ))


def is_project_load_record(path: PurePosixPath) -> bool:
    """Native invocation records stay on the management server, outside downloads."""
    parts = path.parts
    return (len(parts) >= 4 and parts[0] == "DAY0-Prepare"
            and parts[2:4] == ("99-output-ztp", "load-records"))


def classify_project_entry(relative: PurePosixPath | str) -> str:
    """Classify a path below one DAY0 project using the shared data contract."""
    path = PurePosixPath(relative)
    if not path.parts:
        return "project-root"
    if any(part == ".DS_Store" or part.startswith("._") for part in path.parts):
        return "metadata"
    if len(path.parts) == 1 and path.name in {
        REHYDRATE_RECEIPT_NAME,
        REHYDRATE_READY_NAME,
        REHYDRATE_COMMIT_NAME,
    }:
        return "metadata"
    if path.parts[0] == FINISHED_HISTORY_DIR_NAME:
        return "finished project history link"
    if path.parts[0] in PROJECT_LEGACY_DIRS:
        return "legacy"
    if path.name == MANAGEMENT_PUBKEY_MARKER:
        return "runtime-security"
    if is_transport_archive_name(path.name):
        return "transport-artifact"
    if path.parts[0].startswith(PROJECT_RESULT_PREFIX) or path.parts[0] in PROJECT_RESULT_DIRS:
        return "result-data"
    return "planning-input"


def project_directories() -> list[Path]:
    """Return real DAY0 project directories, excluding templates/tests/dumps."""
    selected: list[Path] = []
    for item in DAY0.iterdir():
        if (
            not item.is_dir() or item.is_symlink()
            or item.name in {"template", "tests", "test_cases", "dumps"}
            or item.name.startswith(".")
        ):
            continue
        # A visible but unfinished restore blocks an all-project archive;
        # omitting it would silently change the operator's requested set.
        require_project_eligible(item)
        if (item / "01-global.yaml").is_file() and (item / "02-devices_config.csv").is_file():
            selected.append(item)
    return sorted(selected)


ARCHIVAL_CORE_INPUTS: tuple[str, ...] = (
    "01-global.yaml", "02-devices_config.csv", "02-dhcp-subnet_config.csv",
)
ARCHIVAL_LINKABLE_CORE_INPUTS: frozenset[str] = frozenset({"02-devices_config.csv"})


def archive_project_directories() -> list[Path]:
    """Return eligible DAY0 project dirs for non-deployable archival download (including incomplete historical dirs)."""
    selected: list[Path] = []
    for item in DAY0.iterdir():
        if (
            not item.is_dir() or item.is_symlink()
            or item.name in {"template", "tests", "test_cases", "dumps"}
            or item.name.startswith(".")
        ):
            continue
        require_project_eligible(item)
        selected.append(item)
    return sorted(selected)


def missing_archive_project_core(project: Path) -> tuple[str, ...]:
    """Return absent core filenames; among core files ONLY 02-devices_config.csv may be a symlink to a non-empty regular file (R5)."""
    missing: list[str] = []
    flags = (os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    for name in ARCHIVAL_CORE_INPUTS:
        source = project / name
        try:
            metadata = source.lstat()
        except FileNotFoundError:
            missing.append(name)
            continue
        if stat.S_ISREG(metadata.st_mode):
            continue
        if stat.S_ISLNK(metadata.st_mode):
            if name not in ARCHIVAL_LINKABLE_CORE_INPUTS:
                raise ValueError(
                    f"historical project core is not a regular file (symlink forbidden for {name}): {source}"
                )
            try:
                real_path = source.resolve(strict=True)
                descriptor = os.open(real_path, flags)
            except (OSError, RuntimeError) as exc:
                raise ValueError(f"historical project core is not a regular file: {source}") from exc
            try:
                target_meta = os.fstat(descriptor)
                if not stat.S_ISREG(target_meta.st_mode) or target_meta.st_size == 0:
                    raise ValueError(f"historical project core is not a regular file: {source}")
            finally:
                os.close(descriptor)
            continue
        raise ValueError(f"historical project core is not a regular file: {source}")
    return tuple(missing)


def chown_staged_download_to_sudo_invoker(descriptor: int) -> bool:
    """When invoked via sudo as root with valid non-zero SUDO_UID/SUDO_GID, hand staged 0600 archive to invoker."""
    if os.geteuid() != 0:
        return False
    raw_uid = os.environ.get("SUDO_UID", "").strip()
    raw_gid = os.environ.get("SUDO_GID", "").strip()
    raw_user = os.environ.get("SUDO_USER", "").strip()
    if not raw_uid or not raw_gid or raw_user == "root":
        return False
    if not (raw_uid.isascii() and raw_uid.isdigit() and raw_gid.isascii() and raw_gid.isdigit()):
        return False
    sudo_uid = int(raw_uid, 10)
    sudo_gid = int(raw_gid, 10)
    if sudo_uid <= 0 or sudo_gid <= 0 or sudo_uid >= (1 << 31) or sudo_gid >= (1 << 31):
        return False
    if raw_user:
        try:
            import pwd

            pw_entry = pwd.getpwnam(raw_user)
        except (ImportError, KeyError):
            pass
        else:
            if pw_entry.pw_uid == 0 or pw_entry.pw_uid != sudo_uid:
                return False
    st_info = os.fstat(descriptor)
    if not stat.S_ISREG(st_info.st_mode) or st_info.st_nlink != 1:
        raise ValueError("staged download archive must be a single-link regular file")
    os.fchown(descriptor, sudo_uid, sudo_gid)
    return True


def inspect_archive_rehydration_limits(
    members: Iterable[tarfile.TarInfo],
    project_names: Iterable[str],
) -> dict[str, tuple[tuple[str, str], ...]]:
    """Inspect reopened tar members against import-from-download.py rules (FB7 B3)."""
    project_set = set(project_names)
    filtered: list[tuple[tarfile.TarInfo, str, str, str]] = []
    symlink_full_names: set[str] = set()

    for member in members:
        clean_name = member.name.removeprefix("./").rstrip("/")
        if not clean_name:
            continue
        parts = PurePosixPath(clean_name).parts
        if len(parts) < 3 or parts[0] != "DAY0-Prepare" or parts[1] not in project_set:
            continue
        proj_name = parts[1]
        rel_posix = PurePosixPath(*parts[2:])
        if classify_project_entry(rel_posix) in {
            "metadata", "legacy", "runtime-security", "transport-artifact",
            "finished project history link",
        }:
            continue
        if (
            member.issym()
            and parts[-1] == "latest"
            and any(part.startswith("99-output-") for part in parts)
        ):
            continue
        full_norm = f"DAY0-Prepare/{proj_name}/{rel_posix.as_posix()}"
        if member.issym():
            symlink_full_names.add(full_norm)
        filtered.append((member, proj_name, rel_posix.as_posix(), full_norm))

    by_project: dict[str, list[tuple[str, str]]] = {name: [] for name in project_set}
    seen_per_project: dict[str, set[str]] = {name: set() for name in project_set}

    for member, proj_name, rel_str, full_norm in filtered:
        reason: str | None = None
        if member.islnk():
            target_clean = member.linkname.removeprefix("./")
            proj_prefix = f"DAY0-Prepare/{proj_name}/"
            target_disp = (
                target_clean[len(proj_prefix):]
                if target_clean.startswith(proj_prefix)
                else target_clean
            )
            reason = f"硬链接 -> {target_disp}"
        elif member.issym():
            link_path = PurePosixPath(member.linkname)
            resolved_target = posixpath.normpath(
                posixpath.join(posixpath.dirname(full_norm), member.linkname)
            )
            if link_path.is_absolute():
                reason = f"绝对软链 -> {member.linkname}"
            elif not resolved_target.startswith(f"DAY0-Prepare/{proj_name}/"):
                reason = f"越界软链 -> {member.linkname}"
            elif resolved_target in symlink_full_names:
                reason = f"链式软链 -> {member.linkname}"
        elif (
            member.ischr()
            or member.isblk()
            or member.isfifo()
            or member.issparse()
            or not (member.isdir() or member.isfile())
        ):
            reason = "不支持的特殊文件成员"

        if reason is not None and rel_str not in seen_per_project[proj_name]:
            seen_per_project[proj_name].add(rel_str)
            by_project[proj_name].append((rel_str, reason))

    return {
        proj_name: tuple(items)
        for proj_name, items in by_project.items()
        if items
    }


def archive_project_linked_entries(
    project: Path, *, managed_pubkeys: set[Path] | None = None,
) -> tuple[str, ...]:
    """Return sorted top-level user symlinks inside *project* archived without materialization (R5)."""
    excluded_pubkeys = managed_pubkeys or set()
    linked: list[str] = []
    try:
        entries = sorted(os.scandir(project), key=lambda entry: entry.name)
    except OSError:
        return ()
    with_entries = entries
    for entry in with_entries:
        if not entry.is_symlink():
            continue
        entry_path = project / entry.name
        if entry_path in excluded_pubkeys:
            continue
        rel_project = PurePosixPath(entry.name)
        if classify_project_entry(rel_project) in {
            "metadata", "legacy", "runtime-security", "transport-artifact",
            "finished project history link",
        }:
            continue
        if transfer_exclude_reason(PurePosixPath("DAY0-Prepare", project.name, entry.name)):
            continue
        linked.append(entry.name)
    return tuple(linked)


ARCHIVE_ALLOWED_ROOT_LINK_PATTERNS: tuple[str, ...] = (
    "02-devices_config.csv",
    "ib.csv",
    "nvsw.csv",
    "04-device-aliases.csv",
    "04-host-interfaces.csv",
    "04-air-mini-devices.txt",
    "*.pub",
    "p2p.xlsx",
    "*[Pp]2[Pp]*.xlsx",
)
ARCHIVE_ALLOWED_SUBDIR_SUFFIXES: dict[str, frozenset[str]] = {
    "fabricstudio": frozenset({".yaml", ".yml", ".xlsx", ".json", ".ini"}),
    "import-configs": frozenset({".yaml", ".yml"}),
}


def is_allowed_project_input_link_path(relative: PurePosixPath | str) -> bool:
    """Return True when *relative* names a project input eligible for external-symlink materialization."""
    rel = PurePosixPath(relative)
    parts = rel.parts
    if not parts or any(p in {"", ".", ".."} for p in parts):
        return False
    if len(parts) == 1:
        name = parts[0]
        if name in {"01-global.yaml", "02-dhcp-subnet_config.csv", MANAGEMENT_PUBKEY_MARKER}:
            return False
        return any(fnmatch.fnmatchcase(name, pat) for pat in ARCHIVE_ALLOWED_ROOT_LINK_PATTERNS)
    top = parts[0]
    if top == "p2p" and len(parts) == 2:
        return rel.suffix.casefold() == ".xlsx"
    if top == "p2p-rules" and len(parts) == 2:
        return parts[1] in PROJECT_P2P_RULE_UPLOAD_NAMES or parts[1] == "cvt-template.xlsx"
    if top in ARCHIVE_ALLOWED_SUBDIR_SUFFIXES:
        return rel.suffix.casefold() in ARCHIVE_ALLOWED_SUBDIR_SUFFIXES[top]
    return False


def format_archive_rehydration_notices(
    project: Path,
    *,
    missing_core: tuple[str, ...],
    linked_entries: tuple[str, ...] = (),
    rehydrate_issues: tuple[tuple[str, str], ...] = (),
    materialized_links: tuple[str, ...] = (),
) -> tuple[str, ...]:
    """Format per-project rehydration/import limitation notices for download archives (R5 + FB7 B3 + REQ22-B)."""
    notices: list[str] = []
    if materialized_links:
        notices.append(
            f"[REHYDRATE-LIMIT] {project.name} 已物化允许的项目输入外链（{', '.join(materialized_links)} -> symlink-manifest.json）："
            "经 import-from-download.py 导回时恢复为普通文件而非原始外部软链。"
        )
    if rehydrate_issues:
        rendered_items = [f"{rel_path}（{reason}）" for rel_path, reason in rehydrate_issues]
        notices.append(
            f"[REHYDRATE-LIMIT] {project.name} 含受限归档成员（{', '.join(rendered_items)}）："
            "历史下载归档保留原符号链接/硬链接形态，不可直接经 import-from-download.py 导回，请先手工解压核对。"
        )
    elif linked_entries:
        notices.append(
            f"[REHYDRATE-LIMIT] {project.name} 含未物化软链项（{', '.join(linked_entries)}）："
            "历史下载归档保留原符号链接，不可直接经 import-from-download.py 导回，请先手工解压核对。"
        )
    if missing_core:
        notices.append(
            f"[REHYDRATE-LIMIT] {project.name} 含残缺核心项（缺失 {', '.join(missing_core)}）："
            "仅作历史留档，不可直接经 import-from-download.py 导回为完整项目。"
        )
    return tuple(notices)


def setup_managed_links() -> set[str]:
    """Return the setup-managed link names packaging and sync exclude.

    Derived from tools/project_contract.py's link table, never from the
    manifest body (R-016 v1.1 §7, R16-14): every table row, the shared
    section and the tracked bridges by name, and the dynamic families
    (per-key public-key links, shared images, optimize samples) and the
    retired links older setups left behind as found now.
    """
    reserved = ROOT / RESERVED_UPGRADE_GLOBAL_ALIAS
    try:
        info = reserved.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISLNK(info.st_mode):
            raise ValueError("reserved upgrade global must be a setup-managed symlink")
    names = [row.path for row in (*SETUP_LINK_SPECS, *SHARED_LINK_SPECS)]
    names += [*TRACKED_SETUP_BRIDGES, *setup_dynamic_link_patterns()]
    result = {name for name in names if "*" not in name}
    for pattern in (name for name in names if "*" in name):
        result.update(
            path.relative_to(ROOT).as_posix()
            for path in ROOT.glob(pattern) if path.is_symlink()
        )
    result.update(name for name in RETIRED_SETUP_LINKS if (ROOT / name).is_symlink())
    for pf_path in ROOT.glob("**/project-files"):
        if pf_path.is_symlink():
            result.add(pf_path.relative_to(ROOT).as_posix())
    # A custom common.mgmt.ztp.ztp_url_prefix is published by load as a
    # host-owned symlink.  Validate its ownership marker on every call so
    # this management-server runtime path is never packaged or synced.
    prefix_link = ztp_prefix_publication_relative(ROOT.resolve())
    if prefix_link is not None:
        result.add(prefix_link.as_posix())
    return result


def managed_pubkey_paths(projects: list[Path]) -> set[Path]:
    """Return runtime-injected public keys that must never enter an archive."""
    paths: set[Path] = set()
    for project in projects:
        marker = project / MANAGEMENT_PUBKEY_MARKER
        if not marker.is_file():
            continue
        for line in marker.read_text(encoding="utf-8", errors="replace").splitlines():
            name = line.strip()
            if name.endswith(".pub") and Path(name).name == name:
                paths.add(project / name)
    return paths


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class ProjectInputLink:
    """One user input link of a project root, resolved and read once (R-014 第 3 条)."""

    def __init__(self, name: str, link: str, real_path: Path, payload: bytes):
        self.name = name
        self.link = link
        self.real_path = real_path
        self.payload = payload
        self.sha256 = hashlib.sha256(payload).hexdigest()


def read_project_input_links(
    project: Path, *, maximum_size: int | None = None,
) -> tuple[ProjectInputLink, ...]:
    """Resolve each PROJECT_MATERIALIZED_INPUTS link once and read its real file.

    The entry check of setup, packaging and sync: a target must exist and be a
    non-empty regular file.  Later readers use these bytes or the resolved
    path; downstream O_NOFOLLOW readers are not relaxed one by one.
    """
    result = []
    for name in sorted(os.listdir(project)):
        path = project / name
        if not path.is_symlink() or not any(
            fnmatch.fnmatchcase(name, pattern) for pattern in PROJECT_MATERIALIZED_INPUTS
        ):
            continue
        link = os.readlink(path)
        try:
            real_path = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"项目输入链接的目标不存在：{name} -> {link}") from exc
        flags = (os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                 | getattr(os, "O_CLOEXEC", 0))
        try:
            descriptor = os.open(real_path, flags)
        except OSError as exc:
            raise ValueError(f"项目输入链接的目标无法读取：{name} -> {real_path}：{exc}") from exc
        try:
            metadata = os.fstat(descriptor)
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_size == 0
                    or (maximum_size is not None and metadata.st_size > maximum_size)):
                raise ValueError(
                    f"项目输入链接必须指向大小受限的非空普通文件：{name} -> {real_path}"
                )
            chunks = []
            remaining = metadata.st_size
            while remaining:
                chunk = os.read(descriptor, min(remaining, 65536))
                if not chunk:
                    raise ValueError(f"项目输入链接的目标在读取中变化：{name} -> {real_path}")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise ValueError(f"项目输入链接的目标在读取中变化：{name} -> {real_path}")
        finally:
            os.close(descriptor)
        result.append(ProjectInputLink(name, link, real_path, b"".join(chunks)))
    return tuple(result)


def select_upload_p2p(project: Path) -> Path:
    """Bind the setup-selected workbook, never discover a fallback.

    p2p.xlsx names a real root or p2p/<workbook> workbook; both are packaged as a root file.
    """
    project = project.resolve()
    canonical = project / "p2p.xlsx"
    if not canonical.is_symlink():
        raise ValueError(f"upload requires setup-selected p2p.xlsx symlink: {canonical}")
    link_target = os.readlink(canonical)
    raw_parts = PurePosixPath(link_target).parts
    normalized_target = (
        f"p2p/{raw_parts[1]}"
        if (
            not os.path.isabs(link_target)
            and "\\" not in link_target
            and len(raw_parts) == 2
            and raw_parts[0] == "p2p"
            and raw_parts[1] not in {".", ".."}
        )
        else link_target
    )
    try:
        selected = select_project_p2p_source(project, normalized_target)
        snapshot = p2p_source_snapshot(project, selected)
    except P2PSelectionError as exc:
        raise ValueError(f"p2p.xlsx target is not a nonempty regular root XLSX: {link_target}: {exc}") from exc
    if selected.suffix.casefold() != ".xlsx" or not zipfile.is_zipfile(selected):
        raise ValueError(f"selected P2P input is not a valid XLSX: {selected}")
    with zipfile.ZipFile(selected) as archive:
        if archive.testzip() is not None or "xl/workbook.xml" not in archive.namelist():
            raise ValueError(f"selected P2P XLSX is corrupt or incomplete: {selected}")
    try:
        assert_p2p_source_snapshot(project, selected, snapshot)
    except P2PSelectionError as exc:
        raise ValueError(str(exc)) from exc
    return selected


def optional_air_topology_policy(project: Path) -> Path | None:
    """Return the optional deployable AIR policy without following aliases."""
    policy = project / AIR_TOPOLOGY_POLICY_NAME
    try:
        mode = policy.lstat().st_mode
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f"cannot inspect {AIR_TOPOLOGY_POLICY_NAME}: {exc}") from exc
    if not stat.S_ISREG(mode):
        raise ValueError(
            f"{AIR_TOPOLOGY_POLICY_NAME} must be a regular file: {policy}"
        )
    return policy


def optional_mini_air_devices(project: Path) -> Path | None:
    """Return the optional canonical mini AIR list without following aliases."""
    devices = project / MINI_AIR_DEVICES_NAME
    try:
        metadata = devices.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f"cannot inspect {MINI_AIR_DEVICES_NAME}: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError(
            f"{MINI_AIR_DEVICES_NAME} must be a single-link regular file: {devices}"
        )
    if metadata.st_size == 0:
        raise ValueError(f"{MINI_AIR_DEVICES_NAME} must not be empty: {devices}")
    return devices


def _relationship_owner(name: str) -> str:
    """Map an OPC ``_rels/<part>.rels`` name to the owning part."""
    path = PurePosixPath(name)
    if path.parent.name != "_rels" or not path.name.endswith(".rels"):
        raise ValueError(f"unsupported XLSX relationship path: {name}")
    return (path.parent.parent / path.name.removesuffix(".rels")).as_posix()


def _has_relationship_id(element: ET.Element, relationship_ids: set[str]) -> bool:
    relationship_prefix = "{" + OFFICE_REL_NS + "}"
    return any(
        key.startswith(relationship_prefix) and value in relationship_ids
        for node in element.iter() for key, value in node.attrib.items()
    )


def _remove_image_nodes(owner_name: str, payload: bytes, relationship_ids: set[str]) -> tuple[bytes, int]:
    """Remove drawing anchors/VML shapes that reference deleted images."""
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as exc:
        raise ValueError(f"cannot parse XLSX drawing part {owner_name}: {exc}") from exc
    removed = 0
    if owner_name.startswith("xl/drawings/") and owner_name.endswith(".xml"):
        allowed = {
            f"{{{DRAWING_NS}}}oneCellAnchor",
            f"{{{DRAWING_NS}}}twoCellAnchor",
            f"{{{DRAWING_NS}}}absoluteAnchor",
        }
        for child in list(root):
            if child.tag in allowed and _has_relationship_id(child, relationship_ids):
                root.remove(child)
                removed += 1
    elif owner_name.endswith(".vml"):
        shape_tag = f"{{{VML_NS}}}shape"
        for parent in root.iter():
            for child in list(parent):
                if child.tag == shape_tag and _has_relationship_id(child, relationship_ids):
                    parent.remove(child)
                    removed += 1
    else:
        raise ValueError(
            "XLSX image relationship belongs to an unsupported part; "
            f"refusing to create a broken workbook: {owner_name}"
        )
    if removed == 0:
        raise ValueError(
            f"XLSX image relationships are not referenced by removable nodes: {owner_name}"
        )
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), removed


def strip_xlsx_images(source: Path, destination: Path) -> dict[str, int]:
    """Write an image-free XLSX copy without modifying *source*.

    Image payloads, their OPC relationships, and the corresponding spreadsheet
    drawing anchors are removed together.  Unsupported image owners fail closed
    instead of producing a workbook with dangling relationships.
    """
    source = source.resolve(strict=True)
    source_digest = sha256(source)
    transformed: dict[str, bytes] = {}
    image_files: set[str] = set()
    removed_relationships = 0
    removed_nodes = 0
    with zipfile.ZipFile(source, "r") as input_archive:
        names = input_archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError(f"XLSX contains duplicate ZIP members: {source}")
        if input_archive.testzip() is not None or "xl/workbook.xml" not in names:
            raise ValueError(f"XLSX is corrupt or missing xl/workbook.xml: {source}")
        image_files = {name for name in names if name.startswith("xl/media/") and not name.endswith("/")}
        for relation_name in (name for name in names if name.endswith(".rels")):
            payload = input_archive.read(relation_name)
            try:
                root = ET.fromstring(payload)
            except ET.ParseError as exc:
                raise ValueError(f"cannot parse XLSX relationships {relation_name}: {exc}") from exc
            removed_ids: set[str] = set()
            for relationship in list(root):
                rel_type = relationship.attrib.get("Type", "")
                target = relationship.attrib.get("Target", "")
                owner = _relationship_owner(relation_name)
                resolved_target = posixpath.normpath(
                    posixpath.join(posixpath.dirname(owner), target)
                )
                if rel_type.endswith("/image") or resolved_target.startswith("xl/media/"):
                    rel_id = relationship.attrib.get("Id")
                    if not rel_id:
                        raise ValueError(f"image relationship has no Id: {relation_name}")
                    removed_ids.add(rel_id)
                    root.remove(relationship)
            if not removed_ids:
                continue
            removed_relationships += len(removed_ids)
            owner_name = _relationship_owner(relation_name)
            if owner_name not in names:
                raise ValueError(f"XLSX image relationship owner is missing: {owner_name}")
            owner_payload, count = _remove_image_nodes(
                owner_name, input_archive.read(owner_name), removed_ids,
            )
            if owner_name in transformed:
                raise ValueError(f"multiple image relationship parts target one owner: {owner_name}")
            transformed[owner_name] = owner_payload
            transformed[relation_name] = ET.tostring(
                root, encoding="utf-8", xml_declaration=True,
            )
            removed_nodes += count

        destination.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(destination, "w", allowZip64=True) as output_archive:
            for info in input_archive.infolist():
                if info.filename in image_files:
                    continue
                output_archive.writestr(info, transformed.get(info.filename, input_archive.read(info.filename)))
    destination.chmod(0o600)

    if sha256(source) != source_digest:
        raise RuntimeError(f"source P2P workbook changed while packaging: {source}")
    with zipfile.ZipFile(destination, "r") as verification:
        bad = verification.testzip()
        if bad is not None:
            raise RuntimeError(f"image-free P2P workbook failed ZIP verification at {bad}")
        if "xl/workbook.xml" not in verification.namelist():
            raise RuntimeError("image-free P2P workbook is missing xl/workbook.xml")
        if any(name.startswith("xl/media/") for name in verification.namelist()):
            raise RuntimeError("image-free P2P workbook still contains xl/media entries")
        for name in (item for item in verification.namelist() if item.endswith(".rels")):
            root = ET.fromstring(verification.read(name))
            if any(child.attrib.get("Type", "").endswith("/image") for child in root):
                raise RuntimeError(f"image-free P2P workbook still contains image relationships: {name}")
    return {
        "images": len(image_files),
        "relationships": removed_relationships,
        "drawing_nodes": removed_nodes,
        "source_size": source.stat().st_size,
        "output_size": destination.stat().st_size,
    }


def active_project() -> Path | None:
    """The project DAY0-Prepare/activate-project selects (R-016 §5.1); None without a pointer.

    An invalid pointer raises project_contract.ActiveProjectPointerError, a ValueError naming the reason.
    """
    return active_project_dir(ROOT)


def resolve_project(value: str | None, *, archival: bool = False) -> Path:
    if value:
        project = Path(value).expanduser()
        if not project.is_absolute():
            direct = (ROOT / project).resolve()
            project = direct if direct.is_dir() else (DAY0 / project).resolve()
        else:
            project = project.resolve()
    else:
        project = active_project()
        if project is None:
            candidates = (
                archive_project_directories() if archival else project_directories()
            )
            if len(candidates) != 1:
                names = ", ".join(item.name for item in candidates) or "none"
                raise ValueError(
                    "cannot determine the project without an active project "
                    f"(DAY0-Prepare/activate-project); use --project (candidates: {names})"
                )
            project = candidates[0]
    try:
        project.relative_to(DAY0.resolve())
    except ValueError as exc:
        raise ValueError(f"project must be under {DAY0}: {project}") from exc
    if not project.is_dir() or project == DAY0:
        raise ValueError(f"deployment project does not exist: {project}")
    require_project_eligible(project)
    return project


def directory_size(root: Path) -> int:
    """Sum ordinary regular bytes without traversing the reserved root."""
    root = root if root.is_absolute() else Path.cwd() / root
    def private_workspace_path(path: Path) -> bool:
        try:
            relative = path.relative_to(ROOT)
        except ValueError:
            return False
        return _excluded_workspace_slot(relative)

    if private_workspace_path(root):
        return 0
    def scan_error(error: OSError) -> None:
        if not isinstance(error, PermissionError):
            raise error

    total = 0
    for directory, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=scan_error,
    ):
        parent = Path(directory)
        dirnames[:] = [
            name for name in dirnames
            if not private_workspace_path(parent / name)
        ]
        for name in filenames:
            path = parent / name
            if private_workspace_path(path):
                continue
            try:
                if path.is_file() and not path.is_symlink():
                    total += path.stat().st_size
            except OSError:
                pass
    return total


def deployment_archive_source_paths(source_root: Path) -> tuple[str, ...]:
    """Return deployable source paths selected specifically by archive policy."""
    try:
        root = source_root.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"cannot inspect archive source root: {exc}") from exc
    selected: set[str] = set()
    tools_root = root / "tools"
    if not tools_root.is_dir():
        raise ValueError("archive source tree is incomplete: tools")
    for candidate in tools_root.rglob("*"):
        if not candidate.is_file() or candidate.is_symlink():
            continue
        relative = candidate.relative_to(root)
        if transfer_exclude_reason(relative) is None and (
            is_tools_deployable_file(relative)
            or relative.as_posix() == "tools/os-image-sources.json"
        ):
            selected.add(relative.as_posix())
    return tuple(sorted(selected))


class PackageFilter:
    def __init__(
        self,
        project: Path,
        output: Path,
        *,
        include_images: bool,
        include_apps: bool,
        apps_platform: str | None = None,
        apps_platforms: set[str] | None = None,
        include_firmware: bool,
        max_file_size: int,
        day0_all: bool = True,
        selected_p2p_relative: PurePosixPath | None = None,
        selected_p2p_by_project: dict[str, Path] | None = None,
        exclude_project_images: bool = False,
        artifact_kind: str = "upload",
        runtime: str | None = None,
    ) -> None:
        self.project_rel = project.relative_to(ROOT).as_posix()
        self.output = output.resolve()
        self.excluded_paths = {self.output}
        self.include_images = include_images
        self.include_apps = include_apps
        self.apps_platforms = set(apps_platforms or ())
        if apps_platform:
            self.apps_platforms.add(apps_platform)
        self.include_firmware = include_firmware
        self.max_file_size = max_file_size
        self.day0_all = day0_all
        self.selected_p2p_relative = selected_p2p_relative
        self.selected_p2p_by_project = selected_p2p_by_project or {}
        self.exclude_project_images = exclude_project_images
        self.artifact_kind = artifact_kind
        self.project_rule_upload_names = PROJECT_P2P_RULE_UPLOAD_NAMES
        if artifact_kind == "upload" and runtime == "native" and not day0_all:
            self.project_rule_upload_names = self.project_rule_upload_names | {"cvt-template.xlsx"}
        projects = (
            (archive_project_directories() if artifact_kind == "download" else project_directories())
            if day0_all else [project]
        )
        self.managed_pubkeys = {
            item.relative_to(ROOT).as_posix()
            for item in managed_pubkey_paths(projects)
        }
        self.runtime_setup_links = setup_managed_links()
        self.excluded_files = 0
        self.excluded_bytes = 0
        self.reasons: dict[str, int] = {}

    def reject(self, info: tarfile.TarInfo, reason: str) -> None:
        self.excluded_files += 1 if info.isfile() else 0
        self.excluded_bytes += info.size if info.isfile() else 0
        self.reasons[reason] = self.reasons.get(reason, 0) + 1

    def _selected_project_p2p_rule_suffix(self, path: PurePosixPath) -> tuple[str, ...] | None:
        parts = path.parts
        if (
            self.day0_all or len(parts) < 3 or parts[0] != "DAY0-Prepare"
            or parts[1] in {"template", "tests", "test_cases", "dumps", "activate-project"}
            or "/".join(parts[:2]) != self.project_rel or parts[2] != "p2p-rules"
        ):
            return None
        return parts[3:]

    def __call__(self, info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        name = info.name.removeprefix("./")
        path = PurePosixPath(name)
        parts = path.parts
        if parts[:1] == (NATIVE_UPLOAD_PROVENANCE_NAME,):
            self.reject(info, "release-generated native source provenance slot")
            return None
        if is_private_b_primary_escrow_path(path):
            self.reject(info, PRIVATE_B_PRIMARY_ESCROW_EXCLUDE_REASON)
            return None
        if fnmatch.fnmatchcase(name, "**/project-files") or "project-files" in parts:
            self.reject(info, "project-files runtime link")
            return None
        source_path = ROOT / name

        if name == RESERVED_UPGRADE_GLOBAL_ALIAS and not info.issym():
            raise ValueError("reserved upgrade global cannot be packaged as code")

        try:
            if source_path.resolve() in self.excluded_paths:
                self.reject(info, "output archive")
                return None
        except OSError:
            pass

        if not name:
            return info

        disposition = path_disposition(path)
        if disposition != "production":
            self.reject(
                info,
                "reference-only input"
                if disposition == "reference-only"
                else "test/development data",
            )
            return None

        if path == DEPLOYMENT_SOURCE_MANIFEST_RELATIVE:
            # A possibly stale worktree copy is never authoritative.  The
            # freshly generated local receipt is injected exactly once below.
            self.reject(info, "generated deployment source manifest")
            return None

        if (
            self.artifact_kind != "upload"
            and path in DEPLOYMENT_AUTHORITY_RELATIVES
        ):
            self.reject(info, "deployment authority reserved for upload")
            return None

        if not self.day0_all and (
            path.suffix.casefold() == ".md"
            or path.name.casefold().startswith("readme")
            or path.name == "USER_MANUAL.md"
        ):
            self.reject(info, "documentation not consumed at runtime")
            return None
        if not self.day0_all and name == ".deployment.lock":
            self.reject(info, "host runtime lock")
            return None
        if path == CONTAINER_TOPLEVEL_LOCK_RELATIVE:
            if info.isfile() and 0 < info.size <= 64 * 1024:
                return info
            self.reject(info, "unsafe container top-level lock")
            return None
        if path.suffix.casefold() == ".lock":
            self.reject(info, "host runtime lock")
            return None

        # Apply the shared metadata/development boundary before any subtree
        # allowlist returns early. In particular, deployable tool subtrees
        # must never carry a nested .git/.codex/.agents/Codex scratch tree.
        if self.artifact_kind == "download" and is_project_load_record(path):
            self.reject(info, "private native load records")
            return None
        shared_reason = transfer_exclude_reason(path)
        if shared_reason:
            self.reject(info, shared_reason)
            return None

        if (
            self.artifact_kind != "download"
            and len(parts) >= 3 and parts[0] == "DAY0-Prepare"
            and parts[1] not in {"template", "tests", "test_cases"}
            and (parts[2] == "p2p" or (len(parts) == 3 and path.suffix.casefold() == ".xlsx"))
        ):
            # A release carries only the image-free selected real workbook,
            # injected after traversal. No alternate workbook, canonical link,
            # retired p2p/ tree or unrelated spreadsheet is a runtime input.
            self.reject(info, "P2P source replaced by selected image-free workbook")
            return None

        # tools/ normally contributes only top-level runtime source files.
        # README files are excluded by the shared transfer contract.
        # DEPLOYABLE_TOOL_SUBTREES are the exception because the Ethernet and
        # IB post-collect run them on the management server (I-034).  Keep
        # their code and listed data files (is_tools_deployable_file), but
        # never package node_modules, setup links, or generated reports.
        if parts and parts[0] == "tools":
            if name == "tools":
                return info
            if len(parts) >= 2 and parts[1] in DEPLOYABLE_TOOL_SUBTREES:
                if len(parts) == 2 and info.isdir():
                    return info
                if any(part in {"node_modules", "99-output-p2p", "99-output-monitor"}
                       for part in parts[2:]):
                    self.reject(info, "analyzer runtime/output")
                    return None
                if info.isdir() or (info.isfile() and is_tools_deployable_file(path)):
                    return info
                self.reject(info, "non-deployable analyzer content")
                return None
            if len(parts) == 2 and info.isfile() and (
                is_tools_deployable_file(path)
                or path.as_posix() == "tools/os-image-sources.json"
            ):
                return info
            self.reject(info, "non-deployable tools content")
            return None

        if name in {
            "ztp/ztp-bootstrap_oob.sh",
            "ztp/ztp-bootstrap_oobofoob.sh",
            "ztp/ztp.json",
        }:
            self.reject(info, "load-rendered ZTP runtime")
            return None

        # Manual planning-file copies are useful in a downloaded project
        # archive, but are not inputs consumed by a management-server deploy.
        if not self.day0_all and is_manual_backup_name(path.name):
            self.reject(info, "manual project backup")
            return None

        if name in self.managed_pubkeys:
            self.reject(info, "management-server public key")
            return None

        if info.issym() and name in self.runtime_setup_links:
            self.reject(info, "setup-managed runtime link")
            return None

        # DAY0-Prepare is the download/archive data boundary. Keep complete
        # project history and internal result links, but omit rebuildable
        # 99-output-*/latest control links so a live writer cannot publish a
        # target that was not fully captured in the archive.
        if self.day0_all and (name == "DAY0-Prepare" or name.startswith("DAY0-Prepare/")):
            if name == "DAY0-Prepare/dumps" or name.startswith("DAY0-Prepare/dumps/"):
                self.reject(info, "transport archive directory")
                return None
            if classify_project_entry(PurePosixPath(name).name) in {
                "metadata", "runtime-security", "transport-artifact",
                "finished project history link",
            }:
                self.reject(info, "project metadata/transport artifact")
                return None
            if (info.issym() and path.name == "latest"
                    and any(part.startswith("99-output-") for part in parts)):
                self.reject(info, "rebuildable latest link")
                return None
            return info

        if name == "package-imports" or name.startswith("package-imports/"):
            self.reject(info, "local package import review")
            return None
        if path.name.endswith(".bak"):
            self.reject(info, "cache/backup file")
            return None
        if is_transport_archive_name(path.name):
            self.reject(info, "previous package")
            return None

        if name == "ztp/.setup_manifest":
            self.reject(info, "host-specific setup manifest")
            return None
        if name == "ztp/old" or name.startswith("ztp/old/"):
            self.reject(info, "legacy ZTP tree")
            return None
        if name == "ztp/optimize" or name.startswith("ztp/optimize/"):
            # optimize is production code, but its *-sample directories,
            # reports and issue-tracker material are runtime/development data.
            # Keep production Python/Shell source while omitting tests and
            # non-code/runtime data through the shared exclusion contract.
            optimize_parts = parts[2:]
            if (
                any(part.casefold().endswith("-sample") for part in optimize_parts)
                or (optimize_parts and optimize_parts[0] == "issue-tracker")
            ):
                self.reject(info, "optimize non-code/runtime data")
                return None
            if info.isdir() or (
                info.isfile() and path.suffix.casefold() in {".py", ".sh"}
            ):
                return info
            self.reject(info, "optimize non-code/runtime data")
            return None
        if (
            name in {"test", "tests", "test_cases"}
            or name.startswith(("test/", "tests/", "test_cases/"))
        ):
            self.reject(info, "local integration artifact")
            return None
        if name == "monitor/monitor.html":
            self.reject(info, "generated monitor page")
            return None
        if path.name in {"cronjob.log", "generate-monitor.log"}:
            self.reject(info, "runtime monitor log")
            return None
        if not self.include_apps and (name == "apps" or name.startswith("apps/")):
            if name != "apps":
                self.reject(info, "offline APT cache")
                return None
        if self.include_apps and self.apps_platforms and name.startswith("apps/"):
            selected_paths = [
                PurePosixPath("apps") / platform
                for platform in self.apps_platforms
            ]
            if not any(
                parts == ("apps",)
                or parts == selected.parts[:len(parts)]
                or parts[:len(selected.parts)] == selected.parts
                for selected in selected_paths
            ):
                self.reject(info, "other OS/architecture APT cache")
                return None
        if not self.include_images and (
            name.startswith("image/") or name.startswith("ztp/image/")
        ):
            self.reject(info, "switch image")
            return None
        if not self.include_firmware and name.startswith("firmware/"):
            self.reject(info, "firmware payload")
            return None

        large_sample_prefixes = (
            "ztp/config/nvos/template/P2P/ibdiagnet-analyze-tool/test-results/",
        )
        if name.startswith(large_sample_prefixes):
            self.reject(info, "analysis sample/result")
            return None
        if name.startswith("infra/logs/") or name.startswith("infra/collected/"):
            self.reject(info, "infra runtime output")
            return None

        # Upload packages are executable deployment inputs, not workstation
        # archives.  Exclude bulky reference captures from otherwise deployable
        # code trees; source/template formats continue through. README files
        # have already been rejected by the shared transfer contract.
        if (
            not self.day0_all and parts and parts[0] in CODE_TREE_NAMES
            and (
                ".claude" in parts
                or path.suffix.casefold() in {".docx", ".pdf", ".xlsx"}
                or (
                    path.suffix.casefold() == ".log"
                    and name.startswith("infiniband/bringup/ndr/")
                )
            )
        ):
            self.reject(info, "non-code reference artifact")
            return None

        # Upload/deployment packages retain only the selected DAY0 project and
        # omit every generated 99-output-* payload. Download/archive packages returned above
        # before reaching these rules and therefore keep the complete DAY0 tree.
        if len(parts) == 2 and parts[0] == "DAY0-Prepare" and info.isdir():
            candidate = "/".join(parts[:2])
            project_name = parts[1]
            if (
                project_name not in {"template", "tests", "test_cases"}
                and candidate != self.project_rel
            ):
                self.reject(info, "other deployment project")
                return None

        # Topology analyzers create convenience symlinks in 99-output-p2p that
        # point back into monitor history.  Upload packages deliberately omit
        # that history, so retaining these links would create guaranteed broken
        # paths on the management server.  Reports and generated files remain.
        if (
            not self.day0_all and info.issym()
            and name.startswith(f"{self.project_rel}/99-output-p2p/")
        ):
            self.reject(info, "runtime topology input link")
            return None

        project_parts = PurePosixPath(self.project_rel).parts
        project_relative = PurePosixPath(*parts[len(project_parts):])
        if (
            len(parts) > len(project_parts) + 1
            and parts[:len(project_parts)] == project_parts
            and classify_project_entry(project_relative) == "result-data"
        ):
            self.reject(info, "runtime/historical project output")
            return None
        if (
            parts[:len(project_parts)] == project_parts
            and classify_project_entry(project_relative) in {
                "metadata", "legacy", "runtime-security", "transport-artifact",
                "finished project history link",
            }
        ):
            self.reject(info, "non-deployable project entry")
            return None

        # A deploy upload keeps only files consumed by setup/load.  Arbitrary
        # planning attachments and alternate XLSX workbooks do not belong on
        # the management server.  The selected P2P workbook is injected later
        # as an image-free temporary copy at its original project path.
        selected_project_entry = not self.day0_all and parts[:len(project_parts)] == project_parts
        rule_parts = self._selected_project_p2p_rule_suffix(path)
        if rule_parts is not None:
            canonical_header = (
                name == path.as_posix()
                and not info.linkname and not info.issparse() and not info.pax_headers
            )
            if canonical_header and not rule_parts and info.type == tarfile.DIRTYPE:
                return info
            if (
                not canonical_header or len(rule_parts) != 1
                or rule_parts[0] not in self.project_rule_upload_names
                or info.type != tarfile.REGTYPE
                or project_relative == self.selected_p2p_relative
            ):
                self.reject(info, "non-deployable project P2P rule entry")
                return None
            # Admitted rules still go through the generic size limit below.
        elif selected_project_entry:
            if info.isdir():
                return info
            if info.issym():
                self.reject(info, "non-deployable project link")
                return None
            if project_relative == self.selected_p2p_relative:
                self.reject(info, "P2P source replaced without images")
                return None
            if len(project_relative.parts) == 1:
                filename = project_relative.name
                if (
                    filename in PROJECT_DEPLOYMENT_INPUTS
                    or filename == AIR_TOPOLOGY_POLICY_NAME
                    or filename == MINI_AIR_DEVICES_NAME
                    # A user's own regular ib.csv (WP-12); link forms were rejected above and are
                    # injected as regular files by create_package.
                    or any(fnmatch.fnmatchcase(filename, pattern)
                           for pattern in PROJECT_MATERIALIZED_INPUTS)
                ):
                    return info
                if filename.casefold().endswith(".pub"):
                    return info
                if filename.casefold().endswith(".bin"):
                    if self.exclude_project_images:
                        self.reject(info, "shared switch image externalized")
                        return None
                    return info
            self.reject(info, "unused project planning attachment")
            return None

        explicitly_included_large_tree = (
            self.include_apps and name.startswith("apps/")
        ) or (
            self.include_images
            and (name.startswith("image/") or name.startswith("ztp/image/"))
        ) or (
            self.include_firmware and name.startswith("firmware/")
        )
        if (
            info.isfile() and self.max_file_size > 0
            and info.size > self.max_file_size
            and not explicitly_included_large_tree
        ):
            self.reject(info, "generic large file")
            return None
        return info


def _normalized_archive_parts(path: PurePosixPath) -> tuple[str, ...] | None:
    """Lexically normalize one archive path, returning None on root escape."""
    normalized: list[str] = []
    for part in path.parts:
        if part in {"", "."}:
            continue
        if part == "..":
            if not normalized:
                return None
            normalized.pop()
        else:
            normalized.append(part)
    return tuple(normalized)


def validate_deployment_archive_members(members: list[tarfile.TarInfo]) -> None:
    """Reject payloads that root extraction must never be asked to consume."""
    seen: set[tuple[str, ...]] = set()
    for member in members:
        member_path = PurePosixPath(member.name)
        if member_path.is_absolute() or ".." in member_path.parts:
            raise RuntimeError(f"unsafe archive member path: {member.name!r}")
        normalized = _normalized_archive_parts(member_path)
        if not normalized:
            raise RuntimeError(f"empty archive member path: {member.name!r}")
        if normalized in seen:
            raise RuntimeError(f"duplicate archive member path: {member.name!r}")
        seen.add(normalized)
        if not (member.isdir() or member.isfile() or member.issym()):
            raise RuntimeError(
                f"unsupported archive member type: {member.name!r}"
            )
        if not member.issym():
            continue
        target = PurePosixPath(member.linkname)
        if not member.linkname or target.is_absolute():
            raise RuntimeError(
                f"unsafe archive symlink target: {member.name!r} -> "
                f"{member.linkname!r}"
            )
        resolved_target = _normalized_archive_parts(member_path.parent / target)
        if not resolved_target:
            raise RuntimeError(
                f"archive symlink escapes payload: {member.name!r} -> "
                f"{member.linkname!r}"
            )


REMOTE_GUARD_STDIN_BOOTSTRAP = (
    "import hashlib,os,re,sys\n"
    "try:\n"
    " n=int(sys.argv.pop(1)); expected=sys.argv.pop(1)\n"
    " if not 0<n<=4194304 or not re.fullmatch(r'[0-9a-f]{64}',expected): raise ValueError('invalid guard authority')\n"
    " parts=[]\n"
    " while n:\n"
    "  chunk=os.read(0,min(n,65536))\n"
    "  if not chunk: raise ValueError('guard source truncated')\n"
    "  parts.append(chunk); n-=len(chunk)\n"
    " source=b''.join(parts)\n"
    " if hashlib.sha256(source).hexdigest()!=expected: raise ValueError('guard source digest mismatch')\n"
    " code=compile(source.decode('utf-8'),'<verified-deployment-guard>','exec')\n"
    "except (ValueError,UnicodeError,IndexError,SyntaxError) as error:\n"
    " print('[ERROR] verified guard bootstrap refused: '+str(error),file=sys.stderr); sys.exit(74)\n"
    "exec(code,{'__name__':'__main__','__package__':None})\n"
)


def remote_guard_source_bytes(guard_source: str | bytes | None) -> bytes:
    """Freeze and bound the source sent before holder/shell runtime stdin."""
    if guard_source is None:
        encoded = _read_frozen_regular_bytes(
            DEPLOYMENT_PREWRITE_GUARD, "deployment prewrite guard",
        )
    elif isinstance(guard_source, bytes):
        encoded = guard_source
    elif isinstance(guard_source, str):
        encoded = guard_source.encode("utf-8")
    else:
        raise ValueError("verified deployment guard source must be text")
    if not encoded or len(encoded) > 4 * 1024 * 1024:
        raise ValueError("verified deployment guard source exceeds its bound")
    try:
        encoded.decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("verified deployment guard source is not UTF-8") from exc
    return encoded


def _remote_guard_bootstrap_argv(source: bytes) -> list[str]:
    return [
        "python3", "-c", REMOTE_GUARD_STDIN_BOOTSTRAP,
        str(len(source)), hashlib.sha256(source).hexdigest(),
    ]


def remote_locked_shell_argv(
    lock_path: str, script: str, *, use_sudo: bool,
    http_root: str | None = None, protect_docker: bool = False,
    runtime: str = "native", guard_source: str | None = None,
) -> list[str]:
    """Run a payload under the embedded, no-follow deployment-lock helper.

    Callers must send ``remote_guard_source_bytes(guard_source)`` as the first
    bytes of SSH stdin. The short bootstrap reads exactly that authenticated
    prelude, leaving subsequent stdin untouched for the protected payload.
    No destination-tree helper authorizes its own replacement.
    """
    if protect_docker and http_root is None:
        raise ValueError("Docker-protected remote writer requires http_root")
    if runtime not in {"native", "docker"}:
        raise ValueError(f"unsupported runtime backend: {runtime!r}")
    source = remote_guard_source_bytes(guard_source)
    root = http_root or posixpath.dirname(lock_path.rstrip("/")) or "/"
    command = ([] if not use_sudo else ["sudo", "-n"]) + _remote_guard_bootstrap_argv(source) + [
        "--lock", lock_path, "--root", root,
    ]
    if protect_docker:
        command.append("--protect-docker")
    command += ["--runtime", runtime]
    command.append(script)
    return command


def remote_lock_holder_argv(
    lock_path: str, *, http_root: str, use_sudo: bool,
    runtime: str = "native", guard_source: str | None = None,
    source_manifest_sha256: str = "", native_carrier_sha256: str = "",
) -> list[str]:
    """Start the embedded two-phase holder used by multi-SSH rsync."""
    if runtime not in {"native", "docker"}:
        raise ValueError(f"unsupported runtime backend: {runtime!r}")
    source = remote_guard_source_bytes(guard_source)
    if not __import__("re").fullmatch(r"[0-9a-f]{64}", source_manifest_sha256):
        raise ValueError("verified source manifest SHA-256 is required")
    if native_carrier_sha256 and (runtime != "native" or not re.fullmatch(r"[0-9a-f]{64}", native_carrier_sha256)):
        raise ValueError("only selected Native sync accepts a verified carrier digest")
    return ([] if not use_sudo else ["sudo", "-n"]) + _remote_guard_bootstrap_argv(source) + [
        "--lock", lock_path, "--root", http_root, "--holder",
        "--runtime", runtime,
        "--source-manifest-sha256", source_manifest_sha256,
    ] + (["--native-carrier-sha256", native_carrier_sha256] if native_carrier_sha256 else [])


def remote_locked_archive_argv(
    lock_path: str, archive_path: str, expected_sha256: str, *,
    use_sudo: bool, http_root: str, runtime: str,
    guard_source: str, source_manifest_sha256: str,
) -> list[str]:
    """Apply one verified archive through the embedded safe overlay engine."""
    if runtime not in {"native", "docker"}:
        raise ValueError(f"unsupported runtime backend: {runtime!r}")
    if not __import__("re").fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("expected archive SHA-256 must contain 64 lowercase hex digits")
    if not guard_source:
        raise ValueError("verified archive deployment guard source is required")
    if not __import__("re").fullmatch(r"[0-9a-f]{64}", source_manifest_sha256):
        raise ValueError("verified source manifest SHA-256 is required")
    # The authenticated guard is supplied on SSH stdin by the caller. Linux
    # bounds each argv item independently, even when ARG_MAX remains ample.
    return ([] if not use_sudo else ["sudo", "-n"]) + [
        "python3", "-",
        "--lock", lock_path, "--root", http_root,
        "--runtime", runtime,
        "--archive", archive_path,
        "--archive-sha256", expected_sha256,
        "--source-manifest-sha256", source_manifest_sha256,
    ]


PACKAGE_SUBNET_COLUMNS = frozenset({
    "shared_network", "subnet", "netmask", "range_start", "range_end",
    "routers", "ztp_service_ip", "cumulus_profile", "nvos_ztp",
})
PACKAGE_LEGACY_SUBNET_COLUMNS = frozenset({
    "bootfile_name", "cumulus_provision_url",
})


class _BoundProjectInput:
    """One pre-output no-follow source snapshot, including its pathname identity."""

    def __init__(self, project: Path, name: str, project_identity: tuple[int, ...],
                 identity: tuple[int, ...], payload: bytes):
        self.project = project
        self.name = name
        self.project_identity = project_identity
        self.identity = identity
        self.payload = payload
        self.sha256 = hashlib.sha256(payload).hexdigest()

    @property
    def member_name(self) -> str:
        return f"./{self.project.relative_to(ROOT).as_posix()}/{self.name}"


def _package_project_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Bind the directory object, not unrelated child-entry timestamps."""
    return metadata.st_dev, metadata.st_ino, metadata.st_mode


def _read_package_project_input(
    project: Path, name: str, *, maximum_size: int | None = None,
) -> _BoundProjectInput:
    """Bind a project member via held directory and leaf descriptors."""
    required = getattr(os, "O_DIRECTORY", 0) and getattr(os, "O_NOFOLLOW", 0)
    if not required:
        raise ValueError("package input no-follow directory binding is unavailable")
    directory_flags = (os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                       | getattr(os, "O_CLOEXEC", 0))
    source_flags = (os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                    | getattr(os, "O_CLOEXEC", 0))
    try:
        directory_fd = os.open(project, directory_flags)
    except OSError as exc:
        raise ValueError(f"cannot bind package project: {project}") from exc
    try:
        project_stat = os.fstat(directory_fd)
        if (not stat.S_ISDIR(project_stat.st_mode)
                or _package_project_identity(project.lstat())
                != _package_project_identity(project_stat)):
            raise ValueError(f"package project identity changed: {project}")
        try:
            leaf_stat = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            source_fd = os.open(name, source_flags, dir_fd=directory_fd)
        except OSError as exc:
            raise ValueError(f"cannot bind package input {project / name}") from exc
        try:
            before = os.fstat(source_fd)
            if (not stat.S_ISREG(before.st_mode)
                    or _source_identity(before) != _source_identity(leaf_stat)
                    or before.st_size <= 0
                    or (maximum_size is not None and before.st_size > maximum_size)):
                raise ValueError(f"package input must be a regular file within the selected size limit: {project / name}")
            remaining = before.st_size
            chunks = []
            while remaining:
                chunk = os.read(source_fd, min(remaining, 65536))
                if not chunk:
                    raise ValueError(f"package input changed while reading: {project / name}")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(source_fd, 1):
                raise ValueError(f"package input grew while reading: {project / name}")
            if (_source_identity(os.fstat(source_fd)) != _source_identity(before)
                    or _source_identity(os.stat(
                        name, dir_fd=directory_fd, follow_symlinks=False,
                    )) != _source_identity(before)):
                raise ValueError(f"package input changed while reading: {project / name}")
            return _BoundProjectInput(
                project, name, _package_project_identity(project_stat),
                _source_identity(before), b"".join(chunks),
            )
        finally:
            os.close(source_fd)
    finally:
        os.close(directory_fd)


def _package_status(mapping: object, field: str) -> bool:
    if not isinstance(mapping, dict):
        raise ValueError(f"{field} must be an explicit mapping")
    value = mapping.get("status")
    if not isinstance(value, str):
        raise ValueError(f"{field}.status must be enabled or disabled")
    normalized = value.strip().casefold()
    if normalized not in {"enabled", "disabled"}:
        raise ValueError(f"{field}.status must be enabled or disabled")
    return normalized == "enabled"


def _validate_package_project_inputs(
    global_input: _BoundProjectInput, subnet_input: _BoundProjectInput,
) -> None:
    """Parse only the R22 cross-input contract from the exact held bytes."""
    try:
        data = safe_load_global_yaml(global_input.payload.decode("utf-8"))
    except (UnicodeError, yaml.YAMLError, ValueError) as exc:
        raise ValueError(f"package global YAML is invalid: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("package global YAML must be a mapping")
    validate_optional_ib_upgrade(data)
    common = data.get("common")
    mgmt = common.get("mgmt") if isinstance(common, dict) else None
    if not isinstance(mgmt, dict):
        raise ValueError("package global common.mgmt must be a mapping")
    dhcp_enabled = _package_status(mgmt.get("dhcp-server"), "common.mgmt.dhcp-server")
    ztp_enabled = _package_status(mgmt.get("ztp"), "common.mgmt.ztp")
    if not dhcp_enabled and ztp_enabled:
        raise ValueError("DHCP disabled with global ZTP enabled is illegal")
    try:
        source = subnet_input.payload.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ValueError("package subnet CSV must be UTF-8") from exc
    if not source.strip():
        raise ValueError("package subnet CSV cannot be zero-byte or whitespace-only")
    reader = csv.DictReader(io.StringIO(source, newline=""))
    fields = [str(item or "").strip() for item in (reader.fieldnames or [])]
    if (len(fields) != len(set(fields))
            or not PACKAGE_SUBNET_COLUMNS.issubset(fields)
            or PACKAGE_LEGACY_SUBNET_COLUMNS & {field.casefold() for field in fields}):
        raise ValueError("package subnet CSV header is not canonical")
    reader.fieldnames = fields
    rows = 0
    any_platform_ztp = False
    seen_network_names: set[str] = set()
    dynamic_ranges: list[tuple[str, ipaddress.IPv4Address, ipaddress.IPv4Address]] = []
    service_endpoints: list[tuple[str, ipaddress.IPv4Address]] = []
    # DictReader counts records, not physical source lines. Preserve the
    # original line span in diagnostics, including skipped empty lines and
    # quoted fields that contain newlines.
    physical_lines = source.splitlines(keepends=True)
    previous_record_end = reader.line_num
    for row in reader:
        record_end = reader.line_num
        record_start = previous_record_end + 1
        while (record_start < record_end
               and physical_lines[record_start - 1] in {"\n", "\r\n", "\r"}):
            record_start += 1
        line = (str(record_start) if record_start == record_end
                else f"{record_start}-{record_end}")
        previous_record_end = record_end
        if None in row:
            raise ValueError(f"package subnet CSV row {line} has surplus fields")
        if not any(str(value or "").strip() for value in row.values()):
            # A physical blank/whitespace tail is harmless. A parsed record
            # made of delimiters or quoted empty cells is not that tail and
            # must not masquerade as the disabled/header-only empty table.
            if "".join(physical_lines[record_start - 1:record_end]).strip():
                raise ValueError(
                    f"package subnet CSV row {line} has no semantic fields"
                )
            continue
        rows += 1
        name = str(row.get("shared_network") or "").strip()
        if not name or name in seen_network_names:
            raise ValueError(f"package subnet CSV row {line} has empty/duplicate shared_network")
        seen_network_names.add(name)
        profile = str(row.get("cumulus_profile") or "").strip().casefold()
        nvos = str(row.get("nvos_ztp") or "").strip().casefold()
        if profile not in {"oob", "oobofoob", "none"} or nvos not in {"yes", "no"}:
            raise ValueError(f"package subnet CSV row {line} has invalid ZTP selection")
        selected = profile != "none" or nvos == "yes"
        any_platform_ztp |= selected
        service_text = str(row.get("ztp_service_ip") or "").strip()
        if selected != bool(service_text):
            raise ValueError(f"package subnet CSV row {line} has inconsistent ZTP service IP")
        try:
            network = ipaddress.IPv4Network(
                f"{str(row['subnet']).strip()}/{str(row['netmask']).strip()}",
                strict=False,
            )
            start = ipaddress.IPv4Address(str(row["range_start"]).strip())
            end = ipaddress.IPv4Address(str(row["range_end"]).strip())
            router = ipaddress.IPv4Address(str(row["routers"]).strip())
            if not (start in network and end in network and router in network
                    and start <= end and not start <= router <= end):
                raise ValueError("range/router not valid for network")
            if service_text:
                service = validate_service_endpoint(
                    service_text, field=f"package subnet CSV row {line} ztp_service_ip",
                ).address
                if (service in network
                        and (service in (network.network_address, network.broadcast_address)
                             or start <= service <= end)):
                    raise ValueError("ZTP service IP is not a usable host outside dynamic range")
                service_endpoints.append((line, service))
        except (ValueError, AttributeError, TypeError) as exc:
            raise ValueError(f"package subnet CSV row {line} is invalid: {exc}") from exc
        dynamic_ranges.append((line, start, end))
        if selected and not ztp_enabled:
            raise ValueError(
                f"package subnet CSV row {line} enables platform ZTP while global ZTP is disabled"
            )
    for service_line, service in service_endpoints:
        for range_line, start, end in dynamic_ranges:
            if start <= service <= end:
                raise ValueError(
                    f"package subnet CSV row {service_line} ZTP service IP is "
                    f"inside row {range_line} dynamic range"
                )
    if dhcp_enabled and rows == 0:
        raise ValueError("DHCP enabled requires at least one valid subnet row")
    if ztp_enabled and rows and not any_platform_ztp:
        raise ValueError("global ZTP enabled requires at least one selected platform row")


def _bind_package_project_inputs(
    projects: list[Path], *, maximum_size: int | None,
) -> dict[str, tuple[_BoundProjectInput, ...]]:
    bound: dict[str, tuple[_BoundProjectInput, ...]] = {}
    for project in projects:
        inputs = (
            _read_package_project_input(project, "01-global.yaml", maximum_size=maximum_size),
            _read_package_project_input(project, "02-dhcp-subnet_config.csv", maximum_size=maximum_size),
        )
        _validate_package_project_inputs(*inputs)
        bound[project.relative_to(ROOT).as_posix()] = inputs
    return bound


def _read_package_ib_inventory(project: Path, *, maximum_size: int | None) -> bytes | None:
    """R22's byte snapshot of the project's ib.csv (v3.1.1 WP-12; R-016 §10.2, owner 2026-11-04 decision E).

    Read through the link when it is one (the template default links 02-devices_config.csv; a user's own
    may point out of the project, R-014 第 3 条), then bound like the other R22 inputs.  Bytes only: load
    never reads the network inventories (owner 2026-11-05), so nothing is parsed.  None when the project
    has no ib.csv: it is not a required member.
    """
    path = project / "ib.csv"
    if not os.path.lexists(path):
        return None
    real_path = path.resolve(strict=True)
    return _read_package_project_input(real_path.parent, real_path.name, maximum_size=maximum_size).payload


def _recheck_package_project_inputs(
    bound: dict[str, tuple[_BoundProjectInput, ...]],
    ib_inventories: dict[Path, bytes] | None = None,
) -> None:
    for inputs in bound.values():
        for item in inputs:
            fresh = _read_package_project_input(
                item.project, item.name, maximum_size=len(item.payload),
            )
            if (fresh.project_identity != item.project_identity
                    or fresh.identity != item.identity
                    or fresh.payload != item.payload):
                raise ValueError(f"package input drifted before publication: {item.project / item.name}")
    for project, payload in (ib_inventories or {}).items():
        if _read_package_ib_inventory(project, maximum_size=None) != payload:
            raise ValueError(f"package input drifted before publication: {project / 'ib.csv'}")


def add_native_a11_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--native-a11", action="append", nargs=6,
        metavar=("RELEASE", "TAG_OBJECT", "TESTED_COMMIT", "TESTED_TREE", "PUSH_REPORT", "RETAINED_SHA256"),
        help=("publish Native source provenance: use the reviewed release note's identities and the local "
              "A.11 --stage push report with the SHA-256 retained from the gate output, not from the upload. "
              "Supply once; omit for ordinary legacy-compatible delivery. Not a live-install flag."),
    )


def publisher_native_resolver(args, project, existing, verify_normal_full):
    """Bind only an explicit local publisher selection; never discover a tag, report or digest."""
    choices = getattr(args, "native_a11", None)
    if choices is None:
        return existing
    if (len(choices) != 1 or existing is not None or args.runtime != "native"
            or getattr(args, "dry_run", False) or getattr(args, "validation_only", False)
            or getattr(args, "deploy_uploaded", None) is not None or getattr(args, "deploy", False)):
        raise ValueError("--native-a11 requires one explicit normal native send or sync, not preview, Docker or live archive install")
    release, tag_oid, tested, tree, locator, digest = choices[0]
    if (not re.fullmatch(r"v3\.1\.[0-9]+", release)
            or not all(re.fullmatch(r"[0-9a-f]{40}", v) and v.strip("0") for v in (tag_oid, tested, tree))
            or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise ValueError("--native-a11 requires the reviewed release identities and separately retained push-report SHA-256")
    report = Path(locator)
    if not report.is_absolute() or report.is_relative_to(ROOT):
        raise ValueError("--native-a11 requires an absolute publisher-side push report outside the packaged checkout")

    def read_receipt():
        # Read only after the normal full gate. Do not interpret paths from a
        # report, upload or environment, or take the expected digest from these bytes.
        if report.resolve(strict=True) != report or not stat.S_ISREG(report.lstat().st_mode):
            raise ValueError("--native-a11 push report must be a canonical regular file")
        return _read_frozen_regular_bytes(report, "local A.11 push report", maximum_size=4 * 1024 * 1024)

    def resolve():
        return _select_a11_native_release(release_id=release, project=project, tag_object=tag_oid,
                                          tested_commit=tested, tested_tree=tree, push_receipt_sha256=digest,
                                          read_push_receipt=read_receipt, verify_normal_full=verify_normal_full)
    return resolve


class _ApprovedNativeUploadSnapshot(NamedTuple):
    """Selected by a trusted in-process release caller after full proof; never read from the archive."""
    release_id: str
    tag_object: str
    source_commit: str  # Public identity: peeled release tag, not tested parent.
    tested_commit: str
    tested_tree: str
    project: str
    source_manifest_sha256: str


def _select_a11_native_release(*, release_id, project, tag_object, tested_commit, tested_tree,
                               push_receipt_sha256, read_push_receipt, verify_normal_full):
    """Publisher-only: resolve one release chosen by the A.11 caller, never by an archive or local tag list.

    The caller supplies the independently retained push-receipt digest and the reviewed
    release note's tag object/tested pair. Neither a path nor a digest supplied by a
    transfer is an issuer. read_push_receipt supplies bytes only; never follow paths in
    the text. verify_normal_full is the publisher's existing verify_predeploy_test_approval.
    """
    if (not isinstance(release_id, str) or not re.fullmatch(r"v3\.1\.[0-9]+", release_id)
            or not isinstance(push_receipt_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", push_receipt_sha256)):
        raise ValueError("invalid A.11 release selection")
    raw = read_push_receipt()
    if (type(raw) is not bytes or not 0 < len(raw) <= 4 * 1024 * 1024
            or hashlib.sha256(raw).hexdigest() != push_receipt_sha256):
        raise ValueError("A.11 push receipt does not match the publisher's retained digest")
    lines = raw.decode("utf-8").splitlines()
    if (not lines or not lines[0].startswith(f"[INFO] prepush_check {release_id} --stage push; ")
            or lines[-1] != "RESULT: PASS" or "--- sub-tool outputs ---" not in lines):
        raise ValueError("not the completed push gate for the selected A.11 release")
    # Use P1's two named results from the gate itself, not from child-tool
    # appendices that may repeat reports, paths or other versions' object IDs.
    top = lines[:lines.index("--- sub-tool outputs ---")]
    commits = []
    for label in ("work clone", "main tree"):
        prefix = "[OK] P1 " + label + " "
        rows = [line for line in top if line.startswith(prefix)]
        match = re.fullmatch(
            re.escape(prefix) + r".+: tag " + re.escape(release_id) +
            r" is annotated and names the ledger commit ([0-9a-f]{40}), the claude/http-v3\.1 tip and the main tree HEAD",
            rows[0]) if len(rows) == 1 else None
        if not match:
            raise ValueError("missing or ambiguous A.11 ledger identity")
        commits.append(match.group(1))
    if commits[0] != commits[1]:
        raise ValueError("A.11 ledger identities disagree")
    if verify_normal_full(validation_only=False) is not None:
        raise ValueError("normal full-proof verification did not complete")
    # A.11 approves the release, not a per-upload archive manifest. Freeze a
    # canonical expectation after the gate; create_package checks its separately
    # generated member against that expectation and reselects before publication.
    with tempfile.TemporaryDirectory(prefix="http-native-release-manifest-") as stage:
        path = write_deployment_source_manifest(Path(stage) / DEPLOYMENT_SOURCE_MANIFEST_RELATIVE.name)
        manifest = _read_frozen_regular_bytes(path, "approved source manifest", maximum_size=16 * 1024 * 1024)
    selected = _ApprovedNativeUploadSnapshot(release_id, tag_object, commits[0], tested_commit, tested_tree,
                                             project, hashlib.sha256(manifest).hexdigest())
    _check_native_upload_snapshot(selected, project)
    return selected


def _check_native_upload_snapshot(context, project: str) -> None:
    def oid(value, length):
        return type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % length, value) and value.strip("0")
    if (type(context) is not _ApprovedNativeUploadSnapshot or context.project != project
            or type(context.release_id) is not str or not re.fullmatch(r"v3\.1\.\d+", context.release_id)
            or not oid(context.source_manifest_sha256, 64)
            or not all(oid(v, 40) for v in (context.tag_object, context.source_commit,
                                            context.tested_commit, context.tested_tree))):
        raise ValueError("invalid approved native upload context")

    def git(*args):
        try:
            return subprocess.run(
                ["/usr/bin/git", "--no-replace-objects", "--literal-pathspecs", "-C", os.fspath(ROOT), *args],
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                     "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
                stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=15,
            ).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("cannot verify the selected native release locally") from exc

    ref = "refs/tags/" + context.release_id
    observed = git("for-each-ref", "--format=%(objecttype)%00%(objectname)%00%(*objecttype)%00%(*objectname)", ref)
    if (observed != f"tag\0{context.tag_object}\0commit\0{context.source_commit}\n".encode()
            or git("rev-parse", "HEAD^{commit}") != (context.source_commit + "\n").encode()
            or git("show", "-s", "--format=%P", context.source_commit) != (context.tested_commit + "\n").encode()
            or git("rev-parse", context.tested_commit + "^{tree}") != (context.tested_tree + "\n").encode()):
        raise ValueError("selected native release does not match annotated tag, tested parent, tree or checkout")
    delta = git("diff-tree", "--no-commit-id", "--no-renames", "--raw", "--no-abbrev", "-r", "-z",
                context.tested_commit, context.source_commit, "--")
    if not re.fullmatch(rb":100644 100644 [0-9a-f]{40} [0-9a-f]{40} M\x00test_cases/script_test_approved_hashes\.json\x00", delta):
        raise ValueError("selected release is not a ledger-only successor of the tested commit")


def _verify_native_upload_members(archive, manifest: bytes) -> None:
    # Check actual bytes in archive order so a compressed archive is not rescanned per record.
    members = {m.name.removeprefix("./"): m for m in archive.getmembers()}
    payload = json.loads(manifest)
    if (type(payload) is not dict or set(payload) != {"schema_version", "files"}
            or type(payload["schema_version"]) is not int or payload["schema_version"] != 1
            or type(payload["files"]) is not list or not payload["files"]):
        raise ValueError("invalid approved source manifest")
    expected, seen = {}, set()
    for record in payload["files"]:
        if type(record) is not dict or set(record) != {"path", "type", "target", "sha256"}:
            raise ValueError("invalid managed archive record")
        name, digest = record["path"], record["sha256"]
        if (type(name) is not str or name in seen or name not in members or type(digest) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("missing or invalid managed archive member")
        seen.add(name)
        member = members[name]
        if record["type"] == "symlink" and member.issym() and record["target"] == member.linkname:
            chain = set()
            while member.issym():
                if name in chain:
                    raise ValueError("cyclic managed archive symlink")
                chain.add(name)
                parts = _normalized_archive_parts(PurePosixPath(name).parent / member.linkname)
                name = "/".join(parts or ())
                if name not in members:
                    raise ValueError("missing managed archive symlink target")
                member = members[name]
        elif record["type"] != "file" or record["target"] is not None or not member.isfile():
            raise ValueError("managed archive type or link target changed")
        if not member.isfile() or expected.setdefault(name, digest) != digest:
            raise ValueError("conflicting managed archive target")
    for name, member in members.items():
        if name in expected:
            with archive.extractfile(member) as stream:
                actual = hashlib.sha256()
                while chunk := stream.read(1024 * 1024):
                    actual.update(chunk)
            if actual.hexdigest() != expected[name]:
                raise ValueError("managed archive bytes do not match the approved snapshot: " + name)


def create_package(
    args: argparse.Namespace, *, day0_all: bool = True, artifact_kind: str, approved_native_release=None,
    return_approved_publication: bool = False,
) -> Path | tuple[Path, str, _ApprovedNativeUploadSnapshot]:
    if artifact_kind not in ARTIFACT_KINDS:
        raise ValueError(f"unsupported artifact kind: {artifact_kind!r}")
    project = resolve_project(args.project, archival=(artifact_kind == "download"))
    release = None
    if return_approved_publication and approved_native_release is None:
        raise ValueError("an approved archive digest requires explicit native release selection")
    if approved_native_release is not None:
        if (not callable(approved_native_release) or day0_all or artifact_kind != "upload"
                or getattr(args, "runtime", None) != "native"):
            raise ValueError("approved native release requires a single-project native upload")
        release = approved_native_release()
        _check_native_upload_snapshot(release, project.name)
    packaged_projects = (
        sorted({project, *project_directories()}) if day0_all else [project]
    ) if artifact_kind != "download" else []
    archive_projects = (
        (sorted({project, *archive_project_directories()}) if day0_all else [project])
        if artifact_kind == "download" else []
    )
    missing_core_by_project = {
        item: missing_archive_project_core(item) for item in archive_projects
    }
    selected_p2p_by_project = (
        {
            item.relative_to(ROOT).as_posix(): select_upload_p2p(item)
            for item in packaged_projects
        }
        if artifact_kind != "download" else {}
    )
    selected_p2p = selected_p2p_by_project.get(project.relative_to(ROOT).as_posix())
    air_topology_policy = (
        optional_air_topology_policy(project) if not day0_all else None
    )
    mini_air_devices = (
        optional_mini_air_devices(project) if not day0_all else None
    )
    # The image-free copy is always injected under the workbook's own name at
    # the project root, also when p2p.xlsx is the user's p2p/<workbook> link.
    selected_p2p_relative = (
        PurePosixPath(selected_p2p.name) if selected_p2p is not None else None
    )
    raw_output = args.output.expanduser()
    if not raw_output.is_absolute():
        raw_output = Path.cwd() / raw_output
    output = raw_output.parent.resolve() / raw_output.name
    if output.is_symlink():
        raise ValueError(f"output archive cannot be a symlink: {output}")
    if output.exists() and not args.force:
        raise FileExistsError(f"output exists; use --force to replace it: {output}")
    if output.exists() and not output.is_file():
        raise ValueError(f"output must be a regular file: {output}")
    if args.max_file_size_mib < 0:
        raise ValueError("--max-file-size-mib cannot be negative")

    package_filter = PackageFilter(
        project,
        output,
        include_images=args.include_images,
        include_apps=args.include_apps,
        apps_platform=getattr(args, "apps_platform", None),
        apps_platforms=getattr(args, "apps_platforms", None),
        include_firmware=args.include_firmware,
        max_file_size=args.max_file_size_mib * 1024 * 1024,
        day0_all=day0_all,
        selected_p2p_relative=selected_p2p_relative,
        selected_p2p_by_project=selected_p2p_by_project,
        exclude_project_images=getattr(args, "exclude_project_images", False),
        artifact_kind=artifact_kind,
        runtime=getattr(args, "runtime", None),
    )
    _reject_selected_special_sources(package_filter)
    bound_inputs = _bind_package_project_inputs(
        packaged_projects,
        maximum_size=None,
    ) if artifact_kind != "download" else {}
    package_filter.bound_inputs_by_member = {
        item.member_name: item
        for inputs in bound_inputs.values() for item in inputs
    }
    # R-014 第 3 条：打包读项目输入的入口。用户输入链接在这里解析、读取一次；原始链接成员
    # 照旧被 PackageFilter 当作 "non-deployable project link" 拒绝，下面注入同名普通文件，
    # 并在回执里记下来源。
    linked_inputs = tuple(
        item for item in read_project_input_links(
            project, maximum_size=None,
        )
        if f"{package_filter.project_rel}/{item.name}" not in package_filter.managed_pubkeys
    ) if artifact_kind != "download" and not day0_all else ()
    linked_records = [
        {"name": item.name, "link": item.link,
         "real_path": os.fspath(item.real_path), "sha256": item.sha256}
        for item in linked_inputs
    ]
    if not day0_all and selected_p2p is not None and selected_p2p.parent != project:
        linked_records.append({
            "name": "p2p.xlsx", "link": os.readlink(project / "p2p.xlsx"),
            "real_path": os.fspath(selected_p2p.resolve(strict=True)),
            "sha256": sha256(selected_p2p),
        })
    linked_records.sort(key=lambda record: record["name"])
    # v3.1.1 WP-12: R22 also binds the project's ib.csv, by bytes only.  The archive must carry exactly
    # them, and they may not drift before publication (_recheck_package_project_inputs).
    ib_inventory = _read_package_ib_inventory(
        project, maximum_size=None,
    ) if artifact_kind != "download" and not day0_all else None
    ib_inventories = {project: ib_inventory} if ib_inventory is not None else {}
    output.parent.mkdir(parents=True, exist_ok=True)
    directory_flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                       | getattr(os, "O_NOFOLLOW", 0)
                       | getattr(os, "O_CLOEXEC", 0))
    if not getattr(os, "O_DIRECTORY", 0) or not getattr(os, "O_NOFOLLOW", 0):
        raise ValueError("output directory cannot be safely bound")
    parent_fd = os.open(output.parent, directory_flags)
    temporary_name = f".http-air-package-{secrets.token_hex(12)}.tar.gz"
    temporary = output.parent / temporary_name
    descriptor = None
    archive_size = None
    archive_sha256 = None
    package_filter.excluded_paths.add(temporary)
    p2p_stats: dict[str, int] | None = None
    try:
        parent = os.fstat(parent_fd)
        visible = output.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode)
                or (parent.st_dev, parent.st_ino) != (visible.st_dev, visible.st_ino)):
            raise ValueError("output directory identity changed")
        descriptor = os.open(
            temporary_name,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            | getattr(os, "O_CLOEXEC", 0),
            0o600, dir_fd=parent_fd,
        )
        with tempfile.TemporaryDirectory(prefix="http-air-p2p-") as p2p_stage_name:
            staged_p2p_by_project: dict[str, Path] = {}
            deployment_manifest = None
            if artifact_kind == "upload":
                deployment_manifest = write_deployment_source_manifest(
                    Path(p2p_stage_name) / DEPLOYMENT_SOURCE_MANIFEST_RELATIVE.name,
                )
                if release is not None:
                    frozen_manifest = _read_frozen_regular_bytes(deployment_manifest, "approved source manifest",
                                                                 maximum_size=16 * 1024 * 1024)
                    if hashlib.sha256(frozen_manifest).hexdigest() != release.source_manifest_sha256:
                        raise ValueError("source manifest differs from the approved native release")
            for index, (project_rel, selected) in enumerate(selected_p2p_by_project.items()):
                p2p_staged = Path(p2p_stage_name) / f"p2p-image-free-{index}.xlsx"
                selected_project = ROOT / project_rel
                source_before = p2p_source_snapshot(selected_project, selected)
                stats = strip_xlsx_images(selected, p2p_staged)
                assert_p2p_source_snapshot(selected_project, selected, source_before)
                staged_p2p_by_project[project_rel] = p2p_staged
                if selected == selected_p2p:
                    p2p_stats = stats
                if (
                    package_filter.max_file_size > 0
                    and p2p_staged.stat().st_size > package_filter.max_file_size
                ):
                    raise ValueError(
                        "image-free P2P workbook exceeds --max-file-size-mib: "
                        f"{human_size(p2p_staged.stat().st_size)}"
                    )
            compression_level = (
                0 if _package_uses_stored_gzip(
                    args, project, day0_all=day0_all,
                ) else 6
            )
            with os.fdopen(os.dup(descriptor), "wb") as raw_archive, gzip.GzipFile(
                filename="", mode="wb", fileobj=raw_archive,
                compresslevel=compression_level,
                mtime=REPRODUCIBLE_ARCHIVE_MTIME,
            ) as compressed_archive, tarfile.open(
                fileobj=compressed_archive, mode="w", dereference=False,
                format=tarfile.PAX_FORMAT,
            ) as archive:
                # Add workspace children, not ROOT itself. Archiving a top-level "."
                # entry preserves the local directory owner/mode and root extraction
                # can then change the live HTTP root itself (for example to macOS UID 501
                # and mode 0700). Child-only archives never alter target-root metadata.
                for source in sorted(ROOT.iterdir(), key=lambda item: item.name):
                    _add_reproducible_source(
                        archive,
                        source,
                        arcname=f"./{source.name}",
                        package_filter=package_filter,
                        recursive=True,
                    )
                if deployment_manifest is not None:
                    manifest_info = archive.gettarinfo(
                        os.fspath(deployment_manifest),
                        arcname=f"./{DEPLOYMENT_SOURCE_MANIFEST_RELATIVE.as_posix()}",
                    )
                    manifest_info.mode = 0o644
                    _reproducible_tarinfo(manifest_info)
                    if release is None:
                        with deployment_manifest.open("rb") as stream:
                            archive.addfile(manifest_info, stream)
                    else:
                        if any(PurePosixPath(m.name).parts[:1] == (NATIVE_UPLOAD_PROVENANCE_NAME,)
                               for m in archive.getmembers()):
                            raise ValueError("native source provenance slot was already present")
                        manifest_info.size = len(frozen_manifest)
                        archive.addfile(manifest_info, io.BytesIO(frozen_manifest))
                        carrier = {"schema_version": 1, "source_commit": release.source_commit,
                                   "source_manifest_sha256": release.source_manifest_sha256,
                                   "release_id": release.release_id, "project": release.project}
                        raw = (json.dumps(carrier, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
                        entry = tarfile.TarInfo("./" + NATIVE_UPLOAD_PROVENANCE_NAME)
                        entry.mode, entry.size = 0o644, len(raw)
                        archive.addfile(_reproducible_tarinfo(entry), io.BytesIO(raw))
                for project_rel, selected in selected_p2p_by_project.items():
                    staged = staged_p2p_by_project[project_rel]
                    archive_name = f"./{project_rel}/{selected.name}"
                    info = archive.gettarinfo(str(staged), arcname=archive_name)
                    info.mode = selected.stat().st_mode & 0o777
                    _reproducible_tarinfo(info)
                    with staged.open("rb") as stream:
                        archive.addfile(info, stream)
                    receipt_data = p2p_receipt_bytes(selected.name, sha256(staged))
                    receipt_info = tarfile.TarInfo(f"./{project_rel}/{P2P_RECEIPT_NAME}")
                    receipt_info.mode = 0o644
                    receipt_info.size = len(receipt_data)
                    archive.addfile(_reproducible_tarinfo(receipt_info), io.BytesIO(receipt_data))
                for item in linked_inputs:
                    linked_info = tarfile.TarInfo(
                        f"./{package_filter.project_rel}/{item.name}"
                    )
                    linked_info.mode = 0o644
                    linked_info.size = len(item.payload)
                    archive.addfile(
                        _reproducible_tarinfo(linked_info), io.BytesIO(item.payload),
                    )
                if linked_records:
                    linked_receipt = (json.dumps(
                        {"schema_version": 1, "inputs": linked_records},
                        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                    ) + "\n").encode("utf-8")
                    linked_receipt_info = tarfile.TarInfo(
                        f"./{package_filter.project_rel}/{LINKED_INPUTS_RECEIPT_NAME}"
                    )
                    linked_receipt_info.mode = 0o644
                    linked_receipt_info.size = len(linked_receipt)
                    archive.addfile(
                        _reproducible_tarinfo(linked_receipt_info),
                        io.BytesIO(linked_receipt),
                    )
                # Preserve the project contract as an empty placeholder while never
                # exporting the management server's runtime key material.
                for relative in sorted(package_filter.managed_pubkeys):
                    placeholder = tarfile.TarInfo(f"./{relative}")
                    placeholder.mode = 0o644
                    placeholder.size = 0
                    archive.addfile(_reproducible_tarinfo(placeholder))
        # Reopen the result so a truncated/corrupt archive is never published.
        os.fsync(descriptor)
        stage = os.fstat(descriptor)
        named_stage = os.stat(temporary_name, dir_fd=parent_fd, follow_symlinks=False)
        if (not stat.S_ISREG(stage.st_mode) or stage.st_nlink != 1
                or (stage.st_dev, stage.st_ino) != (named_stage.st_dev, named_stage.st_ino)):
            raise ValueError("temporary archive identity changed")
        os.lseek(descriptor, 0, os.SEEK_SET)
        with os.fdopen(os.dup(descriptor), "rb") as raw_archive, tarfile.open(
            fileobj=raw_archive, mode="r:gz",
        ) as archive:
            members = archive.getmembers()
            validate_deployment_archive_members(members)
            if release is not None:
                _verify_native_upload_members(archive, frozen_manifest)
            names = {member.name for member in members}
            for project_rel, selected in selected_p2p_by_project.items():
                member_name = f"./{project_rel}/{selected.name}"
                member = archive.getmember(member_name) if member_name in names else None
                if member is None or not member.isfile():
                    raise RuntimeError(f"packaged P2P workbook missing: {member_name}")
                receipt_name = f"./{project_rel}/{P2P_RECEIPT_NAME}"
                receipt_member = archive.getmember(receipt_name) if receipt_name in names else None
                if receipt_member is None or not receipt_member.isfile():
                    raise RuntimeError(f"packaged P2P receipt missing: {receipt_name}")
                receipt_stream = archive.extractfile(receipt_member)
                workbook_stream = archive.extractfile(member)
                if receipt_stream is None or workbook_stream is None:
                    raise RuntimeError("cannot verify packaged P2P workbook/receipt")
                receipt = json.loads(receipt_stream.read())
                if (receipt.get("basename") != selected.name
                        or receipt.get("sha256") != hashlib.sha256(workbook_stream.read()).hexdigest()):
                    raise RuntimeError("packaged P2P receipt digest mismatch")
            required = {
                "./.dockerignore",
                "./infra/docker/Dockerfile",
                "./infra/docker/Dockerfile.dockerignore",
                "./infra/docker/compose.yaml",
                "./infra/docker/activate.py",
                "./infra/docker/entrypoint.py",
                "./infra/docker/healthcheck.py",
                "./infra/docker/hostctl.py",
                "./infra/docker/hostlock.py",
                "./infra/docker/management_ssh_key.py",
                "./infra/docker/deploy.sh",
                "./infra/docker/supervisord.conf",
                "./infra/docker/apache-ztp.conf",
                "./infra/docker/rsyslog-dhcp.conf",
                "./infra/docker/logrotate-http-ztp.conf",
                "./infra/docker/container.env.example",
                "./tools/_package_common.py",
                "./tools/deployment_lock.py",
                "./tools/tar-for-upload.py",
                "./tools/tar-for-download.py",
                "./tools/sync-code.py",
                "./tools/password-update.py",
                "./DAY0-Prepare/11-load.py",
                "./DAY0-Prepare/12-ztp-monitor.py",
                "./DAY0-Prepare/13-unload.py",
                "./ztp/tools/nvue_normalizer.py",
                "./ztp/optimize/feedback.py",
                "./ztp/tools/sample_links.py",
                "./ztp/templates/ztp-bootstrap.sh",
                "./ztp/templates/ztp.json",
            }
            rehydration_limits_by_project: dict[str, tuple[tuple[str, str], ...]] = {}
            if artifact_kind == "download":
                rehydration_limits_by_project = inspect_archive_rehydration_limits(
                    archive.getmembers(), [item.name for item in archive_projects]
                )
                for item, absent in missing_core_by_project.items():
                    rel = item.relative_to(ROOT).as_posix()
                    for core_name in ARCHIVAL_CORE_INPUTS:
                        if core_name not in absent:
                            required.add(f"./{rel}/{core_name}")
            else:
                required.update({
                    f"./{package_filter.project_rel}/01-global.yaml",
                    f"./{package_filter.project_rel}/02-devices_config.csv",
                    f"./{package_filter.project_rel}/02-dhcp-subnet_config.csv",
                })
            if artifact_kind == "upload":
                required.update(
                    f"./{relative.as_posix()}"
                    for relative in DEPLOYMENT_AUTHORITY_RELATIVES
                )
            if selected_p2p_relative is not None:
                required.add(
                    f"./{package_filter.project_rel}/{selected_p2p_relative.as_posix()}"
                )
            policy_member_name = None
            if air_topology_policy is not None:
                policy_member_name = (
                    f"./{package_filter.project_rel}/{AIR_TOPOLOGY_POLICY_NAME}"
                )
                required.add(policy_member_name)
            mini_member_name = None
            if mini_air_devices is not None:
                mini_member_name = (
                    f"./{package_filter.project_rel}/{MINI_AIR_DEVICES_NAME}"
                )
                required.add(mini_member_name)
            if linked_records:
                required.add(
                    f"./{package_filter.project_rel}/{LINKED_INPUTS_RECEIPT_NAME}"
                )
            missing = sorted(required - names)
            if missing:
                raise RuntimeError("package verification missing: " + ", ".join(missing))
            for item in linked_inputs:
                member_name = f"./{package_filter.project_rel}/{item.name}"
                member = archive.getmember(member_name) if member_name in names else None
                extracted = (
                    archive.extractfile(member)
                    if member is not None and member.isfile() else None
                )
                if extracted is None or extracted.read() != item.payload:
                    raise RuntimeError(f"packaged linked input differs: {member_name}")
            if ib_inventory is not None:
                member_name = f"./{package_filter.project_rel}/ib.csv"
                member = archive.getmember(member_name) if member_name in names else None
                extracted = (
                    archive.extractfile(member)
                    if member is not None and member.isfile() else None
                )
                if extracted is None or extracted.read() != ib_inventory:
                    raise RuntimeError(f"packaged ib.csv differs from its bound bytes: {member_name}")
            for inputs in bound_inputs.values():
                for item in inputs:
                    member = archive.getmember(item.member_name)
                    if not member.isfile():
                        raise ValueError(f"bound package input is not regular: {item.member_name}")
                    extracted = archive.extractfile(member)
                    if extracted is None or extracted.read() != item.payload:
                        raise ValueError(f"bound package input bytes differ in archive: {item.member_name}")
            if policy_member_name is not None:
                policy_member = archive.getmember(policy_member_name)
                if not policy_member.isfile():
                    raise RuntimeError(
                        "packaged AIR topology policy is not a regular file: "
                        f"{policy_member_name}"
                    )
            if mini_member_name is not None:
                mini_member = archive.getmember(mini_member_name)
                if not mini_member.isfile() or mini_member.size == 0:
                    raise RuntimeError(
                        "packaged mini AIR device list is not a non-empty regular file: "
                        f"{mini_member_name}"
                    )
            if selected_p2p_relative is not None:
                member_name = (
                    f"./{package_filter.project_rel}/{selected_p2p_relative.as_posix()}"
                )
                extracted = archive.extractfile(member_name)
                if extracted is None:
                    raise RuntimeError(f"cannot verify packaged P2P workbook: {member_name}")
                with zipfile.ZipFile(io.BytesIO(extracted.read())) as workbook:
                    if workbook.testzip() is not None or "xl/workbook.xml" not in workbook.namelist():
                        raise RuntimeError("packaged P2P workbook is corrupt")
                    if any(name.startswith("xl/media/") for name in workbook.namelist()):
                        raise RuntimeError("packaged P2P workbook still contains images")
        visible = output.parent.lstat()
        if (visible.st_dev, visible.st_ino) != (parent.st_dev, parent.st_ino):
            raise ValueError("output directory changed after archive validation")
        if artifact_kind == "download":
            chown_staged_download_to_sudo_invoker(descriptor)
        os.fchmod(descriptor, 0o600)
        os.fsync(descriptor)
        before_hash = os.fstat(descriptor)
        archive_size = before_hash.st_size
        os.lseek(descriptor, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 1024 * 1024):
            digest.update(chunk)
        archive_sha256 = digest.hexdigest()
        after_hash = os.fstat(descriptor)
        named_stage = os.stat(temporary_name, dir_fd=parent_fd, follow_symlinks=False)
        identity = lambda entry: (
            entry.st_dev, entry.st_ino, entry.st_mode, entry.st_nlink,
            entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns,
        )
        if (after_hash.st_nlink != 1 or identity(before_hash) != identity(after_hash)
                or identity(after_hash) != identity(named_stage)):
            raise ValueError("temporary archive identity changed")
        if release is not None:
            current = approved_native_release()
            if type(current) is not _ApprovedNativeUploadSnapshot or current != release:
                raise ValueError("approved native upload context changed before archive publication")
            _check_native_upload_snapshot(current, project.name)
        if args.force:
            try:
                existing = os.stat(output.name, dir_fd=parent_fd,
                                   follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISREG(existing.st_mode):
                    raise ValueError("--force can replace only a regular archive")
            _recheck_package_project_inputs(bound_inputs, ib_inventories)
            if artifact_kind == "download":
                for item, absent in missing_core_by_project.items():
                    if missing_archive_project_core(item) != absent:
                        raise ValueError(f"historical project core changed before publication: {item}")
                visible = output.parent.lstat()
                if (not stat.S_ISDIR(visible.st_mode)
                        or (visible.st_dev, visible.st_ino) != (parent.st_dev, parent.st_ino)):
                    raise ValueError("output directory changed before publication")
            os.replace(temporary_name, output.name,
                       src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        else:
            _recheck_package_project_inputs(bound_inputs, ib_inventories)
            if artifact_kind == "download":
                for item, absent in missing_core_by_project.items():
                    if missing_archive_project_core(item) != absent:
                        raise ValueError(f"historical project core changed before publication: {item}")
                visible = output.parent.lstat()
                if (not stat.S_ISDIR(visible.st_mode)
                        or (visible.st_dev, visible.st_ino) != (parent.st_dev, parent.st_ino)):
                    raise ValueError("output directory changed before publication")
            os.link(temporary_name, output.name,
                    src_dir_fd=parent_fd, dst_dir_fd=parent_fd,
                    follow_symlinks=False)
            os.unlink(temporary_name, dir_fd=parent_fd)
        os.fsync(parent_fd)
        visible = output.parent.lstat()
        if (visible.st_dev, visible.st_ino) != (parent.st_dev, parent.st_ino):
            raise ValueError("output directory changed after publication")
    finally:
        if descriptor is not None:
            try:
                named_stage = os.stat(temporary_name, dir_fd=parent_fd,
                                      follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                stage = os.fstat(descriptor)
                if (stage.st_dev, stage.st_ino) == (named_stage.st_dev, named_stage.st_ino):
                    os.unlink(temporary_name, dir_fd=parent_fd)
            os.close(descriptor)
        os.close(parent_fd)

    original_size = directory_size(ROOT) - archive_size
    print(f"[OK] Project retained : {project}")
    if selected_p2p is not None and p2p_stats is not None:
        print(f"[OK] P2P source       : {selected_p2p}")
        print(
            "[OK] P2P images removed: "
            f"{p2p_stats['images']} media / {p2p_stats['drawing_nodes']} anchors; "
            f"{human_size(p2p_stats['source_size'])} -> "
            f"{human_size(p2p_stats['output_size'])}"
        )
    for record in linked_records:
        print(
            f"[OK] Linked input     : {record['name']} -> {record['real_path']} "
            f"(sha256 {record['sha256']})"
        )
    print(f"[OK] Archive          : {output}")
    print(f"[OK] Workspace size   : {human_size(max(0, original_size))}")
    print(f"[OK] Archive size     : {human_size(archive_size)}")
    print(f"[OK] Excluded files   : {package_filter.excluded_files}")
    print(f"[OK] Excluded bytes   : {human_size(package_filter.excluded_bytes)}")
    for reason, count in sorted(package_filter.reasons.items()):
        print(f"     {reason:<32} {count}")
    print(f"[OK] SHA-256          : {archive_sha256}")
    if artifact_kind == "download":
        print("[NON-DEPLOYABLE] 历史下载归档不含部署授权文件；不可用作 upload/deploy。")
        for item, absent in sorted(missing_core_by_project.items()):
            if absent:
                print(f"[NON-DEPLOYABLE] {item.name} 缺失核心文件：{', '.join(absent)}")
            for notice in format_archive_rehydration_notices(
                item,
                missing_core=absent,
                rehydrate_issues=rehydration_limits_by_project.get(item.name, ()),
            ):
                print(notice)
    # This digest came from the held staging FD, not the replaceable public name.
    return (output, archive_sha256, release) if return_approved_publication else output
