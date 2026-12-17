"""Project-bound, read-only port-map snapshot for the P1-0 migration.

Not a deployment/publication permit. A consumer must keep its existing
project/operation guards and revalidate its inputs before its first write.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat

from . import project_pointer


_MEMBER = "02-port-mapping.log"
_MAX_BYTES = 4 * 1024 * 1024  # Existing collection derivation source bound.


class ProjectRulesError(ValueError):
    """A project rule source could not be bound safely."""


@dataclass(frozen=True)
class ProjectPortMap:
    project: Path
    data: bytes
    sha256: str


def _directory_identity(item):
    return (item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_gid)


def _file_identity(item):
    return (*_directory_identity(item), item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)


@contextmanager
def _bound_directory(name, parent=None):
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISDIR(before.st_mode):
        raise ProjectRulesError("port-map source directory must be a real directory")
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        expected = _directory_identity(before)
        if _directory_identity(os.fstat(fd)) != expected:
            raise ProjectRulesError("port-map source directory changed before access")
        yield fd
        if (_directory_identity(os.fstat(fd)) != expected
                or _directory_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != expected):
            raise ProjectRulesError("port-map source directory changed during access")
    finally:
        os.close(fd)


def _pointer_stamp(day_fd):
    try:
        item = os.stat("activate-project", dir_fd=day_fd, follow_symlinks=False)
    except FileNotFoundError as exc:
        raise ProjectRulesError("no active project: activate-project is missing") from exc
    if not stat.S_ISLNK(item.st_mode):
        raise ProjectRulesError("activate-project is not a project link")
    text = os.readlink("activate-project", dir_fd=day_fd)
    stamp = _file_identity(item)
    if _file_identity(os.stat("activate-project", dir_fd=day_fd, follow_symlinks=False)) != stamp:
        raise ProjectRulesError("activate-project changed while selecting the rules")
    return stamp, text


def _require_same_eligible_project(project, day_fd, project_fd):
    expected = _directory_identity(os.fstat(project_fd))

    def read_control(qualifier_fd, name, limit):
        # The compatibility eligibility core normally opens the named
        # project. Qualify only if its actual descriptor is the one held
        # for this rule read, including ordinary projects with no markers.
        if _directory_identity(os.fstat(qualifier_fd)) != expected:
            raise ProjectRulesError("port-map qualification opened a different project directory")
        return project_pointer._read_rehydrate_control(qualifier_fd, name, limit)

    project_pointer._require_project_eligible(project, read_control)
    if _directory_identity(os.stat(project.name, dir_fd=day_fd, follow_symlinks=False)) != expected:
        raise ProjectRulesError("port-map project changed during eligibility check")


def _read_member(directory_fd):
    before = os.stat(_MEMBER, dir_fd=directory_fd, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 <= before.st_size <= _MAX_BYTES:
        raise ProjectRulesError("port map must be a bounded, singly linked regular file")
    fd = os.open(_MEMBER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory_fd)
    try:
        expected = _file_identity(before)
        if _file_identity(os.fstat(fd)) != expected:
            raise ProjectRulesError("port map was replaced before read")
        data = bytearray()
        while len(data) <= before.st_size:
            remaining = before.st_size + 1 - len(data)
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            data.extend(chunk)
        if (len(data) != before.st_size or _file_identity(os.fstat(fd)) != expected
                or _file_identity(os.stat(_MEMBER, dir_fd=directory_fd, follow_symlinks=False)) != expected):
            raise ProjectRulesError("port map changed while reading")
        return bytes(data)
    finally:
        os.close(fd)


def read_project_port_map(http_root: Path, *, project: Path | None = None) -> ProjectPortMap:
    """Read the fixed rule from one real project, with no fallback or writes.

    The workspace root is supplied by the trusted caller. Explicit selection
    must be a direct child under its canonical DAY0-Prepare and is independent
    of the active pointer. Path and bytes are bound for this read only.
    """
    try:
        root = Path(http_root)
        if not all(getattr(os, name, 0) for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC")):
            raise ProjectRulesError("port-map snapshot requires native no-follow file access")
        if not root.is_absolute() or root.resolve(strict=True) != root:
            raise ProjectRulesError("port-map workspace root must be canonical")
        day0 = root / "DAY0-Prepare"
        with _bound_directory(root) as root_fd, _bound_directory(day0.name, root_fd) as day_fd:
            stamp = None
            if project is None:
                stamp = _pointer_stamp(day_fd)
                if "/" in stamp[1]:
                    raise ProjectRulesError("activate-project must name one direct project")
                selected = day0 / stamp[1]
            else:
                raw_project = Path(project)
                if raw_project.name in ("", ".", "..") or not stat.S_ISDIR(raw_project.lstat().st_mode):
                    raise ProjectRulesError("port-map project must be a direct project directory")
                canonical_day0 = day0.resolve(strict=True)
                if raw_project.parent.resolve(strict=True) != canonical_day0:
                    raise ProjectRulesError("port-map project must be a direct project directory")
                selected = canonical_day0 / raw_project.name
            if (selected.parent != day0 or selected.name.startswith(".")
                    or selected.name in project_pointer.ACTIVE_PROJECT_EXCLUDED_NAMES):
                raise ProjectRulesError("port-map project must be a direct project directory")
            with _bound_directory(selected.name, day_fd) as project_fd:
                _require_same_eligible_project(selected, day_fd, project_fd)
                with _bound_directory("p2p-rules", project_fd) as rules_fd:
                    data = _read_member(rules_fd)
            if stamp is not None and _pointer_stamp(day_fd) != stamp:
                raise ProjectRulesError("activate-project changed while reading the rules")
    except ProjectRulesError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise ProjectRulesError("selected project port map is not available") from exc
    return ProjectPortMap(selected, data, hashlib.sha256(data).hexdigest())
