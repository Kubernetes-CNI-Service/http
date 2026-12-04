"""Pre-A.2 scratch seam; not a live image, roster, approval, or release gate."""

from contextlib import ExitStack, contextmanager
import hashlib
from itertools import islice
import os
from pathlib import Path
import re
import stat
from types import MappingProxyType

from test_cases.native_cpld_physical_io import owned_test_root
from test_cases.native_cpld_safe_image import (
    _CURRENT_CPLD_DIR_ERROR,
    _current_cpld_absolute_dir,
    _current_cpld_directory_at,
    _current_cpld_file_identity,
    _current_cpld_read_at,
)


_MAX_NODES = 64
_MAX_DEPTH = 8
_MAX_FILE_BYTES = 1024 * 1024
_MAX_TOTAL_BYTES = 4 * _MAX_FILE_BYTES
_SEAL_REFUSED = "sealed source cohort roster refused"
_ROOT_REFUSED = "source cohort root refused"
_TYPE_REFUSED = "source cohort member type refused"
_MEMBERSHIP = "source cohort membership differs"
_BYTES = "source cohort bytes differ"


def _sealed_roster(expected):
    if type(expected) is not MappingProxyType:
        raise AssertionError(_SEAL_REFUSED)
    # A proxy is a read-only view, not ownership of its backing dict. Bound
    # and snapshot the trusted caller's primitive rows once, before source IO.
    rows = tuple(islice(expected.items(), _MAX_NODES + 1))
    if not 1 <= len(rows) <= _MAX_NODES:
        raise AssertionError(_SEAL_REFUSED)
    files, layout, total = {}, {(): set()}, 0
    for name, entry in rows:
        if type(name) is not str or len(name) > 1024 or type(entry) is not tuple or len(entry) != 2:
            raise AssertionError(_SEAL_REFUSED)
        size, digest = entry
        parts = tuple(name.split("/"))
        if (len(parts) > _MAX_DEPTH or any(
                part in (".", "..") or not re.fullmatch(r"[a-zA-Z0-9._-]{1,127}", part)
                for part in parts)
                or type(size) is not int or not 0 <= size <= _MAX_FILE_BYTES
                or type(digest) is not str or len(digest) != 64
                or not re.fullmatch(r"[0-9a-f]{64}", digest) or parts in files):
            raise AssertionError(_SEAL_REFUSED)
        total += size
        files[parts] = (name, size, digest)
        for offset, part in enumerate(parts):
            layout.setdefault(parts[:offset], set()).add(part)
        if total > _MAX_TOTAL_BYTES or len(files) + len(layout) > _MAX_NODES:
            raise AssertionError(_SEAL_REFUSED)
    if files.keys() & layout.keys():
        raise AssertionError(_SEAL_REFUSED)
    return files, layout


@contextmanager
def _held(directory, reason):
    try:
        with directory as fd:
            yield fd
    except AssertionError as error:
        if str(error) == _CURRENT_CPLD_DIR_ERROR:
            raise AssertionError(reason) from error
        raise


def _require_exact_members(fd, expected):
    remaining = expected.copy()
    # Stop on the first extra entry; a hostile large directory cannot force
    # an unbounded listdir allocation. Names, not their targets, are scanned.
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name not in remaining:
                raise AssertionError(_MEMBERSHIP)
            remaining.remove(entry.name)
    if remaining:
        raise AssertionError(_MEMBERSHIP)


def admit_owned_source_cohort(source, expected):
    """Return exact checked bytes for an owned synthetic, closed-world tree.

    The caller supplies a sealed relative regular-file path -> (size, SHA-256)
    spec independently of the source. No writes, follow-by-name rereads,
    metadata trust, or fallback to the legacy inverse or fixed CPLD image.
    """
    files, layout = _sealed_roster(expected)
    root = owned_test_root()
    checkout = Path(__file__).resolve().parents[1]
    if type(source) not in (str, type(root)):
        raise AssertionError(_ROOT_REFUSED)
    path = Path(source)
    if (str(path) != os.fspath(source) or path.parent != root or ".." in path.parts
            or root in (checkout, *checkout.parents) or checkout in root.parents):
        raise AssertionError(_ROOT_REFUSED)

    admitted = {}
    try:
        with ExitStack() as chain:
            root_fd = chain.enter_context(_held(_current_cpld_absolute_dir(root, mode=0o700), _ROOT_REFUSED))
            dirs = {(): chain.enter_context(_held(
                _current_cpld_directory_at(path.name, root_fd, mode=0o700), _TYPE_REFUSED))}
            directory_stamps = {}
            for parts in sorted(layout):
                if parts:
                    dirs[parts] = chain.enter_context(_held(
                        _current_cpld_directory_at(parts[-1], dirs[parts[:-1]], mode=0o700),
                        _TYPE_REFUSED))
                fd = dirs[parts]
                directory_stamps[parts] = _current_cpld_file_identity(os.fstat(fd))
                _require_exact_members(fd, layout[parts])

            leaf_stamps = {}
            for parts, (name, size, digest) in sorted(files.items()):
                fd, leaf = dirs[parts[:-1]], parts[-1]
                seen = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISREG(seen.st_mode):
                    raise AssertionError(_TYPE_REFUSED)
                if seen.st_size != size:
                    raise AssertionError(_BYTES)
                leaf_stamps[parts] = _current_cpld_file_identity(seen)
                raw = _current_cpld_read_at(fd, leaf, limit=size, size=size, private=True,
                                            failure=_TYPE_REFUSED)
                if hashlib.sha256(raw).hexdigest() != digest:
                    raise AssertionError(_BYTES)
                admitted[name] = raw

            # The result is a checked byte capture, not an authority to use a
            # path later. Recheck names/stamps while parents remain held.
            for parts, before in leaf_stamps.items():
                observed = os.stat(parts[-1], dir_fd=dirs[parts[:-1]], follow_symlinks=False)
                if _current_cpld_file_identity(observed) != before:
                    raise AssertionError(_BYTES)
            for parts, before in directory_stamps.items():
                if _current_cpld_file_identity(os.fstat(dirs[parts])) != before:
                    raise AssertionError(_MEMBERSHIP)
    except OSError as error:
        raise AssertionError("source cohort filesystem read refused") from error
    return MappingProxyType(admitted)


def read_pinned_v2_sources(source):
    """Capture fixed D9-3 V2 bytes for tests without copying or executing them."""
    from test_cases.native_os_safe_image import PRODUCTION_PINS

    checkout = Path(__file__).resolve().parents[1]
    if type(source) not in (str, type(checkout)):
        raise AssertionError(_ROOT_REFUSED)
    if os.fspath(source) != os.fspath(checkout):
        # Closed-world mirrors are separately confined to a fresh owned root.
        return admit_owned_source_cohort(source, PRODUCTION_PINS)

    files, layout = _sealed_roster(PRODUCTION_PINS)
    admitted = {}
    try:
        with ExitStack() as chain:
            root_fd = chain.enter_context(_held(_current_cpld_absolute_dir(checkout), _ROOT_REFUSED))
            directories = {(): root_fd}
            for parts in sorted(layout):
                if parts:
                    directories[parts] = chain.enter_context(_held(
                        _current_cpld_directory_at(parts[-1], directories[parts[:-1]]), _TYPE_REFUSED))
            stamps = {}
            for parts, (name, size, digest) in sorted(files.items()):
                parent, leaf = directories[parts[:-1]], parts[-1]
                named = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                if not stat.S_ISREG(named.st_mode):
                    raise AssertionError(f"{_TYPE_REFUSED}: {name}")
                if named.st_size != size:
                    raise AssertionError(f"{_BYTES}: {name}")
                stamps[parts] = _current_cpld_file_identity(named)
                raw = _current_cpld_read_at(parent, leaf, limit=size, size=size, failure=_TYPE_REFUSED)
                if hashlib.sha256(raw).hexdigest() != digest:
                    raise AssertionError(f"{_BYTES}: {name}")
                admitted[name] = raw
            for parts, stamp in stamps.items():
                observed = os.stat(parts[-1], dir_fd=directories[parts[:-1]], follow_symlinks=False)
                if _current_cpld_file_identity(observed) != stamp:
                    raise AssertionError(f"{_BYTES}: {'/'.join(parts)}")
    except OSError as error:
        raise AssertionError("source cohort filesystem read refused") from error
    return MappingProxyType(admitted)
