"""Pure standard-library atomic file write and exclusive flock primitives."""

from __future__ import annotations

from contextlib import contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Any, Iterator

__all__ = ("atomic_write_bytes", "atomic_write_text", "atomic_write_json", "exclusive_flock")


def atomic_write_bytes(
    path: str | os.PathLike[str], data: bytes | bytearray | memoryview, mode: int = 0o644
) -> Path:
    """Atomically write ``data`` via a same-directory temp file, fsync, and replace."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    if not isinstance(mode, int) or isinstance(mode, bool) or not 0 <= mode <= 0o7777:
        raise ValueError("mode must be a valid POSIX permission integer")
    target = Path(path)
    parent = target.parent
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=os.fspath(parent))
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            try:
                count = os.write(fd, view[written:])
            except InterruptedError:
                continue
            if count <= 0:
                raise OSError(errno.EIO, f"short write to temporary file for {target}")
            written += count
        os.fchmod(fd, mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, target)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    _unsup = (errno.EINVAL, errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP), errno.EBADF, errno.EISDIR)
    dir_fd = -1
    try:
        dir_fd = os.open(os.fspath(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _unsup:
            raise
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)
    return target


def atomic_write_text(
    path: str | os.PathLike[str], text: str, encoding: str = "utf-8", mode: int = 0o644
) -> Path:
    """Atomically write encoded ``text`` to ``path``."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    return atomic_write_bytes(path, text.encode(encoding), mode=mode)


def atomic_write_json(
    path: str | os.PathLike[str],
    payload: Any,
    *,
    mode: int = 0o644,
    indent: int | None = 2,
    sort_keys: bool = True,
    ensure_ascii: bool = False,
) -> Path:
    """Serialize ``payload`` to JSON with trailing newline and write atomically."""
    rendered = json.dumps(payload, indent=indent, sort_keys=sort_keys, ensure_ascii=ensure_ascii) + "\n"
    return atomic_write_text(path, rendered, encoding="utf-8", mode=mode)


@contextmanager
def exclusive_flock(
    lock_path: str | os.PathLike[str], nonblocking: bool = False, mode: int = 0o644
) -> Iterator[int]:
    """Acquire an exclusive OS flock on ``lock_path`` for the context duration."""
    target = Path(lock_path)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(target), flags, mode)
    locked = False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"lock path is not a regular file: {target}")
        fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
        locked = True
        yield fd
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)
