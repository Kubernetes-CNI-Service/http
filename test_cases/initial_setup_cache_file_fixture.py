"""Private readonly cache TEST writer boundary; no production dependency."""

import builtins
from contextlib import ExitStack, contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
from unittest import mock


_HOLD = "FIXTURE HOLD: cache write outside qualified custody"
_LIMIT = 16 * 1024 * 1024
_CACHE_NAMES = {"targets.json", "targets.json.sha256", "targets.json.tmp", "targets.json.sha256.tmp"}
_SNAPSHOT_NAMES = {
    "EXAMPLE-JUMP01.snapshot.txt", "EXAMPLE-JUMP01.snapshot.txt.tmp",
    "EXAMPLE-JUMP01.snapshot.txt.addresses.json", "spine-jump-routes.json",
}
_DEVICE_DIR = re.compile(r"devices-[0-9]{8}-[0-9]{6}-[a-z0-9_]{8}")
_DEVICE_NAME = re.compile(r"(?:summary\.json|EXAMPLE-IB01(?:\.attempt-[1-9][0-9]*)?\.(?:json|log))")


def _refuse(*args, **kwargs):
    raise RuntimeError(_HOLD)


def _secret_pattern(text):
    # Match raw UTF-8, short JSON escapes, and arbitrary mixed JSON \uXXXX
    # encodings, including case variation and UTF-16 surrogate-pair notation.
    parts, width = [], 0
    for char in text:
        raw = char.encode("utf-8")
        escaped = json.dumps(char, ensure_ascii=False)[1:-1].encode("utf-8")
        units = char.encode("utf-16-be")
        unicode_escape = b"".join(
            b"\\u" + units[index:index + 2].hex().encode("ascii") for index in range(0, len(units), 2))
        options = {re.escape(raw), re.escape(escaped), b"(?i:" + re.escape(unicode_escape) + b")"}
        if char == "/":
            options.add(re.escape(b"\\/"))
        parts.append(b"(?:" + b"|".join(sorted(options)) + b")")
        width += max(len(raw), len(escaped), len(unicode_escape))
    return re.compile(b"".join(parts)), width


class _CheckedStream:
    __slots__ = ("_handle", "_custody", "_encoding", "_tail", "_size")

    def __init__(self, handle, custody, encoding):
        self._handle, self._custody, self._encoding = handle, custody, encoding
        self._tail, self._size = b"", 0

    def write(self, payload):
        if self._encoding is None:
            if type(payload) is not bytes:
                _refuse()
            raw = payload
        else:
            if type(payload) is not str:
                _refuse()
            raw = payload.encode(self._encoding)
        if self._size + len(raw) > _LIMIT:
            _refuse()
        tail = self._custody.check(raw, previous=self._tail)
        written = self._handle.write(payload)
        if written != len(payload):
            _refuse()
        self._size += len(raw)
        self._tail = tail
        return written

    def flush(self):
        self._handle.flush()

    def close(self):
        self._handle.close()

    @property
    def closed(self):
        return self._handle.closed

    def __enter__(self):
        return self

    def __exit__(self, *error):
        return self._handle.__exit__(*error)

    # Do not offer fileno()/buffer/raw/seek/writelines, which would bypass
    # coverage or stitch an already checked byte stream into another payload.


class OwnedCacheFileFixture:
    def __init__(self, root, root_id, protected):
        if len(protected) != 3 or any(type(value) is not str or not 0 < len(value) <= 1024
                                     for value in protected):
            _refuse()
        self.root, self.root_id = root, root_id
        self.patterns = [_secret_pattern(value) for value in protected]
        self._hash_ids = frozenset(hashlib.sha256(value.encode("utf-8")).digest() for value in protected[1:])
        self.tail_size = max(width for _, width in self.patterns) - 1
        self._open, self._write = os.open, os.write
        self._truncate, self._io_open = os.ftruncate, io.open
        self._pty, self._cache_fd = {}, {}
        self._root()

    def _root(self):
        info = self.root.lstat()
        if (self.root.resolve(strict=True) != self.root
                or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
                or info.st_uid != os.getuid() or (info.st_dev, info.st_ino) != self.root_id):
            _refuse()

    def check(self, payload, *, previous=b"", plaintext_only=False):
        if type(payload) is not bytes or len(payload) > _LIMIT:
            _refuse()
        joined = previous + payload
        patterns = self.patterns[:1] if plaintext_only else self.patterns
        if any(pattern.search(joined) for pattern, _ in patterns):
            _refuse()
        return joined[-self.tail_size:] if self.tail_size else b""

    def _path(self, path, *, directory=False, special=None):
        self._root()
        path = Path(path)
        if (not path.is_absolute() or ".." in path.parts
                or path.parent.resolve(strict=True) != path.parent):
            _refuse()
        self.check(os.fsencode(path))
        parts = path.relative_to(self.root).parts if path.is_relative_to(self.root) else ()
        if special == "hash-yaml":
            allowed = parts == ("project", "01-global.yaml")
        elif special == "observer":
            allowed = parts == ("transport-events.jsonl",)
        elif directory:
            allowed = (parts in (("out",), ("out", "snapshots"))
                       or len(parts) == 2 and parts[0] == "out" and _DEVICE_DIR.fullmatch(parts[1]))
        else:
            allowed = (len(parts) == 2 and parts[0] == "out"
                       and (parts[1] in _CACHE_NAMES or parts[1] == "report.log")
                       or len(parts) == 3 and parts[0] == "out"
                       and (parts[1] == "snapshots" and parts[2] in _SNAPSHOT_NAMES
                            or _DEVICE_DIR.fullmatch(parts[1]) and _DEVICE_NAME.fullmatch(parts[2])))
        if not allowed:
            _refuse()
        try:
            info = path.lstat()
        except FileNotFoundError:
            return path
        if (info.st_uid != os.getuid()
                or (not stat.S_ISDIR(info.st_mode) if directory
                    else not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
            _refuse()
        return path

    def _file_open(self, path, flags):
        # Hold the verified parent name before opening just its one leaf.
        parent = self._open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            held = os.fstat(parent)
            named = path.parent.lstat()
            if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
                _refuse()
            return self._open(path.name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
        finally:
            os.close(parent)

    def write_hash_yaml(self, path, payload, hashes):
        self.check(payload, plaintext_only=True)
        if (type(hashes) not in (tuple, list) or len(hashes) != 2
                or any(type(value) is not str or not 0 < len(value) <= 1024 for value in hashes)):
            _refuse()
        qualified = frozenset(hashlib.sha256(value.encode("utf-8")).digest() for value in hashes)
        if len(qualified) != 2 or qualified != self._hash_ids:
            _refuse()
        expected = {b" " + json.dumps(value).encode("ascii") for value in hashes}
        key_name = b"password"
        field_left = b" " * 12 + key_name
        lines, remaining = payload.split(b"\n"), []
        for index, line in enumerate(lines):
            left, colon, scalar = line.partition(b":")
            terminated = index < len(lines) - 1
            if not colon or left.strip(b" \t'\"") != key_name:
                remaining.append(line + (b"\n" if terminated else b""))
                continue
            if left != field_left or not terminated or scalar not in expected:
                _refuse()
            expected.remove(scalar)  # a second copy cannot satisfy another field
        if expected:
            _refuse()
        self.check(b"".join(remaining))
        exact = self._path(path, special="hash-yaml")
        with self._io_open(exact, "xb", opener=lambda _, flags: self._file_open(exact, flags)) as stream:
            stream.write(payload)

    def open_existing_cache(self, path, checked_payload):
        if path.name not in {"targets.json", "targets.json.sha256"} or path.parent != self.root / "out":
            _refuse()
        self.check(checked_payload)
        fd = self._file_open(self._path(path), os.O_WRONLY)
        info = os.fstat(fd)
        self._cache_fd[fd] = ((info.st_dev, info.st_ino), checked_payload, None)
        return fd

    def _existing_cache(self, fd):
        info = os.fstat(fd)
        record = self._cache_fd.get(fd)
        if record is None or record[0] != (info.st_dev, info.st_ino):
            _refuse()
        return record

    def truncate_existing_cache(self, fd):
        key, expected, position = self._existing_cache(fd)
        if position is not None:
            _refuse()
        self._truncate(fd, 0)
        self._cache_fd[fd] = (key, expected, 0)

    def write_existing_cache(self, fd, payload):
        key, expected, position = self._existing_cache(fd)
        if position is None or type(payload) is not bytes or payload != expected[position:]:
            _refuse()
        count = self._write(fd, payload)
        self._cache_fd[fd] = (key, expected, position + count)
        return count

    def close_existing_cache(self, fd):
        self._existing_cache(fd)
        del self._cache_fd[fd]
        os.close(fd)

    def append_adapter_error(self, path, payload):
        self.check(payload)
        if len(payload) > 1024:
            _refuse()
        exact = self._path(path, special="observer")
        fd = self._file_open(exact, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        try:
            if self._write(fd, payload) != len(payload):
                _refuse()
        finally:
            os.close(fd)

    @staticmethod
    def _anonymous_pipe(fd):
        if type(fd) is not int or fd <= 2:
            return False
        info = os.fstat(fd)
        return stat.S_ISFIFO(info.st_mode) and info.st_nlink == 0

    def register_pty(self, fd):
        if not os.isatty(fd):
            _refuse()
        info = os.fstat(fd)
        self._pty[fd] = (info.st_dev, info.st_ino, info.st_rdev)

    @contextmanager
    def subject(self):
        python_open, raw_io_open = builtins.open, io.open
        path_mkdir = Path.mkdir
        mkdir, rename, replace, unlink, chmod = os.mkdir, os.rename, os.replace, os.unlink, os.chmod

        def mutates(mode):
            return type(mode) is not str or any(flag in mode for flag in "wax+")

        def path_stream(path, mode="r", buffering=-1, encoding=None, errors=None, newline=None):
            if not mutates(mode):
                # Python 3.9 Path.open supplies its own cached accessor as an
                # io.open opener. Keep ordinary reads under the native guard
                # without reopening that hook to arbitrary user callbacks.
                return self._io_open(path, mode, buffering, encoding, errors, newline)
            binary = mode in ("wb", "xb")
            if (mode not in ("w", "x", "wb", "xb") or errors not in (None, "strict")
                    or newline not in (None, "", "\n")
                    or encoding not in (None, "ascii", "utf-8") or binary and encoding is not None):
                _refuse()
            path = self._path(path)
            handle = self._io_open(path, mode, buffering, encoding or (None if binary else "utf-8"),
                                   errors, newline, opener=lambda _, flags: self._file_open(path, flags))
            return _CheckedStream(handle, self, None if binary else encoding or "utf-8")

        def write_text(path, payload, encoding=None, errors=None, newline=None):
            if type(payload) is not str or encoding not in (None, "ascii", "utf-8"):
                _refuse()
            self.check(payload.encode(encoding or "utf-8"))
            with path_stream(path, "w", encoding=encoding, errors=errors, newline=newline) as handle:
                return handle.write(payload)

        def write_bytes(path, payload):
            self.check(payload)
            with path_stream(path, "wb") as handle:
                return handle.write(payload)

        def guard_raw_stream(reader):
            def raw_stream(file, mode="r", *args, **kwargs):
                if (len(args) >= 6 or kwargs.get("opener") is not None
                        or mutates(mode) and not self._anonymous_pipe(file)):
                    _refuse()
                return reader(file, mode, *args, **kwargs)
            return raw_stream

        def raw_open(path, flags, mode=0o777, *, dir_fd=None):
            if flags & (os.O_ACCMODE | os.O_CREAT | os.O_APPEND | os.O_TRUNC | os.O_EXCL):
                _refuse()
            return self._open(path, flags, mode, dir_fd=dir_fd)

        def raw_write(fd, payload):
            if not self._anonymous_pipe(fd):
                found = os.fstat(fd)
                if (not os.isatty(fd) or self._pty.get(fd) != (found.st_dev, found.st_ino, found.st_rdev)):
                    _refuse()
            return self._write(fd, payload)

        def guard_rename(mover):
            def move(source, target):
                return mover(self._path(source), self._path(target))
            return move

        def guard_path_rename(mover):
            def move(path, target):
                mover(self._path(path), self._path(target))
                return Path(target)
            return move

        def guard_path_unlink(path, missing_ok=False):
            try:
                unlink(self._path(path))
            except FileNotFoundError:
                if not missing_ok:
                    raise

        def guard_chmod(path, mode, *, follow_symlinks=True):
            if mode != 0o600:
                _refuse()
            return chmod(self._path(path), mode, follow_symlinks=follow_symlinks)

        with ExitStack() as patches:
            patch = patches.enter_context
            patch(mock.patch.object(Path, "open", path_stream))
            patch(mock.patch.object(Path, "write_text", write_text))
            patch(mock.patch.object(Path, "write_bytes", write_bytes))
            # Python 3.9 pathlib caches several os methods on its accessor;
            # intercept the Path surface as well as the raw os surface.
            patch(mock.patch.object(Path, "mkdir", lambda path, mode=0o777, parents=False, exist_ok=False:
                                    path_mkdir(self._path(path, directory=True), mode, parents, exist_ok)))
            patch(mock.patch.object(Path, "unlink", guard_path_unlink))
            patch(mock.patch.object(Path, "rename", guard_path_rename(rename)))
            patch(mock.patch.object(Path, "replace", guard_path_rename(replace)))
            patch(mock.patch.object(Path, "chmod", guard_chmod))
            for name in ("touch", "symlink_to", "hardlink_to", "link_to", "rmdir"):
                if hasattr(Path, name):
                    patch(mock.patch.object(Path, name, _refuse))
            patch(mock.patch.object(builtins, "open", guard_raw_stream(python_open)))
            patch(mock.patch.object(io, "open", guard_raw_stream(raw_io_open)))
            for name, replacement in (
                ("open", raw_open), ("write", raw_write), ("chmod", guard_chmod),
                ("mkdir", lambda path, mode=0o777: mkdir(self._path(path, directory=True), mode)),
                ("rename", guard_rename(rename)), ("replace", guard_rename(replace)),
                ("unlink", lambda path: unlink(self._path(path))),
            ):
                patch(mock.patch.object(os, name, replacement))
            for name in ("remove", "link", "symlink", "truncate", "ftruncate", "dup", "dup2",
                         "fchmod", "pwrite", "pwritev", "writev"):
                if hasattr(os, name):
                    patch(mock.patch.object(os, name, _refuse))
            yield
