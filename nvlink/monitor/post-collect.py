#!/usr/bin/env python3
"""Turn one NVLink switch collection archive into Completion Point B artifacts and HTML.

Implements:
- `.11 §9.2` (`R-018`): per-network single-instance analysis lock coalescing pending triggers to
  the newest qualified round (no FIFO backlog) with post-unlock boundary re-check; coherent Point B
  staging and atomic publication of `nvl-status/latest-b.json` + `<stem>.b-receipt.json` (`0750`)
  plus `tools/collection_archive.py` retention rotation.
- `.15 §3.2` (`BUG-05`): explicit subprocess timeouts catching `subprocess.TimeoutExpired` (`rc=2`).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import time
from typing import Callable, Iterable, Optional


BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))


def _managed_path(name: str) -> Path:
    local = BASE / name
    pointer = BASE / "project-files"
    if pointer.is_dir() and (local.is_symlink() or not local.exists()):
        return pointer / name if name == "99-output-p2p" else pointer / "99-output-monitor/nvlink" / name
    return local


ARCHIVE_DIR = _managed_path("nvsw-info")
OUTPUT_DIR = _managed_path("99-output-p2p")
STATUS_LINK = _managed_path("nvsw-status")
LINK_DIR = _managed_path("nvsw-link")
NVSW_STATUS_LINK = STATUS_LINK
LEGACY_STATUS_LINK = BASE / "nvl-status"
HTML_GENERATOR = HTTP_ROOT / "monitor/generate-monitor-html.py"
SWITCH_STATUS = HTTP_ROOT / "monitor/issue-tracker/switch-status.py"

SUBPROCESS_TIMEOUT_SECONDS = 600
SWITCH_STATUS_TIMEOUT_SECONDS = 120
POINT_B_SCHEMA = "nvl-post-collect-b-v1"
ARCHIVE_STAMP_RE = re.compile(
    r"^(?P<minute>\d{8}-\d{4})(?:-(?P<env>prod|air))?\.(?:tar\.gz|tgz)$",
    re.IGNORECASE,
)

_ACTIVE_LOG_FILE: Optional[Path] = None


def log(message: str) -> None:
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    line = f"[{timestamp}] [NVL-CLOSED-LOOP] {message}"
    print(line, flush=True)
    if _ACTIVE_LOG_FILE is not None:
        try:
            with _ACTIVE_LOG_FILE.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def archive_stem(path: Path) -> str:
    return re.sub(r"\.(?:tar\.gz|tgz)$", "", path.name, flags=re.IGNORECASE)


def run_command(
    command: list[str],
    *,
    timeout: float = SUBPROCESS_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        text=True,
        capture_output=True,
        check=False,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
    )


def emit_process_output(completed: subprocess.CompletedProcess[str]) -> None:
    for stream_name, output in (("stdout", completed.stdout), ("stderr", completed.stderr)):
        for line in (output or "").splitlines():
            log(f"[{stream_name}] {line}")


def _atomic_write_json(target: Path, document: object, *, mode: int = 0o640) -> None:
    """Write JSON atomically via same-parent temp file so `os.replace` never crosses filesystems."""
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    raw = (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    tmp_path = parent / f".{target.name}.{secrets.token_hex(12)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(tmp_path, flags, 0o600)
    replaced = False
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(tmp_path, target)
        replaced = True
    finally:
        if not replaced:
            tmp_path.unlink(missing_ok=True)


def _reject_json_nan(token: str) -> object:
    raise ValueError(f"non-standard JSON numeric token rejected: {token!r}")


def _install_entrypoint_trace(argv: Optional[Iterable[str]] = None) -> None:
    try:
        from tools import exec_trace
        eff = [str(Path(__file__).resolve()), *(sys.argv[1:] if argv is None else list(argv))]
        exec_trace.install_entrypoint_trace(__file__, eff, periodic=True)
    except Exception:
        pass


MAX_INFLIGHT_RETRIES = 5
RETRY_BACKOFF_SCHEDULE_SECONDS: tuple[float, ...] = (2.0, 5.0, 15.0, 30.0, 60.0)
_PIN_SUBDIR_RE = re.compile(r"^\.inflight-archive-[0-9]+-[0-9a-f]{12}$")
_PIN_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
_PIN_METADATA_KEYS = (
    "pinned_archive_dir",
    "pinned_archive_name",
    "pinned_archive_dev",
    "pinned_archive_ino",
    "pinned_archive_path",
)


class PinArchiveError(OSError):
    """Raised when an archive cannot be safely pinned inside the trusted state directory."""


class QueueMarkerTamperedError(ValueError):
    """Raised when a queue marker contains out-of-bounds, symlinked, or inode-mismatched pin metadata."""


def _now_epoch() -> float:
    return time.time()


def ensure_status_dir(status_dir: Path) -> Path:
    status_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(status_dir, 0o750)
    return status_dir


def _open_trusted_status_dir_fd(status_dir: Path) -> int:
    st_before = status_dir.lstat()
    if stat.S_ISLNK(st_before.st_mode) or not stat.S_ISDIR(st_before.st_mode):
        raise QueueMarkerTamperedError(f"trusted status_dir is not a real directory: {status_dir}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dir_fd = os.open(status_dir, flags)
    try:
        st_open = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_open.st_mode) or (st_open.st_dev, st_open.st_ino) != (
            st_before.st_dev,
            st_before.st_ino,
        ):
            raise QueueMarkerTamperedError(f"status_dir identity changed during open: {status_dir}")
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _round_order_key(payload: dict) -> tuple[str, int, str]:
    rkey = str(payload.get("round_key") or "")
    seq = int(payload.get("sequence") or 0)
    arch = str(payload.get("original_archive") or payload.get("archive") or "")
    return (rkey, seq, arch)


def _pin_archive_for_pending(
    status_dir: Path,
    archive_str: str,
    seq: int,
    *,
    require_pin: bool = False,
) -> Optional[dict[str, object]]:
    if not archive_str:
        if require_pin:
            raise PinArchiveError(errno.EINVAL, "missing archive path for pinned snapshot")
        return None
    src = Path(archive_str).expanduser()
    try:
        src_lstat = src.lstat()
    except FileNotFoundError as exc:
        if require_pin:
            raise PinArchiveError(errno.ENOENT, f"collection archive does not exist: {src}") from exc
        return None
    except OSError as exc:
        raise PinArchiveError(exc.errno or errno.EIO, f"cannot stat collection archive {src}: {exc}") from exc

    try:
        src_real = src.resolve(strict=True) if stat.S_ISLNK(src_lstat.st_mode) else src
        real_stat = src_real.lstat()
    except OSError as exc:
        raise PinArchiveError(exc.errno or errno.EIO, f"cannot resolve collection archive {src}: {exc}") from exc
    if not stat.S_ISREG(real_stat.st_mode):
        raise PinArchiveError(errno.EINVAL, f"collection archive is not a regular file: {src}")

    fname = src.name
    if (
        not _PIN_FILENAME_RE.fullmatch(fname)
        or fname in {".", ".."}
        or ".." in fname
        or "/" in fname
        or "\\" in fname
    ):
        raise PinArchiveError(errno.EINVAL, f"unsafe archive filename for pin snapshot: {fname!r}")

    rel_dir = f".inflight-archive-{max(1, int(seq))}-{secrets.token_hex(6)}"
    status_fd = _open_trusted_status_dir_fd(status_dir)
    pin_dir_fd = -1
    created_dir = False
    try:
        os.mkdir(rel_dir, 0o700, dir_fd=status_fd)
        created_dir = True
        pin_dir_fd = os.open(
            rel_dir,
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
            dir_fd=status_fd,
        )
        pin_file = status_dir / rel_dir / fname
        try:
            os.link(src_real, pin_file)
        except OSError as exc:
            if exc.errno == errno.EXDEV:
                out_fd = os.open(
                    fname,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=pin_dir_fd,
                )
                with os.fdopen(out_fd, "wb") as out_fh, src_real.open("rb") as in_fh:
                    shutil.copyfileobj(in_fh, out_fh, length=1024 * 1024)
                    out_fh.flush()
                    os.fsync(out_fh.fileno())
            else:
                raise PinArchiveError(
                    exc.errno or errno.EIO,
                    f"hardlink snapshot creation failed for {src}: {exc}",
                ) from exc

        pinned_st = os.stat(fname, dir_fd=pin_dir_fd, follow_symlinks=False)
        if not stat.S_ISREG(pinned_st.st_mode):
            raise PinArchiveError(errno.EINVAL, f"pinned snapshot is not a regular file: {pin_file}")
        return {
            "pinned_archive_dir": rel_dir,
            "pinned_archive_name": fname,
            "pinned_archive_dev": int(pinned_st.st_dev),
            "pinned_archive_ino": int(pinned_st.st_ino),
            "archive_sha256": sha256_file(pin_file),
        }
    except BaseException as exc:
        if pin_dir_fd >= 0:
            try:
                os.unlink(fname, dir_fd=pin_dir_fd)
            except OSError:
                pass
            try:
                os.close(pin_dir_fd)
            except OSError:
                pass
            pin_dir_fd = -1
        if created_dir:
            try:
                os.rmdir(rel_dir, dir_fd=status_fd)
            except OSError:
                pass
        if isinstance(exc, PinArchiveError):
            raise
        if isinstance(exc, OSError):
            raise PinArchiveError(exc.errno or errno.EIO, f"pin snapshot failed for {src}: {exc}") from exc
        raise
    finally:
        if pin_dir_fd >= 0:
            os.close(pin_dir_fd)
        os.close(status_fd)


def _inspect_marker_pin_state(
    status_dir: Path,
    doc: dict,
) -> tuple[str, Optional[dict[str, object]], str]:
    if not any(doc.get(k) not in (None, "") for k in _PIN_METADATA_KEYS):
        return ("unpinned", None, "ok")
    rel_dir = doc.get("pinned_archive_dir")
    fname = doc.get("pinned_archive_name")
    dev = doc.get("pinned_archive_dev")
    ino = doc.get("pinned_archive_ino")
    if (
        not isinstance(rel_dir, str)
        or not _PIN_SUBDIR_RE.fullmatch(rel_dir)
        or "/" in rel_dir
        or "\\" in rel_dir
        or ".." in rel_dir
    ):
        return ("tampered", None, f"out-of-bounds or invalid pinned_archive_dir={rel_dir!r}")
    if (
        not isinstance(fname, str)
        or not _PIN_FILENAME_RE.fullmatch(fname)
        or fname in {".", ".."}
        or ".." in fname
        or "/" in fname
        or "\\" in fname
    ):
        return ("tampered", None, f"out-of-bounds or invalid pinned_archive_name={fname!r}")
    if (
        isinstance(dev, bool)
        or not isinstance(dev, int)
        or isinstance(ino, bool)
        or not isinstance(ino, int)
        or ino <= 0
    ):
        return ("tampered", None, "missing or invalid pinned_archive_dev/pinned_archive_ino")
    raw_compat_path = doc.get("pinned_archive_path")
    if raw_compat_path is not None:
        expected_lex = str(status_dir / rel_dir / fname)
        expected_res = str(status_dir.resolve(strict=False) / rel_dir / fname)
        if not isinstance(raw_compat_path, str) or raw_compat_path not in {expected_lex, expected_res}:
            return ("tampered", None, f"forged or out-of-bounds pinned_archive_path={raw_compat_path!r}")
    return (
        "pinned",
        {
            "pinned_archive_dir": rel_dir,
            "pinned_archive_name": fname,
            "pinned_archive_dev": dev,
            "pinned_archive_ino": ino,
        },
        "ok",
    )


def _pin_identity_tuple(doc: Optional[dict]) -> Optional[tuple[str, str, int, int]]:
    if not isinstance(doc, dict):
        return None
    rel_dir = doc.get("pinned_archive_dir")
    fname = doc.get("pinned_archive_name")
    dev = doc.get("pinned_archive_dev")
    ino = doc.get("pinned_archive_ino")
    if (
        isinstance(rel_dir, str)
        and isinstance(fname, str)
        and isinstance(dev, int)
        and not isinstance(dev, bool)
        and isinstance(ino, int)
        and not isinstance(ino, bool)
    ):
        return (rel_dir, fname, dev, ino)
    return None


def _cleanup_verified_pinned_archive(status_dir: Path, doc: dict) -> tuple[bool, Optional[str]]:
    state, meta, reason = _inspect_marker_pin_state(status_dir, doc)
    if state == "unpinned":
        return (False, None)
    if state == "tampered" or meta is None:
        log(f"[QUEUE] SECURITY/ERROR: refusing pinned archive cleanup ({reason})")
        return (False, reason)

    rel_dir = str(meta["pinned_archive_dir"])
    fname = str(meta["pinned_archive_name"])
    exp_dev = int(meta["pinned_archive_dev"])  # type: ignore[arg-type]
    exp_ino = int(meta["pinned_archive_ino"])  # type: ignore[arg-type]
    try:
        status_fd = _open_trusted_status_dir_fd(status_dir)
    except (OSError, QueueMarkerTamperedError) as exc:
        log(f"[QUEUE] SECURITY/ERROR: refusing cleanup under untrusted status_dir ({exc})")
        return (False, str(exc))

    pin_dir_fd = -1
    try:
        try:
            dir_st = os.stat(rel_dir, dir_fd=status_fd, follow_symlinks=False)
        except FileNotFoundError:
            return (False, None)
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            msg = f"symlinked or non-directory pin parent {rel_dir!r}"
            log(f"[QUEUE] SECURITY/ERROR: refusing cleanup ({msg})")
            return (False, msg)
        pin_dir_fd = os.open(
            rel_dir,
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
            dir_fd=status_fd,
        )
        opened_st = os.fstat(pin_dir_fd)
        if not stat.S_ISDIR(opened_st.st_mode) or (opened_st.st_dev, opened_st.st_ino) != (
            dir_st.st_dev,
            dir_st.st_ino,
        ):
            msg = f"pin parent {rel_dir!r} changed identity during open"
            log(f"[QUEUE] SECURITY/ERROR: refusing cleanup ({msg})")
            return (False, msg)
        try:
            file_st = os.stat(fname, dir_fd=pin_dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            os.close(pin_dir_fd)
            pin_dir_fd = -1
            try:
                os.rmdir(rel_dir, dir_fd=status_fd)
            except OSError:
                pass
            return (False, None)
        if stat.S_ISLNK(file_st.st_mode) or not stat.S_ISREG(file_st.st_mode):
            msg = f"non-regular pinned target {rel_dir}/{fname}"
            log(f"[QUEUE] SECURITY/ERROR: refusing cleanup ({msg})")
            return (False, msg)
        if (file_st.st_dev, file_st.st_ino) != (exp_dev, exp_ino):
            msg = f"inode mismatch on {rel_dir}/{fname}"
            log(f"[QUEUE] SECURITY/ERROR: refusing cleanup ({msg})")
            return (False, msg)
        os.unlink(fname, dir_fd=pin_dir_fd)
        os.close(pin_dir_fd)
        pin_dir_fd = -1
        try:
            os.rmdir(rel_dir, dir_fd=status_fd)
        except OSError:
            pass
        return (True, None)
    except OSError as exc:
        msg = f"confined cleanup failed on {rel_dir}/{fname}: {exc}"
        log(f"[QUEUE] SECURITY/ERROR: {msg}")
        return (False, msg)
    finally:
        if pin_dir_fd >= 0:
            os.close(pin_dir_fd)
        os.close(status_fd)


def _resolve_verified_pinned_archive(status_dir: Path, doc: dict) -> Optional[Path]:
    state, meta, reason = _inspect_marker_pin_state(status_dir, doc)
    if state == "unpinned":
        return None
    if state == "tampered" or meta is None:
        raise QueueMarkerTamperedError(reason)
    rel_dir = str(meta["pinned_archive_dir"])
    fname = str(meta["pinned_archive_name"])
    exp_dev = int(meta["pinned_archive_dev"])  # type: ignore[arg-type]
    exp_ino = int(meta["pinned_archive_ino"])  # type: ignore[arg-type]

    status_fd = _open_trusted_status_dir_fd(status_dir)
    pin_dir_fd = -1
    try:
        try:
            dir_st = os.stat(rel_dir, dir_fd=status_fd, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise QueueMarkerTamperedError(f"pinned parent missing: {rel_dir}") from exc
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            raise QueueMarkerTamperedError(f"symlinked or non-directory pin parent: {rel_dir}")
        pin_dir_fd = os.open(
            rel_dir,
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
            dir_fd=status_fd,
        )
        opened_st = os.fstat(pin_dir_fd)
        if (opened_st.st_dev, opened_st.st_ino) != (dir_st.st_dev, dir_st.st_ino):
            raise QueueMarkerTamperedError(f"pin parent identity changed: {rel_dir}")
        try:
            file_st = os.stat(fname, dir_fd=pin_dir_fd, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise QueueMarkerTamperedError(f"pinned archive missing: {rel_dir}/{fname}") from exc
        if stat.S_ISLNK(file_st.st_mode) or not stat.S_ISREG(file_st.st_mode):
            raise QueueMarkerTamperedError(f"pinned archive not regular: {rel_dir}/{fname}")
        if (file_st.st_dev, file_st.st_ino) != (exp_dev, exp_ino):
            raise QueueMarkerTamperedError(f"pinned archive inode mismatch: {rel_dir}/{fname}")
        return status_dir / rel_dir / fname
    finally:
        if pin_dir_fd >= 0:
            os.close(pin_dir_fd)
        os.close(status_fd)


def _quarantine_marker_locked(
    status_dir: Path,
    marker_path: Path,
    *,
    reason: str,
    marker_doc: Optional[dict] = None,
    raw_excerpt: Optional[str] = None,
) -> Optional[Path]:
    if marker_path.name not in {".pending-round.json", ".inflight-round.json"}:
        return None
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    q_path = status_dir / f".quarantined-round-{ts}-{secrets.token_hex(4)}.json"
    record: dict[str, object] = {
        "quarantined_at": ts,
        "source_marker": marker_path.name,
        "reason": reason,
    }
    if marker_doc is not None:
        sanitized = dict(marker_doc)
        sanitized.pop("pinned_archive_path", None)
        record["marker"] = sanitized
    if raw_excerpt is not None:
        record["raw_excerpt"] = raw_excerpt[:4096]
    try:
        _atomic_write_json(q_path, record, mode=0o600)
    except OSError:
        q_path = None
    try:
        status_fd = _open_trusted_status_dir_fd(status_dir)
        try:
            os.unlink(marker_path.name, dir_fd=status_fd)
        except FileNotFoundError:
            pass
        finally:
            os.close(status_fd)
    except (OSError, QueueMarkerTamperedError):
        marker_path.unlink(missing_ok=True)
    log(
        f"[QUEUE] WARN: quarantined {marker_path.name} -> "
        f"{q_path.name if q_path is not None else '<unwritten>'} (reason: {reason})"
    )
    return q_path


def _read_queue_marker_locked(status_dir: Path, marker_path: Path) -> Optional[dict]:
    if not os.path.lexists(marker_path):
        return None
    try:
        st = marker_path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        _quarantine_marker_locked(status_dir, marker_path, reason=f"corrupt non-regular {marker_path.name}")
        return None
    try:
        raw_text = marker_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        _quarantine_marker_locked(status_dir, marker_path, reason=f"corrupt unreadable {marker_path.name}: {exc}")
        return None
    try:
        loaded = json.loads(raw_text, parse_constant=_reject_json_nan)
    except ValueError as exc:
        _quarantine_marker_locked(
            status_dir, marker_path, reason=f"corrupt JSON in {marker_path.name}: {exc}", raw_excerpt=raw_text
        )
        return None
    if not isinstance(loaded, dict):
        _quarantine_marker_locked(
            status_dir, marker_path, reason=f"corrupt non-object JSON in {marker_path.name}", raw_excerpt=raw_text
        )
        return None
    state, _meta, reason = _inspect_marker_pin_state(status_dir, loaded)
    if state == "tampered":
        _quarantine_marker_locked(
            status_dir,
            marker_path,
            reason=f"tampered pin metadata in {marker_path.name}: {reason}",
            marker_doc=loaded,
        )
        return None
    return loaded


def _inflight_disk_doc(doc: dict) -> dict:
    clean = dict(doc)
    clean.pop("pinned_archive_path", None)
    return clean


def _materialize_runner_item(status_dir: Path, doc: dict) -> dict:
    verified_pin = _resolve_verified_pinned_archive(status_dir, doc)
    item = dict(doc)
    if verified_pin is not None:
        item["pinned_archive_path"] = str(verified_pin)
    else:
        item.pop("pinned_archive_path", None)
    return item


def write_pending_round(status_dir: Path, payload: dict, *, require_pin: bool = False) -> dict:
    """Coalesce pending trigger to newest qualified round with `FB10-K2/K3` confined hardlink pin."""
    ensure_status_dir(status_dir)
    marker_lock = status_dir / ".pending.lock"
    pending_path = status_dir / ".pending-round.json"
    inflight_path = status_dir / ".inflight-round.json"
    fd = os.open(marker_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        existing = _read_queue_marker_locked(status_dir, pending_path)
        inflight = _read_queue_marker_locked(status_dir, inflight_path)
        candidate = dict(payload)
        orig_arch = str(candidate.get("original_archive") or candidate.get("archive") or "")
        if orig_arch:
            candidate["original_archive"] = orig_arch

        max_prev_seq = max(
            int((existing or {}).get("sequence") or 0),
            int((inflight or {}).get("sequence") or 0),
        )
        cand_rkey = str(candidate.get("round_key") or "")
        ex_rkey = str((existing or {}).get("round_key") or "")
        inf_rkey = str((inflight or {}).get("round_key") or "")
        if existing is not None:
            if not existing.get("topology_only", False) and candidate.get("topology_only"):
                candidate["topology_only"] = False
            if "sequence" not in payload and cand_rkey >= max(ex_rkey, inf_rkey):
                candidate["sequence"] = max_prev_seq + 1
            if _round_order_key(existing) > _round_order_key(candidate):
                return existing
        elif "sequence" not in payload:
            if inflight is None or cand_rkey >= inf_rkey:
                candidate["sequence"] = max_prev_seq + 1
            else:
                candidate["sequence"] = 0

        if inflight is not None and existing is None and _round_order_key(inflight) > _round_order_key(candidate):
            return inflight

        if orig_arch and _pin_identity_tuple(candidate) is None:
            pinned_meta = _pin_archive_for_pending(
                status_dir,
                orig_arch,
                int(candidate.get("sequence") or 1),
                require_pin=require_pin,
            )
            if pinned_meta is not None:
                candidate.update(pinned_meta)
                candidate["pinned_archive_path"] = str(
                    status_dir
                    / str(pinned_meta["pinned_archive_dir"])
                    / str(pinned_meta["pinned_archive_name"])
                )
        candidate["retry_count"] = int(candidate.get("retry_count") or 0)
        candidate.setdefault("max_retries", MAX_INFLIGHT_RETRIES)

        _atomic_write_json(pending_path, candidate, mode=0o600)
        if existing is not None:
            ex_id = _pin_identity_tuple(existing)
            if (
                ex_id is not None
                and ex_id != _pin_identity_tuple(candidate)
                and ex_id != _pin_identity_tuple(inflight)
            ):
                _cleanup_verified_pinned_archive(status_dir, existing)
        return candidate
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def pop_pending_round(status_dir: Path, *, now_epoch: Optional[float] = None) -> Optional[dict]:
    marker_lock = status_dir / ".pending.lock"
    pending_path = status_dir / ".pending-round.json"
    inflight_path = status_dir / ".inflight-round.json"
    if not os.path.lexists(pending_path) and not os.path.lexists(inflight_path):
        return None
    fd = os.open(marker_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        inflight = _read_queue_marker_locked(status_dir, inflight_path)
        pending = _read_queue_marker_locked(status_dir, pending_path)
        if inflight is not None and pending is not None:
            if _round_order_key(pending) >= _round_order_key(inflight):
                try:
                    runner_item = _materialize_runner_item(status_dir, pending)
                except QueueMarkerTamperedError as exc:
                    _quarantine_marker_locked(
                        status_dir, pending_path, reason=f"pending pin verification failed: {exc}", marker_doc=pending
                    )
                    pending = None
                else:
                    _atomic_write_json(inflight_path, _inflight_disk_doc(pending), mode=0o600)
                    pending_path.unlink(missing_ok=True)
                    old_id = _pin_identity_tuple(inflight)
                    if old_id is not None and old_id != _pin_identity_tuple(pending):
                        _cleanup_verified_pinned_archive(status_dir, inflight)
                    return runner_item
            else:
                stale_id = _pin_identity_tuple(pending)
                pending_path.unlink(missing_ok=True)
                if stale_id is not None and stale_id != _pin_identity_tuple(inflight):
                    _cleanup_verified_pinned_archive(status_dir, pending)

        if pending is not None:
            try:
                runner_item = _materialize_runner_item(status_dir, pending)
            except QueueMarkerTamperedError as exc:
                _quarantine_marker_locked(
                    status_dir, pending_path, reason=f"pending pin verification failed: {exc}", marker_doc=pending
                )
                return None
            _atomic_write_json(inflight_path, _inflight_disk_doc(pending), mode=0o600)
            pending_path.unlink(missing_ok=True)
            return runner_item

        if inflight is not None:
            retry_cnt = int(inflight.get("retry_count") or 0)
            max_ret = int(inflight.get("max_retries") or MAX_INFLIGHT_RETRIES)
            if retry_cnt >= max_ret:
                _cleanup_verified_pinned_archive(status_dir, inflight)
                _quarantine_marker_locked(
                    status_dir,
                    inflight_path,
                    reason=f"max_retries_exceeded ({retry_cnt}/{max_ret}): {inflight.get('last_error', '')}",
                    marker_doc=inflight,
                )
                return None
            next_after = inflight.get("next_retry_after")
            eff_now = _now_epoch() if now_epoch is None else float(now_epoch)
            if (
                isinstance(next_after, (int, float))
                and not isinstance(next_after, bool)
                and eff_now < float(next_after)
            ):
                return None
            try:
                return _materialize_runner_item(status_dir, inflight)
            except QueueMarkerTamperedError as exc:
                _quarantine_marker_locked(
                    status_dir, inflight_path, reason=f"inflight pin verification failed: {exc}", marker_doc=inflight
                )
                return None
        return None
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def complete_inflight_round(status_dir: Path, item: dict) -> None:
    marker_lock = status_dir / ".pending.lock"
    pending_path = status_dir / ".pending-round.json"
    inflight_path = status_dir / ".inflight-round.json"
    fd = os.open(marker_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        item_state, _m, item_reason = _inspect_marker_pin_state(status_dir, item)
        cur_inflight = _read_queue_marker_locked(status_dir, inflight_path)
        cur_pending = _read_queue_marker_locked(status_dir, pending_path)
        if item_state == "tampered":
            if cur_inflight is not None and _round_order_key(cur_inflight) == _round_order_key(item):
                _quarantine_marker_locked(
                    status_dir, inflight_path, reason=f"tampered item on completion: {item_reason}", marker_doc=cur_inflight
                )
            return
        target_doc = cur_inflight if (
            cur_inflight is not None and _round_order_key(cur_inflight) == _round_order_key(item)
        ) else item
        target_id = _pin_identity_tuple(target_doc)
        tamper_err: Optional[str] = None
        if target_id is not None and target_id != _pin_identity_tuple(cur_pending):
            _unlinked, tamper_err = _cleanup_verified_pinned_archive(status_dir, target_doc)
        if cur_inflight is not None and _round_order_key(cur_inflight) == _round_order_key(item):
            if tamper_err is not None:
                _quarantine_marker_locked(
                    status_dir, inflight_path, reason=f"pin verification failed: {tamper_err}", marker_doc=cur_inflight
                )
            else:
                inflight_path.unlink(missing_ok=True)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def record_inflight_failure(
    status_dir: Path,
    item: dict,
    *,
    error: str,
    now_epoch: Optional[float] = None,
) -> None:
    marker_lock = status_dir / ".pending.lock"
    pending_path = status_dir / ".pending-round.json"
    inflight_path = status_dir / ".inflight-round.json"
    fd = os.open(marker_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        item_state, _m, item_reason = _inspect_marker_pin_state(status_dir, item)
        cur_inflight = _read_queue_marker_locked(status_dir, inflight_path)
        cur_pending = _read_queue_marker_locked(status_dir, pending_path)
        if item_state == "tampered":
            if cur_inflight is not None and _round_order_key(cur_inflight) == _round_order_key(item):
                _quarantine_marker_locked(
                    status_dir, inflight_path, reason=f"tampered item on failure: {item_reason}", marker_doc=cur_inflight
                )
            return
        if cur_inflight is None or _round_order_key(cur_inflight) != _round_order_key(item):
            return
        try:
            _resolve_verified_pinned_archive(status_dir, cur_inflight)
        except QueueMarkerTamperedError as exc:
            _quarantine_marker_locked(
                status_dir, inflight_path, reason=f"inflight pin tampered/missing: {exc}", marker_doc=cur_inflight
            )
            return
        eff_now = _now_epoch() if now_epoch is None else float(now_epoch)
        retry_cnt = int(cur_inflight.get("retry_count") or 0) + 1
        max_ret = min(int(cur_inflight.get("max_retries") or MAX_INFLIGHT_RETRIES), MAX_INFLIGHT_RETRIES)
        updated = _inflight_disk_doc(cur_inflight)
        updated["retry_count"] = retry_cnt
        updated["max_retries"] = max_ret
        updated["last_error"] = str(error)[:1000]
        updated["last_failed_at"] = eff_now
        if retry_cnt >= max_ret:
            if _pin_identity_tuple(updated) != _pin_identity_tuple(cur_pending):
                _cleanup_verified_pinned_archive(status_dir, updated)
            _quarantine_marker_locked(
                status_dir,
                inflight_path,
                reason=f"max_retries_exceeded ({retry_cnt}/{max_ret}): {error}",
                marker_doc=updated,
            )
            return
        sched = RETRY_BACKOFF_SCHEDULE_SECONDS or (2.0,)
        delay = float(sched[min(retry_cnt - 1, len(sched) - 1)])
        updated["next_retry_after"] = eff_now + delay
        _atomic_write_json(inflight_path, updated, mode=0o600)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def has_pending_round(status_dir: Path) -> bool:
    return os.path.lexists(status_dir / ".pending-round.json") or os.path.lexists(
        status_dir / ".inflight-round.json"
    )


def _has_actionable_round(status_dir: Path, *, now_epoch: Optional[float] = None) -> bool:
    if os.path.lexists(status_dir / ".pending-round.json"):
        return True
    inflight_path = status_dir / ".inflight-round.json"
    if not os.path.lexists(inflight_path):
        return False
    try:
        st = inflight_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return True
        doc = json.loads(inflight_path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            return True
        next_after = doc.get("next_retry_after")
        eff_now = _now_epoch() if now_epoch is None else float(now_epoch)
        if (
            isinstance(next_after, (int, float))
            and not isinstance(next_after, bool)
            and eff_now < float(next_after)
        ):
            return False
    except Exception:
        return True
    return True


def drain_pending_rounds(
    status_dir: Path,
    runner: Callable[[dict], int],
    *,
    blocking_initial: bool = False,
    now_epoch: Optional[float] = None,
    skip_log_rotation: bool = False,
    _before_unlock_hook: Optional[Callable[[], None]] = None,
) -> int:
    """Single-instance per-network consumer with `FB10-K3` retry retention and post-unlock re-check."""
    ensure_status_dir(status_dir)
    analysis_lock = status_dir / ".post-collect.lock"
    fd = os.open(analysis_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    last_rc = 0
    try:
        try:
            flags = fcntl.LOCK_EX if blocking_initial else (fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, flags)
        except BlockingIOError:
            return 0

        while True:
            if not skip_log_rotation:
                _rotate_post_log(status_dir)
            while True:
                pending = pop_pending_round(status_dir, now_epoch=now_epoch)
                if pending is None:
                    break
                try:
                    rc = int(runner(pending))
                except Exception as exc:
                    record_inflight_failure(
                        status_dir,
                        pending,
                        error=f"{type(exc).__name__}: {exc}",
                        now_epoch=now_epoch,
                    )
                    raise
                if rc == 0:
                    last_rc = 0
                    complete_inflight_round(status_dir, pending)
                else:
                    last_rc = rc
                    record_inflight_failure(
                        status_dir,
                        pending,
                        error=f"runner exited with rc={rc}",
                        now_epoch=now_epoch,
                    )
                    break

            if _before_unlock_hook is not None:
                _before_unlock_hook()

            fcntl.flock(fd, fcntl.LOCK_UN)

            if not _has_actionable_round(status_dir, now_epoch=now_epoch):
                break
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                break
        return last_rc
    finally:
        os.close(fd)


def submit_or_coalesce_round(
    status_dir: Path,
    payload: dict,
    *,
    runner: Callable[[dict], int],
    spawn_background: bool = False,
) -> int:
    """Record newest pending round; spawn single-instance worker or return immediately if busy."""
    write_pending_round(status_dir, payload, require_pin=spawn_background)
    analysis_lock = status_dir / ".post-collect.lock"
    probe_fd = os.open(analysis_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        try:
            fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        fcntl.flock(probe_fd, fcntl.LOCK_UN)
    finally:
        os.close(probe_fd)

    if spawn_background:
        subprocess.Popen(
            [
                sys.executable,
                "-B",
                str(Path(__file__).resolve()),
                "--drain",
                "--status-dir",
                str(status_dir),
            ],
            cwd=str(HTTP_ROOT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return 0
    return drain_pending_rounds(status_dir, runner)


def _rotate_post_log(status_dir: Path) -> None:
    log_path = status_dir / "post-collect.log"
    if not log_path.is_file():
        return
    try:
        from tools.log_rotation import rotate
        rotate(log_path)
    except Exception:
        pass


def _rotate_status_archive(status_dir: Path) -> None:
    try:
        from tools.collection_archive import archive_directory
        for line in archive_directory(status_dir):
            log(line)
    except Exception as exc:
        log(f"[CLN] WARN: collection_archive failed on {status_dir}: {exc}")


def _resolve_project_nvsw_status_dir(proj: Path) -> Path:
    return ensure_status_dir(proj / "99-output-monitor/nvlink/nvsw-status")


def _resolve_project_and_status_dir(
    *,
    archive: Optional[Path] = None,
    explicit_project: Optional[Path] = None,
    explicit_status_dir: Optional[Path] = None,
) -> tuple[Optional[Path], Optional[Path]]:
    if explicit_status_dir is not None:
        sdir = ensure_status_dir(explicit_status_dir.expanduser().resolve())
        proj = explicit_project.expanduser().resolve() if explicit_project else sdir.parents[2]
        return proj, sdir
    if explicit_project is not None:
        proj = explicit_project.expanduser().resolve()
        return proj, _resolve_project_nvsw_status_dir(proj)
    resolved_arch = archive.expanduser().resolve() if archive is not None else None
    if (BASE / "project-files").is_dir() and (resolved_arch is None or resolved_arch.parent == ARCHIVE_DIR.resolve()):
        return (BASE / "project-files").resolve(), ensure_status_dir(STATUS_LINK.resolve())
    if resolved_arch is not None:
        if (
            len(resolved_arch.parents) >= 4
            and resolved_arch.parent.name == "nvsw-info"
            and resolved_arch.parents[1].name == "nvlink"
            and resolved_arch.parents[2].name == "99-output-monitor"
        ):
            candidate_proj = resolved_arch.parents[3]
            return candidate_proj, _resolve_project_nvsw_status_dir(candidate_proj)

    def _archive_belongs_to_active(cand: Path) -> bool:
        if resolved_arch is None:
            return True
        try:
            resolved_arch.relative_to(cand.resolve())
            return True
        except ValueError:
            pass
        nvsw_info_link = ARCHIVE_DIR
        if nvsw_info_link.is_dir():
            try:
                resolved_arch.relative_to(nvsw_info_link.resolve())
                return True
            except ValueError:
                pass
        return False

    if OUTPUT_DIR.is_dir():
        resolved_out = OUTPUT_DIR.resolve()
        if resolved_out.name == "99-output-p2p":
            candidate_proj = resolved_out.parent
            if _archive_belongs_to_active(candidate_proj) and (
                (candidate_proj / "99-output-monitor").is_dir()
                or candidate_proj.parent.name == "DAY0-Prepare"
                or NVSW_STATUS_LINK.is_dir()
                or STATUS_LINK.is_dir()
                or LEGACY_STATUS_LINK.is_dir()
            ):
                return candidate_proj, _resolve_project_nvsw_status_dir(candidate_proj)
    if STATUS_LINK.is_dir():
        resolved_status = STATUS_LINK.resolve()
        if len(resolved_status.parents) >= 3 and resolved_status.parents[1].name == "99-output-monitor":
            cand = resolved_status.parents[2]
            if _archive_belongs_to_active(cand):
                return cand, ensure_status_dir(resolved_status)
    if LEGACY_STATUS_LINK.is_dir():
        resolved_legacy = LEGACY_STATUS_LINK.resolve()
        if len(resolved_legacy.parents) >= 3 and resolved_legacy.parents[1].name == "99-output-monitor":
            candidate_proj = resolved_legacy.parents[2]
            if _archive_belongs_to_active(candidate_proj):
                if (candidate_proj / "99-output-monitor/nvlink/nvsw-status").is_dir():
                    return candidate_proj, ensure_status_dir(
                        candidate_proj / "99-output-monitor/nvlink/nvsw-status"
                    )
                return candidate_proj, ensure_status_dir(resolved_legacy)
    if resolved_arch is not None:
        return None, ensure_status_dir(resolved_arch.parent / "nvsw-status")
    return None, None


def inspect_qualified_nvl_archive(
    archive_path: Path,
    *,
    expected_environment: Optional[str] = None,
) -> tuple[bool, list[str], Optional[float], str]:
    """Validate `archive_path` is a real `.tar.gz` with NVLink switch `.info` files."""
    if not archive_path.is_file():
        return False, [], None, "archive_missing"
    devices: list[str] = []
    epoch: Optional[float] = None
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            members = tf.getmembers()
            coll_member = next(
                (m for m in members if m.isfile() and Path(m.name).name == "collection.json"),
                None,
            )
            if coll_member is not None:
                stream = tf.extractfile(coll_member)
                if stream is None:
                    return False, [], None, "unreadable_collection_json"
                meta = json.loads(stream.read().decode("utf-8"))
                if not isinstance(meta, dict):
                    return False, [], None, "invalid_collection_json"
                env_val = str(meta.get("environment") or "").strip().casefold()
                if expected_environment and env_val and env_val != expected_environment:
                    return False, [], None, f"environment_mismatch:{env_val}!={expected_environment}"
                collected_at = meta.get("collected_at")
                if isinstance(collected_at, str) and collected_at.strip():
                    try:
                        iso = collected_at.strip().replace("Z", "+00:00")
                        epoch = datetime.fromisoformat(iso).astimezone(timezone.utc).timestamp()
                    except ValueError:
                        epoch = None

            info_members = sorted(
                (m for m in members if m.isfile() and m.name.casefold().endswith(".info")),
                key=lambda m: m.name.casefold(),
            )
            if not info_members:
                return False, [], None, "no_info_files"
            for member in info_members:
                if member.size <= 0:
                    return False, [], None, f"empty_info_file:{member.name}"
                stream = tf.extractfile(member)
                if stream is None:
                    return False, [], None, f"unreadable_info:{member.name}"
                head = stream.read(65536).decode("utf-8", errors="replace")
                m_dev = re.search(r"^Device:\s*(\S+)\s*$", head, re.MULTILINE)
                dev_name = m_dev.group(1).strip() if m_dev else Path(member.name).stem
                if dev_name and dev_name not in devices:
                    devices.append(dev_name)
    except (OSError, tarfile.TarError, EOFError, UnicodeDecodeError, ValueError) as exc:
        return False, [], None, f"invalid_tar_archive:{exc}"

    if epoch is None:
        m = ARCHIVE_STAMP_RE.match(archive_path.name)
        if m:
            try:
                epoch = (
                    datetime.strptime(m.group("minute"), "%Y%m%d-%H%M")
                    .replace(tzinfo=timezone.utc)
                    .timestamp()
                )
            except ValueError:
                epoch = None
    if epoch is None:
        epoch = float(int(archive_path.stat().st_mtime))
    return True, devices, epoch, "ok"


def discover_newest_nvl_archive(
    directory: Path,
    environment: Optional[str] = None,
) -> tuple[Path, str]:
    if not directory.is_dir():
        raise ValueError(f"NVLink archive directory does not exist: {directory}")
    candidates: list[tuple[str, int, str, Path, str]] = []
    for pattern in ("*.tar.gz", "*.tgz"):
        for path in directory.glob(pattern):
            if (
                not path.is_file()
                or path.name.startswith("._")
                or path.name.endswith(("-daily.tar.gz", ".part"))
            ):
                continue
            ok, _devs, _ep, _why = inspect_qualified_nvl_archive(
                path, expected_environment=environment
            )
            if not ok:
                continue
            m = ARCHIVE_STAMP_RE.match(path.name)
            inferred_env = (
                environment
                or (m.group("env").casefold() if m and m.group("env") else "prod")
            )
            stamp = m.group("minute") if m else ""
            candidates.append((stamp, path.stat().st_mtime_ns, path.name, path, inferred_env))
    if not candidates:
        raise ValueError(f"no qualified NVLink collection archive found in {directory}")
    best = max(candidates, key=lambda item: (item[0], item[1], item[2]))
    return best[3], best[4]


def _resolve_optional_link_csv(archive: Path, explicit_link_csv: Optional[Path]) -> Optional[Path]:
    if explicit_link_csv is not None:
        return explicit_link_csv.expanduser().resolve()
    stem = archive_stem(archive)
    for candidate in (
        LINK_DIR / f"{stem}.csv",
        archive.resolve().parent.parent / "nvsw-link" / f"{stem}.csv",
    ):
        if candidate.is_file():
            return candidate.resolve()
    return None


def _run_optional_switch_status(
    project: Optional[Path],
    archive: Path,
    environment: str,
    planned_file: Optional[Path] = None,
    *,
    topology_only: bool = False,
) -> Optional[dict]:
    if project is None or environment != "prod":
        return None
    if topology_only:
        sw_existing = project / "99-output-monitor/nvlink/issue-tracker/nvl-switch-status.json"
        if sw_existing.is_file() and not sw_existing.is_symlink():
            return {
                "path": str(sw_existing.resolve()),
                "name": sw_existing.name,
                "sha256": sha256_file(sw_existing),
            }
        return None
    if not SWITCH_STATUS.is_file() or not (project / "99-output-monitor").is_dir():
        return None
    sw_flag = "--device-type" if "--device-type" in SWITCH_STATUS.read_text(encoding="utf-8", errors="replace") else "--type"
    cmd = [
        sys.executable,
        "-B",
        str(SWITCH_STATUS),
        "--project-dir",
        str(project),
        sw_flag,
        "nvl",
        "--archive",
        str(archive),
    ]
    if planned_file is not None and planned_file.is_file():
        cmd.extend(["--planned", str(planned_file)])
    try:
        completed = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=SWITCH_STATUS_TIMEOUT_SECONDS,
            check=False,
        )
        if completed.returncode != 0:
            log(f"[SWITCH-STATUS] WARN: switch-status.py exited {completed.returncode}")
            return None
        sw_path = project / "99-output-monitor/nvlink/issue-tracker/nvl-switch-status.json"
        if sw_path.is_file():
            return {
                "path": str(sw_path.resolve()),
                "name": sw_path.name,
                "sha256": sha256_file(sw_path),
            }
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"[SWITCH-STATUS] WARN: switch-status.py failed: {exc}")
    return None


def _publish_nvl_point_b(
    status_dir: Path,
    project: Path,
    *,
    archive: Path,
    canonical_archive: Optional[Path] = None,
    link_csv: Optional[Path],
    environment: str,
    collected_epoch: float,
    devices: list[str],
    switch_status_info: Optional[dict],
    topology_only: bool = False,
) -> Path:
    ensure_status_dir(status_dir)
    identity_archive = canonical_archive if canonical_archive is not None else archive
    stem = archive_stem(identity_archive)
    archive_sha = sha256_file(archive)

    link_entry: Optional[dict] = None
    if link_csv is not None and link_csv.is_file():
        link_entry = {
            "path": str(link_csv.resolve()),
            "name": link_csv.name,
            "sha256": sha256_file(link_csv),
        }

    record = {
        "schema": POINT_B_SCHEMA,
        "project_key": hashlib.sha256(str(project.resolve()).encode("utf-8")).hexdigest(),
        "environment": environment,
        "collected_epoch": collected_epoch,
        "input": {
            "path": str(identity_archive.resolve(strict=False)),
            "name": identity_archive.name,
            "sha256": archive_sha,
        },
        "link_csv": link_entry,
        "devices": list(devices),
        "device_count": len(devices),
        "switch_status": switch_status_info,
        "published_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    dated_prefix = stem if re.match(r"^\d{8}-", stem) else (
        datetime.fromtimestamp(collected_epoch, tz=timezone.utc).strftime("%Y%m%d-%H%M") + f"_{stem}"
    )
    per_run_receipt = status_dir / f"{dated_prefix}.b-receipt.json"
    latest_b = status_dir / "latest-b.json"
    _atomic_write_json(per_run_receipt, record, mode=0o640)
    _atomic_write_json(latest_b, record, mode=0o640)
    if not topology_only:
        _rotate_status_archive(status_dir)
    if status_dir.name == "nvsw-status":
        legacy_dir = status_dir.parent / "nvl-status"
        if legacy_dir.is_dir() and not legacy_dir.is_symlink():
            ensure_status_dir(legacy_dir)
            _atomic_write_json(legacy_dir / per_run_receipt.name, record, mode=0o640)
            _atomic_write_json(legacy_dir / "latest-b.json", record, mode=0o640)
            if not topology_only:
                _rotate_status_archive(legacy_dir)
    return latest_b


def _refresh_html(environment: str, *, no_p2p_convert: bool, topology_only: bool = False) -> int:
    if topology_only or os.environ.get("HTTP_TOPOLOGY_REFRESH_DEFER_HTML") == "1":
        return 0
    html_text = HTML_GENERATOR.read_text(encoding="utf-8", errors="replace") if HTML_GENERATOR.is_file() else ""
    scope_flag = "--scope" if "--scope" in html_text else "--type"
    html_command = [
        sys.executable,
        str(HTML_GENERATOR),
        scope_flag,
        environment,
    ]
    if no_p2p_convert:
        html_command.append("--no-p2p-convert")
    log(f"refreshing monitor.html with scope={environment}")
    try:
        generated = run_command(html_command)
    except subprocess.TimeoutExpired as exc:
        log(f"ERROR: HTML generator timed out after {exc.timeout}s")
        return 2
    emit_process_output(generated)
    if generated.returncode != 0:
        log(f"ERROR: HTML generator failed with exit code {generated.returncode}")
        return 2
    return 0


def _maybe_warm_nvl_fact_cache(project: Optional[Path], scope: str, archive: Path) -> None:
    if project is None or not archive.is_file():
        return
    try:
        from monitor.tools import nvue_json_normalizer
    except ImportError:
        return
    try:
        nvue_json_normalizer.load_or_build_fact_cache(project, scope or "prod", archive)
    except Exception as exc:
        log(f"[FACT-CACHE] WARN: {exc}")


def _execute_nvl_round(
    *,
    archive: Path,
    original_archive: Optional[Path] = None,
    link_csv: Optional[Path],
    environment: str,
    project: Optional[Path],
    status_dir: Optional[Path],
    no_p2p_convert: bool,
    planned_file: Optional[Path] = None,
    topology_only: bool = False,
) -> int:
    global _ACTIVE_LOG_FILE
    prev_log = _ACTIVE_LOG_FILE
    if status_dir is not None:
        _ACTIVE_LOG_FILE = status_dir / "post-collect.log"
    canonical_archive = original_archive if original_archive is not None else archive
    try:
        qualified, devices, archive_epoch, reason = inspect_qualified_nvl_archive(
            archive, expected_environment=environment
        )
        if not qualified:
            log(f"ERROR: unqualified NVLink collection archive ({reason}): {archive}")
            return 2

        if project is not None:
            _maybe_warm_nvl_fact_cache(project, environment, archive)

        resolved_link = _resolve_optional_link_csv(canonical_archive, link_csv)
        if link_csv is not None and (resolved_link is None or not resolved_link.is_file()):
            log(f"ERROR: NVLink link CSV does not exist: {link_csv}")
            return 2

        effective_epoch = (
            archive_epoch if archive_epoch is not None else float(int(archive.stat().st_mtime))
        )

        sw_info = _run_optional_switch_status(
            project, archive, environment, planned_file, topology_only=topology_only
        )
        if status_dir is not None and project is not None:
            _publish_nvl_point_b(
                status_dir,
                project,
                archive=archive,
                canonical_archive=canonical_archive,
                link_csv=resolved_link,
                environment=environment,
                collected_epoch=effective_epoch,
                devices=devices,
                switch_status_info=sw_info,
                topology_only=topology_only,
            )

        rc = _refresh_html(environment, no_p2p_convert=no_p2p_convert, topology_only=topology_only)
        if rc != 0:
            return rc
        log(f"closed loop complete: {canonical_archive.name}")
        return 0
    finally:
        _ACTIVE_LOG_FILE = prev_log


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    desc = (
        "Validate one NVLink switch collection archive, publish Point B status + "
        "switch-status JSON in nvl-status/, and refresh monitor.html."
    )
    try:
        from tools import cli_args
        parser = cli_args.create_parser(description=desc)
    except ImportError:
        if "-h" not in effective_argv and "--help" not in effective_argv:
            for retired in ("-v", "--verbose"):
                if retired in effective_argv:
                    sys.stderr.write(f"post-collect.py: error: 参数 {retired} 已退役\n")
                    raise SystemExit(2)
        parser = argparse.ArgumentParser(description=desc, allow_abbrev=False)

    parser.add_argument(
        "--archive",
        type=Path,
        help="指定本轮精确 NVLink nvsw-info 采集归档 .tar.gz/.tgz 路径。取值格式：文件路径。默认自动选取 ./nvsw-info 最新归档。约束：需含有效 .info。",
    )
    parser.add_argument(
        "--link-csv",
        type=Path,
        help="指定本轮可选 NVLink nvsw-link .csv 路径。取值格式：可读 CSV 路径。默认按同时间戳在 ./nvsw-link 查找。约束：传入时文件须存在。",
    )
    parser.add_argument(
        "--scope",
        "--environment",
        dest="environment",
        choices=("air", "prod"),
        help="指定采集与 HTML 生成环境范围。可选值：air（仿真环境）；prod（生产物理环境）。默认按归档名自动识别。约束：须与归档环境一致。",
    )
    parser.add_argument(
        "--no-p2p-convert",
        action="store_true",
        help="刷新 monitor.html 时不自动生成缺失 P2P 衍生文件。取值格式：布尔开关。默认关闭。约束：仅影响页面刷新。",
    )
    parser.add_argument(
        "--planned",
        type=Path,
        help="指定转发给 switch-status.py 的本轮计划设备名单文件。取值格式：文件路径。默认无。约束：须为普通文件。",
    )
    parser.add_argument(
        "--project-dir",
        type=Path,
        help="显式指定 DAY0 项目目录路径。取值格式：已存在目录路径。默认从运行软链推导。约束：独立运行免 setup。",
    )
    parser.add_argument(
        "--status-dir",
        type=Path,
        help="显式指定 nvl-status 状态输出目录路径。取值格式：目录路径。默认 <project>/99-output-monitor/nvlink/nvl-status。约束：权限 0750。",
    )
    parser.add_argument(
        "--enqueue",
        "--async",
        dest="enqueue",
        action="store_true",
        help="将本轮归档合并写入 nvl-status 待处理标记并异步后台分析。取值格式：布尔开关。默认同步执行。约束：需有效 nvl-status 目录。",
    )
    parser.add_argument(
        "--drain",
        action="store_true",
        help="单实例后台消费者模式：持续排空待处理轮次。取值格式：布尔开关。默认关闭。约束：内部后台 worker 专用。",
    )
    parser.add_argument(
        "--topology-only",
        action="store_true",
        help="拓扑热刷新快速模式：仅执行 latest-b.json 重算，跳过 switch-status 重跑及每日日志归档打包。取值格式：布尔开关。默认关闭。约束：供 topology_refresh.py 使用。",
    )
    return parser.parse_args(effective_argv)


def main(argv: Iterable[str] | None = None) -> int:
    _install_entrypoint_trace(argv)
    args = parse_args(argv)

    if args.drain:
        project, status_dir = _resolve_project_and_status_dir(
            explicit_project=args.project_dir,
            explicit_status_dir=args.status_dir,
        )
        if status_dir is None:
            log("ERROR: cannot resolve nvl-status directory for --drain")
            return 2

        def _drain_one(item: dict) -> int:
            orig_arch = Path(str(item.get("original_archive") or item["archive"])).expanduser()
            if _pin_identity_tuple(item) is not None:
                try:
                    verified_pin = _resolve_verified_pinned_archive(status_dir, item)
                except QueueMarkerTamperedError as exc:
                    log(f"ERROR: refusing to drain unverified pinned NVLink archive: {exc}")
                    return 2
                arch = verified_pin if verified_pin is not None else orig_arch
            else:
                arch = orig_arch
            lcsv = Path(item["link_csv"]).expanduser().resolve() if item.get("link_csv") else None
            env_name = str(item.get("environment") or "prod")
            planned = Path(item["planned"]) if item.get("planned") else None
            return _execute_nvl_round(
                archive=arch,
                original_archive=orig_arch,
                link_csv=lcsv,
                environment=env_name,
                project=project,
                status_dir=status_dir,
                no_p2p_convert=bool(item.get("no_p2p_convert")),
                planned_file=planned,
                topology_only=bool(item.get("topology_only")),
            )

        return drain_pending_rounds(
            status_dir,
            _drain_one,
            skip_log_rotation=bool(args.topology_only),
        )

    environment = args.environment
    if args.archive is None:
        try:
            archive_dir = (args.project_dir.expanduser().resolve()/"99-output-monitor/nvlink/nvsw-info"
                           if args.project_dir else ARCHIVE_DIR)
            discovered_archive, inferred_env = discover_newest_nvl_archive(archive_dir, environment)
            archive = discovered_archive.resolve()
            environment = environment or inferred_env
        except (OSError, ValueError) as exc:
            log(f"ERROR: {exc}")
            return 2
    else:
        archive = args.archive.expanduser().resolve()
        if environment is None:
            m = ARCHIVE_STAMP_RE.match(archive.name)
            environment = m.group("env").casefold() if (m and m.group("env")) else "prod"

    if not archive.is_file():
        log(f"ERROR: collection archive does not exist: {archive}")
        return 2
    if not re.search(r"\.(?:tar\.gz|tgz)$", archive.name, re.IGNORECASE):
        log(f"ERROR: collection archive must be .tar.gz or .tgz: {archive}")
        return 2
    if args.link_csv is not None and not args.link_csv.expanduser().resolve().is_file():
        log(f"ERROR: NVLink link CSV does not exist: {args.link_csv}")
        return 2
    if not args.topology_only and not HTML_GENERATOR.is_file():
        log(f"ERROR: HTML generator does not exist: {HTML_GENERATOR}")
        return 2

    qualified, _devs, _ep, q_reason = inspect_qualified_nvl_archive(
        archive, expected_environment=environment
    )
    if not qualified:
        log(f"ERROR: unqualified NVLink collection archive ({q_reason}): {archive}")
        return 2

    project, status_dir = _resolve_project_and_status_dir(
        archive=archive,
        explicit_project=args.project_dir,
        explicit_status_dir=args.status_dir,
    )

    m_stamp = ARCHIVE_STAMP_RE.match(archive.name)
    round_key = m_stamp.group("minute") if m_stamp else archive_stem(archive)
    round_payload = {
        "round_key": round_key,
        "archive": str(archive),
        "link_csv": str(args.link_csv.expanduser().resolve()) if args.link_csv else None,
        "environment": environment,
        "no_p2p_convert": bool(args.no_p2p_convert),
        "topology_only": bool(args.topology_only),
        "planned": str(args.planned.resolve()) if args.planned else None,
    }

    if args.enqueue:
        if status_dir is None:
            log("ERROR: cannot enqueue without a project nvl-status directory")
            return 2
        try:
            return submit_or_coalesce_round(
                status_dir,
                round_payload,
                runner=lambda _item: 0,
                spawn_background=True,
            )
        except (PinArchiveError, QueueMarkerTamperedError, OSError) as exc:
            log(f"ERROR: failed to enqueue NVLink round safely: {exc}")
            return 2

    if status_dir is not None:
        try:
            write_pending_round(status_dir, round_payload, require_pin=True)
        except (PinArchiveError, QueueMarkerTamperedError, OSError) as exc:
            log(f"ERROR: failed to stage NVLink round safely: {exc}")
            return 2

        def _fg_runner(item: dict) -> int:
            orig_arch = Path(str(item.get("original_archive") or item["archive"])).expanduser()
            if _pin_identity_tuple(item) is not None:
                try:
                    verified_pin = _resolve_verified_pinned_archive(status_dir, item)
                except QueueMarkerTamperedError as exc:
                    log(f"ERROR: refusing to execute unverified pinned NVLink archive: {exc}")
                    return 2
                arch = verified_pin if verified_pin is not None else orig_arch
            else:
                arch = orig_arch
            lcsv = Path(item["link_csv"]).expanduser().resolve() if item.get("link_csv") else None
            env_name = str(item.get("environment") or environment)
            planned = Path(item["planned"]) if item.get("planned") else None
            return _execute_nvl_round(
                archive=arch,
                original_archive=orig_arch,
                link_csv=lcsv,
                environment=env_name,
                project=project,
                status_dir=status_dir,
                no_p2p_convert=bool(item.get("no_p2p_convert")),
                planned_file=planned,
                topology_only=bool(item.get("topology_only")),
            )

        return drain_pending_rounds(
            status_dir,
            _fg_runner,
            blocking_initial=True,
            skip_log_rotation=bool(args.topology_only),
        )

    return _execute_nvl_round(
        archive=archive,
        link_csv=args.link_csv,
        environment=environment,
        project=project,
        status_dir=status_dir,
        no_p2p_convert=bool(args.no_p2p_convert),
        planned_file=args.planned,
        topology_only=bool(args.topology_only),
    )


if __name__ == "__main__":
    raise SystemExit(main())
