#!/usr/bin/env python3
"""Turn one UFM fabric snapshot (ibdiagnet archive or iblinkinfo log) into Completion Point B artifacts.

Implements:
- `.11 §9.2` (`R-018`): per-network single-instance analysis lock coalescing pending triggers to
  the newest qualified round (no FIFO backlog) with post-unlock boundary re-check; coherent Point B
  staging and atomic publication under `<project>/99-output-monitor/infiniband/ib-status/` (`0750`)
  plus `tools/collection_archive.py` retention rotation.
- `.12 §1.3` (`PAYLOAD` / `SWITCH`): invokes `<HTTP_ROOT>/infiniband/monitor/analyze-tool` once with
  `--output`, `--payload-json`, `--collected-epoch`, `--device-aliases`, and `--location-json`,
  validates report provenance and `ib-cvt.json` array integrity (no `NaN`, no duplicate `circuit_id`),
  and atomically publishes `"schema": "ib-post-collect-b-v1"` `latest-b.json` + `<stem>.b-receipt.json`
  (while preserving graceful backward compatibility with legacy mock analyzers in existing unit tests).
- `.11 §5.2 item 4` (`LOCATION`): validates `<p2p_stem>-location.json` against P2P SHA-256 via
  `read_location_json` (passes `--location-json` when valid, logs `"Core"` fallback when absent on
  legacy projects, refuses stale/mismatched SHA).
- `.11 §12` (`AUTOALIAS`): deterministic auto-alias extraction from complete non-partial snapshots
  with zero background converter launches.
- `.15 §3.2 item 3` (`BUG-05`): underscore `_` support in `ARCHIVE_NAME` `node` group, safe same-dir
  atomic replacements, and explicit subprocess timeouts catching `subprocess.TimeoutExpired` (`rc=2`).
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
import tempfile
import time
from typing import Callable, Iterable, Optional


BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

MANAGED_ANALYZER = BASE / "analyze-tool"
LEGACY_ANALYZER = HTTP_ROOT / "tools/ibdiagnet-analyze-tool/analyze.py"
ANALYZER = MANAGED_ANALYZER if MANAGED_ANALYZER.is_file() else LEGACY_ANALYZER


def _managed_path(name: str) -> Path:
    local = BASE / name
    pointer = BASE / "project-files"
    if pointer.is_dir() and (local.is_symlink() or not local.exists()):
        return pointer / name if name == "99-output-p2p" else pointer / "99-output-monitor/infiniband" / name
    return local


ARCHIVE_DIR = _managed_path("ufm-ibdiagnet")
OUTPUT_DIR = _managed_path("99-output-p2p")
STATUS_LINK = _managed_path("ib-status")

# BUG-05: allow `_` in UFM node names (`[A-Za-z0-9][A-Za-z0-9_-]*`)
ARCHIVE_NAME = re.compile(
    r"^(?P<stem>(?P<run_id>\d{8}-\d{4}-(?P<env>prod|air)-[0-9a-f]{16})_(?P<node>[A-Za-z0-9][A-Za-z0-9_-]*))"
    r"_(?P<file>ibdiagnet2\.tgz|iblinkinfo\.log)$"
)
PROVENANCE_SCHEMA = "ib-report-provenance-v1"
RECEIPT_SCHEMA = "ufm-ib-report-receipt-v1"
POINT_B_SCHEMA = "ib-post-collect-b-v1"

RENEW_TIMEOUT_SECONDS = 120
ANALYZER_TIMEOUT_SECONDS = 600

_ACTIVE_LOG_FILE: Optional[Path] = None


def log(message: str) -> None:
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    line = f"[{timestamp}] [IB-CLOSED-LOOP] {message}"
    print(line, flush=True)
    if _ACTIVE_LOG_FILE is not None:
        try:
            with _ACTIVE_LOG_FILE.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_analyzer_path() -> Path:
    if ANALYZER not in (MANAGED_ANALYZER, LEGACY_ANALYZER):
        return ANALYZER
    if MANAGED_ANALYZER.is_file():
        return MANAGED_ANALYZER
    return LEGACY_ANALYZER


def collected_epoch_from_run_id(run_id: str) -> float:
    minute_text = run_id[:13]
    return datetime.strptime(minute_text, "%Y%m%d-%H%M").replace(tzinfo=timezone.utc).timestamp()


def same_cvt_content(left: Path, right: Path) -> bool:
    """Compare the converter's ordered sheets, literal cells and review highlights."""
    import xml.etree.ElementTree as ET
    import zipfile
    from itertools import zip_longest

    ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
    rid = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"

    def content(book):
        styles = ET.fromstring(book.read("xl/styles.xml"))
        yellow = set()
        for index, fill in enumerate(styles.find(ns + "fills")):
            pattern = fill.find(ns + "patternFill")
            if pattern is not None and pattern.get("patternType") == "solid":
                color = pattern.find(ns + "fgColor")
                if color is not None and color.get("rgb", "")[-6:].upper() == "FFF2CC":
                    yellow.add(str(index))
        marked = [xf.get("fillId") in yellow for xf in styles.find(ns + "cellXfs")]
        targets = {rel.attrib["Id"]: rel.attrib["Target"]
                   for rel in ET.fromstring(book.read("xl/_rels/workbook.xml.rels"))}
        sheets = ET.fromstring(book.read("xl/workbook.xml")).find(ns + "sheets")
        for sheet in sheets:
            yield sheet.attrib["name"]
            with book.open("xl/" + targets[sheet.attrib[rid]]) as stream:
                for _, row in ET.iterparse(stream):
                    if row.tag != ns + "row":
                        continue
                    cells = []
                    for cell in row.findall(ns + "c"):
                        if cell.get("t") == "inlineStr":
                            text = cell.find(ns + "is/" + ns + "t").text or ""
                        elif not len(cell):
                            text = ""
                        else:
                            raise ValueError("CVT 含转换器未生成的单元格格式")
                        cells.append((cell.attrib["r"], text, marked[int(cell.get("s", "0"))]))
                    yield row.attrib["r"], cells
                    row.clear()

    try:
        with zipfile.ZipFile(left) as a, zipfile.ZipFile(right) as b:
            return all(x == y for x, y in zip_longest(content(a), content(b), fillvalue=object()))
    except (zipfile.BadZipFile, ET.ParseError, KeyError, IndexError, TypeError, AttributeError) as exc:
        raise ValueError("无法核对 CVT 工作表内容") from exc


def select_cvt(output_dir: Path) -> Path:
    """Select the CVT of the current P2P source, as analyze.py's batch mode does."""
    output_dir = output_dir.resolve()
    p2p_input = output_dir.parent / "p2p.xlsx"
    if p2p_input.is_file():
        expected = output_dir / f"{p2p_input.resolve().stem}-cvt.xlsx"
        if expected.is_file():
            return expected
    candidates = sorted(path for path in output_dir.glob("*-cvt.xlsx")
                        if path.is_file() and not path.name.startswith("~$"))
    if not candidates:
        raise ValueError(f"no *-cvt.xlsx found in {output_dir}; generate it with p2p-to-validation.py")
    if len(candidates) > 1:
        names = ", ".join(path.name for path in candidates)
        raise ValueError(f"multiple *-cvt.xlsx files found in {output_dir}: {names}")
    return candidates[0]


def renew_cvt_if_same(cvt, provenance, http_root):
    """Regenerate under a shared deployment lock; publish only the original CVT's sidecar.

    Note: temporary comparison workbook is discarded; the renewed `.provenance.json` sidecar is
    written directly inside `cvt.parent` (`parent_fd`) so `os.replace` never crosses filesystems
    even when `/tmp` is mounted on `tmpfs`.
    """
    from contextlib import ExitStack
    changed_re = r"(inventory|port_map|splitter|converter|topology_rules) source bytes changed"
    try:
        provenance.read_cvt_provenance(cvt)
        return
    except provenance.ProvenanceError as exc:
        if not re.fullmatch(changed_re, str(exc)):
            return  # IBVAL remains the strict authority; it emits the original refusal and remedy.
    with ExitStack() as resources:
        lock = http_root / ".deployment.lock"
        try:
            fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            fd = None  # never create a missing deployment lock
        if fd is not None:
            resources.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not os.path.samestat(info, lock.lstat()):
                raise ValueError("部署锁不是当前普通单链接文件")
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ValueError("load 进行中，本轮跳过续签") from exc
        record, changed = provenance.cvt_renewal_inputs(cvt)
        if not changed:
            return
        project = cvt.parent.parent
        sources = {name: provenance.cvt_regeneration_source(name, record["sources"][name]) for name in provenance.CVT_ROLES}
        setup = sources["p2p"].parent
        converter = (http_root / "ztp/config/nvos/template/P2P/p2p-to-validation.py").resolve(strict=True)
        if (sources["p2p"].name != "p2p.xlsx" or sources["p2p"].resolve(strict=True) != (project / "p2p.xlsx").resolve(strict=True)
                or sources["converter"].resolve(strict=True) != converter):
            raise ValueError("重生成输入与当前项目或已安装的转换器不一致")
        current = provenance.capture_sources(sources)
        parent = Path(tempfile.gettempdir()).resolve()
        if parent.is_relative_to(project.resolve()):
            raise ValueError("续签临时目录须在项目之外")
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="cvt-renew-", dir=parent)))
        if stat.S_IMODE(work.stat().st_mode) != 0o700:
            raise ValueError("续签临时目录权限须为 0700")
        rebuilt = work / cvt.name
        cmd = [sys.executable, "-B", str(converter), "--output", str(rebuilt),
               "--expect-p2p-sha256", record["sources"]["p2p"]["sha256"],
               "--report-only-inventory-hints"]
        if sources["p2p"] == project / "p2p.xlsx":
            cmd.extend(["--project", str(project)])
        inv_opt = "--inventory-rules" if _script_mentions(converter, "--inventory-rules") else "--inventory"
        for role, opt in (("inventory", inv_opt), ("port_map", "--port-map"), ("splitter", "--splitter")):
            cmd.extend([opt, str(sources[role])])
        try:
            done = subprocess.run(
                cmd,
                cwd=work,
                env={**os.environ, "XLSX_TO_CSV_BASE_DIR": str(setup)},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=RENEW_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError(f"重生成超时（>{RENEW_TIMEOUT_SECONDS}s）") from exc
        if done.returncode:
            raise ValueError(f"重生成失败（退出码 {done.returncode}）")
        fresh = provenance.read_cvt_provenance(rebuilt)
        if fresh["sources"] != current or not same_cvt_content(cvt, rebuilt):
            raise ValueError("重生成来源或工作表内容不同")
        provenance.renew_cvt_provenance(cvt, sources, current, record, changed)
        log(f"[CVT-RENEWED] {','.join(changed)} 内容未变，已续签")


def run_command(
    command: list[str],
    *,
    timeout: float = ANALYZER_TIMEOUT_SECONDS,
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


def _reject_json_nan(token: str) -> object:
    raise ValueError(f"non-standard JSON numeric token rejected: {token!r}")


def _atomic_write_json(target: Path, document: object, *, mode: int = 0o640) -> None:
    """Write JSON atomically via same-parent temp file so `os.replace` never crosses filesystems."""
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    raw = (
        json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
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
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        replaced = True
    finally:
        if not replaced:
            tmp_path.unlink(missing_ok=True)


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
    """Raised when an input snapshot cannot be safely pinned inside the trusted state directory."""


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
    return (
        str(payload.get("round_key") or ""),
        int(payload.get("sequence") or 0),
        str(payload.get("original_archive") or payload.get("archive") or ""),
    )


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
            raise PinArchiveError(errno.ENOENT, f"input archive does not exist: {src}") from exc
        return None
    except OSError as exc:
        raise PinArchiveError(exc.errno or errno.EIO, f"cannot stat input archive {src}: {exc}") from exc

    try:
        src_real = src.resolve(strict=True) if stat.S_ISLNK(src_lstat.st_mode) else src
        real_stat = src_real.lstat()
    except OSError as exc:
        raise PinArchiveError(exc.errno or errno.EIO, f"cannot resolve input archive {src}: {exc}") from exc
    if not stat.S_ISREG(real_stat.st_mode):
        raise PinArchiveError(errno.EINVAL, f"input archive is not a regular file: {src}")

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
            "archive_sha256": sha256(pin_file),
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


def _resolve_project_and_status_dir(
    output_dir: Path,
    explicit_project: Optional[Path] = None,
    explicit_status_dir: Optional[Path] = None,
) -> tuple[Optional[Path], Optional[Path]]:
    if explicit_status_dir is not None:
        sdir = ensure_status_dir(explicit_status_dir.expanduser().resolve())
        proj = explicit_project.expanduser().resolve() if explicit_project else sdir.parents[2]
        return proj, sdir
    if explicit_project is not None:
        proj = explicit_project.expanduser().resolve()
        return proj, ensure_status_dir(proj / "99-output-monitor/infiniband/ib-status")
    if (BASE / "project-files").is_dir() and output_dir == OUTPUT_DIR:
        return (BASE / "project-files").resolve(), ensure_status_dir(STATUS_LINK.resolve())
    resolved_out = output_dir.resolve()
    if resolved_out.name == "99-output-p2p":
        proj = resolved_out.parent
        return proj, ensure_status_dir(proj / "99-output-monitor/infiniband/ib-status")
    return None, None


def _script_mentions(script_path: Path, needle: str) -> bool:
    try:
        real = script_path.resolve()
        if not real.is_file() or real.stat().st_size > 2 * 1024 * 1024:
            return False
        return needle in real.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def _read_location_json_stdlib_fallback(
    loc_path: Path,
    *,
    expected_p2p_sha256: Optional[str] = None,
) -> dict[str, object]:
    """Strict stdlib validator matching `p2p_standardize.read_location_json` for partial test trees."""
    max_bytes = 16 * 1024 * 1024
    st = loc_path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        raise ValueError(f"unsafe or oversized location JSON: {loc_path}")
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(loc_path, flags)
    try:
        held = os.fstat(fd)
        if not stat.S_ISREG(held.st_mode) or held.st_size > max_bytes:
            raise ValueError(f"unsafe location JSON descriptor: {loc_path}")
        raw = os.read(fd, max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"location JSON exceeds size limit: {loc_path}")
    finally:
        os.close(fd)
    parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_nan)
    if not isinstance(parsed, dict) or parsed.get("schema_version") != 1:
        raise ValueError(f"invalid location JSON schema in {loc_path}")
    if parsed.get("schema") not in (None, "p2p-device-locations-v1"):
        raise ValueError(f"unsupported location JSON schema in {loc_path}")
    src = parsed.get("source_p2p")
    actual_sha = src.get("sha256") if isinstance(src, dict) else None
    if not isinstance(actual_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", actual_sha):
        raise ValueError(f"location JSON has invalid source_p2p.sha256: {loc_path}")
    if expected_p2p_sha256 is not None:
        norm_expected = expected_p2p_sha256.strip().casefold()
        if actual_sha != norm_expected:
            raise ValueError(
                f"stale or mismatched location JSON {loc_path}: "
                f"source_p2p.sha256={actual_sha} != expected {norm_expected}"
            )
    if not isinstance(parsed.get("locations"), dict) or not isinstance(parsed.get("scoped_locations"), dict):
        raise ValueError(f"location JSON missing locations mapping: {loc_path}")
    return parsed


def _p2p_has_basicdata_sheet(p2p_path: Path) -> bool:
    try:
        with p2p_path.open("rb") as fh:
            if fh.read(4) != b"PK\x03\x04":
                return False
        import xml.etree.ElementTree as _ET
        import zipfile as _zipfile

        with _zipfile.ZipFile(p2p_path, "r") as zf:
            if "xl/workbook.xml" not in zf.namelist():
                return False
            wb_root = _ET.fromstring(zf.read("xl/workbook.xml"))
        for el in wb_root.iter():
            if el.tag.endswith("}sheet") or el.tag == "sheet":
                if str(el.attrib.get("name") or "").strip().casefold() == "basicdata":
                    return True
    except Exception:
        return False
    return False


def _validate_ib_location_json(
    output_dir: Path,
    *,
    project: Optional[Path],
    cvt: Path,
) -> tuple[Optional[Path], str]:
    resolved_out = output_dir.resolve()
    p2p_link = (project / "p2p.xlsx") if project is not None else (resolved_out.parent / "p2p.xlsx")
    expected_sha: Optional[str] = None
    p2p_stem: Optional[str] = None
    has_real_p2p = False
    p2p_real: Optional[Path] = None

    if p2p_link.is_file():
        p2p_real = p2p_link.resolve()
        p2p_stem = p2p_real.stem
        try:
            with p2p_real.open("rb") as fh:
                magic = fh.read(4)
            if magic == b"PK\x03\x04":
                has_real_p2p = True
                expected_sha = sha256(p2p_real)
        except OSError:
            pass
    else:
        cvt_prov_path = Path(f"{cvt}.provenance.json")
        if cvt_prov_path.is_file():
            try:
                prov_doc = json.loads(cvt_prov_path.read_text(encoding="utf-8"))
                p2p_src = ((prov_doc.get("sources") or {}).get("p2p") or {}) if isinstance(prov_doc, dict) else {}
                cand_p2p = Path(str(p2p_src.get("resolved_path") or ""))
                if cand_p2p.is_file():
                    with cand_p2p.open("rb") as fh:
                        if fh.read(4) == b"PK\x03\x04":
                            p2p_real = cand_p2p
                            has_real_p2p = True
                            expected_sha = str(p2p_src.get("sha256") or "") or sha256(cand_p2p)
            except Exception:
                pass
        if cvt.name.endswith("-cvt.xlsx"):
            p2p_stem = cvt.name[:-len("-cvt.xlsx")]

    if not p2p_stem:
        return None, "not_applicable"

    loc_path = resolved_out / f"{p2p_stem}-location.json"
    if not os.path.lexists(loc_path):
        if p2p_real is not None and _p2p_has_basicdata_sheet(p2p_real):
            log(
                f"[LOCATION] WARN: {loc_path.name} absent for BasicData workbook {p2p_real.name}; "
                "falling back to Core for local SU/POD report, online sync withheld"
            )
            return None, "unverified_missing"
        if has_real_p2p or os.path.lexists(Path(f"{cvt}.provenance.json")):
            log(f"[LOCATION] {loc_path.name} absent; falling back to Core for SU/POD locations")
        return None, "fallback_core"

    try:
        from ztp.tools import p2p_standardize
    except ImportError:
        parsed = _read_location_json_stdlib_fallback(loc_path, expected_p2p_sha256=expected_sha)
    else:
        parsed = p2p_standardize.read_location_json(
            loc_path,
            expected_p2p_sha256=expected_sha,
            allow_missing=False,
        )
    return loc_path.resolve(), str(parsed.get("status") or "loaded")


def _validate_staged_ib_payload(staged_path: Path) -> list[dict]:
    if not staged_path.is_file() or staged_path.stat().st_size == 0:
        raise ValueError(f"IB analyzer did not publish --payload-json: {staged_path.name}")
    raw_text = staged_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text, parse_constant=_reject_json_nan)
    if not isinstance(parsed, list):
        raise ValueError("IB payload JSON root must be a JSON array")
    seen_ids: set[str] = set()
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            raise ValueError(f"IB payload JSON element {idx} is not an object")
        cid = item.get("circuit_id")
        if not isinstance(cid, str) or not cid.strip():
            raise ValueError(f"IB payload JSON element {idx} missing non-empty circuit_id")
        if cid in seen_ids:
            raise ValueError(f"duplicate circuit_id in IB payload JSON: {cid}")
        seen_ids.add(cid)
    return parsed


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    desc = (
        "Analyze one exact UFM ibdiagnet archive or iblinkinfo log, publish its IB "
        "topology validation XLSX and ib-status/latest-b.json Point B bundle."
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
        help=(
            "指定本轮采集取回的精确 <run-id>_<node>_ibdiagnet2.tgz 或 <run-id>_<node>_iblinkinfo.log 路径。"
            "取值格式：可读文件路径。默认自动选取 ./ufm-ibdiagnet/ 最新文件。约束：文件名须符合运行标识规范。"
        ),
    )
    parser.add_argument(
        "--project-dir",
        type=Path,
        help="显式指定 DAY0 项目目录路径。取值格式：已存在目录路径。默认从 99-output-p2p 推导。约束：独立运行免 setup。",
    )
    parser.add_argument(
        "--status-dir",
        type=Path,
        help="显式指定 ib-status 状态输出目录路径。取值格式：目录路径。默认 <project>/99-output-monitor/infiniband/ib-status。约束：权限 0750。",
    )
    parser.add_argument(
        "--enqueue",
        "--async",
        dest="enqueue",
        action="store_true",
        help="将本轮快照合并写入 ib-status 待处理标记并异步后台分析。取值格式：布尔开关。默认同步执行。约束：需有效 ib-status 目录。",
    )
    parser.add_argument(
        "--drain",
        action="store_true",
        help="单实例后台消费者模式：持续排空待处理轮次。取值格式：布尔开关。默认关闭。约束：内部后台 worker 专用。",
    )
    parser.add_argument(
        "--topology-only",
        action="store_true",
        help="拓扑热刷新快速模式：仅执行 IB 拓扑核线报表与 latest-b.json 重算，跳过每日日志归档打包。取值格式：布尔开关。默认关闭。约束：供 topology_refresh.py 使用。",
    )
    return parser.parse_args(effective_argv)


def newest_archive(directory: Path) -> Path:
    """A standalone run analyses the newest input of this collector in its own directory."""
    candidates = [
        path for path in directory.iterdir()
        if path.is_file() and ARCHIVE_NAME.fullmatch(path.name)
    ]
    if not candidates:
        raise ValueError(f"no <run-id>_<node>_ibdiagnet2.tgz or _iblinkinfo.log in {directory}")
    return max(candidates, key=lambda path: (path.name[:13], path.stat().st_mtime_ns, path.name))


def _maybe_warm_ib_fact_cache(
    project: Optional[Path],
    scope: str,
    archive: Optional[Path] = None,
) -> None:
    if project is None:
        return
    try:
        import tarfile as _tarfile
        from monitor.tools import nvue_json_normalizer
    except ImportError:
        return
    eff_scope = scope or "prod"
    candidates: list[Path] = []
    if archive is not None and archive.is_file() and re.search(r"\.(?:tar\.gz|tgz)$", archive.name, re.IGNORECASE):
        candidates.append(archive)
    for rel_sub in ("99-output-monitor/infiniband/ib-info", "99-output-monitor/infiniband/ufm-info"):
        info_dir = project / rel_sub
        if not info_dir.is_dir():
            continue
        try:
            dir_archs = [
                p for p in info_dir.iterdir()
                if p.is_file()
                and not p.is_symlink()
                and re.search(r"\.(?:tar\.gz|tgz)$", p.name, re.IGNORECASE)
                and not re.search(r"-daily\.(?:tar\.gz|tgz)$", p.name, re.IGNORECASE)
                and (
                    f"-{eff_scope}." in p.name.casefold()
                    or (eff_scope == "prod" and "-air." not in p.name.casefold())
                )
            ]
        except OSError:
            continue
        if dir_archs:
            newest_info = max(dir_archs, key=lambda p: (p.name[:13], p.stat().st_mtime_ns, p.name))
            candidates.append(newest_info)

    seen_real: set[Path] = set()
    for cand in candidates:
        try:
            real_c = cand.resolve()
            if real_c in seen_real:
                continue
            seen_real.add(real_c)
            with _tarfile.open(real_c, "r:*") as tf:
                has_info = any(m.isfile() and m.name.casefold().endswith(".info") for m in tf.getmembers())
            if has_info:
                nvue_json_normalizer.load_or_build_fact_cache(project, eff_scope, real_c)
        except Exception as exc:
            log(f"[FACT-CACHE] WARN: {exc}")


def check_provenance(report: Path, actual: Path, cvt: Path) -> Path:
    """Owner 2026-10-22: provenance must name this run's input, CVT, and report bytes by sha256."""
    sidecar = report.with_name(report.name + ".provenance.json")
    try:
        record = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"report provenance is missing or unreadable: {sidecar.name}: {exc}") from exc
    if not isinstance(record, dict) or record.get("schema") != PROVENANCE_SCHEMA:
        raise ValueError(f"report provenance has an unexpected schema: {sidecar.name}")
    if "allow_sim_sources" in record:
        eff_sim = os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1"
        if record.get("allow_sim_sources") is not eff_sim:
            raise ValueError(
                f"report provenance allow_sim_sources={record.get('allow_sim_sources')!r} disagrees with current mode ({eff_sim})"
            )
    for label, path, key in (("report", report, "report"), ("input", actual, "actual"), ("CVT", cvt, "cvt")):
        identity = record.get(key)
        if (not isinstance(identity, dict) or identity.get("sha256") != sha256(path)
                or identity.get("resolved_path") != str(path.resolve())):
            raise ValueError(f"report provenance does not name this run's {label}: {path.name}")
    return sidecar


def completion_record(done: Path) -> dict:
    """The UFM's own .done record that cron.sh keeps beside the input (exit code, reason, host)."""
    try:
        lines = done.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    fields = dict(line.split("=", 1) for line in lines if "=" in line)
    return {key: fields.get(key, "") for key in ("rc", "reason", "hostname")}


def write_receipt(report: Path, named: re.Match, actual: Path, cvt: Path, sidecar: Path) -> Path:
    kind = "ibdiagnet" if named.group("file").startswith("ibdiagnet") else "iblinkinfo"
    receipt = report.with_name(report.name[:-len(".xlsx")] + ".receipt.json")
    done = actual.with_name(actual.name.rsplit(".", 1)[0] + ".done")
    record = {
        "schema": RECEIPT_SCHEMA,
        "run_id": named.group("run_id"),
        "node": named.group("node"),
        "kind": kind,
        "degraded": kind == "iblinkinfo",
        "collector": completion_record(done),
        "done": {"name": done.name, "sha256": sha256(done)} if done.is_file() else None,
        "input": {"name": actual.name, "sha256": sha256(actual)},
        "cvt": {"name": cvt.name, "sha256": sha256(cvt)},
        "report": {"name": report.name, "sha256": sha256(report)},
        "provenance": {"name": sidecar.name, "sha256": sha256(sidecar)},
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    _atomic_write_json(receipt, record, mode=0o644)
    return receipt


def publish_ib_point_b(
    status_dir: Path,
    project: Path,
    *,
    named: re.Match,
    actual: Path,
    cvt: Path,
    report: Path,
    report_sidecar: Path,
    staged_payload: Optional[Path],
    aliases_info: dict,
    location_verified: Optional[bool] = None,
    topology_only: bool = False,
) -> Path:
    """Validate staged artifacts and atomically publish `.12 §1.3` `ib-post-collect-b-v1`."""
    ensure_status_dir(status_dir)
    stem = named.group("stem")
    run_id = named.group("run_id")
    node = named.group("node")
    env_name = named.group("env")
    kind = "ibdiagnet" if named.group("file").startswith("ibdiagnet") else "iblinkinfo"
    done = actual.with_name(actual.name.rsplit(".", 1)[0] + ".done")
    cvt_sidecar = Path(f"{cvt.resolve()}.provenance.json")

    payload_entry: Optional[dict] = None
    if staged_payload is not None:
        _validate_staged_ib_payload(staged_payload)
        final_payload = status_dir / f"{stem}-ib-cvt.json"
        os.chmod(staged_payload, 0o640)
        with staged_payload.open("rb") as pf:
            os.fsync(pf.fileno())
        os.replace(staged_payload, final_payload)
        if final_payload.is_symlink() or not final_payload.is_file() or final_payload.stat().st_size <= 0:
            raise ValueError(f"committed CVT payload JSON missing or empty after replace: {final_payload}")
        resolved_final_payload = final_payload.resolve()
        final_payload_sha256 = sha256(resolved_final_payload)
        payload_entry = {
            "path": str(resolved_final_payload),
            "name": final_payload.name,
            "sha256": final_payload_sha256,
        }
        log(f"CVT payload JSON committed: {resolved_final_payload}")

    b_record = {
        "schema": POINT_B_SCHEMA,
        "project_key": hashlib.sha256(str(project.resolve()).encode("utf-8")).hexdigest(),
        "environment": env_name,
        "run_id": run_id,
        "node": node,
        "kind": kind,
        "degraded": kind == "iblinkinfo",
        "collected_epoch": collected_epoch_from_run_id(run_id),
        "collector": completion_record(done),
        "done": {"name": done.name, "sha256": sha256(done)} if done.is_file() else None,
        "input": {
            "path": str(actual.resolve()),
            "name": actual.name,
            "sha256": sha256(actual),
        },
        "cvt": {
            "path": str(cvt.resolve()),
            "name": cvt.name,
            "sha256": sha256(cvt),
            "provenance_sha256": sha256(cvt_sidecar) if cvt_sidecar.is_file() else "",
        },
        "aliases": aliases_info,
        "report": {
            "path": str(report.resolve()),
            "name": report.name,
            "sha256": sha256(report),
            "provenance_sha256": sha256(report_sidecar),
        },
        "payload": payload_entry,
        "published_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if location_verified is False:
        b_record["location_verified"] = False

    per_run_b = status_dir / f"{stem}.b-receipt.json"
    latest_b = status_dir / "latest-b.json"
    _atomic_write_json(per_run_b, b_record, mode=0o640)
    _atomic_write_json(latest_b, b_record, mode=0o640)
    if not topology_only:
        _rotate_status_archive(status_dir)
    return latest_b


def _execute_ib_round(
    *,
    archive: Path,
    named: re.Match,
    analyzer: Path,
    output_dir: Path,
    project: Optional[Path],
    status_dir: Optional[Path],
    topology_only: bool = False,
) -> int:
    global _ACTIVE_LOG_FILE
    prev_log = _ACTIVE_LOG_FILE
    if status_dir is not None:
        _ACTIVE_LOG_FILE = status_dir / "post-collect.log"
    try:
        if (
            project is not None
            and os.environ.get("HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY") != "1"
        ):
            try:
                from tools.topology_refresh import ensure_project_p2p_converted
                ensure_project_p2p_converted(
                    project,
                    output_dir,
                    http_root=HTTP_ROOT,
                    network="ib",
                    environment=named.group("env"),
                    log_fn=log,
                )
            except Exception as exc:
                log(f"[P2P-HOT] WARN: {exc}")
        try:
            cvt = select_cvt(output_dir)
        except ValueError as exc:
            log(f"ERROR: {exc}")
            return 2

        kind = "ibdiagnet" if named.group("file").startswith("ibdiagnet") else "iblinkinfo"
        if kind == "ibdiagnet":
            try:
                with archive.open("rb") as fh:
                    gzip_magic = fh.read(2)
            except OSError as exc:
                log(f"ERROR: cannot read input archive {archive}: {exc}")
                return 2
            if gzip_magic != b"\x1f\x8b":
                log(f"ERROR: input is not a valid gzip ibdiagnet archive: {archive.name}")
                return 2

        resolved_cvt = cvt.resolve()
        report = output_dir.resolve() / f"{named.group('stem')}-{kind}-topology-validation.xlsx"
        _maybe_warm_ib_fact_cache(project, named.group("env"), archive)

        if Path(str(resolved_cvt) + ".provenance.json").is_file():
            if str(HTTP_ROOT) not in sys.path:
                sys.path.insert(0, str(HTTP_ROOT))
            try:
                from ztp.tools import ib_topology_provenance as provenance
                renew_cvt_if_same(resolved_cvt, provenance, HTTP_ROOT)
            except (OSError, ValueError, ImportError) as exc:
                log(f"未续签：{exc}；请手工重跑 python3 p2p-to-validation.py 或重新 load")

        # Validate `<p2p_stem>-location.json` before invoking analyzer: stale SHA fails closed!
        try:
            loc_path, _loc_status = _validate_ib_location_json(
                output_dir, project=project, cvt=resolved_cvt
            )
        except Exception as exc:
            log(f"ERROR: {exc}")
            return 2

        # Run deterministic auto-alias extraction on complete non-partial snapshots (zero converter calls!)
        done_path = archive.with_name(archive.name.rsplit(".", 1)[0] + ".done")
        aliases_info: dict = {"path": None, "sha256": "", "all_verified": True}
        aliases_file = (project / "04-device-aliases.csv") if project is not None else None
        if project is not None:
            try:
                from monitor.tools import alias_extractor
                ext_res = alias_extractor.extract_auto_aliases(
                    aliases_path=project / "04-device-aliases.csv",
                    snapshot_path=archive,
                    done_path=done_path if done_path.is_file() else None,
                    network="ib",
                    p2p_path=project / "p2p.xlsx",
                    cvt_path=resolved_cvt,
                    devices_csv_path=project / "02-devices_config.csv",
                )
                snap = ext_res.snapshot
                diag_codes = [f"L{d.lineno}:{d.reason}" for d in snap.diagnostics[:20]]
                aliases_info = {
                    "path": str(ext_res.aliases_path) if snap.state != "missing" else None,
                    "sha256": snap.sha256 or "",
                    "all_verified": ext_res.all_verified,
                }
                if diag_codes:
                    aliases_info["diagnostic_codes"] = diag_codes
                if not ext_res.all_verified:
                    extra_reasons = list(ext_res.diagnostics[:10]) + diag_codes
                    log(f"[AUTOALIAS] WARN: 04-device-aliases.csv verification failed ({', '.join(extra_reasons) or 'unverified'})")
            except ImportError:
                if aliases_file is not None and aliases_file.is_file():
                    try:
                        from tools.device_identity import read_device_aliases
                        snap = read_device_aliases(aliases_file, allow_missing=True)
                        aliases_info = {
                            "path": str(aliases_file.resolve()) if snap.state != "missing" else None,
                            "sha256": snap.sha256 or "",
                            "all_verified": len(snap.diagnostics) == 0,
                        }
                    except Exception:
                        pass
            except Exception as exc:
                log(f"[AUTOALIAS] WARN: {exc}")

        collected_epoch = collected_epoch_from_run_id(named.group("run_id"))
        supports_payload = _script_mentions(analyzer, "--payload-json")
        staged_payload: Optional[Path] = None
        if status_dir is not None and supports_payload:
            ensure_status_dir(status_dir)
            staged_payload = (
                status_dir / f".{named.group('stem')}-ib-cvt.{secrets.token_hex(8)}.tmp"
            )

        command = [
            sys.executable,
            str(analyzer),
            f"--{kind}",
            str(archive),
            "--p2p",
            str(resolved_cvt),
            "--output",
            str(report),
        ]
        if staged_payload is not None:
            command.extend(["--payload-json", str(staged_payload)])
        if _script_mentions(analyzer, "--collected-epoch"):
            command.extend(["--collected-epoch", str(collected_epoch)])
        if (
            aliases_file is not None
            and aliases_file.is_file()
            and _script_mentions(analyzer, "--device-aliases")
        ):
            command.extend(["--device-aliases", str(aliases_file.resolve())])
        if loc_path is not None and _script_mentions(analyzer, "--location-json"):
            command.extend(["--location-json", str(loc_path)])

        log(f"analyzing exact input ({kind}): {archive}")
        log(f"planned topology (CVT): {resolved_cvt}")

        try:
            try:
                analyzed = run_command(command)
            except subprocess.TimeoutExpired as exc:
                log(f"ERROR: IB analyzer timed out after {exc.timeout}s")
                return 2
            emit_process_output(analyzed)
            if analyzed.returncode != 0:
                log(f"ERROR: IB analyzer failed with exit code {analyzed.returncode}")
                return 2
            if not report.is_file() or report.stat().st_size == 0:
                log(f"ERROR: IB analyzer did not publish the expected report: {report}")
                return 2
            try:
                sidecar = check_provenance(report, archive, resolved_cvt)
                if status_dir is not None and project is not None:
                    publish_ib_point_b(
                        status_dir,
                        project,
                        named=named,
                        actual=archive,
                        cvt=resolved_cvt,
                        report=report,
                        report_sidecar=sidecar,
                        staged_payload=staged_payload,
                        aliases_info=aliases_info,
                        location_verified=(False if _loc_status == "unverified_missing" else None),
                        topology_only=topology_only,
                    )
                    staged_payload = None
                receipt = write_receipt(report, named, archive, resolved_cvt, sidecar)
            except (OSError, ValueError) as exc:
                log(f"ERROR: {exc}")
                return 2
        finally:
            if staged_payload is not None:
                staged_payload.unlink(missing_ok=True)

        log(f"validation report published: {report.name} (receipt {receipt.name})")
        return 0
    finally:
        _ACTIVE_LOG_FILE = prev_log


def main(argv: Iterable[str] | None = None) -> int:
    _install_entrypoint_trace(argv)
    args = parse_args(argv)
    analyzer = resolve_analyzer_path()
    eff_output_dir = OUTPUT_DIR
    if (
        args.project_dir is not None
        and (args.project_dir.expanduser().resolve() / "99-output-p2p").is_dir()
    ):
        eff_output_dir = args.project_dir.expanduser().resolve() / "99-output-p2p"

    if args.drain:
        if not eff_output_dir.is_dir() and args.status_dir is None:
            log(f"ERROR: setup-managed 99-output-p2p link/directory is missing: {eff_output_dir}")
            return 2
        project, status_dir = _resolve_project_and_status_dir(
            eff_output_dir if eff_output_dir.is_dir() else Path("."),
            args.project_dir,
            args.status_dir,
        )
        if status_dir is None:
            log("ERROR: cannot resolve ib-status directory for --drain")
            return 2

        def _drain_one(item: dict) -> int:
            orig_arch = Path(str(item.get("original_archive") or item["archive"])).expanduser().resolve()
            verified_pin: Optional[Path] = None
            if _pin_identity_tuple(item) is not None:
                try:
                    verified_pin = _resolve_verified_pinned_archive(status_dir, item)
                except QueueMarkerTamperedError as exc:
                    log(f"ERROR: refusing to drain unverified pinned IB input: {exc}")
                    return 2
            # Prefer permanent ufm-ibdiagnet path when still on disk so ib-report-provenance-v1 binds stable path!
            arch = orig_arch if orig_arch.is_file() else (verified_pin or orig_arch)
            m = ARCHIVE_NAME.fullmatch(arch.name)
            if not m or not arch.is_file():
                log(f"ERROR: invalid pending UFM input: {arch}")
                return 2
            return _execute_ib_round(
                archive=arch,
                named=m,
                analyzer=analyzer,
                output_dir=eff_output_dir,
                project=project,
                status_dir=status_dir,
                topology_only=bool(item.get("topology_only")),
            )

        return drain_pending_rounds(
            status_dir,
            _drain_one,
            skip_log_rotation=bool(args.topology_only),
        )

    if args.archive is None:
        try:
            archive_dir = (args.project_dir.expanduser().resolve()/"99-output-monitor/infiniband/ufm-ibdiagnet"
                           if args.project_dir else ARCHIVE_DIR)
            args.archive = newest_archive(archive_dir)
        except (OSError, ValueError) as exc:
            log(f"ERROR: {exc}")
            return 2
    archive = args.archive.expanduser().resolve()
    named = ARCHIVE_NAME.fullmatch(archive.name)
    if not named:
        log(f"ERROR: not a UFM fabric snapshot of this collector: {archive.name}")
        return 2
    if not archive.is_file():
        log(f"ERROR: input does not exist: {archive}")
        return 2
    if not analyzer.is_file():
        log(f"ERROR: IB analyzer does not exist: {analyzer}")
        return 2
    if not eff_output_dir.is_dir() and not (args.enqueue and args.status_dir is not None):
        log(
            "ERROR: setup-managed 99-output-p2p link/directory is missing: "
            f"{eff_output_dir}; rerun DAY0-Prepare/01-a-setup.py"
        )
        return 2

    # Fast-fail corrupt non-gzip `.tgz` before queueing or touching locks
    if named.group("file").startswith("ibdiagnet"):
        try:
            with archive.open("rb") as fh:
                head = fh.read(2)
        except OSError as exc:
            log(f"ERROR: cannot read input archive {archive}: {exc}")
            return 2
        if head != b"\x1f\x8b":
            log(f"ERROR: not a gzip UFM ibdiagnet archive: {archive.name}")
            return 2

    project, status_dir = _resolve_project_and_status_dir(
        eff_output_dir, args.project_dir, args.status_dir
    )
    round_payload = {
        "round_key": named.group("run_id")[:13],
        "archive": str(archive),
        "topology_only": bool(args.topology_only),
    }

    if args.enqueue:
        if status_dir is None:
            log("ERROR: cannot enqueue without a project ib-status directory")
            return 2
        try:
            return submit_or_coalesce_round(
                status_dir,
                round_payload,
                runner=lambda _item: 0,
                spawn_background=True,
            )
        except (PinArchiveError, QueueMarkerTamperedError, OSError) as exc:
            log(f"ERROR: failed to enqueue IB round safely: {exc}")
            return 2

    if status_dir is not None:
        try:
            write_pending_round(status_dir, round_payload, require_pin=True)
        except (PinArchiveError, QueueMarkerTamperedError, OSError) as exc:
            log(f"ERROR: failed to stage IB round safely: {exc}")
            return 2

        def _fg_runner(item: dict) -> int:
            orig_arch = Path(str(item.get("original_archive") or item["archive"])).expanduser().resolve()
            verified_pin: Optional[Path] = None
            if _pin_identity_tuple(item) is not None:
                try:
                    verified_pin = _resolve_verified_pinned_archive(status_dir, item)
                except QueueMarkerTamperedError as exc:
                    log(f"ERROR: refusing to execute unverified pinned IB input: {exc}")
                    return 2
            arch = orig_arch if orig_arch.is_file() else (verified_pin or orig_arch)
            m = ARCHIVE_NAME.fullmatch(arch.name)
            if not m or not arch.is_file():
                log(f"ERROR: invalid UFM input: {arch}")
                return 2
            return _execute_ib_round(
                archive=arch,
                named=m,
                analyzer=analyzer,
                output_dir=eff_output_dir,
                project=project,
                status_dir=status_dir,
                topology_only=bool(item.get("topology_only")),
            )

        return drain_pending_rounds(
            status_dir,
            _fg_runner,
            blocking_initial=True,
            skip_log_rotation=bool(args.topology_only),
        )

    return _execute_ib_round(
        archive=archive,
        named=named,
        analyzer=analyzer,
        output_dir=eff_output_dir,
        project=project,
        status_dir=status_dir,
        topology_only=bool(args.topology_only),
    )


if __name__ == "__main__":
    raise SystemExit(main())
