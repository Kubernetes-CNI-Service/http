#!/usr/bin/env python3
"""Turn one Ethernet collection archive into Completion Point B artifacts, report, and HTML.

Implements:
- `.11 §9.2` (`R-018` / `I-032`): per-network single-instance analysis lock coalescing pending
  triggers to the newest qualified round (no FIFO backlog) with post-unlock boundary re-check;
  coherent Point B staging and atomic publication of `eth-status/latest-b.json` + `<stem>.b-receipt.json`
  (`0750`) + `tools/collection_archive.py` retention rotation; when expected DOT is missing or LLDP
  analysis fails on a qualified switch archive, still publishes device facts explicitly marked
  `verified_state="unverified"` without masquerading stale topology as current.
- `.11 §10` (`ETH` dual output): single `analyze-tool` run produces both the human-readable `.xlsx`
  validation report and the online sync wire JSON (`<stem>-eth-lldpq.json`) bound to the 5-tuple
  dedup key `(collection_archive_sha256, dot_sha256, alias_snapshot_sha256, target_env, verified_state)`.
- `.11 §5.2 item 4` (`LOCATION`): validates `<p2p_stem>-location.json` against P2P SHA-256 via
  `read_location_json` (passes `--location-json` when valid, logs `"Core"` fallback when absent on
  legacy projects, refuses stale/mismatched SHA).
- `.11 §12` (`AUTOALIAS`): deterministic auto-alias extraction from complete non-partial snapshots
  with zero background converter launches.
- `.15 §3.2` (`BUG-05`): explicit subprocess timeouts catching `subprocess.TimeoutExpired` cleanly (`rc=2`).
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
import select
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Callable, Iterable, Optional


BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

MANAGED_ANALYZER = BASE / "analyze-tool"
LEGACY_ANALYZER = HTTP_ROOT / "tools/lldp-analyze-tool/analyze_lldp.py"
ANALYZER = MANAGED_ANALYZER if MANAGED_ANALYZER.is_file() else LEGACY_ANALYZER

_DEFAULT_OUTPUT_DIR = BASE / "99-output-p2p"
LEGACY_OUTPUT_DIR = HTTP_ROOT / "tools/lldp-analyze-tool/99-output-p2p"
OUTPUT_DIR = _DEFAULT_OUTPUT_DIR

def _managed_path(name: str, relative: str) -> Path:
    project = BASE / "project-files"
    local = BASE / name
    if project.is_dir() and (local.is_symlink() or not local.exists()):
        return project / relative
    return local


ARCHIVE_DIR = _managed_path("eth-info", "99-output-monitor/ethernet/eth-info")
STATUS_LINK = _managed_path("eth-status", "99-output-monitor/ethernet/eth-status")
HTML_GENERATOR = HTTP_ROOT / "monitor/generate-monitor-html.py"
SWITCH_STATUS = HTTP_ROOT / "monitor/issue-tracker/switch-status.py"
ISSUE_TRACKER_SYNC = HTTP_ROOT / "monitor/issue-tracker/issue-tracker-sync.py"

SUBPROCESS_TIMEOUT_SECONDS = 600
POINT_B_SCHEMA = "eth-post-collect-b-v1"
DIAG_POINT_B_SCHEMA = "eth-post-collect-diag-b-v1"
ARCHIVE_STAMP_RE = re.compile(
    r"^(?P<minute>\d{8}-\d{4})(?:-(?P<env>prod|air))?\.(?:tar\.gz|tgz)$",
    re.IGNORECASE,
)

SUCCESS_STATUSES = frozenset({"CONFIRMED_BOTH_SIDE", "CONFIRMED_SW_SIDE", "CONFIRMED_HOST_MAC"})
LLDPQ_STATUS_MAP = {
    "CONFIRMED_HOST_MAC": ("SUCCESS", ""),
    "CONFIRMED_BOTH_SIDE": ("SUCCESS", ""),
    "CONFIRMED_SW_SIDE": ("SUCCESS", ""),
    "DOWN": ("FAILED", "Link Down"),
    "MISSING_INTERFACE": ("FAILED", "Interface missing"),
    "SW_LLDP_PRESENT": ("WARNING", "LLDP neighbor not confirmed"),
    "NO_LLDP": ("WARNING", "No LLDP neighbor"),
    "MISSING_DEVICE": ("NO INFO", "Switch not collected"),
}
_WRONG_PEER_SEGMENT_RE = re.compile(
    r"(?P<local>\S+) sees (?P<host>[^:\s]*):(?P<port>\S*), expected (?P<device>[^:\s]+):(?P<interface>\S+)"
)

_ACTIVE_LOG_FILE: Optional[Path] = None


def log(message: str) -> None:
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    line = f"[{timestamp}] [ETH-CLOSED-LOOP] {message}"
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


def resolve_output_dir() -> Path:
    """Resolve setup-managed `99-output-p2p` with legacy test-layout fallback."""
    if OUTPUT_DIR != _DEFAULT_OUTPUT_DIR:
        return OUTPUT_DIR
    if (BASE / "project-files").is_dir():
        return _managed_path("99-output-p2p", "99-output-p2p")
    if LEGACY_OUTPUT_DIR.is_dir() and (
        not _DEFAULT_OUTPUT_DIR.is_dir()
        or (
            not LEGACY_OUTPUT_DIR.is_symlink()
            and LEGACY_OUTPUT_DIR.resolve() != _DEFAULT_OUTPUT_DIR.resolve()
        )
    ):
        return LEGACY_OUTPUT_DIR
    return _DEFAULT_OUTPUT_DIR


def resolve_analyzer_path() -> Path:
    if ANALYZER not in (MANAGED_ANALYZER, LEGACY_ANALYZER):
        return ANALYZER
    if MANAGED_ANALYZER.is_file():
        if _script_mentions(MANAGED_ANALYZER, 'Path(__file__).with_name("build_report.py")'):
            return MANAGED_ANALYZER.resolve()
        return MANAGED_ANALYZER
    return LEGACY_ANALYZER


def select_expected_dot(output_dir: Path, environment: str) -> Path:
    """Select the current P2P source's AIR or Production expected topology."""
    output_dir = output_dir.resolve()
    suffix = "-air.dot" if environment == "air" else "-lldpq.dot"
    p2p_input = output_dir.parent / "p2p.xlsx"
    if p2p_input.is_file():
        expected = output_dir / f"{p2p_input.resolve().stem}{suffix}"
        if expected.is_file():
            return expected
    candidates = sorted(path for path in output_dir.glob(f"*{suffix}") if path.is_file())
    if not candidates:
        raise ValueError(f"no *{suffix} found in {output_dir}")
    if len(candidates) > 1:
        names = ", ".join(path.name for path in candidates)
        raise ValueError(f"multiple *{suffix} files found in {output_dir}: {names}")
    return candidates[0]


def run_command(
    command: list[str],
    *,
    pass_fds: tuple[int, ...] = (),
    timeout: float = SUBPROCESS_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        text=True,
        capture_output=True,
        check=False,
        pass_fds=pass_fds,
        stdin=None if 0 in pass_fds else subprocess.DEVNULL,
        timeout=timeout,
    )


def emit_process_output(completed: subprocess.CompletedProcess[str]) -> None:
    for stream_name, output in (("stdout", completed.stdout), ("stderr", completed.stderr)):
        for line in (output or "").splitlines():
            log(f"[{stream_name}] {line}")


def _reject_json_nan(token: str) -> object:
    raise ValueError(f"non-standard JSON token rejected: {token!r}")


def _atomic_write_json(target: Path, document: object, *, mode: int = 0o640) -> None:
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
    """Raised when a collection archive cannot be safely pinned inside the trusted state directory."""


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


def _apply_eth_sim_provenance_policy(prov: Optional[dict], *, allow_sim: Optional[bool] = None) -> Optional[dict]:
    if not isinstance(prov, dict) or not isinstance(prov.get("provenance_sha256"), str):
        return prov
    eff_sim = bool(allow_sim) if allow_sim is not None else (os.environ.get("HTTP_ALLOW_SIM_SOURCES") == "1")
    out = dict(prov)
    base_sha = str(out["provenance_sha256"])
    eff_sha = (
        hashlib.sha256(f"{base_sha}:allow_sim_sources=true".encode("ascii")).hexdigest()
        if eff_sim
        else base_sha
    )
    out["allow_sim_sources"] = eff_sim
    out["provenance_sha256"] = eff_sha
    if isinstance(out.get("report_properties"), dict):
        props = dict(out["report_properties"])
        props["lldp_prov_digest"] = eff_sha
        props["lldp_prov_allow_sim_sources"] = "true" if eff_sim else "false"
        out["report_properties"] = props
    return out


def _maybe_warm_eth_fact_cache(project: Optional[Path], scope: str, archive: Path) -> None:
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


def _compute_round_input_digest(status_dir: Path, candidate: dict, archive_sha256: Optional[str]) -> str:
    """Compute immutable 5-input / round provenance digest persisted across retries (`K3` + `N9`)."""
    proj_cand: Optional[Path] = None
    try:
        resolved_status = status_dir.resolve(strict=False)
        if (
            len(resolved_status.parents) >= 3
            and resolved_status.parents[1].name == "99-output-monitor"
        ):
            proj_cand = resolved_status.parents[2]
    except OSError:
        proj_cand = None

    env_name = str(candidate.get("environment") or "prod")
    if proj_cand is not None and (proj_cand / "99-output-p2p").is_dir():
        try:
            from tools.project_contract import compute_eth_validation_provenance
            exp_dot: Optional[Path] = None
            try:
                exp_dot = select_expected_dot(proj_cand / "99-output-p2p", env_name)
            except Exception:
                exp_dot = None
            prov = _apply_eth_sim_provenance_policy(
                compute_eth_validation_provenance(
                    network=candidate.get("network", "eth"),
                    archive_sha256=archive_sha256 or "missing",
                    dot=exp_dot,
                    project_dir=proj_cand,
                )
            )
            if isinstance(prov, dict) and isinstance(prov.get("provenance_sha256"), str):
                return str(prov["provenance_sha256"])
        except Exception:
            pass

    basis = {
        "round_key": str(candidate.get("round_key") or ""),
        "environment": env_name,
        "archive_sha256": archive_sha256 or "",
        "planned_sha256": str(candidate.get("planned_sha256") or ""),
        "plan_record_sha256": str(candidate.get("plan_record_sha256") or ""),
    }
    return hashlib.sha256(
        json.dumps(basis, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _pin_archive_for_pending(
    status_dir: Path,
    archive_str: str,
    seq: int,
    *,
    require_pin: bool = False,
) -> Optional[dict[str, object]]:
    """FB9-J8 + FB10-K2/K3: create confined hardlink (or EXDEV copy) recording relative names + `(st_dev, st_ino)`.

    Any error when `src` exists (including non-`EXDEV` `EPERM`/`EMLINK`/`ENOSPC`) or when `require_pin=True`
    raises `PinArchiveError` (fail closed; never silently fall back to a mutable archive path).
    """
    if not archive_str:
        if require_pin:
            raise PinArchiveError(errno.EINVAL, "missing collection archive path for pinned snapshot")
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
        arch_sha = sha256_file(pin_file)
        return {
            "pinned_archive_dir": rel_dir,
            "pinned_archive_name": fname,
            "pinned_archive_dev": int(pinned_st.st_dev),
            "pinned_archive_ino": int(pinned_st.st_ino),
            "archive_sha256": arch_sha,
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
    """Validate pin metadata confinement; return `('unpinned'|'pinned'|'tampered', meta, reason)`."""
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
    """FB10-K2: unlink pinned hardlink ONLY via `O_NOFOLLOW` `dir_fd` after verifying parent & `(st_dev, st_ino)`.

    Returns `(unlinked, tamper_reason)`. NEVER unlinks outside files, symlinked parents, or replaced inodes!
    """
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
        opened_dir_st = os.fstat(pin_dir_fd)
        if not stat.S_ISDIR(opened_dir_st.st_mode) or (
            opened_dir_st.st_dev,
            opened_dir_st.st_ino,
        ) != (dir_st.st_dev, dir_st.st_ino):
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
            msg = (
                f"inode mismatch on {rel_dir}/{fname}: "
                f"expected {(exp_dev, exp_ino)}, actual {(file_st.st_dev, file_st.st_ino)}"
            )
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
    """Verify `O_NOFOLLOW` parent dir + `S_ISREG` + exact `(st_dev, st_ino)` before reading pinned copy."""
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
            raise QueueMarkerTamperedError(f"pinned archive parent missing: {rel_dir}") from exc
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
            raise QueueMarkerTamperedError(f"pinned archive is not regular: {rel_dir}/{fname}")
        if (file_st.st_dev, file_st.st_ino) != (exp_dev, exp_ino):
            raise QueueMarkerTamperedError(
                f"pinned archive inode mismatch on {rel_dir}/{fname}: "
                f"expected {(exp_dev, exp_ino)}, actual {(file_st.st_dev, file_st.st_ino)}"
            )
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
    """Atomically isolate corrupt, tampered, or exhausted markers to `.quarantined-round-*.json`."""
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
    except OSError as exc:
        log(f"[QUEUE] ERROR: failed writing quarantine record {q_path.name}: {exc}")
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
        _quarantine_marker_locked(
            status_dir,
            marker_path,
            reason=f"corrupt non-regular marker {marker_path.name}",
        )
        return None
    try:
        raw_text = marker_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        _quarantine_marker_locked(
            status_dir,
            marker_path,
            reason=f"corrupt unreadable {marker_path.name}: {exc}",
        )
        return None
    try:
        loaded = json.loads(raw_text, parse_constant=_reject_json_nan)
    except ValueError as exc:
        _quarantine_marker_locked(
            status_dir,
            marker_path,
            reason=f"corrupt JSON in {marker_path.name}: {exc}",
            raw_excerpt=raw_text,
        )
        return None
    if not isinstance(loaded, dict):
        _quarantine_marker_locked(
            status_dir,
            marker_path,
            reason=f"corrupt non-object JSON in {marker_path.name}",
            raw_excerpt=raw_text,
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
    """Strip any absolute compatibility path before writing `.inflight-round.json` (`K2`)."""
    clean = dict(doc)
    clean.pop("pinned_archive_path", None)
    return clean


def _materialize_runner_item(status_dir: Path, doc: dict) -> dict:
    """Verify confined pinned archive via `O_NOFOLLOW` `dir_fd` + `(st_dev, st_ino)` and return runner item."""
    verified_pin = _resolve_verified_pinned_archive(status_dir, doc)
    item = dict(doc)
    if verified_pin is not None:
        item["pinned_archive_path"] = str(verified_pin)
    else:
        item.pop("pinned_archive_path", None)
    return item


def write_pending_round(
    status_dir: Path,
    payload: dict,
    *,
    require_pin: bool = False,
) -> dict:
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

        arch_sha: Optional[str] = (
            str(candidate["archive_sha256"]) if isinstance(candidate.get("archive_sha256"), str) else None
        )
        if orig_arch and _pin_identity_tuple(candidate) is None:
            pinned_meta = _pin_archive_for_pending(
                status_dir,
                orig_arch,
                int(candidate.get("sequence") or 1),
                require_pin=require_pin,
            )
            if pinned_meta is not None:
                candidate.update(pinned_meta)
                arch_sha = str(pinned_meta["archive_sha256"])
                candidate["pinned_archive_path"] = str(
                    status_dir
                    / str(pinned_meta["pinned_archive_dir"])
                    / str(pinned_meta["pinned_archive_name"])
                )

        candidate["retry_count"] = int(candidate.get("retry_count") or 0)
        candidate.setdefault("max_retries", MAX_INFLIGHT_RETRIES)
        if not candidate.get("input_digest"):
            candidate["input_digest"] = _compute_round_input_digest(status_dir, candidate, arch_sha)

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


def pop_pending_round(
    status_dir: Path,
    *,
    now_epoch: Optional[float] = None,
) -> Optional[dict]:
    """FB10-K2/K3: transition `.pending-round.json` -> `.inflight-round.json` with backoff & tamper confinement."""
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
                        status_dir,
                        pending_path,
                        reason=f"pending pin verification failed: {exc}",
                        marker_doc=pending,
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
                    status_dir,
                    pending_path,
                    reason=f"pending pin verification failed: {exc}",
                    marker_doc=pending,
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
                log(
                    f"[QUEUE] inflight round {inflight.get('round_key')} in backoff until "
                    f"{float(next_after):.2f} (retry_count={retry_cnt}); deferring"
                )
                return None

            try:
                runner_item = _materialize_runner_item(status_dir, inflight)
            except QueueMarkerTamperedError as exc:
                _quarantine_marker_locked(
                    status_dir,
                    inflight_path,
                    reason=f"inflight pin verification failed: {exc}",
                    marker_doc=inflight,
                )
                return None
            log(f"[QUEUE] recovering orphaned .inflight-round.json ({inflight.get('round_key')})")
            return runner_item
        return None
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def complete_inflight_round(status_dir: Path, item: dict) -> None:
    """FB10-K2/K3 Outcome 1: clean `.inflight-round.json` and verified pinned copy ONLY on `rc == 0`."""
    marker_lock = status_dir / ".pending.lock"
    pending_path = status_dir / ".pending-round.json"
    inflight_path = status_dir / ".inflight-round.json"
    fd = os.open(marker_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        item_state, _item_meta, item_reason = _inspect_marker_pin_state(status_dir, item)
        cur_inflight = _read_queue_marker_locked(status_dir, inflight_path)
        cur_pending = _read_queue_marker_locked(status_dir, pending_path)

        if item_state == "tampered":
            if cur_inflight is not None and _round_order_key(cur_inflight) == _round_order_key(item):
                _quarantine_marker_locked(
                    status_dir,
                    inflight_path,
                    reason=f"in-memory item pin tampered during success cleanup: {item_reason}",
                    marker_doc=cur_inflight,
                )
            return

        target_doc = cur_inflight if (
            cur_inflight is not None and _round_order_key(cur_inflight) == _round_order_key(item)
        ) else item
        target_id = _pin_identity_tuple(target_doc)
        tamper_err: Optional[str] = None
        if (
            target_id is not None
            and target_id != _pin_identity_tuple(cur_pending)
            and (
                cur_inflight is None
                or _round_order_key(cur_inflight) == _round_order_key(item)
                or target_id != _pin_identity_tuple(cur_inflight)
            )
        ):
            _unlinked, tamper_err = _cleanup_verified_pinned_archive(status_dir, target_doc)

        if cur_inflight is not None and _round_order_key(cur_inflight) == _round_order_key(item):
            if tamper_err is not None:
                _quarantine_marker_locked(
                    status_dir,
                    inflight_path,
                    reason=f"pin verification failed on completion: {tamper_err}",
                    marker_doc=cur_inflight,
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
    """FB10-K3 Outcome 3: retain `.inflight-round.json` & pinned hardlink with stepped backoff; quarantine past cap."""
    marker_lock = status_dir / ".pending.lock"
    pending_path = status_dir / ".pending-round.json"
    inflight_path = status_dir / ".inflight-round.json"
    fd = os.open(marker_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        item_state, _item_meta, item_reason = _inspect_marker_pin_state(status_dir, item)
        cur_inflight = _read_queue_marker_locked(status_dir, inflight_path)
        cur_pending = _read_queue_marker_locked(status_dir, pending_path)

        if item_state == "tampered":
            log(f"[QUEUE] SECURITY/ERROR: tampered item detected on failure ({item_reason}); quarantining")
            if cur_inflight is not None and _round_order_key(cur_inflight) == _round_order_key(item):
                _quarantine_marker_locked(
                    status_dir,
                    inflight_path,
                    reason=f"tampered item on failure: {item_reason}",
                    marker_doc=cur_inflight,
                )
            return

        if cur_inflight is None:
            return
        if _round_order_key(cur_inflight) != _round_order_key(item):
            # Already superseded by another round; clean orphaned pin only if verified and unreferenced.
            item_id = _pin_identity_tuple(item)
            if (
                item_id is not None
                and item_id != _pin_identity_tuple(cur_inflight)
                and item_id != _pin_identity_tuple(cur_pending)
            ):
                _cleanup_verified_pinned_archive(status_dir, item)
            return

        # Verify pinned hardlink still belongs to us before retaining or quarantining!
        try:
            _resolve_verified_pinned_archive(status_dir, cur_inflight)
        except QueueMarkerTamperedError as exc:
            _quarantine_marker_locked(
                status_dir,
                inflight_path,
                reason=f"inflight pin tampered/missing on failure: {exc}",
                marker_doc=cur_inflight,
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
        log(
            f"[QUEUE] WARN: round {updated.get('round_key')} failed ({error}); "
            f"retained inflight marker & pinned archive for retry {retry_cnt}/{max_ret} after {delay:.1f}s"
        )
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
    ack_fd: Optional[int] = None,
    now_epoch: Optional[float] = None,
    skip_log_rotation: bool = False,
    _before_unlock_hook: Optional[Callable[[], None]] = None,
) -> int:
    """Single-instance per-network consumer with `FB10-K3` retry retention and post-unlock re-check."""
    ensure_status_dir(status_dir)
    analysis_lock = status_dir / ".post-collect.lock"
    fd = os.open(analysis_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    last_rc = 0
    ack_state = {"fd": ack_fd}

    def _send_ack() -> None:
        cur = ack_state["fd"]
        if cur is None:
            return
        ack_state["fd"] = None
        try:
            os.write(cur, b"ok\n")
        except OSError:
            pass
        try:
            os.close(cur)
        except OSError:
            pass

    try:
        try:
            flags = fcntl.LOCK_EX if blocking_initial else (fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, flags)
        except BlockingIOError:
            _send_ack()
            return 0

        while True:
            if not skip_log_rotation:
                _rotate_post_log(status_dir)
            while True:
                pending = pop_pending_round(status_dir, now_epoch=now_epoch)
                _send_ack()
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

            # Re-check actionable pending marker across unlock boundary without tight-spinning on backoff!
            if not _has_actionable_round(status_dir, now_epoch=now_epoch):
                break
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                break
        return last_rc
    finally:
        _send_ack()
        os.close(fd)


def submit_or_coalesce_round(
    status_dir: Path,
    payload: dict,
    *,
    runner: Callable[[dict], int],
    spawn_background: bool = False,
) -> int:
    """Record newest pending round; spawn single-instance worker and wait for handoff ack before returning."""
    write_pending_round(status_dir, payload, require_pin=spawn_background)
    analysis_lock = status_dir / ".post-collect.lock"
    probe_fd = os.open(analysis_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        try:
            fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            # Active lock holder will observe `.pending-round.json` before or across unlock!
            return 0
        fcntl.flock(probe_fd, fcntl.LOCK_UN)
    finally:
        os.close(probe_fd)

    if spawn_background:
        ack_r, ack_w = os.pipe()
        try:
            subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    str(Path(__file__).resolve()),
                    "--drain",
                    "--network", payload.get("network", "eth"),
                    "--status-dir",
                    str(status_dir),
                    "--ack-fd",
                    str(ack_w),
                ],
                cwd=str(HTTP_ROOT),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(ack_w,),
                close_fds=True,
                start_new_session=True,
            )
        finally:
            try:
                os.close(ack_w)
            except OSError:
                pass
        try:
            ready, _, _ = select.select([ack_r], [], [], 10.0)
            if ready:
                os.read(ack_r, 64)
        except OSError:
            pass
        finally:
            try:
                os.close(ack_r)
            except OSError:
                pass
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
        fake_ep = os.environ.get("FAKE_UTC_EPOCH", "").strip()
        eff_now = (
            datetime.fromtimestamp(int(fake_ep, 10), tz=timezone.utc)
            if fake_ep.lstrip("-").isdigit()
            else None
        )
        for line in archive_directory(status_dir, now=eff_now):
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
        return proj, ensure_status_dir(proj / "99-output-monitor/ethernet/eth-status")
    if (BASE / "project-files").is_dir() and output_dir == resolve_output_dir():
        return (BASE / "project-files").resolve(), ensure_status_dir(STATUS_LINK.resolve())
    resolved_out = output_dir.resolve()
    if resolved_out.name == "99-output-p2p":
        candidate_proj = resolved_out.parent
        if (
            (candidate_proj / "99-output-monitor").is_dir()
            or candidate_proj.parent.name == "DAY0-Prepare"
            or STATUS_LINK.is_dir()
        ):
            return candidate_proj, ensure_status_dir(
                candidate_proj / "99-output-monitor/ethernet/eth-status"
            )
    return None, None


def inspect_qualified_eth_archive(
    archive_path: Path,
    *,
    expected_environment: Optional[str] = None,
) -> tuple[bool, list[str], Optional[float], str]:
    """Validate `archive_path` is a real `.tar.gz` with switch `.info` files; extract device names & epoch."""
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


def discover_newest_eth_archive(directory: Path, environment: Optional[str] = None) -> tuple[Path, str]:
    if not directory.is_dir():
        raise ValueError(f"Ethernet archive directory does not exist: {directory}")
    candidates: list[tuple[str, int, str, Path, str]] = []
    for pattern in ("*.tar.gz", "*.tgz"):
        for path in directory.glob(pattern):
            if (
                not path.is_file()
                or path.name.startswith("._")
                or path.name.endswith(("-daily.tar.gz", ".part"))
            ):
                continue
            ok, _devs, _ep, _why = inspect_qualified_eth_archive(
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
        raise ValueError(f"no qualified Ethernet collection archive found in {directory}")
    best = max(candidates, key=lambda item: (item[0], item[1], item[2]))
    return best[3], best[4]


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


def _validate_eth_location_json(
    output_dir: Path,
    *,
    project: Optional[Path],
    expected_dot: Optional[Path],
    frozen_p2p_sha256: Optional[str] = None,
) -> tuple[Optional[Path], str]:
    resolved_out = output_dir.resolve()
    p2p_link = (project / "p2p.xlsx") if project is not None else (resolved_out.parent / "p2p.xlsx")
    expected_sha: Optional[str] = frozen_p2p_sha256
    p2p_stem: Optional[str] = None
    has_real_p2p = False

    if p2p_link.is_file():
        p2p_real = p2p_link.resolve()
        p2p_stem = p2p_real.stem
        try:
            with p2p_real.open("rb") as fh:
                magic = fh.read(4)
            if magic == b"PK\x03\x04":
                has_real_p2p = True
                if expected_sha is None:
                    expected_sha = sha256_file(p2p_real)
        except OSError:
            pass
    elif expected_dot is not None:
        for suffix in ("-lldpq.dot", "-air.dot"):
            if expected_dot.name.endswith(suffix):
                p2p_stem = expected_dot.name[:-len(suffix)]
                break

    if not p2p_stem:
        return None, "not_applicable"

    loc_path = resolved_out / f"{p2p_stem}-location.json"
    if not os.path.lexists(loc_path):
        if has_real_p2p or project is not None:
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


def _miswire_kind(detail: str) -> str:
    match = _WRONG_PEER_SEGMENT_RE.search(detail)
    if match:
        host = match.group("host").strip().rstrip(".").casefold()
        device = match.group("device").strip().rstrip(".").casefold()
        if host and (host == device or ("." in host and "." not in device and host.split(".", 1)[0] == device)):
            return "Port mismatch"
    return "Wrong device"


def _project_lldpq_wire_document(raw_payload: dict, collected_epoch: float) -> dict:
    """Project `analyze_lldp` payload onto locked wire `lldp_results` schema (no display-only columns)."""
    if raw_payload.get("domain") == "lldp_results" and isinstance(raw_payload.get("rows"), list):
        doc = dict(raw_payload)
        doc["generated_at"] = collected_epoch
        return doc

    records: list[dict] = []
    down_key = "down_links" if "down_links" in raw_payload else "missing_links"
    for key in ("matching_links", "loose_matching_links", "miswired_links", down_key, "unconfirmed_links"):
        if key in {"loose_matching_links", "unconfirmed_links"} and key not in raw_payload:
            continue
        group = raw_payload.get(key)
        if not isinstance(group, list):
            raise ValueError(f"LLDP payload missing {key} list")
        records.extend(group)

    rows: list[dict] = []
    for rec in records:
        status = rec.get("status")
        detail = str(rec.get("detail") or "").strip()
        if status in {"WRONG_PEER", "WRONG_HOST_MAC"}:
            wire_status, health = "FAILED", f"{_miswire_kind(detail)}: {detail}"
        elif status in LLDPQ_STATUS_MAP:
            wire_status, label = LLDPQ_STATUS_MAP[status]
            health = "" if status in SUCCESS_STATUSES else f"{label}: {detail}"
        else:
            raise ValueError(f"unknown LLDP status in payload: {status!r}")
        obs_a = rec.get("observation_a") or {}

        def _clean(val: object) -> Optional[str]:
            if val is None:
                return None
            txt = str(val).strip()
            return txt or None

        for req_key in ("device_a", "interface_a", "device_b", "interface_b"):
            if not _clean(rec.get(req_key)):
                raise ValueError(f"LLDP payload record missing {req_key}")

        rows.append({
            "status": wire_status,
            "local_device": _clean(rec["device_a"]),
            "local_port": _clean(rec["interface_a"]),
            "expected_device": _clean(rec["device_b"]),
            "expected_port": _clean(rec["interface_b"]),
            "actual_device": _clean(obs_a.get("remote_host")),
            "actual_port": _clean(obs_a.get("remote_port")),
            "port_status": _clean(obs_a.get("oper")),
            "connection_health": health,
            "lldp_status": status,
        })

    rows.sort(
        key=lambda r: (
            (r["local_device"] or "").casefold(),
            r["local_port"] or "",
            (r["expected_device"] or "").casefold(),
            r["expected_port"] or "",
        )
    )
    return {
        "schema_version": 1,
        "domain": "lldp_results",
        "collection_status": "complete",
        "generated_at": collected_epoch,
        "row_count": len(rows),
        "rows": rows,
    }


def _normalize_short_key(hostname: str) -> str:
    head = str(hostname or "").strip().split("|", 1)[0].strip().rstrip(".")
    if not head:
        return ""
    return head.split(".", 1)[0].casefold()


def _extract_and_verify_eth_plan(
    archive: Path,
    *,
    environment: str,
    project: Optional[Path],
    archive_devices: list[str],
    qualified_archive: bool,
    planned_file: Optional[Path] = None,
    expected_planned_sha256: Optional[str] = None,
    plan_record_file: Optional[Path] = None,
    expected_plan_record_sha256: Optional[str] = None,
    expect_plan: bool = False,
    network: str = "eth",
) -> tuple[bool, dict, str]:
    """Verify immutable planned-devices binding (`FB4/5-R2 + R4`) and completeness (`FB4/5-R3`)."""
    meta: Optional[dict] = None
    if qualified_archive and archive.is_file():
        try:
            with tarfile.open(archive, "r:gz") as tf:
                coll_member = next(
                    (m for m in tf.getmembers() if m.isfile() and Path(m.name).name == "collection.json"),
                    None,
                )
                if coll_member is not None:
                    stream = tf.extractfile(coll_member)
                    if stream is None:
                        return False, {}, "unreadable collection.json in archive"
                    loaded = json.loads(stream.read().decode("utf-8"), parse_constant=_reject_json_nan)
                    if not isinstance(loaded, dict):
                        return False, {}, "invalid collection.json object in archive"
                    meta = loaded
        except (OSError, tarfile.TarError, EOFError, UnicodeDecodeError, ValueError) as exc:
            return False, {}, f"corrupt archive metadata: {exc}"

    has_embedded_plan = isinstance(meta, dict) and any(
        k in meta for k in ("planned_devices", "planned_count", "subset", "partial", "plan_schema_version")
    )
    must_have_plan = bool(
        expect_plan or planned_file is not None or plan_record_file is not None or has_embedded_plan
    )

    archive_sha: Optional[str] = sha256_file(archive) if (qualified_archive and archive.is_file()) else None
    embedded_planned: Optional[list[str]] = None
    is_subset = False
    is_partial = False
    planned_count = len(archive_devices)
    failed_count = 0

    if isinstance(meta, dict):
        if "subset" in meta:
            if not isinstance(meta["subset"], bool):
                return False, {}, "invalid subset flag in collection.json"
            is_subset = meta["subset"]
        elif bool(meta.get("device_selector")) or str(meta.get("scope_mode") or "").casefold() == "subset":
            is_subset = True

        if "partial" in meta:
            if not isinstance(meta["partial"], bool):
                return False, {}, "invalid partial flag in collection.json"
            is_partial = meta["partial"]
        if str(meta.get("state") or "").strip().casefold() not in {"", "success", "complete", "ok"}:
            is_partial = True
        if "failed_count" in meta:
            fc = meta["failed_count"]
            if isinstance(fc, bool) or not isinstance(fc, int) or fc < 0:
                return False, {}, "invalid failed_count in collection.json"
            failed_count = fc
            if fc > 0:
                is_partial = True
        if bool(meta.get("failed_devices")):
            is_partial = True

        if has_embedded_plan:
            raw_pd = meta.get("planned_devices")
            if not isinstance(raw_pd, list) or not raw_pd:
                return False, {}, "collection.json missing non-empty planned_devices"
            cleaned_pd: list[str] = []
            for entry in raw_pd:
                if not isinstance(entry, str) or not entry.strip():
                    return False, {}, "collection.json contains invalid planned hostname"
                cleaned_pd.append(entry.split("|", 1)[0].strip())
            pc = meta.get("planned_count")
            dc = meta.get("device_count")
            if isinstance(pc, bool) or not isinstance(pc, int) or pc != len(cleaned_pd):
                return False, {}, "collection.json planned_count disagrees with planned_devices"
            if isinstance(dc, bool) or not isinstance(dc, int) or dc != len(archive_devices):
                return False, {}, "collection.json device_count disagrees with archive .info members"
            if (pc - failed_count) != dc:
                return False, {}, "collection.json planned/failed/device counts are inconsistent"
            arch_skeys = {_normalize_short_key(d) for d in archive_devices if _normalize_short_key(d)}
            plan_skeys = {_normalize_short_key(d) for d in cleaned_pd if _normalize_short_key(d)}
            if not arch_skeys.issubset(plan_skeys):
                return False, {}, "archive contains device outside collection.json planned_devices"
            embedded_planned = cleaned_pd
            planned_count = pc

    record_planned: Optional[list[str]] = None
    if plan_record_file is not None:
        try:
            st_rec = plan_record_file.lstat()
        except OSError as exc:
            return False, {}, f"expected plan record is missing: {plan_record_file} ({exc})"
        if stat.S_ISLNK(st_rec.st_mode) or not stat.S_ISREG(st_rec.st_mode):
            return False, {}, f"plan record must be a regular file: {plan_record_file}"
        actual_rec_sha = sha256_file(plan_record_file)
        if expected_plan_record_sha256 and actual_rec_sha != expected_plan_record_sha256:
            return False, {}, f"plan record SHA-256 changed after handoff: {plan_record_file}"
        try:
            rec_doc = json.loads(
                plan_record_file.read_text(encoding="utf-8"), parse_constant=_reject_json_nan
            )
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return False, {}, f"corrupt plan record {plan_record_file}: {exc}"
        if not isinstance(rec_doc, dict) or rec_doc.get("schema") != "eth-collection-plan-v1":
            return False, {}, f"invalid plan record schema in {plan_record_file}"
        if str(rec_doc.get("environment") or "").strip().casefold() != environment:
            return False, {}, f"plan record environment mismatch in {plan_record_file}"
        if archive_sha and rec_doc.get("archive_sha256") != archive_sha:
            return False, {}, f"plan record archive_sha256 mismatch in {plan_record_file}"
        raw_rpd = rec_doc.get("planned_devices")
        if not isinstance(raw_rpd, list) or not raw_rpd or any(not isinstance(x, str) or not x.strip() for x in raw_rpd):
            return False, {}, f"plan record missing valid planned_devices in {plan_record_file}"
        record_planned = [x.split("|", 1)[0].strip() for x in raw_rpd]
        if embedded_planned is not None:
            if [_normalize_short_key(x) for x in record_planned] != [_normalize_short_key(x) for x in embedded_planned]:
                return False, {}, "plan record planned_devices disagrees with archive collection.json"
        if rec_doc.get("subset") is True:
            is_subset = True
        if rec_doc.get("partial") is True or int(rec_doc.get("failed_count") or 0) > 0:
            is_partial = True

    cli_planned: Optional[list[str]] = None
    if planned_file is not None:
        try:
            st_pl = planned_file.lstat()
        except OSError as exc:
            return False, {}, f"planned devices file is missing: {planned_file} ({exc})"
        if stat.S_ISLNK(st_pl.st_mode) or not stat.S_ISREG(st_pl.st_mode):
            return False, {}, f"planned devices file must be a regular file: {planned_file}"
        actual_pl_sha = sha256_file(planned_file)
        if expected_planned_sha256 and actual_pl_sha != expected_planned_sha256:
            return False, {}, f"planned devices file changed after handoff: {planned_file}"
        try:
            raw_pl_text = planned_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return False, {}, f"unreadable planned devices file {planned_file}: {exc}"
        if planned_file.suffix.casefold() == ".json" or raw_pl_text.lstrip().startswith("{"):
            try:
                pl_doc = json.loads(raw_pl_text, parse_constant=_reject_json_nan)
            except ValueError as exc:
                return False, {}, f"invalid JSON in --planned {planned_file}: {exc}"
            if not isinstance(pl_doc, dict) or not isinstance(pl_doc.get("planned_devices"), list) or not pl_doc["planned_devices"]:
                return False, {}, f"missing planned_devices in --planned {planned_file}"
            if archive_sha and pl_doc.get("archive_sha256") and pl_doc["archive_sha256"] != archive_sha:
                return False, {}, f"--planned archive_sha256 disagrees with archive: {planned_file}"
            cli_planned = [str(x).split("|", 1)[0].strip() for x in pl_doc["planned_devices"] if str(x).strip()]
        else:
            cli_planned = [
                line.split("|", 1)[0].strip()
                for line in raw_pl_text.splitlines()
                if line.split("|", 1)[0].strip() and not line.lstrip().startswith("#")
            ]
        if not cli_planned:
            return False, {}, f"planned devices file is empty: {planned_file}"
        cli_skeys = {_normalize_short_key(x) for x in cli_planned if _normalize_short_key(x)}
        if embedded_planned is not None:
            emb_skeys = {_normalize_short_key(x) for x in embedded_planned if _normalize_short_key(x)}
            if cli_skeys != emb_skeys:
                return False, {}, "--planned devices disagree with archive's immutable collection.json plan"
        if record_planned is not None:
            rec_skeys = {_normalize_short_key(x) for x in record_planned if _normalize_short_key(x)}
            if cli_skeys != rec_skeys:
                return False, {}, "--planned devices disagree with persisted plan record"

    effective_planned = embedded_planned or record_planned or cli_planned
    if must_have_plan and not effective_planned:
        return False, {}, "expected immutable collection plan record is missing"

    if effective_planned is not None:
        planned_count = len(effective_planned)
        if len(archive_devices) < planned_count:
            is_partial = True
            failed_count = max(failed_count, planned_count - len(archive_devices))

    complete_for_sync = False
    if qualified_archive and not is_subset and not is_partial and failed_count == 0:
        try:
            from monitor.tools import alias_extractor
            devices_csv = (project / "02-devices_config.csv") if project is not None else None
            complete_for_sync, _why = alias_extractor.is_complete_eth_snapshot(
                archive,
                devices_csv_path=devices_csv,
                network=network,
                require_plan=has_embedded_plan,
            )
            if not complete_for_sync and _why == "subset_collection":
                is_subset = True
        except ImportError:
            complete_for_sync = True

    return True, {
        "planned_devices": effective_planned,
        "planned_count": planned_count,
        "failed_count": failed_count,
        "subset": is_subset,
        "partial": is_partial,
        "full_network_complete": complete_for_sync,
    }, "ok"


def _run_optional_switch_status(
    project: Optional[Path],
    archive: Path,
    environment: str,
    planned_devices: Optional[list[str]] = None,
    planned_file: Optional[Path] = None,
    *,
    topology_only: bool = False,
    network: str = "eth",
) -> Optional[dict]:
    if project is None or environment != "prod":
        return None
    root = project / "99-output-monitor" / ("spectrumX" if network == "spx" else "ethernet")
    status_root = root / f"{network}-status"
    sw_path = root / "issue-tracker" / f"{network}-switch-status.json"
    if topology_only:
        sw_existing = sw_path
        if sw_existing.is_file() and not sw_existing.is_symlink():
            return {
                "path": str(sw_existing.resolve()),
                "name": sw_existing.name,
                "sha256": sha256_file(sw_existing),
            }
        return None
    if not SWITCH_STATUS.is_file() or not (project / "99-output-monitor").is_dir():
        return None
    sw_type_flag = "--device-type" if _script_mentions(SWITCH_STATUS, "--device-type") else "--type"
    cmd = [
        sys.executable,
        "-B",
        str(SWITCH_STATUS),
        "--project-dir",
        str(project),
        sw_type_flag,
        network,
        "--archive",
        str(archive),
    ]
    temp_plan_path: Optional[Path] = None
    try:
        if planned_devices is not None:
            status_base = ensure_status_dir(status_root)
            fd, tmp_name = tempfile.mkstemp(prefix=".verified-planned-", suffix=".txt", dir=status_base)
            temp_plan_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("".join(f"{host}\n" for host in planned_devices))
                handle.flush()
                os.fsync(handle.fileno())
            cmd.extend(["--planned", str(temp_plan_path)])
        elif planned_file is not None:
            if not planned_file.is_file() or planned_file.is_symlink():
                log(f"[SWITCH-STATUS] ERROR: planned file missing or invalid: {planned_file}")
                return None
            cmd.extend(["--planned", str(planned_file)])

        completed = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
        if completed.returncode != 0:
            log(f"[SWITCH-STATUS] WARN: switch-status.py exited {completed.returncode}")
            return None
        hist_path = status_root / f"{network}-device-status.json"
        if sw_path.is_file():
            if hist_path.is_file():
                try:
                    sw_doc = json.loads(sw_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
                    hist_doc = json.loads(hist_path.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
                    if (
                        isinstance(sw_doc, dict)
                        and isinstance(hist_doc, dict)
                        and (sw_doc.get("bundle_generation") or hist_doc.get("bundle_generation"))
                        and sw_doc.get("bundle_generation") != hist_doc.get("bundle_generation")
                    ):
                        log(
                            "[SWITCH-STATUS] ERROR: bundle_generation mismatch across eth-device-status.json "
                            "and eth-switch-status.json; deferring consumption until recomputed"
                        )
                        return None
                except (OSError, ValueError) as exc:
                    log(f"[SWITCH-STATUS] WARN: failed reading status pair coherence: {exc}")
                    return None
            return {
                "path": str(sw_path.resolve()),
                "name": sw_path.name,
                "sha256": sha256_file(sw_path),
            }
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"[SWITCH-STATUS] WARN: switch-status.py failed: {exc}")
    finally:
        if temp_plan_path is not None:
            temp_plan_path.unlink(missing_ok=True)
    return None


def _publish_eth_point_b(
    status_dir: Path,
    project: Path,
    *,
    archive: Path,
    canonical_archive: Optional[Path] = None,
    environment: str,
    collected_epoch: float,
    verified_state: str,
    unverified_reason: str,
    expected_dot: Optional[Path],
    loc_path: Optional[Path],
    loc_status: str,
    aliases_info: dict,
    devices: list[str],
    report_path: Optional[Path],
    wire_payload_doc: Optional[dict],
    switch_status_info: Optional[dict],
    plan_meta: Optional[dict] = None,
    eth_provenance: Optional[dict] = None,
    network: str = "eth",
    topology_only: bool = False,
) -> Path:
    ensure_status_dir(status_dir)
    identity_archive = canonical_archive if canonical_archive is not None else archive
    stem = archive_stem(identity_archive)
    archive_sha = sha256_file(archive)
    dot_sha = sha256_file(expected_dot) if (expected_dot is not None and expected_dot.is_file()) else ""
    alias_sha = str(aliases_info.get("sha256") or "")

    if eth_provenance is None:
        try:
            from tools.project_contract import compute_eth_validation_provenance
            eth_provenance = _apply_eth_sim_provenance_policy(
                compute_eth_validation_provenance(
                    network=network,
                    archive=archive,
                    archive_sha256=archive_sha,
                    dot=expected_dot,
                    dot_sha256=dot_sha or "missing",
                    project_dir=project,
                    aliases_sha256=alias_sha or "missing",
                    location=loc_path,
                )
            )
        except ImportError:
            eth_provenance = None

    pmeta = plan_meta or {}
    is_subset = bool(pmeta.get("subset", False))
    is_partial = bool(pmeta.get("partial", False))
    full_network_complete = bool(
        pmeta.get("full_network_complete", not is_subset and not is_partial)
        and not is_subset
        and not is_partial
    )
    raw_planned = pmeta.get("planned_devices")
    if isinstance(raw_planned, list) and raw_planned:
        planned_devices: Optional[list[str]] = list(raw_planned)
    elif devices:
        planned_devices = list(devices)
    else:
        planned_devices = []
    planned_count = int(
        pmeta.get("planned_count")
        if pmeta.get("planned_count") is not None
        else len(planned_devices)
    )
    failed_count = int(pmeta.get("failed_count") or 0)

    payload_entry: Optional[dict] = None
    if wire_payload_doc is not None and verified_state == "verified" and full_network_complete:
        wire_target = status_dir / f"{stem}-{network}-lldpq.json"
        _atomic_write_json(wire_target, wire_payload_doc, mode=0o640)
        payload_entry = {
            "path": str(wire_target.resolve()),
            "name": wire_target.name,
            "sha256": sha256_file(wire_target),
        }

    report_entry: Optional[dict] = None
    if report_path is not None and report_path.is_file() and verified_state == "verified":
        report_entry = {
            "path": str(report_path.resolve()),
            "name": report_path.name,
            "sha256": sha256_file(report_path),
        }

    dedup_key: dict[str, object] = {
        "collection_archive_sha256": archive_sha,
        "dot_sha256": dot_sha,
        "alias_snapshot_sha256": alias_sha,
        "target_env": environment,
        "verified_state": verified_state,
    }
    if isinstance(eth_provenance, dict) and isinstance(eth_provenance.get("provenance_sha256"), str):
        prov_sha = eth_provenance["provenance_sha256"]
        inputs_map = eth_provenance.get("inputs") if isinstance(eth_provenance.get("inputs"), dict) else {}
        dedup_key[f"{network}_validation_provenance_sha256"] = prov_sha
        dedup_key["provenance_sha256"] = prov_sha
        dedup_key["host_interfaces_sha256"] = (
            (inputs_map.get("host_interfaces") or {}).get("sha256", "missing")
            if isinstance(inputs_map.get("host_interfaces"), dict) else "missing"
        )
        dedup_key["rules_sha256"] = (
            (inputs_map.get("p2p_rules") or {}).get("combined_sha256", "missing")
            if isinstance(inputs_map.get("p2p_rules"), dict) else "missing"
        )
        topo_map = inputs_map.get("topology") if isinstance(inputs_map.get("topology"), dict) else {}
        dedup_key["p2p_sha256"] = (
            (topo_map.get("p2p") or {}).get("sha256", "missing")
            if isinstance(topo_map.get("p2p"), dict) else "missing"
        )

    project_key = hashlib.sha256(str(project.resolve()).encode("utf-8")).hexdigest()
    schema = POINT_B_SCHEMA if full_network_complete else DIAG_POINT_B_SCHEMA
    record = {
        "schema": schema.replace("eth-", f"{network}-", 1),
        "network": network,
        "project_key": project_key,
        "environment": environment,
        "collected_epoch": collected_epoch,
        "verified_state": verified_state,
        "topology_verified": verified_state == "verified",
        "unverified_reason": unverified_reason,
        "subset": is_subset,
        "partial": is_partial,
        "full_network_complete": full_network_complete,
        "planned_count": planned_count,
        "failed_count": failed_count,
        "planned_devices": planned_devices,
        "dedup_key": dedup_key,
        "provenance": eth_provenance,
        "input": {
            "path": str(identity_archive.resolve(strict=False)),
            "name": identity_archive.name,
            "sha256": archive_sha,
        },
        "dot": (
            {
                "path": str(expected_dot.resolve()),
                "name": expected_dot.name,
                "sha256": dot_sha,
            }
            if expected_dot is not None and expected_dot.is_file()
            else None
        ),
        "location": {
            "path": str(loc_path) if loc_path is not None else None,
            "status": loc_status,
        },
        "aliases": aliases_info,
        "devices": list(devices),
        "device_count": len(devices),
        "switch_status": switch_status_info,
        "report": report_entry,
        "payload": payload_entry,
        "published_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    dated_prefix = stem if re.match(r"^\d{8}-", stem) else (
        datetime.fromtimestamp(collected_epoch, tz=timezone.utc).strftime("%Y%m%d-%H%M") + f"_{stem}"
    )

    if not full_network_complete:
        # FB4/5-R3: Subset or partial rounds NEVER overwrite official full-network `latest-b.json`!
        diag_receipt = status_dir / f"{dated_prefix}.diag-b-receipt.json"
        latest_diag_b = status_dir / "latest-diag-b.json"
        _atomic_write_json(diag_receipt, record, mode=0o640)
        _atomic_write_json(latest_diag_b, record, mode=0o640)
        if not topology_only:
            _rotate_status_archive(status_dir)
        return latest_diag_b

    per_run_receipt = status_dir / f"{dated_prefix}.b-receipt.json"
    latest_b = status_dir / "latest-b.json"
    _atomic_write_json(per_run_receipt, record, mode=0o640)

    allow_latest_update = True
    if latest_b.is_file() and not latest_b.is_symlink():
        try:
            prev_b = json.loads(latest_b.read_text(encoding="utf-8"), parse_constant=_reject_json_nan)
            if (
                isinstance(prev_b, dict)
                and prev_b.get("project_key") == project_key
                and prev_b.get("environment") == environment
                and isinstance(prev_b.get("collected_epoch"), (int, float))
                and float(prev_b["collected_epoch"]) > float(collected_epoch)
            ):
                allow_latest_update = False
        except (OSError, ValueError):
            pass

    if allow_latest_update:
        _atomic_write_json(latest_b, record, mode=0o640)
    if not topology_only:
        _rotate_status_archive(status_dir)
    return latest_b


def _discover_issue_tracker_engine_python(project: Optional[Path] = None) -> str:
    """FB8-N9 + t1029u: discover Native/container venv -> safe operator `~/.venvs/http/cabletracker/bin/python` -> sys.executable."""
    for candidate in (
        "/var/lib/http-ztp/venvs/issue-tracker/bin/python3",
        "/var/lib/http-ztp/venvs/issue-tracker/bin/python",
        "/opt/http-ztp/venv/bin/python3",
        "/opt/http-ztp/venv/bin/python",
    ):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate

    eff_project: Optional[Path] = None
    if project is None:
        activate_link = HTTP_ROOT / "DAY0-Prepare/activate-project"
        if os.path.islink(activate_link):
            try:
                raw_target = os.readlink(activate_link)
                if raw_target and "/" not in raw_target and "\\" not in raw_target and raw_target not in {".", "..", "template"}:
                    day0_root = (HTTP_ROOT / "DAY0-Prepare").resolve(strict=True)
                    cand_proj = day0_root / raw_target
                    if not os.path.islink(cand_proj) and cand_proj.is_dir():
                        eff_project = cand_proj
            except OSError:
                eff_project = None
    else:
        try:
            cand_proj = Path(project)
            if cand_proj.is_symlink():
                cand_proj = cand_proj.resolve(strict=True)
            if cand_proj.is_dir():
                eff_project = cand_proj
        except OSError:
            eff_project = None

    project_owner_uid: Optional[int] = None
    project_owner_home = ""
    if eff_project is not None:
        try:
            project_owner_uid = os.lstat(eff_project).st_uid
        except OSError:
            project_owner_uid = None
        if project_owner_uid is not None:
            try:
                import pwd
                project_owner_home = pwd.getpwuid(project_owner_uid).pw_dir
            except (ImportError, KeyError, OSError):
                project_owner_home = ""

    candidate_homes: list[str] = []
    for raw_home in (
        os.environ.get("HOME"),
        os.environ.get("HTTP_ZTP_OPERATOR_SSH_HOME"),
        project_owner_home,
    ):
        cleaned = (raw_home or "").strip()
        if cleaned and cleaned not in candidate_homes:
            candidate_homes.append(cleaned)

    allowed_uids = {os.geteuid(), 0}
    if project_owner_uid is not None:
        allowed_uids.add(project_owner_uid)

    for home in candidate_homes:
        for py_name in ("python", "python3"):
            venv_py = Path(home) / ".venvs/http/cabletracker/bin" / py_name
            if not os.path.lexists(venv_py):
                continue
            try:
                if os.lstat(venv_py).st_uid not in allowed_uids:
                    continue
                resolved = Path(os.path.realpath(venv_py))
            except OSError:
                continue
            check_paths = (
                Path(home) / ".venvs",
                Path(home) / ".venvs/http",
                Path(home) / ".venvs/http/cabletracker",
                Path(home) / ".venvs/http/cabletracker/bin",
                resolved.parent if str(resolved) else Path(""),
                resolved,
            )
            valid = True
            for vp in check_paths:
                if not str(vp) or os.path.islink(vp) or not os.path.exists(vp):
                    valid = False
                    break
                try:
                    st = os.lstat(vp)
                except OSError:
                    valid = False
                    break
                if st.st_uid not in allowed_uids or (st.st_mode & 0o022) != 0:
                    valid = False
                    break
            if valid and os.access(resolved, os.X_OK):
                return str(venv_py)

    return sys.executable


def _maybe_trigger_eth_issue_tracker_sync(project: Optional[Path]) -> None:
    """FB8/FB10-N9: trigger online sync with 300s outer timeout.

    Recovery note (`N9`): `issue-tracker-sync.py` enforces the 5-input `eth_validation_provenance_sha256`
    dedup key on remote sync state, so even if a prior 300s timeout occurred after remote write, any
    subsequent retry or next round reconciles idempotently with zero duplicate rows or lost updates.
    `HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY=1` enforces local-only computation during `topology_refresh.py`.
    """
    if (
        project is None
        or os.environ.get("HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY") == "1"
        or not ISSUE_TRACKER_SYNC.is_file()
    ):
        return
    engine_py = _discover_issue_tracker_engine_python(project)
    t0 = time.monotonic()
    log(f"[ISSUE-TRACKER-SYNC] starting issue-tracker-sync (--only eth, engine_python={engine_py})")
    try:
        completed = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ISSUE_TRACKER_SYNC),
                "--project-dir",
                str(project),
                "--only",
                "eth",
                "--engine-python",
                engine_py,
            ],
            cwd=str(HTTP_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        elapsed = time.monotonic() - t0
        stderr_lines = [ln.strip() for ln in (completed.stderr or "").splitlines() if ln.strip()]
        stderr_summary = f" stderr={stderr_lines[-1][:240]}" if stderr_lines else ""
        log(
            f"[ISSUE-TRACKER-SYNC] finished issue-tracker-sync rc={completed.returncode} "
            f"elapsed={elapsed:.2f}s{stderr_summary}"
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = time.monotonic() - t0
        log(
            f"[ISSUE-TRACKER-SYNC] WARN: issue-tracker-sync timed out after {exc.timeout}s "
            f"(elapsed={elapsed:.2f}s)"
        )
    except OSError as exc:
        log(f"[ISSUE-TRACKER-SYNC] WARN: issue-tracker-sync failed to launch: {exc}")


def _maybe_sync_bcm_host_interfaces(project: Optional[Path], *, topology_only: bool = False) -> None:
    """Auto-sync `04-host-interfaces.csv` from BCM when `common.mgmt.bcm` is enabled (`#27`)."""
    if topology_only or project is None or os.environ.get("HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY") == "1":
        return
    global_yaml = project / "01-global.yaml"
    bcm_sync_script = HTTP_ROOT / "tools/bcm-device-sync.py"
    if not global_yaml.is_file() or not bcm_sync_script.is_file():
        return
    try:
        from tools.project_contract import normalize_bcm_policy, safe_load_global_yaml
        with global_yaml.open(encoding="utf-8") as stream:
            doc = safe_load_global_yaml(stream)
        policy = normalize_bcm_policy(doc)
    except Exception as exc:
        log(f"[BCM-SYNC] WARN: unable to parse BCM policy in {global_yaml.name}: {exc}")
        return
    if policy.get("status") != "enabled" or not policy.get("endpoint"):
        return
    cmd = [sys.executable, "-B", str(bcm_sync_script), "--project-dir", str(project)]
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(HTTP_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        log(f"[BCM-SYNC] WARN: bcm-device-sync.py timed out after {exc.timeout}s")
        return
    except OSError as exc:
        log(f"[BCM-SYNC] WARN: bcm-device-sync.py failed to launch: {exc}")
        return
    if completed.returncode != 0:
        detail = "; ".join(
            ln.strip()
            for ln in (completed.stderr or completed.stdout or "").splitlines()
            if ln.strip()
        )[-300:]
        log(
            f"[BCM-SYNC] WARN: bcm-device-sync.py exited with rc={completed.returncode}"
            + (f" ({detail})" if detail else "")
        )


def _refresh_html(environment: str, *, no_p2p_convert: bool, topology_only: bool = False,
                  background_report: Optional[str] = None) -> int:
    if topology_only or (not background_report and os.environ.get("HTTP_TOPOLOGY_REFRESH_DEFER_HTML") == "1"):
        return 0
    if background_report:
        try:
            summary = json.loads((HTML_GENERATOR.parent / "data/summary.json").read_text())
            domain = "spx_val" if background_report.endswith("-spx-topology-validation.xlsx") else "eth_val"
            if summary["domains"][domain]["report_source"] == background_report:
                log(f"already published validation: {background_report}")
                return 0
        except (OSError, ValueError, TypeError, KeyError):
            pass
        log(f"publishing background validation: {background_report}")
    scope_flag = "--scope" if _script_mentions(HTML_GENERATOR, "--scope") else "--type"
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


def _execute_eth_round(
    *,
    archive: Path,
    original_archive: Optional[Path] = None,
    environment: str,
    output_dir: Path,
    analyzer: Path,
    project: Optional[Path],
    status_dir: Optional[Path],
    worker_context_fd: Optional[int],
    no_p2p_convert: bool,
    planned_file: Optional[Path] = None,
    expected_planned_sha256: Optional[str] = None,
    plan_record_file: Optional[Path] = None,
    expected_plan_record_sha256: Optional[str] = None,
    expect_plan: bool = False,
    is_background_drain: bool = False,
    device_status_published: bool = False,
    network: str = "eth",
    topology_only: bool = False,
) -> int:
    global _ACTIVE_LOG_FILE
    prev_log = _ACTIVE_LOG_FILE
    if status_dir is not None:
        _ACTIVE_LOG_FILE = status_dir / "post-collect.log"
    canonical_archive = original_archive if original_archive is not None else archive
    try:
        if not archive.is_file():
            log(f"ERROR: collection archive disappeared before analysis: {archive}")
            return 2

        qualified_archive, archive_devices, archive_epoch, archive_reason = inspect_qualified_eth_archive(
            archive, expected_environment=environment
        )
        effective_epoch = (
            archive_epoch if archive_epoch is not None else float(int(archive.stat().st_mtime))
        )
        if qualified_archive and project is not None and network == "eth":
            _maybe_warm_eth_fact_cache(project, environment, archive)

        plan_ok, plan_meta, plan_err = _extract_and_verify_eth_plan(
            archive,
            environment=environment,
            project=project,
            archive_devices=archive_devices,
            network=network,
            qualified_archive=qualified_archive,
            planned_file=planned_file,
            expected_planned_sha256=expected_planned_sha256,
            plan_record_file=plan_record_file,
            expected_plan_record_sha256=expected_plan_record_sha256,
            expect_plan=expect_plan,
        )
        if not plan_ok:
            log(f"ERROR: {plan_err}")
            return 2

        verified_planned_list = plan_meta.get("planned_devices")

        expected_dot: Optional[Path] = None
        dot_missing_reason = ""
        frozen_p2p_sha: Optional[str] = None
        if worker_context_fd is not None:
            try:
                from monitor.tools.issue_tracker_activity_source import (
                    read_worker_eth_activity_context_fd,
                )
                context, _binding = read_worker_eth_activity_context_fd(worker_context_fd)
                if context["source_slot"] != f"ethernet/{environment}":
                    raise ValueError("worker Ethernet slot disagrees with environment")
                cand_dot = Path(context["activity"]["sources"]["dot"]["path"])
                if cand_dot.is_file():
                    expected_dot = cand_dot
                else:
                    dot_missing_reason = f"worker activity DOT missing: {cand_dot}"
                topo_entry = context["activity"].get("topology")
                if isinstance(topo_entry, dict) and isinstance(topo_entry.get("sha256"), str):
                    frozen_p2p_sha = topo_entry["sha256"]
            except ValueError as exc:
                if qualified_archive and "source_slot" not in str(exc):
                    _run_optional_switch_status(
                        project, archive, environment, verified_planned_list, planned_file,
                        network=network,
                        topology_only=topology_only or device_status_published,
                    )
                log(f"ERROR: {exc}")
                return 2
        else:
            if (
                project is not None
                and not no_p2p_convert
                and os.environ.get("HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY") != "1"
            ):
                try:
                    from tools.topology_refresh import ensure_project_p2p_converted
                    ensure_project_p2p_converted(
                        project,
                        output_dir,
                        http_root=HTTP_ROOT,
                        network=network,
                        environment=environment,
                        log_fn=log,
                    )
                except Exception as exc:
                    log(f"[P2P-HOT] WARN: {exc}")
            try:
                expected_dot = select_expected_dot(output_dir, environment)
            except ValueError as exc:
                dot_missing_reason = str(exc)

        # Validate `<p2p_stem>-location.json` before analysis: stale/mismatched SHA fails closed!
        try:
            loc_path, loc_status = _validate_eth_location_json(
                output_dir,
                project=project,
                expected_dot=expected_dot,
                frozen_p2p_sha256=frozen_p2p_sha,
            )
        except Exception as exc:
            log(f"ERROR: {exc}")
            return 2

        # Run deterministic auto-alias extraction ONLY on complete non-subset non-partial snapshots!
        aliases_info: dict = {"path": None, "sha256": "", "all_verified": True}
        aliases_file = (project / "04-device-aliases.csv") if project is not None else None
        if project is not None:
            is_partial_or_subset = bool(plan_meta.get("partial") or plan_meta.get("subset"))
            if (
                worker_context_fd is None
                and network == "eth"
                and qualified_archive
                and bool(plan_meta.get("full_network_complete", True))
            ):
                try:
                    from monitor.tools import alias_extractor
                    ext_res = alias_extractor.extract_auto_aliases(
                        aliases_path=project / "04-device-aliases.csv",
                        snapshot_path=archive,
                        network="eth",
                        p2p_path=project / "p2p.xlsx",
                        dot_path=expected_dot,
                        devices_csv_path=project / "02-devices_config.csv",
                        is_partial=is_partial_or_subset,
                    )
                    snap = ext_res.snapshot
                    aliases_info = {
                        "path": str(ext_res.aliases_path) if snap.state != "missing" else None,
                        "sha256": snap.sha256 or "",
                        "all_verified": ext_res.all_verified,
                    }
                    diag_items = [str(d) for d in (*snap.diagnostics, *ext_res.diagnostics)[:20]]
                    if not ext_res.all_verified or diag_items:
                        aliases_info["diagnostics"] = diag_items
                        log(
                            f"[AUTOALIAS] WARN: {'; '.join(diag_items) if diag_items else 'all_verified=False'}"
                        )
                except ImportError:
                    pass
                except Exception as exc:
                    log(f"[AUTOALIAS] WARN: {exc}")
                if not is_partial_or_subset and not topology_only:
                    _maybe_sync_bcm_host_interfaces(project, topology_only=topology_only)
            elif aliases_file is not None and aliases_file.is_file():
                try:
                    from tools.device_identity import read_device_aliases
                    snap = read_device_aliases(aliases_file, allow_missing=True)
                    aliases_info = {
                        "path": str(aliases_file.resolve()) if snap.state != "missing" else None,
                        "sha256": snap.sha256 or "",
                        "all_verified": len(snap.diagnostics) == 0,
                    }
                    if snap.diagnostics:
                        diag_items = [str(d) for d in snap.diagnostics[:20]]
                        aliases_info["diagnostics"] = diag_items
                        log(f"[AUTOALIAS] WARN: {'; '.join(diag_items)}")
                except Exception:
                    pass

        # `I-032` / `ND-011-007` + `FB4/5-R2`: Missing DOT on a qualified real archive publishes switch status!
        if expected_dot is None:
            if not qualified_archive:
                log(f"ERROR: {dot_missing_reason or archive_reason}")
                return 2
            sw_info = _run_optional_switch_status(
                project, archive, environment, verified_planned_list, planned_file,
                network=network,
                topology_only=topology_only or device_status_published,
            )
            if worker_context_fd is not None:
                log(f"ERROR: {dot_missing_reason or archive_reason}")
                return 2
            log(f"[ETH-UNVERIFIED] 本轮未校验 (missing expected DOT): {dot_missing_reason}")
            if status_dir is not None and project is not None:
                _publish_eth_point_b(
                    status_dir,
                    project,
                    archive=archive,
                    canonical_archive=canonical_archive,
                    network=network,
                    environment=environment,
                    collected_epoch=effective_epoch,
                    verified_state="unverified",
                    unverified_reason=f"missing_expected_dot: {dot_missing_reason}",
                    expected_dot=None,
                    loc_path=loc_path,
                    loc_status=loc_status,
                    aliases_info=aliases_info,
                    devices=archive_devices,
                    report_path=None,
                    wire_payload_doc=None,
                    switch_status_info=sw_info,
                    plan_meta=plan_meta,
                    topology_only=topology_only,
                )
            rc = _refresh_html(environment, no_p2p_convert=no_p2p_convert, topology_only=topology_only)
            if rc != 0:
                return rc
            log("closed loop complete (unverified device facts published; no expected DOT)")
            return 0

        resolved_output_dir = output_dir.resolve()
        prefix = "spx" if network == "spx" else "ethernet"
        report = resolved_output_dir / f"{archive_stem(canonical_archive)}-{prefix}-topology-validation.xlsx"
        previous_signature = None
        if report.is_file():
            rstat = report.stat()
            previous_signature = (rstat.st_ino, rstat.st_mtime_ns, rstat.st_size)

        staged_payload: Optional[Path] = None
        if status_dir is not None and _script_mentions(analyzer, "--payload-json"):
            ensure_status_dir(status_dir)
            staged_payload = (
                status_dir / f".{archive_stem(canonical_archive)}-{network}-payload.{secrets.token_hex(8)}.tmp"
            )

        analyze_command = [
            sys.executable,
            str(analyzer),
            "--archive",
            str(archive),
            "--dot",
            str(expected_dot),
            "--output-dir",
            str(resolved_output_dir),
        ]
        if network == "spx":
            analyze_command.extend(["--network", network])
        if project is not None and worker_context_fd is None and _script_mentions(analyzer, "--project-dir"):
            analyze_command.extend(["--project-dir", str(project)])
        if staged_payload is not None:
            analyze_command.extend(["--payload-json", str(staged_payload)])
            if _script_mentions(analyzer, "--collected-epoch"):
                analyze_command.extend(["--collected-epoch", str(effective_epoch)])
        if loc_path is not None and _script_mentions(analyzer, "--location-json"):
            analyze_command.extend(["--location-json", str(loc_path)])
        if (
            worker_context_fd is None
            and aliases_file is not None
            and aliases_file.is_file()
            and _script_mentions(analyzer, "read_device_aliases")
        ):
            analyze_command.extend(["--device-aliases", str(aliases_file.resolve())])
        if worker_context_fd is not None:
            analyze_command.extend(("--worker-context-fd", str(worker_context_fd)))

        log(f"analyzing exact archive: {canonical_archive}")
        log(f"expected topology ({environment}): {expected_dot}")

        live_eth_prov: Optional[dict] = None
        if project is not None and qualified_archive and worker_context_fd is None:
            try:
                from tools.project_contract import compute_eth_validation_provenance
                live_eth_prov = _apply_eth_sim_provenance_policy(
                    compute_eth_validation_provenance(
                        network=network,
                        archive=archive,
                        dot=expected_dot,
                        project_dir=project,
                        aliases_sha256=str(aliases_info.get("sha256") or "") or "missing",
                        location=loc_path,
                    )
                )
            except ImportError:
                live_eth_prov = None

        analysis_failed_reason = ""
        wire_payload_doc: Optional[dict] = None
        try:
            try:
                analyzed = (
                    run_command(analyze_command)
                    if worker_context_fd is None
                    else run_command(analyze_command, pass_fds=(worker_context_fd,))
                )
            except subprocess.TimeoutExpired as exc:
                analysis_failed_reason = f"LLDP analyzer timed out after {exc.timeout}s"
                log(f"ERROR: {analysis_failed_reason}")
            else:
                emit_process_output(analyzed)
                if analyzed.returncode not in (0, 1):
                    analysis_failed_reason = f"LLDP analyzer failed with exit code {analyzed.returncode}"
                    if f"no {network.upper()} planned links" in analyzed.stderr:
                        analysis_failed_reason = f"missing_expected_dot: no {network.upper()} planned links"
                    log(f"ERROR: {analysis_failed_reason}")
                elif not report.is_file() or report.stat().st_size == 0:
                    analysis_failed_reason = (
                        f"LLDP analyzer did not publish the expected report: {report}"
                    )
                    log(f"ERROR: {analysis_failed_reason}")
                else:
                    cstat = report.stat()
                    current_sig = (cstat.st_ino, cstat.st_mtime_ns, cstat.st_size)
                    payload_written = staged_payload is not None and staged_payload.is_file()
                    if previous_signature == current_sig and not payload_written:
                        analysis_failed_reason = (
                            f"LLDP analyzer left a stale report unchanged: {report}"
                        )
                        log(f"ERROR: {analysis_failed_reason}")
                    elif staged_payload is not None:
                        if not staged_payload.is_file() or staged_payload.stat().st_size == 0:
                            analysis_failed_reason = "LLDP analyzer did not write --payload-json"
                            log(f"ERROR: {analysis_failed_reason}")
                        else:
                            try:
                                raw_payload = json.loads(
                                    staged_payload.read_text(encoding="utf-8"),
                                    parse_constant=_reject_json_nan,
                                )
                                if not isinstance(raw_payload, dict):
                                    raise ValueError("LLDP payload JSON must be an object")
                                if (
                                    live_eth_prov is not None
                                    and isinstance(raw_payload.get("provenance"), dict)
                                    and raw_payload["provenance"].get("schema") == live_eth_prov.get("schema")
                                    and raw_payload["provenance"].get("provenance_sha256") != live_eth_prov.get("provenance_sha256")
                                ):
                                    raise ValueError(
                                        "LLDP payload 5-input provenance digest disagrees with live project inputs"
                                    )
                                wire_payload_doc = _project_lldpq_wire_document(
                                    raw_payload, effective_epoch
                                )
                            except (OSError, ValueError) as exc:
                                analysis_failed_reason = f"invalid LLDP payload JSON: {exc}"
                                log(f"ERROR: {analysis_failed_reason}")
                    if not analysis_failed_reason:
                        if analyzed.returncode == 1:
                            log(
                                "validation report generated with link mismatches "
                                "(visible in the XLSX/HTML)"
                            )
                        else:
                            log("validation report generated without detected link mismatches")
        finally:
            if staged_payload is not None:
                staged_payload.unlink(missing_ok=True)

        if analysis_failed_reason:
            if not qualified_archive:
                return 2
            sw_info = _run_optional_switch_status(
                project, archive, environment, verified_planned_list, planned_file,
                network=network,
                topology_only=topology_only or device_status_published,
            )
            if worker_context_fd is not None:
                return 2
            log(
                "[ETH-UNVERIFIED] 本轮未校验 (LLDP analysis failed; publishing qualified switch facts): "
                f"{analysis_failed_reason}"
            )
            if status_dir is not None and project is not None:
                _publish_eth_point_b(
                    status_dir,
                    project,
                    archive=archive,
                    canonical_archive=canonical_archive,
                    network=network,
                    environment=environment,
                    collected_epoch=effective_epoch,
                    verified_state="unverified",
                    unverified_reason=analysis_failed_reason,
                    expected_dot=expected_dot,
                    loc_path=loc_path,
                    loc_status=loc_status,
                    aliases_info=aliases_info,
                    devices=archive_devices,
                    report_path=None,
                    wire_payload_doc=None,
                    switch_status_info=sw_info,
                    plan_meta=plan_meta,
                    eth_provenance=live_eth_prov,
                    topology_only=topology_only,
                )
            rc = _refresh_html(environment, no_p2p_convert=no_p2p_convert, topology_only=topology_only)
            if rc != 0:
                return rc
            log("closed loop complete (unverified device facts published after analyzer error)")
            return 0

        sw_info = _run_optional_switch_status(
            project, archive, environment, verified_planned_list, planned_file,
            network=network,
            topology_only=topology_only or device_status_published,
        )
        if status_dir is not None and project is not None:
            _publish_eth_point_b(
                status_dir,
                project,
                archive=archive,
                canonical_archive=canonical_archive,
                network=network,
                environment=environment,
                collected_epoch=effective_epoch,
                verified_state="verified",
                unverified_reason="",
                expected_dot=expected_dot,
                loc_path=loc_path,
                loc_status=loc_status,
                aliases_info=aliases_info,
                devices=archive_devices,
                report_path=report,
                wire_payload_doc=wire_payload_doc,
                switch_status_info=sw_info,
                plan_meta=plan_meta,
                eth_provenance=live_eth_prov,
                topology_only=topology_only,
            )

        publish_report = is_background_drain and bool(plan_meta.get("full_network_complete", True))
        rc = _refresh_html(environment, no_p2p_convert=no_p2p_convert or publish_report,
                           topology_only=topology_only, background_report=report.name if publish_report else None)
        if rc != 0:
            return rc
        if (
            is_background_drain
            and network == "eth"
            and not topology_only
            and environment == "prod"
            and bool(plan_meta.get("full_network_complete", True))
        ):
            _maybe_trigger_eth_issue_tracker_sync(project)
        log(f"closed loop complete: {report.name}")
        return 0
    finally:
        _ACTIVE_LOG_FILE = prev_log


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    desc = (
        "Analyze one Ethernet collection archive, publish Point B status + validation "
        "XLSX + wire JSON, and refresh monitor.html for the same environment."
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
            "指定本轮精确 Ethernet 交换机采集归档 .tar.gz/.tgz 路径。"
            "取值格式：可读 .tar.gz/.tgz 文件路径。默认自动选取 ./eth-info 最新合格归档。约束：拒绝跨环境混用。"
        ),
    )
    parser.add_argument(
        "--scope",
        "--environment",
        dest="environment",
        choices=("air", "prod"),
        help=(
            "指定运行期采集与 HTML 刷新环境范围。可选值：air（仿真环境）；prod（生产物理环境）。"
            "默认按归档名或 collection.json 自动识别。约束：必须与归档声明环境一致。"
        ),
    )
    parser.add_argument(
        "--worker-context-fd",
        type=int,
        help="采集周期绑定的继承文件描述符。取值格式：非负整数 FD。默认无。约束：仅供 switch-collection-worker 内部传入。",
    )
    parser.add_argument(
        "--no-p2p-convert",
        action="store_true",
        help="刷新 monitor.html 时跳过缺失 P2P 衍生文件自动生成。取值格式：布尔开关。默认关闭。约束：仅影响页面刷新。",
    )
    parser.add_argument(
        "--planned",
        type=Path,
        help="指定本轮计划采集设备列表文件路径。取值格式：普通文件路径。默认从归档 collection.json 读取。约束：拒绝软链接。",
    )
    parser.add_argument(
        "--project-dir",
        type=Path,
        help="显式指定 DAY0 项目目录路径。取值格式：已存在目录路径。默认从 99-output-p2p 关联项目推导。约束：无需先运行 setup。",
    )
    parser.add_argument(
        "--status-dir",
        type=Path,
        help="显式指定 eth-status 状态输出目录路径。取值格式：目录路径。默认 <project>/99-output-monitor/ethernet/eth-status。约束：权限自动设为 0750。",
    )
    parser.add_argument(
        "--enqueue",
        "--async",
        dest="enqueue",
        action="store_true",
        help="将本轮归档合并写入待处理标记并异步拉起单实例后台分析。取值格式：布尔开关。默认同步执行。约束：需有效 eth-status 目录。",
    )
    parser.add_argument(
        "--drain",
        action="store_true",
        help="单实例后台消费者模式：持续排空待处理归档队列。取值格式：布尔开关。默认关闭。约束：内部后台 worker 专用。",
    )
    parser.add_argument(
        "--topology-only",
        action="store_true",
        help=(
            "拓扑热刷新快速模式：仅执行拓扑核线报表与 latest-b.json 重算，跳过 switch-status 重跑、"
            "bcm-device-sync 及每日日志归档打包。取值格式：布尔开关。默认关闭。约束：供 topology_refresh.py 使用。"
        ),
    )
    parser.add_argument(
        "--network", choices=("eth", "spx"),
        default="spx" if Path(__file__).absolute().parent.parent.name == "spectrumX" else "eth",
        help="指定核线网络。取值格式：eth 或 spx。默认使用当前入口所属网络，SPX 仅处理独立计算网采集。",
    )
    parser.add_argument("--ack-fd", type=int, help=argparse.SUPPRESS)
    return parser.parse_args(effective_argv)


def _with_shared_report_lock(output_dir: Path, fn: Callable[[], int]) -> int:
    try:
        real_out = output_dir.resolve()
        if not real_out.is_dir():
            return fn()
        lock_file = real_out / ".report-writer.lock"
        fd = os.open(lock_file, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    except OSError:
        return fn()
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        try:
            return fn()
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def main(argv: Iterable[str] | None = None) -> int:
    _install_entrypoint_trace(argv)
    args = parse_args(argv)
    network = args.network
    if network == "spx":
        if args.worker_context_fd is not None:
            log("ERROR: SPX validation cannot consume an Ethernet activity context")
            return 2
        if args.project_dir is None:
            args.project_dir = (args.status_dir.resolve().parents[2] if args.status_dir else
                                HTTP_ROOT / "spectrumX/monitor/project-files")
        if not args.project_dir.is_dir():
            log("ERROR: missing SPX project directory")
            return 2
        if args.status_dir is None:
            args.status_dir = args.project_dir / "99-output-monitor/spectrumX/spx-status"
    output_dir = resolve_output_dir()
    if (
        OUTPUT_DIR == _DEFAULT_OUTPUT_DIR
        and args.project_dir is not None
        and (args.project_dir.expanduser().resolve() / "99-output-p2p").is_dir()
    ):
        output_dir = args.project_dir.expanduser().resolve() / "99-output-p2p"
    analyzer = resolve_analyzer_path()

    if args.drain:
        project, status_dir = _resolve_project_and_status_dir(
            output_dir, args.project_dir, args.status_dir
        )
        if status_dir is None:
            if args.ack_fd is not None:
                try:
                    os.close(args.ack_fd)
                except OSError:
                    pass
            log("ERROR: cannot resolve eth-status directory for --drain")
            return 2

        def _drain_one(item: dict) -> int:
            orig_arch = Path(str(item.get("original_archive") or item["archive"])).expanduser()
            if _pin_identity_tuple(item) is not None:
                try:
                    verified_pin = _resolve_verified_pinned_archive(status_dir, item)
                except QueueMarkerTamperedError as exc:
                    log(f"ERROR: refusing to drain unverified pinned archive: {exc}")
                    return 2
                eff_arch = verified_pin if verified_pin is not None else orig_arch
            else:
                eff_arch = orig_arch
            env_name = str(item.get("environment") or "prod")
            planned = Path(item["planned"]) if item.get("planned") else None
            plan_rec = Path(item["plan_record"]) if item.get("plan_record") else None
            return _with_shared_report_lock(
                output_dir,
                lambda: _execute_eth_round(
                    network=network,
                    archive=eff_arch,
                    original_archive=orig_arch,
                    environment=env_name,
                    output_dir=output_dir,
                    analyzer=analyzer,
                    project=project,
                    status_dir=status_dir,
                    worker_context_fd=None,
                    no_p2p_convert=bool(item.get("no_p2p_convert")),
                    planned_file=planned,
                    expected_planned_sha256=item.get("planned_sha256"),
                    plan_record_file=plan_rec,
                    expected_plan_record_sha256=item.get("plan_record_sha256"),
                    expect_plan=bool(item.get("expect_plan")),
                    is_background_drain=True,
                    topology_only=bool(item.get("topology_only")),
                    device_status_published=bool(item.get("device_status_published")),
                ),
            )

        return drain_pending_rounds(
            status_dir,
            _drain_one,
            ack_fd=args.ack_fd,
            skip_log_rotation=bool(args.topology_only),
        )

    environment = args.environment
    if args.archive is None:
        try:
            info_dir = "99-output-monitor/spectrumX/spx-info" if network == "spx" else "99-output-monitor/ethernet/eth-info"
            archive_dir = args.project_dir.expanduser().resolve() / info_dir if args.project_dir else ARCHIVE_DIR
            discovered_archive, inferred_env = discover_newest_eth_archive(archive_dir, environment)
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
    required_tools: list[tuple[str, Path]] = [("LLDP analyzer", analyzer)]
    if not args.topology_only:
        required_tools.append(("HTML generator", HTML_GENERATOR))
    for label, path in required_tools:
        if not path.is_file():
            log(f"ERROR: {label} does not exist: {path}")
            return 2
    if not output_dir.is_dir() and not (args.enqueue and args.status_dir is not None):
        log(
            "ERROR: setup-managed 99-output-p2p link/directory is missing: "
            f"{output_dir}; rerun DAY0-Prepare/01-a-setup.py"
        )
        return 2

    planned_path: Optional[Path] = None
    planned_sha: Optional[str] = None
    if args.planned is not None:
        cand_pl = args.planned.expanduser()
        try:
            st_pl = cand_pl.lstat()
        except OSError as exc:
            log(f"ERROR: planned devices file does not exist: {cand_pl} ({exc})")
            return 2
        if stat.S_ISLNK(st_pl.st_mode) or not stat.S_ISREG(st_pl.st_mode):
            log(f"ERROR: planned devices file must be a regular file: {cand_pl}")
            return 2
        planned_path = cand_pl.resolve()
        planned_sha = sha256_file(planned_path)

    env_plan_rec = os.environ.get("HTTP_ZTP_ETH_PLAN_RECORD") or ""
    plan_rec_path: Optional[Path] = None
    plan_rec_sha: Optional[str] = None
    if env_plan_rec.strip():
        cand_rec = Path(env_plan_rec.strip()).expanduser()
        try:
            st_rec = cand_rec.lstat()
        except OSError as exc:
            log(f"ERROR: persisted plan record does not exist: {cand_rec} ({exc})")
            return 2
        if stat.S_ISLNK(st_rec.st_mode) or not stat.S_ISREG(st_rec.st_mode):
            log(f"ERROR: persisted plan record must be a regular file: {cand_rec}")
            return 2
        plan_rec_path = cand_rec.resolve()
        plan_rec_sha = sha256_file(plan_rec_path)

    project, status_dir = _resolve_project_and_status_dir(
        output_dir, args.project_dir, args.status_dir
    )

    device_status_published = False
    handoff_bg = bool(
        args.enqueue
        or (
            os.environ.get("HTTP_ZTP_ETH_HANDOFF") == "background"
            and status_dir is not None
            and args.worker_context_fd is None
            and not args.no_p2p_convert
            and not args.topology_only
        )
    )

    if handoff_bg:
        if status_dir is None:
            log("ERROR: cannot enqueue without a project eth-status directory")
            return 2
        qual, arch_devs, _ep, _why = inspect_qualified_eth_archive(
            archive, expected_environment=environment
        )
        ok_p, _pmeta, p_err = _extract_and_verify_eth_plan(
            archive,
            environment=environment,
            project=project,
            archive_devices=arch_devs,
            network=network,
            qualified_archive=qual,
            planned_file=planned_path,
            expected_planned_sha256=planned_sha,
            plan_record_file=plan_rec_path,
            expected_plan_record_sha256=plan_rec_sha,
            expect_plan=bool(planned_path is not None or plan_rec_path is not None),
        )
        if not ok_p:
            log(f"ERROR: {p_err}")
            return 2

        if (qual and environment == "prod" and not args.topology_only and project is not None
                and SWITCH_STATUS.is_file() and (project / "99-output-monitor").is_dir()):
            status = _run_optional_switch_status(project, archive, environment, _pmeta.get("planned_devices"), planned_path, network=network)
            try:
                if not status:
                    raise ValueError("switch-status failed")
                doc = json.loads((status_dir / f"{network}-device-status.json").read_text(encoding="utf-8"))
                if doc["source"]["archive"] != archive.name:
                    raise ValueError("Device status still references an older archive")
            except (OSError, ValueError, TypeError, KeyError) as exc:
                log(f"ERROR: {archive.name}: {network.upper()} device status not updated: {exc}")
                return 2
            log(f"[SWITCH-STATUS] {network.upper()} device status ready: {archive.name}")
            device_status_published = True

    m_stamp = ARCHIVE_STAMP_RE.match(archive.name)
    round_key = m_stamp.group("minute") if m_stamp else archive_stem(archive)
    round_payload = {
        "network": network,
        "device_status_published": device_status_published,
        "round_key": round_key,
        "archive": str(archive),
        "environment": environment,
        "no_p2p_convert": bool(args.no_p2p_convert),
        "topology_only": bool(args.topology_only),
        "planned": str(planned_path) if planned_path else None,
        "planned_sha256": planned_sha,
        "plan_record": str(plan_rec_path) if plan_rec_path else None,
        "plan_record_sha256": plan_rec_sha,
        "expect_plan": bool(planned_path is not None or plan_rec_path is not None or args.enqueue),
    }

    if handoff_bg:
        try:
            return submit_or_coalesce_round(
                status_dir,
                round_payload,
                runner=lambda _item: 0,
                spawn_background=True,
            )
        except (PinArchiveError, QueueMarkerTamperedError, OSError) as exc:
            log(f"ERROR: failed to enqueue round safely: {exc}")
            return 2

    if status_dir is not None and args.worker_context_fd is None:
        try:
            write_pending_round(status_dir, round_payload, require_pin=True)
        except (PinArchiveError, QueueMarkerTamperedError, OSError) as exc:
            log(f"ERROR: failed to stage pending round safely: {exc}")
            return 2

        def _fg_runner(item: dict) -> int:
            orig_arch = Path(str(item.get("original_archive") or item["archive"])).expanduser()
            if _pin_identity_tuple(item) is not None:
                try:
                    verified_pin = _resolve_verified_pinned_archive(status_dir, item)
                except QueueMarkerTamperedError as exc:
                    log(f"ERROR: refusing to execute unverified pinned archive: {exc}")
                    return 2
                eff_arch = verified_pin if verified_pin is not None else orig_arch
            else:
                eff_arch = orig_arch
            env_name = str(item.get("environment") or environment)
            planned = Path(item["planned"]) if item.get("planned") else None
            plan_rec = Path(item["plan_record"]) if item.get("plan_record") else None
            return _execute_eth_round(
                network=network,
                archive=eff_arch,
                original_archive=orig_arch,
                environment=env_name,
                output_dir=output_dir,
                analyzer=analyzer,
                project=project,
                status_dir=status_dir,
                worker_context_fd=None,
                no_p2p_convert=bool(item.get("no_p2p_convert")),
                planned_file=planned,
                expected_planned_sha256=item.get("planned_sha256"),
                plan_record_file=plan_rec,
                expected_plan_record_sha256=item.get("plan_record_sha256"),
                expect_plan=bool(item.get("expect_plan")),
                topology_only=bool(item.get("topology_only")),
                device_status_published=bool(item.get("device_status_published")),
            )

        return drain_pending_rounds(
            status_dir,
            _fg_runner,
            blocking_initial=True,
            skip_log_rotation=bool(args.topology_only),
        )

    return _execute_eth_round(
        network=network,
        archive=archive,
        environment=environment,
        output_dir=output_dir,
        analyzer=analyzer,
        project=project,
        status_dir=status_dir,
        worker_context_fd=args.worker_context_fd,
        no_p2p_convert=bool(args.no_p2p_convert),
        planned_file=planned_path,
        expected_planned_sha256=planned_sha,
        plan_record_file=plan_rec_path,
        expected_plan_record_sha256=plan_rec_sha,
        expect_plan=bool(planned_path is not None or plan_rec_path is not None),
        topology_only=bool(args.topology_only),
    )


if __name__ == "__main__":
    raise SystemExit(main())
