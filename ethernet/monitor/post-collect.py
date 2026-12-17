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
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tarfile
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

ARCHIVE_DIR = BASE / "eth-info"
STATUS_LINK = BASE / "eth-status"
HTML_GENERATOR = HTTP_ROOT / "monitor/generate-monitor-html.py"
SWITCH_STATUS = HTTP_ROOT / "monitor/issue-tracker/switch-status.py"

SUBPROCESS_TIMEOUT_SECONDS = 600
POINT_B_SCHEMA = "eth-post-collect-b-v1"
ARCHIVE_STAMP_RE = re.compile(
    r"^(?P<minute>\d{8}-\d{4})(?:-(?P<env>prod|air))?\.(?:tar\.gz|tgz)$",
    re.IGNORECASE,
)

SUCCESS_STATUSES = frozenset({"CONFIRMED_BOTH_SIDE", "CONFIRMED_SW_SIDE"})
LLDPQ_STATUS_MAP = {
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


def ensure_status_dir(status_dir: Path) -> Path:
    status_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(status_dir, 0o750)
    return status_dir


def _round_order_key(payload: dict) -> tuple[str, int, str]:
    rkey = str(payload.get("round_key") or "")
    seq = int(payload.get("sequence") or 0)
    arch = str(payload.get("archive") or "")
    return (rkey, seq, arch)


def write_pending_round(status_dir: Path, payload: dict) -> dict:
    """Coalesce pending trigger to newest qualified round (never overwrite newer with older)."""
    ensure_status_dir(status_dir)
    marker_lock = status_dir / ".pending.lock"
    pending_path = status_dir / ".pending-round.json"
    fd = os.open(marker_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        existing: Optional[dict] = None
        if pending_path.is_file() and not pending_path.is_symlink():
            try:
                loaded = json.loads(pending_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, ValueError):
                existing = None
        candidate = dict(payload)
        if existing is not None and _round_order_key(existing) > _round_order_key(candidate):
            return existing
        _atomic_write_json(pending_path, candidate, mode=0o600)
        return candidate
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def pop_pending_round(status_dir: Path) -> Optional[dict]:
    marker_lock = status_dir / ".pending.lock"
    pending_path = status_dir / ".pending-round.json"
    if not os.path.lexists(pending_path):
        return None
    fd = os.open(marker_lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if not pending_path.is_file() or pending_path.is_symlink():
            pending_path.unlink(missing_ok=True)
            return None
        try:
            loaded = json.loads(pending_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pending_path.unlink(missing_ok=True)
            return None
        pending_path.unlink(missing_ok=True)
        return loaded if isinstance(loaded, dict) else None
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def has_pending_round(status_dir: Path) -> bool:
    return os.path.lexists(status_dir / ".pending-round.json")


def drain_pending_rounds(
    status_dir: Path,
    runner: Callable[[dict], int],
    *,
    blocking_initial: bool = False,
    _before_unlock_hook: Optional[Callable[[], None]] = None,
) -> int:
    """Single-instance per-network consumer with post-unlock re-check to prevent lost wakeups."""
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
            _rotate_post_log(status_dir)
            while True:
                pending = pop_pending_round(status_dir)
                if pending is None:
                    break
                last_rc = runner(pending)

            if _before_unlock_hook is not None:
                _before_unlock_hook()

            fcntl.flock(fd, fcntl.LOCK_UN)

            # Re-check pending marker across unlock boundary so trailing triggers never drop!
            if not has_pending_round(status_dir):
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
    write_pending_round(status_dir, payload)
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
        return proj, ensure_status_dir(proj / "99-output-monitor/ethernet/eth-status")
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
    for key in ("matching_links", "miswired_links", "missing_links"):
        group = raw_payload.get(key)
        if not isinstance(group, list):
            raise ValueError(f"LLDP payload missing {key} list")
        records.extend(group)

    rows: list[dict] = []
    for rec in records:
        status = rec.get("status")
        detail = str(rec.get("detail") or "").strip()
        if status == "WRONG_PEER":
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


def _run_optional_switch_status(
    project: Optional[Path],
    archive: Path,
    environment: str,
    planned_file: Optional[Path] = None,
) -> Optional[dict]:
    if (
        project is None
        or environment != "prod"
        or not SWITCH_STATUS.is_file()
        or not (project / "99-output-monitor").is_dir()
    ):
        return None
    cmd = [
        sys.executable,
        "-B",
        str(SWITCH_STATUS),
        "--project-dir",
        str(project),
        "--type",
        "eth",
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
            timeout=120,
            check=False,
        )
        if completed.returncode != 0:
            log(f"[SWITCH-STATUS] WARN: switch-status.py exited {completed.returncode}")
            return None
        sw_path = project / "99-output-monitor/ethernet/issue-tracker/eth-switch-status.json"
        if sw_path.is_file():
            return {
                "path": str(sw_path.resolve()),
                "name": sw_path.name,
                "sha256": sha256_file(sw_path),
            }
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"[SWITCH-STATUS] WARN: switch-status.py failed: {exc}")
    return None


def _publish_eth_point_b(
    status_dir: Path,
    project: Path,
    *,
    archive: Path,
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
) -> Path:
    ensure_status_dir(status_dir)
    stem = archive_stem(archive)
    archive_sha = sha256_file(archive)
    dot_sha = sha256_file(expected_dot) if (expected_dot is not None and expected_dot.is_file()) else ""
    alias_sha = str(aliases_info.get("sha256") or "")

    payload_entry: Optional[dict] = None
    if wire_payload_doc is not None and verified_state == "verified":
        wire_target = status_dir / f"{stem}-eth-lldpq.json"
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

    record = {
        "schema": POINT_B_SCHEMA,
        "project_key": hashlib.sha256(str(project.resolve()).encode("utf-8")).hexdigest(),
        "environment": environment,
        "collected_epoch": collected_epoch,
        "verified_state": verified_state,
        "topology_verified": verified_state == "verified",
        "unverified_reason": unverified_reason,
        "dedup_key": {
            "collection_archive_sha256": archive_sha,
            "dot_sha256": dot_sha,
            "alias_snapshot_sha256": alias_sha,
            "target_env": environment,
            "verified_state": verified_state,
        },
        "input": {
            "path": str(archive.resolve()),
            "name": archive.name,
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
    per_run_receipt = status_dir / f"{dated_prefix}.b-receipt.json"
    latest_b = status_dir / "latest-b.json"
    _atomic_write_json(per_run_receipt, record, mode=0o640)
    _atomic_write_json(latest_b, record, mode=0o640)
    _rotate_status_archive(status_dir)
    return latest_b


def _refresh_html(environment: str, *, no_p2p_convert: bool) -> int:
    html_command = [
        sys.executable,
        str(HTML_GENERATOR),
        "--type",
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
    environment: str,
    output_dir: Path,
    analyzer: Path,
    project: Optional[Path],
    status_dir: Optional[Path],
    worker_context_fd: Optional[int],
    no_p2p_convert: bool,
    planned_file: Optional[Path] = None,
) -> int:
    global _ACTIVE_LOG_FILE
    prev_log = _ACTIVE_LOG_FILE
    if status_dir is not None:
        _ACTIVE_LOG_FILE = status_dir / "post-collect.log"
    try:
        qualified_archive, archive_devices, archive_epoch, archive_reason = inspect_qualified_eth_archive(
            archive, expected_environment=environment
        )
        effective_epoch = (
            archive_epoch if archive_epoch is not None else float(int(archive.stat().st_mtime))
        )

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
                expected_dot = Path(context["activity"]["sources"]["dot"]["path"])
                topo_entry = context["activity"].get("topology")
                if isinstance(topo_entry, dict) and isinstance(topo_entry.get("sha256"), str):
                    frozen_p2p_sha = topo_entry["sha256"]
            except ValueError as exc:
                log(f"ERROR: {exc}")
                return 2
        else:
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

        # Run deterministic auto-alias extraction on complete real snapshots (no background converters!)
        aliases_info: dict = {"path": None, "sha256": "", "all_verified": True}
        aliases_file = (project / "04-device-aliases.csv") if project is not None else None
        if project is not None:
            if worker_context_fd is None and qualified_archive:
                try:
                    from monitor.tools import alias_extractor
                    ext_res = alias_extractor.extract_auto_aliases(
                        aliases_path=project / "04-device-aliases.csv",
                        snapshot_path=archive,
                        network="eth",
                        p2p_path=project / "p2p.xlsx",
                        dot_path=expected_dot,
                        devices_csv_path=project / "02-devices_config.csv",
                    )
                    snap = ext_res.snapshot
                    aliases_info = {
                        "path": str(ext_res.aliases_path) if snap.state != "missing" else None,
                        "sha256": snap.sha256 or "",
                        "all_verified": ext_res.all_verified,
                    }
                except ImportError:
                    pass
                except Exception as exc:
                    log(f"[AUTOALIAS] WARN: {exc}")
            elif aliases_file is not None and aliases_file.is_file():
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

        # `I-032` / `ND-011-007`: Missing DOT on a qualified real archive publishes unverified device facts!
        if expected_dot is None:
            if not qualified_archive or worker_context_fd is not None:
                log(f"ERROR: {dot_missing_reason or archive_reason}")
                return 2
            log(f"[ETH-UNVERIFIED] 本轮未校验 (missing expected DOT): {dot_missing_reason}")
            sw_info = _run_optional_switch_status(project, archive, environment, planned_file)
            if status_dir is not None and project is not None:
                _publish_eth_point_b(
                    status_dir,
                    project,
                    archive=archive,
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
                )
            rc = _refresh_html(environment, no_p2p_convert=no_p2p_convert)
            if rc != 0:
                return rc
            log("closed loop complete (unverified device facts published; no expected DOT)")
            return 0

        resolved_output_dir = output_dir.resolve()
        report = resolved_output_dir / f"{archive_stem(archive)}-ethernet-topology-validation.xlsx"
        previous_signature = None
        if report.is_file():
            rstat = report.stat()
            previous_signature = (rstat.st_ino, rstat.st_mtime_ns, rstat.st_size)

        staged_payload: Optional[Path] = None
        if status_dir is not None and _script_mentions(analyzer, "--payload-json"):
            ensure_status_dir(status_dir)
            staged_payload = (
                status_dir / f".{archive_stem(archive)}-eth-payload.{secrets.token_hex(8)}.tmp"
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

        log(f"analyzing exact archive: {archive}")
        log(f"expected topology ({environment}): {expected_dot}")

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
                    analysis_failed_reason = (
                        f"LLDP analyzer failed with exit code {analyzed.returncode}"
                    )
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
            if not qualified_archive or worker_context_fd is not None:
                return 2
            log(
                "[ETH-UNVERIFIED] 本轮未校验 (LLDP analysis failed; publishing qualified switch facts): "
                f"{analysis_failed_reason}"
            )
            sw_info = _run_optional_switch_status(project, archive, environment, planned_file)
            if status_dir is not None and project is not None:
                _publish_eth_point_b(
                    status_dir,
                    project,
                    archive=archive,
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
                )
            rc = _refresh_html(environment, no_p2p_convert=no_p2p_convert)
            if rc != 0:
                return rc
            log("closed loop complete (unverified device facts published after analyzer error)")
            return 0

        sw_info = _run_optional_switch_status(project, archive, environment, planned_file)
        if status_dir is not None and project is not None:
            _publish_eth_point_b(
                status_dir,
                project,
                archive=archive,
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
            )

        rc = _refresh_html(environment, no_p2p_convert=no_p2p_convert)
        if rc != 0:
            return rc
        log(f"closed loop complete: {report.name}")
        return 0
    finally:
        _ACTIVE_LOG_FILE = prev_log


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Analyze one Ethernet collection archive, publish Point B status + validation "
            "XLSX + wire JSON, and refresh monitor.html for the same environment."
        ),
    )
    parser.add_argument(
        "--archive",
        type=Path,
        help="exact Ethernet collection .tar.gz/.tgz from this run (default: newest in ./eth-info)",
    )
    parser.add_argument(
        "--environment",
        choices=("air", "prod"),
        help="collection environment and HTML generation scope",
    )
    parser.add_argument(
        "--worker-context-fd",
        type=int,
        help="inherited worker context for cycle-bound ETH analysis",
    )
    parser.add_argument(
        "--no-p2p-convert",
        action="store_true",
        help="refresh the page without generating missing P2P products",
    )
    parser.add_argument(
        "--planned",
        type=Path,
        help="optional planned devices list forwarded to switch-status.py",
    )
    parser.add_argument("--project-dir", type=Path, help="explicit project directory")
    parser.add_argument("--status-dir", type=Path, help="explicit eth-status directory")
    parser.add_argument(
        "--enqueue",
        "--async",
        dest="enqueue",
        action="store_true",
        help="coalesce this round into eth-status pending marker and drain asynchronously",
    )
    parser.add_argument(
        "--drain",
        action="store_true",
        help="internal single-instance worker draining coalesced pending rounds",
    )
    return parser.parse_args(argv)


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)
    output_dir = resolve_output_dir()
    analyzer = resolve_analyzer_path()

    if args.drain:
        project, status_dir = _resolve_project_and_status_dir(
            output_dir, args.project_dir, args.status_dir
        )
        if status_dir is None:
            log("ERROR: cannot resolve eth-status directory for --drain")
            return 2

        def _drain_one(item: dict) -> int:
            arch = Path(item["archive"]).expanduser().resolve()
            env_name = str(item.get("environment") or "prod")
            planned = Path(item["planned"]) if item.get("planned") else None
            return _execute_eth_round(
                archive=arch,
                environment=env_name,
                output_dir=output_dir,
                analyzer=analyzer,
                project=project,
                status_dir=status_dir,
                worker_context_fd=None,
                no_p2p_convert=bool(item.get("no_p2p_convert")),
                planned_file=planned,
            )

        return drain_pending_rounds(status_dir, _drain_one)

    environment = args.environment
    if args.archive is None:
        try:
            discovered_archive, inferred_env = discover_newest_eth_archive(ARCHIVE_DIR, environment)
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
    for label, path in (("LLDP analyzer", analyzer), ("HTML generator", HTML_GENERATOR)):
        if not path.is_file():
            log(f"ERROR: {label} does not exist: {path}")
            return 2
    if not output_dir.is_dir():
        log(
            "ERROR: setup-managed 99-output-p2p link/directory is missing: "
            f"{output_dir}; rerun DAY0-Prepare/01-a-setup.py"
        )
        return 2

    project, status_dir = _resolve_project_and_status_dir(
        output_dir, args.project_dir, args.status_dir
    )

    m_stamp = ARCHIVE_STAMP_RE.match(archive.name)
    round_key = m_stamp.group("minute") if m_stamp else archive_stem(archive)
    round_payload = {
        "round_key": round_key,
        "archive": str(archive),
        "environment": environment,
        "no_p2p_convert": bool(args.no_p2p_convert),
        "planned": str(args.planned.resolve()) if args.planned else None,
    }

    if args.enqueue:
        if status_dir is None:
            log("ERROR: cannot enqueue without a project eth-status directory")
            return 2
        return submit_or_coalesce_round(
            status_dir,
            round_payload,
            runner=lambda _item: 0,
            spawn_background=True,
        )

    if status_dir is not None and args.worker_context_fd is None:
        write_pending_round(status_dir, round_payload)

        def _fg_runner(item: dict) -> int:
            arch = Path(item["archive"]).expanduser().resolve()
            env_name = str(item.get("environment") or environment)
            planned = Path(item["planned"]) if item.get("planned") else None
            return _execute_eth_round(
                archive=arch,
                environment=env_name,
                output_dir=output_dir,
                analyzer=analyzer,
                project=project,
                status_dir=status_dir,
                worker_context_fd=None,
                no_p2p_convert=bool(item.get("no_p2p_convert")),
                planned_file=planned,
            )

        return drain_pending_rounds(status_dir, _fg_runner, blocking_initial=True)

    return _execute_eth_round(
        archive=archive,
        environment=environment,
        output_dir=output_dir,
        analyzer=analyzer,
        project=project,
        status_dir=status_dir,
        worker_context_fd=args.worker_context_fd,
        no_p2p_convert=bool(args.no_p2p_convert),
        planned_file=args.planned,
    )


if __name__ == "__main__":
    raise SystemExit(main())
