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
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tarfile
from typing import Callable, Iterable, Optional


BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

OUTPUT_DIR = BASE / "99-output-p2p"
ARCHIVE_DIR = BASE / "nvsw-info"
LINK_DIR = BASE / "nvsw-link"
NVSW_STATUS_LINK = BASE / "nvsw-status"
STATUS_LINK = BASE / "nvl-status"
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
        return proj, ensure_status_dir(proj / "99-output-monitor/nvlink/nvl-status")
    if OUTPUT_DIR.is_dir():
        resolved_out = OUTPUT_DIR.resolve()
        if resolved_out.name == "99-output-p2p":
            candidate_proj = resolved_out.parent
            if (
                (candidate_proj / "99-output-monitor").is_dir()
                or candidate_proj.parent.name == "DAY0-Prepare"
                or NVSW_STATUS_LINK.is_dir()
                or STATUS_LINK.is_dir()
            ):
                return candidate_proj, ensure_status_dir(
                    candidate_proj / "99-output-monitor/nvlink/nvl-status"
                )
    if archive is not None:
        resolved_arch = archive.resolve()
        if (
            len(resolved_arch.parents) >= 4
            and resolved_arch.parent.name == "nvsw-info"
            and resolved_arch.parents[1].name == "nvlink"
            and resolved_arch.parents[2].name == "99-output-monitor"
        ):
            candidate_proj = resolved_arch.parents[3]
            return candidate_proj, ensure_status_dir(
                candidate_proj / "99-output-monitor/nvlink/nvl-status"
            )
    if STATUS_LINK.is_dir():
        resolved_status = STATUS_LINK.resolve()
        if len(resolved_status.parents) >= 3 and resolved_status.parents[1].name == "99-output-monitor":
            return resolved_status.parents[2], ensure_status_dir(resolved_status)
    if NVSW_STATUS_LINK.is_dir():
        resolved_nvsw = NVSW_STATUS_LINK.resolve()
        if len(resolved_nvsw.parents) >= 3 and resolved_nvsw.parents[1].name == "99-output-monitor":
            candidate_proj = resolved_nvsw.parents[2]
            return candidate_proj, ensure_status_dir(
                candidate_proj / "99-output-monitor/nvlink/nvl-status"
            )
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
) -> Optional[dict]:
    if (
        project is None
        or environment != "prod"
        or not SWITCH_STATUS.is_file()
        or not (project / "99-output-monitor").is_dir()
    ):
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
    link_csv: Optional[Path],
    environment: str,
    collected_epoch: float,
    devices: list[str],
    switch_status_info: Optional[dict],
) -> Path:
    ensure_status_dir(status_dir)
    stem = archive_stem(archive)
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
            "path": str(archive.resolve()),
            "name": archive.name,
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
    _rotate_status_archive(status_dir)
    return latest_b


def _refresh_html(environment: str, *, no_p2p_convert: bool) -> int:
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


def _execute_nvl_round(
    *,
    archive: Path,
    link_csv: Optional[Path],
    environment: str,
    project: Optional[Path],
    status_dir: Optional[Path],
    no_p2p_convert: bool,
    planned_file: Optional[Path] = None,
) -> int:
    global _ACTIVE_LOG_FILE
    prev_log = _ACTIVE_LOG_FILE
    if status_dir is not None:
        _ACTIVE_LOG_FILE = status_dir / "post-collect.log"
    try:
        qualified, devices, archive_epoch, reason = inspect_qualified_nvl_archive(
            archive, expected_environment=environment
        )
        if not qualified:
            log(f"ERROR: unqualified NVLink collection archive ({reason}): {archive}")
            return 2

        resolved_link = _resolve_optional_link_csv(archive, link_csv)
        if link_csv is not None and (resolved_link is None or not resolved_link.is_file()):
            log(f"ERROR: NVLink link CSV does not exist: {link_csv}")
            return 2

        effective_epoch = (
            archive_epoch if archive_epoch is not None else float(int(archive.stat().st_mtime))
        )

        sw_info = _run_optional_switch_status(project, archive, environment, planned_file)
        if status_dir is not None and project is not None:
            _publish_nvl_point_b(
                status_dir,
                project,
                archive=archive,
                link_csv=resolved_link,
                environment=environment,
                collected_epoch=effective_epoch,
                devices=devices,
                switch_status_info=sw_info,
            )

        rc = _refresh_html(environment, no_p2p_convert=no_p2p_convert)
        if rc != 0:
            return rc
        log(f"closed loop complete: {archive.name}")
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
    return parser.parse_args(effective_argv)


def main(argv: Iterable[str] | None = None) -> int:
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
            arch = Path(item["archive"]).expanduser().resolve()
            lcsv = Path(item["link_csv"]).expanduser().resolve() if item.get("link_csv") else None
            env_name = str(item.get("environment") or "prod")
            planned = Path(item["planned"]) if item.get("planned") else None
            return _execute_nvl_round(
                archive=arch,
                link_csv=lcsv,
                environment=env_name,
                project=project,
                status_dir=status_dir,
                no_p2p_convert=bool(item.get("no_p2p_convert")),
                planned_file=planned,
            )

        return drain_pending_rounds(status_dir, _drain_one)

    environment = args.environment
    if args.archive is None:
        try:
            discovered_archive, inferred_env = discover_newest_nvl_archive(ARCHIVE_DIR, environment)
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
    if not HTML_GENERATOR.is_file():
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
        "planned": str(args.planned.resolve()) if args.planned else None,
    }

    if args.enqueue:
        if status_dir is None:
            log("ERROR: cannot enqueue without a project nvl-status directory")
            return 2
        return submit_or_coalesce_round(
            status_dir,
            round_payload,
            runner=lambda _item: 0,
            spawn_background=True,
        )

    if status_dir is not None:
        write_pending_round(status_dir, round_payload)

        def _fg_runner(item: dict) -> int:
            arch = Path(item["archive"]).expanduser().resolve()
            lcsv = Path(item["link_csv"]).expanduser().resolve() if item.get("link_csv") else None
            env_name = str(item.get("environment") or environment)
            planned = Path(item["planned"]) if item.get("planned") else None
            return _execute_nvl_round(
                archive=arch,
                link_csv=lcsv,
                environment=env_name,
                project=project,
                status_dir=status_dir,
                no_p2p_convert=bool(item.get("no_p2p_convert")),
                planned_file=planned,
            )

        return drain_pending_rounds(status_dir, _fg_runner, blocking_initial=True)

    return _execute_nvl_round(
        archive=archive,
        link_csv=args.link_csv,
        environment=environment,
        project=project,
        status_dir=status_dir,
        no_p2p_convert=bool(args.no_p2p_convert),
        planned_file=args.planned,
    )


if __name__ == "__main__":
    raise SystemExit(main())
