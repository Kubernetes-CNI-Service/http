#!/usr/bin/env python3
"""Hardlink-deduplicated, bounded disk usage scanner (`v3.1.23 OBS-4a` / `B12`).

Pure standard-library implementation:
1. Deduplicates file inodes by `(st_dev, st_ino)` so hardlinked `.tar.gz`
   collection snapshots and daily archives are counted exactly once.
2. Accumulates real filesystem allocated bytes via `st_blocks * 512` (falling
   back to `st_size` only when a platform lacks `st_blocks`), never follows
   symlinks (`follow_symlinks=False`), and never crosses filesystem mountpoints
   (`xdev=True`).
3. Enforces bounded `max_entries` (default `250_000`) and monotonic `timeout_sec`
   (default `20.0`): on budget exhaustion or `PermissionError`/`OSError`, returns
   `status: "unknown"` with `allocated_bytes: None` and `partial_allocated_bytes`
   so a truncated or unreadable subtree is NEVER misreported as `0` bytes.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import cli_args  # noqa: E402

DEFAULT_TIMEOUT_SEC = 20.0
DEFAULT_MAX_ENTRIES = 250_000
LOW_SPACE_WARN_PERCENT = 85.0
LOW_SPACE_CRITICAL_PERCENT = 95.0
LOW_SPACE_WARN_AVAIL_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB

HELP_EPILOG = """
示例：
  # 查看当前活动项目分目录真实磁盘占用与挂载点剩余空间（硬链去重、只读不删文件）
  python3 tools/storage_budget.py

  # 指定项目并以 JSON 输出（供 http-doctor.py 或自动化巡检消费）
  python3 tools/storage_budget.py -p <project> --json
"""


def _allocated_bytes_from_stat(st: os.stat_result) -> int:
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None:
        return max(0, int(blocks) * 512)
    return max(0, int(getattr(st, "st_size", 0)))


def _format_human_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "UNKNOWN"
    val = float(max(0, num_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TiB"


def _unknown_result(
    target: Path,
    *,
    reason: str,
    detail: str,
    partial_allocated_bytes: int,
    apparent_bytes: int,
    entry_count: int,
    file_count: int,
    dir_count: int,
    symlink_count: int,
    dedup_hardlinks: int,
    skipped_xdev: int,
    started: float,
    monotonic_fn: Callable[[], float],
) -> dict[str, object]:
    elapsed_ms = max(0, int((monotonic_fn() - started) * 1000))
    return {
        "path": str(target),
        "exists": True,
        "status": "unknown",
        "reason": reason,
        "detail": detail,
        "allocated_bytes": None,
        "apparent_bytes": None,
        "partial_allocated_bytes": partial_allocated_bytes,
        "partial_apparent_bytes": apparent_bytes,
        "entry_count": entry_count,
        "file_count": file_count,
        "dir_count": dir_count,
        "symlink_count": symlink_count,
        "dedup_hardlinks": dedup_hardlinks,
        "skipped_xdev": skipped_xdev,
        "elapsed_ms": elapsed_ms,
    }


def scan_directory_budget(
    path: str | os.PathLike[str],
    *,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    seen_inodes: set[tuple[int, int]] | None = None,
    xdev: bool = True,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, object]:
    """Scan `path` without following symlinks or crossing mountpoints (`OBS-4a`)."""
    target = Path(os.fspath(path))
    started = monotonic_fn()

    if isinstance(max_entries, bool) or int(max_entries) <= 0:
        return _unknown_result(
            target,
            reason="max_entries_exceeded",
            detail="max_entries must be > 0",
            partial_allocated_bytes=0,
            apparent_bytes=0,
            entry_count=0,
            file_count=0,
            dir_count=0,
            symlink_count=0,
            dedup_hardlinks=0,
            skipped_xdev=0,
            started=started,
            monotonic_fn=monotonic_fn,
        )
    if isinstance(timeout_sec, bool) or float(timeout_sec) <= 0.0:
        return _unknown_result(
            target,
            reason="timeout_exceeded",
            detail="timeout_sec must be > 0",
            partial_allocated_bytes=0,
            apparent_bytes=0,
            entry_count=0,
            file_count=0,
            dir_count=0,
            symlink_count=0,
            dedup_hardlinks=0,
            skipped_xdev=0,
            started=started,
            monotonic_fn=monotonic_fn,
        )

    deadline = started + float(timeout_sec)
    seen = seen_inodes if seen_inodes is not None else set()

    try:
        root_st = os.lstat(target)
    except FileNotFoundError:
        return {
            "path": str(target),
            "exists": False,
            "status": "ok",
            "reason": None,
            "detail": None,
            "allocated_bytes": 0,
            "apparent_bytes": 0,
            "partial_allocated_bytes": 0,
            "entry_count": 0,
            "file_count": 0,
            "dir_count": 0,
            "symlink_count": 0,
            "dedup_hardlinks": 0,
            "skipped_xdev": 0,
            "elapsed_ms": max(0, int((monotonic_fn() - started) * 1000)),
        }
    except PermissionError as exc:
        return _unknown_result(
            target,
            reason="permission_denied",
            detail=str(exc),
            partial_allocated_bytes=0,
            apparent_bytes=0,
            entry_count=0,
            file_count=0,
            dir_count=0,
            symlink_count=0,
            dedup_hardlinks=0,
            skipped_xdev=0,
            started=started,
            monotonic_fn=monotonic_fn,
        )
    except OSError as exc:
        return _unknown_result(
            target,
            reason="os_error",
            detail=str(exc),
            partial_allocated_bytes=0,
            apparent_bytes=0,
            entry_count=0,
            file_count=0,
            dir_count=0,
            symlink_count=0,
            dedup_hardlinks=0,
            skipped_xdev=0,
            started=started,
            monotonic_fn=monotonic_fn,
        )

    # Non-directory root (symlink or regular file): never follow symlinks.
    if stat.S_ISLNK(root_st.st_mode):
        inode_key = (root_st.st_dev, root_st.st_ino)
        if inode_key in seen:
            alloc = 0
            app = 0
            dedup = 1
        else:
            seen.add(inode_key)
            alloc = _allocated_bytes_from_stat(root_st)
            app = max(0, int(getattr(root_st, "st_size", 0)))
            dedup = 0
        return {
            "path": str(target),
            "exists": True,
            "status": "ok",
            "reason": None,
            "detail": None,
            "allocated_bytes": alloc,
            "apparent_bytes": app,
            "partial_allocated_bytes": alloc,
            "entry_count": 1,
            "file_count": 0,
            "dir_count": 0,
            "symlink_count": 1,
            "dedup_hardlinks": dedup,
            "skipped_xdev": 0,
            "elapsed_ms": max(0, int((monotonic_fn() - started) * 1000)),
        }

    if not stat.S_ISDIR(root_st.st_mode):
        inode_key = (root_st.st_dev, root_st.st_ino)
        if inode_key in seen:
            alloc = 0
            app = 0
            dedup = 1
        else:
            seen.add(inode_key)
            alloc = _allocated_bytes_from_stat(root_st)
            app = max(0, int(getattr(root_st, "st_size", 0)))
            dedup = 0
        return {
            "path": str(target),
            "exists": True,
            "status": "ok",
            "reason": None,
            "detail": None,
            "allocated_bytes": alloc,
            "apparent_bytes": app,
            "partial_allocated_bytes": alloc,
            "entry_count": 1,
            "file_count": 1,
            "dir_count": 0,
            "symlink_count": 0,
            "dedup_hardlinks": dedup,
            "skipped_xdev": 0,
            "elapsed_ms": max(0, int((monotonic_fn() - started) * 1000)),
        }

    root_dev = root_st.st_dev
    allocated_bytes = 0
    apparent_bytes = 0
    entry_count = 0
    file_count = 0
    dir_count = 1
    symlink_count = 0
    dedup_hardlinks = 0
    skipped_xdev = 0

    stack: list[str] = [os.fspath(target)]
    while stack:
        if monotonic_fn() > deadline:
            return _unknown_result(
                target,
                reason="timeout_exceeded",
                detail=f"scan exceeded timeout_sec={timeout_sec}",
                partial_allocated_bytes=allocated_bytes,
                apparent_bytes=apparent_bytes,
                entry_count=entry_count,
                file_count=file_count,
                dir_count=dir_count,
                symlink_count=symlink_count,
                dedup_hardlinks=dedup_hardlinks,
                skipped_xdev=skipped_xdev,
                started=started,
                monotonic_fn=monotonic_fn,
            )

        cur_dir = stack.pop()
        try:
            scandir_ctx = os.scandir(cur_dir)
        except FileNotFoundError:
            # Concurrent transient subdirectory vanished mid-walk; only root absence is handled above.
            if cur_dir == os.fspath(target):
                break
            continue
        except PermissionError as exc:
            return _unknown_result(
                target,
                reason="permission_denied",
                detail=str(exc),
                partial_allocated_bytes=allocated_bytes,
                apparent_bytes=apparent_bytes,
                entry_count=entry_count,
                file_count=file_count,
                dir_count=dir_count,
                symlink_count=symlink_count,
                dedup_hardlinks=dedup_hardlinks,
                skipped_xdev=skipped_xdev,
                started=started,
                monotonic_fn=monotonic_fn,
            )
        except OSError as exc:
            return _unknown_result(
                target,
                reason="os_error",
                detail=str(exc),
                partial_allocated_bytes=allocated_bytes,
                apparent_bytes=apparent_bytes,
                entry_count=entry_count,
                file_count=file_count,
                dir_count=dir_count,
                symlink_count=symlink_count,
                dedup_hardlinks=dedup_hardlinks,
                skipped_xdev=skipped_xdev,
                started=started,
                monotonic_fn=monotonic_fn,
            )

        with scandir_ctx as entries:
            subdirs_this_level: list[str] = []
            try:
                for entry in entries:
                    if monotonic_fn() > deadline:
                        return _unknown_result(
                            target,
                            reason="timeout_exceeded",
                            detail=f"scan exceeded timeout_sec={timeout_sec}",
                            partial_allocated_bytes=allocated_bytes,
                            apparent_bytes=apparent_bytes,
                            entry_count=entry_count,
                            file_count=file_count,
                            dir_count=dir_count,
                            symlink_count=symlink_count,
                            dedup_hardlinks=dedup_hardlinks,
                            skipped_xdev=skipped_xdev,
                            started=started,
                            monotonic_fn=monotonic_fn,
                        )

                    entry_count += 1
                    if entry_count > max_entries:
                        return _unknown_result(
                            target,
                            reason="max_entries_exceeded",
                            detail=f"scan exceeded max_entries={max_entries}",
                            partial_allocated_bytes=allocated_bytes,
                            apparent_bytes=apparent_bytes,
                            entry_count=entry_count,
                            file_count=file_count,
                            dir_count=dir_count,
                            symlink_count=symlink_count,
                            dedup_hardlinks=dedup_hardlinks,
                            skipped_xdev=skipped_xdev,
                            started=started,
                            monotonic_fn=monotonic_fn,
                        )

                    try:
                        st = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    except PermissionError as exc:
                        return _unknown_result(
                            target,
                            reason="permission_denied",
                            detail=str(exc),
                            partial_allocated_bytes=allocated_bytes,
                            apparent_bytes=apparent_bytes,
                            entry_count=entry_count,
                            file_count=file_count,
                            dir_count=dir_count,
                            symlink_count=symlink_count,
                            dedup_hardlinks=dedup_hardlinks,
                            skipped_xdev=skipped_xdev,
                            started=started,
                            monotonic_fn=monotonic_fn,
                        )
                    except OSError as exc:
                        return _unknown_result(
                            target,
                            reason="os_error",
                            detail=str(exc),
                            partial_allocated_bytes=allocated_bytes,
                            apparent_bytes=apparent_bytes,
                            entry_count=entry_count,
                            file_count=file_count,
                            dir_count=dir_count,
                            symlink_count=symlink_count,
                            dedup_hardlinks=dedup_hardlinks,
                            skipped_xdev=skipped_xdev,
                            started=started,
                            monotonic_fn=monotonic_fn,
                        )

                    if xdev and st.st_dev != root_dev:
                        skipped_xdev += 1
                        continue

                    mode = st.st_mode
                    if stat.S_ISLNK(mode):
                        symlink_count += 1
                        continue
                    if stat.S_ISDIR(mode):
                        dir_count += 1
                        subdirs_this_level.append(entry.path)
                        continue

                    file_count += 1
                    inode_key = (st.st_dev, st.st_ino)
                    if inode_key in seen:
                        dedup_hardlinks += 1
                        continue
                    seen.add(inode_key)
                    allocated_bytes += _allocated_bytes_from_stat(st)
                    apparent_bytes += max(0, int(getattr(st, "st_size", 0)))
                if subdirs_this_level:
                    subdirs_this_level.sort(reverse=True)
                    stack.extend(subdirs_this_level)
            except PermissionError as exc:
                return _unknown_result(
                    target,
                    reason="permission_denied",
                    detail=str(exc),
                    partial_allocated_bytes=allocated_bytes,
                    apparent_bytes=apparent_bytes,
                    entry_count=entry_count,
                    file_count=file_count,
                    dir_count=dir_count,
                    symlink_count=symlink_count,
                    dedup_hardlinks=dedup_hardlinks,
                    skipped_xdev=skipped_xdev,
                    started=started,
                    monotonic_fn=monotonic_fn,
                )
            except OSError as exc:
                return _unknown_result(
                    target,
                    reason="os_error",
                    detail=str(exc),
                    partial_allocated_bytes=allocated_bytes,
                    apparent_bytes=apparent_bytes,
                    entry_count=entry_count,
                    file_count=file_count,
                    dir_count=dir_count,
                    symlink_count=symlink_count,
                    dedup_hardlinks=dedup_hardlinks,
                    skipped_xdev=skipped_xdev,
                    started=started,
                    monotonic_fn=monotonic_fn,
                )

    return {
        "path": str(target),
        "exists": True,
        "status": "ok",
        "reason": None,
        "detail": None,
        "allocated_bytes": allocated_bytes,
        "apparent_bytes": apparent_bytes,
        "partial_allocated_bytes": allocated_bytes,
        "entry_count": entry_count,
        "file_count": file_count,
        "dir_count": dir_count,
        "symlink_count": symlink_count,
        "dedup_hardlinks": dedup_hardlinks,
        "skipped_xdev": skipped_xdev,
        "elapsed_ms": max(0, int((monotonic_fn() - started) * 1000)),
    }


def _resolve_optional_project_dir(
    repo_root: Path,
    project_dir: str | os.PathLike[str] | None,
) -> Path | None:
    if project_dir is not None:
        raw = str(project_dir).strip()
        if not raw:
            return None
        cand = Path(raw).expanduser()
        if cand.is_dir():
            return cand.resolve()
        try:
            pl = importlib.import_module("project_loader") if not __package__ else importlib.import_module(".project_loader", __package__)
            return pl.resolve_project_dir(cli_project=raw, http_root=repo_root)
        except Exception:
            day0_cand = repo_root / "DAY0-Prepare" / raw
            return day0_cand.resolve() if day0_cand.is_dir() else None

    try:
        pl = importlib.import_module("project_loader") if not __package__ else importlib.import_module(".project_loader", __package__)
        return pl.resolve_project_dir(cli_project=None, http_root=repo_root)
    except Exception:
        pointer = repo_root / "DAY0-Prepare" / "activate-project"
        try:
            if pointer.is_symlink():
                resolved = pointer.resolve(strict=True)
                if resolved.is_dir():
                    return resolved
        except OSError:
            pass
    return None


def _resolve_configured_trace_dir(repo_root: Path, proj: Path | None) -> Path | None:
    if proj is None:
        return None
    global_path = proj / "01-global.yaml"
    if global_path.is_file():
        try:
            pc = importlib.import_module("project_contract") if not __package__ else importlib.import_module(".project_contract", __package__)
            doc = pc.safe_load_global_yaml(global_path.read_text(encoding="utf-8"))
            pol = pc.normalize_execution_trace_policy(doc, http_root=repo_root)
            if isinstance(pol.get("dir"), str) and pol["dir"]:
                return Path(str(pol["dir"]))
        except Exception:
            pass
    return proj / "99-output-trace"


def _combine_multi_dir_budgets(
    paths: Sequence[Path],
    *,
    deadline: float,
    max_entries: int,
    seen_inodes: set[tuple[int, int]],
    monotonic_fn: Callable[[], float],
) -> dict[str, object]:
    subpaths: list[dict[str, object]] = []
    any_exists = False
    any_unknown = False
    first_reason: str | None = None
    first_detail: str | None = None
    alloc_sum = 0
    apparent_sum = 0
    entry_sum = 0
    file_sum = 0
    dir_sum = 0
    symlink_sum = 0
    dedup_sum = 0
    xdev_sum = 0
    elapsed_sum = 0

    for p in paths:
        remaining = max(0.001, deadline - monotonic_fn())
        sub = scan_directory_budget(
            p,
            timeout_sec=remaining,
            max_entries=max_entries,
            seen_inodes=seen_inodes,
            monotonic_fn=monotonic_fn,
        )
        subpaths.append(sub)
        if sub.get("exists"):
            any_exists = True
        elapsed_sum += int(sub.get("elapsed_ms") or 0)
        entry_sum += int(sub.get("entry_count") or 0)
        file_sum += int(sub.get("file_count") or 0)
        dir_sum += int(sub.get("dir_count") or 0)
        symlink_sum += int(sub.get("symlink_count") or 0)
        dedup_sum += int(sub.get("dedup_hardlinks") or 0)
        xdev_sum += int(sub.get("skipped_xdev") or 0)
        alloc_sum += int(sub.get("partial_allocated_bytes") or 0)
        apparent_sum += int(sub.get("apparent_bytes") or sub.get("partial_apparent_bytes") or 0)
        if sub.get("status") == "unknown":
            any_unknown = True
            if first_reason is None:
                first_reason = str(sub.get("reason") or "unknown")
                first_detail = str(sub.get("detail") or "")

    return {
        "path": str(paths[0]) if paths else None,
        "paths": [str(p) for p in paths],
        "subpaths": subpaths,
        "exists": any_exists,
        "status": "unknown" if any_unknown else "ok",
        "reason": first_reason,
        "detail": first_detail,
        "allocated_bytes": None if any_unknown else alloc_sum,
        "apparent_bytes": None if any_unknown else apparent_sum,
        "partial_allocated_bytes": alloc_sum,
        "entry_count": entry_sum,
        "file_count": file_sum,
        "dir_count": dir_sum,
        "symlink_count": symlink_sum,
        "dedup_hardlinks": dedup_sum,
        "skipped_xdev": xdev_sum,
        "elapsed_ms": elapsed_sum,
    }


def _nearest_existing_anchor(path: Path) -> Path | None:
    cur = Path(os.path.abspath(os.fspath(path)))
    while True:
        if os.path.exists(cur):
            return cur
        if cur.parent == cur:
            return None
        cur = cur.parent


def _inspect_mountpoints(anchors: Sequence[Path]) -> tuple[list[dict[str, object]], list[str]]:
    seen_devs: set[int] = set()
    mounts: list[dict[str, object]] = []
    warnings: list[str] = []

    for candidate in anchors:
        existing = _nearest_existing_anchor(candidate)
        if existing is None:
            continue
        try:
            st = os.stat(existing)
            if st.st_dev in seen_devs:
                continue
            seen_devs.add(st.st_dev)
            vfs = os.statvfs(existing)
        except OSError as exc:
            mounts.append({
                "path": str(existing),
                "status": "unknown",
                "reason": str(exc),
                "total_bytes": None,
                "free_bytes": None,
                "avail_bytes": None,
                "used_bytes": None,
                "used_percent": None,
                "low_space_warning": False,
            })
            continue

        frsize = int(getattr(vfs, "f_frsize", 0) or getattr(vfs, "f_bsize", 4096))
        total_bytes = max(0, frsize * int(vfs.f_blocks))
        free_bytes = max(0, frsize * int(vfs.f_bfree))
        avail_bytes = max(0, frsize * int(vfs.f_bavail))
        used_bytes = max(0, total_bytes - free_bytes)
        used_percent = (
            round((total_bytes - avail_bytes) * 100.0 / total_bytes, 1)
            if total_bytes > 0
            else 0.0
        )
        low_space = bool(
            total_bytes > 0
            and (used_percent >= LOW_SPACE_WARN_PERCENT or avail_bytes < LOW_SPACE_WARN_AVAIL_BYTES)
        )
        if used_percent >= LOW_SPACE_CRITICAL_PERCENT:
            m_status = "warn"
            warnings.append(
                f"挂载点 {existing} 可用空间告警：已用 {used_percent}%，剩余 {_format_human_bytes(avail_bytes)}"
            )
        elif low_space:
            m_status = "warn"
            warnings.append(
                f"挂载点 {existing} 可用空间偏低：已用 {used_percent}%，剩余 {_format_human_bytes(avail_bytes)}"
            )
        else:
            m_status = "ok"

        mounts.append({
            "path": str(existing),
            "device_id": int(st.st_dev),
            "status": m_status,
            "total_bytes": total_bytes,
            "free_bytes": free_bytes,
            "avail_bytes": avail_bytes,
            "used_bytes": used_bytes,
            "used_percent": used_percent,
            "low_space_warning": low_space,
        })

    return mounts, warnings


def collect_project_storage_report(
    repo_root: str | os.PathLike[str],
    project_dir: str | os.PathLike[str] | None = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, object]:
    """Collect hardlink-deduplicated disk usage across HTTP repo & active project (`OBS-4a`)."""
    root = Path(os.fspath(repo_root)).resolve()
    proj = _resolve_optional_project_dir(root, project_dir)
    trace_target = _resolve_configured_trace_dir(root, proj)

    started = monotonic_fn()
    deadline = started + max(0.001, float(timeout_sec))
    shared_seen: set[tuple[int, int]] = set()

    def _scan_one(target: Path | None) -> dict[str, object]:
        if target is None:
            return {
                "path": None,
                "exists": False,
                "status": "ok",
                "reason": "no_active_project",
                "detail": None,
                "allocated_bytes": 0,
                "apparent_bytes": 0,
                "partial_allocated_bytes": 0,
                "entry_count": 0,
                "file_count": 0,
                "dir_count": 0,
                "symlink_count": 0,
                "dedup_hardlinks": 0,
                "skipped_xdev": 0,
                "elapsed_ms": 0,
            }
        rem = max(0.001, deadline - monotonic_fn())
        return scan_directory_budget(
            target,
            timeout_sec=rem,
            max_entries=max_entries,
            seen_inodes=shared_seen,
            monotonic_fn=monotonic_fn,
        )

    if proj is not None:
        log_paths: list[Path] = [
            proj / "99-output-infra",
            proj / "99-output-ztp",
            proj / "99-output-ib_nvl",
            proj / "99-output-dhcp",
        ]
    else:
        infra_logs = root / "infra" / "logs"
        log_paths = [infra_logs] if (os.path.exists(infra_logs) and not infra_logs.is_symlink()) else []

    categories: dict[str, dict[str, object]] = {
        "image": _scan_one(root / "image"),
        "firmware": _scan_one(root / "firmware"),
        "99-output-monitor": _scan_one((proj / "99-output-monitor") if proj is not None else None),
        "99-output-backup": _scan_one((proj / "99-output-backup") if proj is not None else None),
        "99-output-trace": _scan_one(trace_target),
        "logs": (
            _combine_multi_dir_budgets(
                log_paths,
                deadline=deadline,
                max_entries=max_entries,
                seen_inodes=shared_seen,
                monotonic_fn=monotonic_fn,
            )
            if log_paths
            else _scan_one(None)
        ),
    }

    any_unknown = any(cat.get("status") == "unknown" for cat in categories.values())
    partial_total = sum(int(cat.get("partial_allocated_bytes") or 0) for cat in categories.values())
    known_total = None if any_unknown else sum(int(cat.get("allocated_bytes") or 0) for cat in categories.values())

    anchors: list[Path] = [root]
    if proj is not None:
        anchors.append(proj)
    if trace_target is not None:
        anchors.append(trace_target)
    mountpoints, warnings = _inspect_mountpoints(anchors)

    for cat_name, cat_val in categories.items():
        if cat_val.get("status") == "unknown":
            warnings.append(
                f"目录 {cat_name} ({cat_val.get('path')}) 扫描未完成：{cat_val.get('reason')}"
            )

    overall_status = (
        "unknown"
        if any_unknown
        else ("warn" if any(m.get("status") == "warn" for m in mountpoints) else "ok")
    )

    return {
        "status": overall_status,
        "repo_root": str(root),
        "project_dir": str(proj) if proj is not None else None,
        "project_name": proj.name if proj is not None else None,
        "categories": categories,
        "total_allocated_bytes": known_total,
        "partial_total_allocated_bytes": partial_total,
        "mountpoints": mountpoints,
        "warnings": warnings,
        "elapsed_ms": max(0, int((monotonic_fn() - started) * 1000)),
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description="只读分目录真实占盘扫描工具（(st_dev, st_ino) 硬链去重、st_blocks*512、不跨挂载点、20s 有界限时）。",
        epilog=HELP_EPILOG,
    )
    cli_args.add_project_arg(parser)
    cli_args.add_json_arg(parser)
    return parser.parse_args(argv)


def _render_text_report(report: dict[str, object]) -> str:
    lines: list[str] = []
    proj_label = report.get("project_name") or "(未激活项目)"
    lines.append(f"=== HTTP-ZTP 存储占盘概览 (project: {proj_label}, status: {report.get('status')}) ===")
    cats = report.get("categories")
    if isinstance(cats, dict):
        for name, item in cats.items():
            if not isinstance(item, dict):
                continue
            st = item.get("status")
            alloc = item.get("allocated_bytes")
            human = _format_human_bytes(alloc if isinstance(alloc, int) else None)
            dedup = int(item.get("dedup_hardlinks") or 0)
            extra = f" (dedup_hardlinks={dedup})" if dedup else ""
            if st == "unknown":
                extra += f" [reason={item.get('reason')}, partial={_format_human_bytes(int(item.get('partial_allocated_bytes') or 0))}]"
            lines.append(f"  - {name:<20}: {human:<12} [{st}]{extra}")
    mounts = report.get("mountpoints")
    if isinstance(mounts, list) and mounts:
        lines.append("挂载点可用空间：")
        for m in mounts:
            if not isinstance(m, dict):
                continue
            avail = m.get("avail_bytes")
            total = m.get("total_bytes")
            pct = m.get("used_percent")
            lines.append(
                f"  - {m.get('path')}: 可用 {_format_human_bytes(avail if isinstance(avail, int) else None)} / "
                f"总计 {_format_human_bytes(total if isinstance(total, int) else None)} (已用 {pct}%) [{m.get('status')}]"
            )
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        et = (
            importlib.import_module("exec_trace")
            if not __package__
            else importlib.import_module(".exec_trace", __package__)
        )
        et.activate_for_script_cli(
            __file__,
            argv,
            project_hint=args.project,
            http_root=REPO_ROOT,
        )
    except Exception:
        pass
    try:
        resolved_proj: Path | None = None
        if args.project is not None:
            pl = importlib.import_module("project_loader")
            resolved_proj = pl.resolve_project_dir(cli_project=args.project, http_root=REPO_ROOT)
        report = collect_project_storage_report(REPO_ROOT, project_dir=resolved_proj)
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if args.json:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(_render_text_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
