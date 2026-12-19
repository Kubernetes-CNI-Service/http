#!/usr/bin/env python3
"""Take a new CableTracker version's sync engine into monitor/issue-tracker/cabletracker/, byte for byte.

The CableTracker project and the online Issue Tracker both evolve (owner 2026-10-23, v3.1.22 P10);
this repository copies ONLY the allowlisted sync engine files byte-for-byte without modification and
invokes `cabletracker_runner.py` through its command line. Non-sync upstream files (`Dockerfile`,
`docker-compose*`, `refresh_cvt_sum.py`, `run_multi_instances.sh`, `instances*.json`, `.env*`,
`tmp.json`, `tests/**`) are never copied into the repository.

    python3 monitor/issue-tracker/update-engine.py [--from DIR_OR_TARBALL] [--engine-python PY] [--check]

`--check` verifies that the tracked copy matches `engine.lock.json` and changes nothing.
Exit 0: updated (or already current, or `--check` passed). Exit 2: refused; the copy is unchanged.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Iterable

BASE = Path(__file__).resolve().parent
HTTP_ROOT = BASE.parent.parent
if str(HTTP_ROOT) not in sys.path:
    sys.path.insert(0, str(HTTP_ROOT))

ENGINE_DIR = BASE / "cabletracker"
LOCK = BASE / "engine.lock.json"
DEFAULT_SOURCE = HTTP_ROOT / "tools/cabletracker"
SYNC_FILES = (
    "cabletracker_runner.py",
    "mapping_v4.json",
    "ibdiagnet/__init__.py",
    "ibdiagnet/generate_report.py",
)
# Every option `issue-tracker-sync.py` may pass to `cabletracker_runner.py` and `generate_report.py`.
RUNNER_OPTIONS = (
    "--credentials",
    "--spreadsheet-id",
    "--timezone",
    "--mapping-config",
    "--source-type",
    "--source-transport",
    "--source-file",
    "--cvt-sheet",
    "--ib-cabling-sheet",
    "--eth-cabling-sheet",
    "--operation",
    "--max-runs",
    "--include-warnings",
    "--google-proxy",
    "--instances-config",
    "--instance",
)
REPORT_OPTIONS = ("--p2p", "--ibdiagnet-tar", "--output", "--summary-output", "--force")


class UpdateError(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_lock() -> dict:
    try:
        lock = json.loads(LOCK.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UpdateError(f"cannot read {LOCK.name}: {exc}") from None
    if lock.get("schema") != "cabletracker-engine-lock-v1" or not isinstance(lock.get("files"), dict):
        raise UpdateError(f"{LOCK.name} has an unexpected shape")
    return lock


def check_copy() -> list[str]:
    """Differences between the copy and `engine.lock.json` (empty when they agree)."""
    lock = read_lock()
    problems = []
    if sorted(lock["files"]) != sorted(SYNC_FILES):
        problems.append("engine.lock.json does not list exactly the sync files")
    for relative, expected in lock["files"].items():
        path = ENGINE_DIR / relative
        if not path.is_file():
            problems.append(f"missing {relative}")
        elif sha256(path) != expected:
            problems.append(f"{relative} differs from engine.lock.json")
    return problems


def help_text(python: str, script: Path) -> str:
    completed = subprocess.run(
        [python, str(script), "--help"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if completed.returncode != 0:
        tail = " | ".join((completed.stderr or completed.stdout).strip().splitlines()[-3:])
        raise UpdateError(f"{script.name} --help failed ({completed.returncode}): {tail}")
    return completed.stdout


def missing_options(text: str, options: Iterable[str]) -> list[str]:
    return [option for option in options if not re.search(re.escape(option) + r"(?![\w-])", text)]


def _is_tar_source(source: Path) -> bool:
    lowered = source.name.casefold()
    return source.is_file() and (lowered.endswith(".tar.gz") or lowered.endswith(".tgz") or lowered.endswith(".tar"))


def _stage_from_tarball(source: Path, staging: Path) -> dict[str, str]:
    allowed = set(SYNC_FILES)
    extracted_bytes: dict[str, bytes] = {}
    try:
        with tarfile.open(source, "r:*") as archive:
            for member in archive.getmembers():
                if not member.name:
                    continue
                norm = PurePosixPath(member.name.lstrip("./"))
                if norm.is_absolute() or ".." in norm.parts or not norm.parts:
                    raise UpdateError(f"unsafe archive member path in {source.name}: {member.name!r}")
                candidates = [norm.as_posix()]
                if len(norm.parts) >= 2:
                    candidates.append(PurePosixPath(*norm.parts[1:]).as_posix())
                matched = next((rel for rel in candidates if rel in allowed), None)
                if matched is None:
                    continue
                if not member.isfile() or member.issym() or member.islnk():
                    raise UpdateError(f"archive member for {matched} must be a regular file")
                if matched in extracted_bytes:
                    raise UpdateError(f"duplicate archive member for {matched} in {source.name}")
                stream = archive.extractfile(member)
                if stream is None:
                    raise UpdateError(f"cannot read archive member {member.name} from {source.name}")
                extracted_bytes[matched] = stream.read()
    except tarfile.TarError as exc:
        raise UpdateError(f"cannot open archive {source}: {exc}") from None

    hashes: dict[str, str] = {}
    for relative in SYNC_FILES:
        if relative not in extracted_bytes:
            raise UpdateError(f"{relative} is missing in {source.name}; is it a CableTracker archive?")
        raw = extracted_bytes[relative]
        target = staging / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        expected_digest = hashlib.sha256(raw).hexdigest()
        if sha256(target) != expected_digest:
            raise UpdateError(f"copy of {relative} is not byte-identical")
        hashes[relative] = expected_digest
    return hashes


def stage(source: Path, staging: Path) -> dict[str, str]:
    if _is_tar_source(source):
        return _stage_from_tarball(source, staging)
    hashes: dict[str, str] = {}
    for relative in SYNC_FILES:
        origin = source / relative
        if not origin.is_file():
            raise UpdateError(f"{origin} is missing; is {source} a CableTracker project?")
        target = staging / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origin, target)
        if sha256(target) != sha256(origin):
            raise UpdateError(f"copy of {relative} is not byte-identical")
        hashes[relative] = sha256(target)
    return hashes


def _clean_source_label(source: Path) -> str:
    if _is_tar_source(source):
        name = source.name
        for suffix in (".tar.gz", ".tgz", ".tar"):
            if name.casefold().endswith(suffix):
                return name[: -len(suffix)] or source.name
    try:
        return source.relative_to(HTTP_ROOT.resolve()).as_posix()
    except ValueError:
        return source.name


def install(staging: Path, hashes: dict[str, str], source: Path) -> list[tuple[str, str | None, str]]:
    changed = []
    for relative, digest in hashes.items():
        live = ENGINE_DIR / relative
        before = sha256(live) if live.is_file() else None
        if before != digest:
            live.parent.mkdir(parents=True, exist_ok=True)
            os.replace(staging / relative, live)
            changed.append((relative, before, digest))
    shown = _clean_source_label(source)
    lock = {
        "schema": "cabletracker-engine-lock-v1",
        "source": shown,
        "updated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "files": hashes,
    }
    descriptor, temporary = tempfile.mkstemp(prefix=".engine.lock.", dir=BASE)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(lock, handle, indent=1)
        handle.write("\n")
    os.replace(temporary, LOCK)
    return changed


def build_parser() -> argparse.ArgumentParser:
    try:
        from tools import cli_args
        parser = cli_args.create_parser(
            description="Copy a new CableTracker sync engine into monitor/issue-tracker/cabletracker/.",
        )
    except ImportError:
        parser = argparse.ArgumentParser(
            description="Copy a new CableTracker sync engine into monitor/issue-tracker/cabletracker/.",
            allow_abbrev=False,
        )
    parser.add_argument(
        "--from",
        dest="source",
        type=Path,
        default=DEFAULT_SOURCE,
        help=(
            f"指定上游 CableTracker 源码目录或 .tar.gz 发布包路径。"
            f" 取值格式：已存在的目录或 .tar.gz/.tgz 文件路径。"
            f" 默认值：{DEFAULT_SOURCE}。"
            " 约束：仅按严格白名单原字节提取同步引擎必需文件，忽略其他无关脚本与配置。"
        ),
    )
    parser.add_argument(
        "--engine-python",
        default=sys.executable,
        help=(
            "指定安装了同步引擎依赖库的 Python 解释器路径，用于暂存态 --help 兼容性自检。"
            " 取值格式：可执行 Python 路径或命令名。"
            f" 默认值：{sys.executable}。"
            " 约束：解释器须能正常导入引擎所需的标准与第三方依赖模块。"
        ),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "仅执行只读一致性校验，核对当前引擎文件与 engine.lock.json 的 SHA-256 是否完全一致。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：未指定时从 --from 执行暂存核验并更新引擎与锁文件。"
            " 约束：只读无副作用，不一致时返回退出码 2。"
        ),
    )
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.check:
            problems = check_copy()
            for problem in problems:
                print(f"ERROR: {problem}")
            print("engine copy matches engine.lock.json" if not problems else "engine copy is not the locked one")
            return 0 if not problems else 2
        source = args.source.expanduser().resolve()
        with tempfile.TemporaryDirectory(prefix=".engine-staging-", dir=BASE) as directory:
            staging = Path(directory)
            hashes = stage(source, staging)
            missing = missing_options(
                help_text(args.engine_python, staging / "cabletracker_runner.py"),
                RUNNER_OPTIONS,
            )
            missing += missing_options(
                help_text(sys.executable, staging / "ibdiagnet/generate_report.py"),
                REPORT_OPTIONS,
            )
            if missing:
                raise UpdateError(
                    "the new engine no longer accepts options the sync uses: "
                    + ", ".join(missing)
                    + " (adapt issue-tracker-sync.py first)"
                )
            changed = install(staging, hashes, source)
    except (UpdateError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"ERROR: {exc}; the engine copy is unchanged")
        return 2
    if not changed:
        print("engine copy is already this version")
    for relative, before, after in changed:
        print(f"updated {relative}: {(before or 'absent')[:12]} -> {after[:12]}")
    print("next: run the issue-tracker tests and issue-tracker-sync.py --precheck-only before the next sync")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
