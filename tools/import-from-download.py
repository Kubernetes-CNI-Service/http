#!/usr/bin/env python3
"""Safely review and non-destructively import DAY0 download archives."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shlex
import shutil
import stat
import sys
import tarfile
import tempfile
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
TOOLS_DIR = SCRIPT_DIR
if str(TOOLS_DIR.parent) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR.parent))
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import _package_common as project_contract
import cli_args

ROOT = TOOLS_DIR.parent
DAY0 = ROOT / "DAY0-Prepare"
DEFAULT_REVIEW_ROOT = ROOT / "package-imports"
MAX_MEMBERS = 500_000
ARCHIVE_MANIFEST_NAME = "archive-manifest.json"
MAX_ARCHIVE_MANIFEST_BYTES = 32 * 1024 * 1024
SAFE_PROJECT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
GLOBAL_SYNC_STATE = Path("99-output-ztp/.sync-code-global.sha256")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


HELP_EPILOG = """
安全导入流程：
  1. 脚本只接受 tar/tar.gz/tgz，并检查成员数量、展开大小、绝对路径、.. 路径
     穿越、重复路径、设备文件、硬链接和越界软链接。
  2. 自动识别归档中 DAY0-Prepare/<project>/ 下且包含
     02-devices_config.csv 的项目数据。归档中的脚本、runtime-tree/、service-snapshot/
     及其他非项目文件不会解压进 DAY0-Prepare；macOS 元数据、传输归档、old/staging
     和管理 key marker 也不会导入。若包含 archive-manifest.json，导入前逐成员校验
     字节大小与 SHA-256。
     download 包必须且只能包含一个项目；脚本自动识别源项目。默认匹配同名
     DAY0-Prepare/<project>，也可用 -p/--project 明确本地目标项目文件夹。
  3. 所有项目层内容先解压到唯一的 package-imports/<archive>-<timestamp>/ 审核快照；
     审核目录固定 0700、普通文件固定 0600。
  4. 默认把本地项目中不存在的新文件合并进去；同名同内容文件跳过，同名
     但内容不同的文件记录为 conflict，绝不覆盖、截断或删除本地文件。新增项
     恢复归档中的安全权限；相同或冲突的本地项不改权限。
  5. 使用 --review-only 时只创建审核快照和报告，完全不修改 DAY0-Prepare。
  6. import-report.json 和 import-report.md 记录新增、相同、冲突和错误明细。
     对 01-global.yaml 会列出 Mac 与 VM/归档 SHA-256；若归档携带旧版
     sync-code 共同基线，仅作历史取证信息。报告不自动选择或覆盖任一版本。
  7. 99-output-*/latest 属于运行态控制链接，不从归档导入。普通导入完成后，
     若发现更新且完整的 ZTP report.json，会打印原子切换 latest 并刷新页面的命令。

常用示例：
  # 推荐：先只审查
  python3 tools/import-from-download.py ~/Downloads/project-download.tar.gz --review-only

  # 确认包可信后，安全合并所有新文件；已有文件不会被覆盖
  python3 tools/import-from-download.py ~/Downloads/project-download.tar.gz

  # 明确本地目标项目文件夹；名称不一致时正式导入会要求确认
  python3 tools/import-from-download.py ~/Downloads/project-download.tar.gz \
    --project DAY0-Prepare/2099-example-site

  # 源/目标目录名不一致时，正式导入会要求输入 IMPORT；自动化必须显式 --yes
  python3 tools/import-from-download.py ~/Downloads/project-download.tar.gz \
    --project DAY0-Prepare/local-project-name --yes

后续比较：
  diff -ruN \
    DAY0-Prepare/2099-example-site \
    package-imports/<本次目录>/DAY0-Prepare/2099-example-site

说明：
  * 本工具只用于把管理服务器的 download 项目数据带回本地。管理服务器日常部署
    统一使用 git clone 配合项目目录与 DAY0-Prepare/11-load.py，线上单点微修使用
    tools/hotfix.py；禁止把归档手工解压到 live HTTP 根目录。
  * 本工具刻意不提供覆盖开关。确认确实需要采用管理服务器版本后，请先查看
    conflict 报告，再手工复制具体文件。
  * package-imports/ 属于本地审查快照，不会被 tools/tar-for-download.py 或 Docker
    构建上下文打包。
"""


class ImportErrorSafe(RuntimeError):
    pass


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description=__doc__, epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    cli_args.reject_retired_flag(
        parser,
        "--finish",
        replacement=None,
        reason="V3 finished bundle 导入参数 --finish 已随 REQ27 退役",
    )
    parser.add_argument(
        "archive", type=Path,
        help="由 tools/tar-for-download.py 生成的 DAY0 download 归档包路径。",
    )
    cli_args.add_project_arg(
        parser,
        help_extra="本地目标项目文件夹（必须是 DAY0-Prepare 的直接子目录；名称不一致需确认）。",
    )
    parser.add_argument(
        "--review-root", type=Path, default=DEFAULT_REVIEW_ROOT,
        help="审核快照根目录（默认 workspace/package-imports）。",
    )
    parser.add_argument(
        "--review-only", action="store_true",
        help="只安全解压和生成报告，不向本地 DAY0 项目添加文件。",
    )
    cli_args.add_yes_arg(
        parser,
        help_extra="源项目名与本地目标名不一致时，明确同意非交互导入。",
    )
    parser.add_argument(
        "--max-expanded-gib", type=float, default=20.0,
        help="允许的最大展开大小 GiB（默认 20；必须大于 0）。",
    )
    args = parser.parse_args(argv)
    if args.project is not None:
        args.project = Path(args.project)
    return args


def normalized_member_name(value: str) -> str:
    value = value.removeprefix("./")
    path = PurePosixPath(value)
    if not value or path.is_absolute() or ".." in path.parts:
        raise ImportErrorSafe(f"归档包含不安全路径：{value!r}")
    normalized = posixpath.normpath(value)
    if normalized in {"", "."} or normalized.startswith("../"):
        raise ImportErrorSafe(f"归档包含路径穿越：{value!r}")
    return normalized


def raw_day0_parts(value: str) -> tuple[str, ...] | None:
    """Return raw DAY0 path parts without validating unrelated archive data."""
    value = value.removeprefix("./")
    path = PurePosixPath(value)
    if path.is_absolute() or len(path.parts) < 2 or path.parts[0] != "DAY0-Prepare":
        return None
    return path.parts


def safe_non_project_name(value: str) -> str | None:
    """Return a safe relative name for comparison, or None when irrelevant."""
    value = value.removeprefix("./")
    path = PurePosixPath(value)
    if (not value or path.is_absolute() or ".." in path.parts
            or path.parts in {(), (".",)}):
        return None
    normalized = posixpath.normpath(value)
    if normalized in {"", "."} or normalized.startswith("../"):
        return None
    return normalized


def project_names(members: list[tarfile.TarInfo]) -> list[str]:
    result = set()
    for member in members:
        raw_parts = raw_day0_parts(member.name)
        if raw_parts is None:
            continue
        name = normalized_member_name(member.name)
        parts = PurePosixPath(name).parts
        if (len(parts) == 3 and parts[0] == "DAY0-Prepare"
                and parts[2] == "02-devices_config.csv" and member.isfile()):
            result.add(validate_project_name(parts[1]))
    return sorted(result)


def validate_project_name(value: str) -> str:
    name = str(value or "").strip()
    if not SAFE_PROJECT_NAME.fullmatch(name) or name in {".", ".."}:
        raise ImportErrorSafe(f"项目名不安全：{value!r}")
    return name


def select_projects(available: list[str]) -> list[str]:
    if not available:
        raise ImportErrorSafe("归档中没有可导入的 DAY0 项目")
    if len(available) != 1:
        raise ImportErrorSafe(
            "download 归档必须只包含一个 DAY0 项目；发现："
            f"{', '.join(available)}"
        )
    return available


def _existing_target_identity(target: Path) -> str | None:
    """Return a trustworthy local project identity when one is published."""
    release = target / "99-output-ztp/current-release.json"
    if not os.path.lexists(release):
        return None
    if release.is_symlink() or not release.is_file():
        raise ImportErrorSafe(f"目标项目 current-release 不是普通文件：{release}")
    try:
        payload = json.loads(release.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ImportErrorSafe(f"目标项目 current-release 无法解析：{release}") from exc
    identity = payload.get("project") if isinstance(payload, dict) else None
    if identity is None:
        return None
    return validate_project_name(str(identity))


def resolve_target_project(source_project: str, requested: Path | None) -> Path:
    """Resolve and validate the one local destination for *source_project*."""
    source = validate_project_name(source_project)
    day0 = DAY0.resolve()
    if requested is None:
        target = day0 / source
    else:
        raw = requested.expanduser()
        if not raw.is_absolute():
            target = (DAY0 / raw) if len(raw.parts) == 1 else (ROOT / raw)
        else:
            target = raw
        target = target.resolve(strict=False)
    if target.parent != day0:
        raise ImportErrorSafe(
            f"--project 必须是 {day0} 的直接子目录：{target}"
        )
    target_name = validate_project_name(target.name)
    if os.path.lexists(target):
        if target.is_symlink() or not target.is_dir():
            raise ImportErrorSafe(f"目标项目不是实际目录：{target}")
        devices = target / "02-devices_config.csv"
        if any(target.iterdir()) and (
            devices.is_symlink() or not devices.is_file()
        ):
            raise ImportErrorSafe(
                f"现有目标目录不是完整 DAY0 项目（缺少普通 02-devices_config.csv）：{target}"
            )
        identity = _existing_target_identity(target)
        if identity is not None and identity not in {source, target_name}:
            raise ImportErrorSafe(
                "目标项目 release 身份与归档源/本地目标均不一致："
                f"source={source!r}, target={target_name!r}, release={identity!r}"
            )
    return target


def target_name_mismatches(targets: dict[str, Path]) -> list[dict[str, str]]:
    return [
        {"source_project": source, "target_project": target.name,
         "target_path": str(target)}
        for source, target in targets.items()
        if source != target.name
    ]


def confirm_mismatched_targets(
    mismatches: list[dict[str, str]], *, assume_yes: bool = False,
    interactive: bool | None = None, input_func=input,
) -> bool:
    """Require explicit operator intent before importing across project names."""
    if not mismatches:
        return True
    for item in mismatches:
        print(
            "[WARN] 归档项目名与本地目标名不一致："
            f"{item['source_project']} -> {item['target_project']} "
            f"({item['target_path']})"
        )
    if assume_yes:
        print("[WARN] --yes：已明确接受跨项目名称导入")
        return True
    if interactive is None:
        interactive = sys.stdin.isatty()
    if not interactive:
        raise ImportErrorSafe(
            "源/目标项目名不一致；非交互导入必须显式增加 --yes"
        )
    answer = input_func(
        "确认把上述归档项目导入不同名称的本地项目？输入 IMPORT 继续："
    )
    return answer.strip() == "IMPORT"


def selected_member_project(name: str, selected: set[str]) -> str | None:
    parts = PurePosixPath(name).parts
    if len(parts) >= 2 and parts[0] == "DAY0-Prepare" and parts[1] in selected:
        return parts[1]
    return None


def is_rebuildable_latest_link(member: tarfile.TarInfo, name: str) -> bool:
    parts = PurePosixPath(name).parts
    return bool(
        member.issym() and parts and parts[-1] == "latest"
        and any(part.startswith("99-output-") for part in parts)
    )


def validate_members(
    members: list[tarfile.TarInfo], selected: list[str], max_bytes: int,
) -> list[tuple[tarfile.TarInfo, str]]:
    chosen: list[tuple[tarfile.TarInfo, str]] = []
    names: set[str] = set()
    symlink_names: set[str] = set()
    total = 0
    selected_set = set(selected)
    for member in members:
        raw_parts = raw_day0_parts(member.name)
        if raw_parts is None or raw_parts[1] not in selected_set:
            continue
        if len(chosen) >= MAX_MEMBERS:
            raise ImportErrorSafe(
                f"所选项目成员过多：超过 {MAX_MEMBERS}"
            )
        name = normalized_member_name(member.name)
        if not selected_member_project(name, selected_set):
            raise ImportErrorSafe(f"归档包含不安全的项目路径：{member.name!r}")
        entry_class = project_contract.classify_project_entry(
            PurePosixPath(*PurePosixPath(name).parts[2:])
        )
        if entry_class in {
            "metadata", "legacy", "runtime-security", "transport-artifact",
            "finished project history link",
        }:
            continue
        if is_rebuildable_latest_link(member, name):
            continue
        if name in names:
            raise ImportErrorSafe(f"归档包含重复路径：{name}")
        names.add(name)
        if member.ischr() or member.isblk() or member.isfifo() or member.issparse():
            raise ImportErrorSafe(f"归档包含不允许的特殊文件：{name}")
        if member.islnk():
            raise ImportErrorSafe(f"归档包含不允许的硬链接：{name} → {member.linkname}")
        if not (member.isdir() or member.isfile() or member.issym()):
            raise ImportErrorSafe(f"归档包含不支持的成员类型：{name}")
        if member.isfile():
            total += member.size
            if total > max_bytes:
                raise ImportErrorSafe(
                    f"归档展开大小超过限制：{total} > {max_bytes} bytes"
                )
        if member.issym():
            symlink_names.add(name)
        chosen.append((member, name))

    # Validate links after all names are known.  Chained links are rejected so
    # extraction cannot use one symlink as the parent/target of another.
    for member, name in chosen:
        if not member.issym():
            continue
        link = PurePosixPath(member.linkname)
        if link.is_absolute():
            raise ImportErrorSafe(f"软链接使用绝对目标：{name} → {member.linkname}")
        target = posixpath.normpath(
            posixpath.join(posixpath.dirname(name), member.linkname)
        )
        project = selected_member_project(name, selected_set)
        if not project or not target.startswith(f"DAY0-Prepare/{project}/"):
            raise ImportErrorSafe(f"软链接越出项目目录：{name} → {member.linkname}")
        if target in symlink_names:
            raise ImportErrorSafe(f"不允许链式软链接：{name} → {member.linkname}")
    return chosen


def verify_download_archive_manifest(
    archive: tarfile.TarFile,
    members: list[tarfile.TarInfo],
    max_bytes: int,
) -> dict[str, Any] | None:
    """Verify root `archive-manifest.json` fail-closed whenever present (`REQ27`)."""
    manifest_hits = [
        m for m in members
        if safe_non_project_name(m.name) == ARCHIVE_MANIFEST_NAME
    ]
    if not manifest_hits:
        return None
    if len(manifest_hits) > 1:
        raise ImportErrorSafe("归档包含重复的 archive-manifest.json")
    manifest_member = manifest_hits[0]
    if not manifest_member.isfile():
        raise ImportErrorSafe("archive-manifest.json 必须是普通文件")
    if manifest_member.size <= 0 or manifest_member.size > MAX_ARCHIVE_MANIFEST_BYTES:
        raise ImportErrorSafe(f"archive-manifest.json 大小不合法：{manifest_member.size}")
    m_stream = archive.extractfile(manifest_member)
    if m_stream is None:
        raise ImportErrorSafe("无法读取 archive-manifest.json")
    with m_stream:
        manifest_raw = m_stream.read(MAX_ARCHIVE_MANIFEST_BYTES + 1)
    if len(manifest_raw) != manifest_member.size:
        raise ImportErrorSafe("archive-manifest.json 读取长度不一致")
    manifest = _json_object(manifest_raw, ARCHIVE_MANIFEST_NAME)
    if manifest.get("schema_version") != 1:
        raise ImportErrorSafe("archive-manifest.json schema_version 不受支持")
    if not isinstance(manifest.get("services_stopped_before_archive"), bool):
        raise ImportErrorSafe("archive-manifest.json services_stopped_before_archive 必须是布尔值")
    rows = manifest.get("files")
    if not isinstance(rows, list):
        raise ImportErrorSafe("archive-manifest.json files 必须是数组")

    expected: dict[str, tuple[int, str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ImportErrorSafe("archive-manifest.json 条目格式无效")
        raw_p = str(row.get("path") or "")
        norm_p = normalized_member_name(raw_p)
        if norm_p != raw_p or norm_p == ARCHIVE_MANIFEST_NAME or norm_p in expected:
            raise ImportErrorSafe(f"archive-manifest.json 包含重复或不安全路径：{raw_p!r}")
        sz = row.get("size")
        sha = str(row.get("sha256") or "")
        if isinstance(sz, bool) or not isinstance(sz, int) or sz < 0 or not SHA256_PATTERN.fullmatch(sha):
            raise ImportErrorSafe(f"archive-manifest.json 大小或 SHA-256 字段无效：{norm_p}")
        expected[norm_p] = (sz, sha)

    seen_regular: set[str] = set()
    expanded_total = 0
    for member in members:
        if not member.isfile():
            continue
        norm = normalized_member_name(member.name)
        if norm == ARCHIVE_MANIFEST_NAME:
            continue
        if norm in seen_regular:
            raise ImportErrorSafe(f"archive-manifest.json 校验发现重复普通成员：{norm}")
        seen_regular.add(norm)
        if norm not in expected:
            raise ImportErrorSafe(f"archive-manifest.json 未记录普通成员（疑似被注入）：{norm}")
        exp_size, exp_sha = expected[norm]
        if member.size != exp_size:
            raise ImportErrorSafe(f"archive-manifest.json 成员字节数不匹配（疑似截断或篡改）：{norm}")
        expanded_total += member.size
        if expanded_total > max_bytes:
            raise ImportErrorSafe(f"归档展开总大小超过限制：{expanded_total} > {max_bytes}")
        stream = archive.extractfile(member)
        if stream is None:
            raise ImportErrorSafe(f"archive-manifest.json 无法读取普通成员：{norm}")
        hasher = hashlib.sha256()
        read_bytes = 0
        with stream:
            while chunk := stream.read(1024 * 1024):
                hasher.update(chunk)
                read_bytes += len(chunk)
        if read_bytes != exp_size or hasher.hexdigest() != exp_sha:
            raise ImportErrorSafe(f"archive-manifest.json SHA-256 校验失败（成员已损坏或被篡改）：{norm}")

    missing = sorted(set(expected) - seen_regular)
    if missing:
        raise ImportErrorSafe(f"archive-manifest.json 记录的成员在归档中缺失：{', '.join(missing)}")
    return manifest


def find_newer_non_project_files(
    members: list[tarfile.TarInfo], projects: set[str], root: Path,
) -> list[dict[str, Any]]:
    """Compare, but never extract, regular files outside DAY0 project trees."""
    newer: list[dict[str, Any]] = []
    root_resolved = root.resolve()
    for member in members:
        if not member.isfile():
            continue
        name = safe_non_project_name(member.name)
        if name is None or name == ARCHIVE_MANIFEST_NAME:
            continue
        parts = PurePosixPath(name).parts
        if parts[0] in {"runtime-tree", "service-snapshot"}:
            continue
        if (len(parts) >= 2 and parts[0] == "DAY0-Prepare"
                and parts[1] in projects):
            continue
        local = root.joinpath(*parts)
        try:
            local.resolve().relative_to(root_resolved)
        except (OSError, ValueError):
            continue
        if not local.is_file() or local.is_symlink():
            continue
        local_mtime = local.stat().st_mtime
        if member.mtime > local_mtime:
            newer.append({
                "path": name,
                "archive_mtime": datetime.fromtimestamp(member.mtime).astimezone().isoformat(),
                "local_mtime": datetime.fromtimestamp(local_mtime).astimezone().isoformat(),
            })
    return sorted(newer, key=lambda item: item["path"])


def unique_review_dir(root: Path, archive: Path) -> Path:
    label = re.sub(r"[^A-Za-z0-9._-]", "_", archive.name)
    for suffix in (".tar.gz", ".tgz", ".tar"):
        if label.casefold().endswith(suffix):
            label = label[:-len(suffix)]
            break
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    candidate = root / f"{label}-{stamp}"
    index = 1
    while candidate.exists():
        candidate = root / f"{label}-{stamp}_{index}"
        index += 1
    candidate.mkdir(parents=True, mode=0o700)
    candidate.chmod(0o700)
    return candidate


def safe_destination(root: Path, name: str) -> Path:
    destination = root.joinpath(*PurePosixPath(name).parts)
    try:
        destination.parent.resolve().relative_to(root.resolve())
    except ValueError as exc:
        raise ImportErrorSafe(f"提取目标越界：{name}") from exc
    return destination


def safe_extract(
    archive: tarfile.TarFile, chosen: list[tuple[tarfile.TarInfo, str]], root: Path,
) -> None:
    # Directories and regular files first; links last.  The new unique review
    # root guarantees that no pre-existing symlink can redirect writes.
    for member, name in chosen:
        if member.issym():
            continue
        destination = safe_destination(root, name)
        if member.isdir():
            destination.mkdir(parents=True, exist_ok=True, mode=0o700)
            destination.chmod(0o700)
            continue
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if destination.exists() or destination.is_symlink():
            raise ImportErrorSafe(f"提取时发现重复目标：{name}")
        source = archive.extractfile(member)
        if source is None:
            raise ImportErrorSafe(f"无法读取归档成员：{name}")
        with source, destination.open("xb") as output:
            shutil.copyfileobj(source, output, length=1024 * 1024)
        destination.chmod(0o600)
    for member, name in chosen:
        if not member.issym():
            continue
        destination = safe_destination(root, name)
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.path.lexists(destination):
            raise ImportErrorSafe(f"提取时发现重复链接目标：{name}")
        destination.symlink_to(member.linkname)


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def _optional_regular_digest(path: Path) -> tuple[str | None, str | None]:
    """Return one safe file digest plus an optional inspection error."""
    if not os.path.lexists(path):
        return None, None
    try:
        metadata = path.lstat()
    except OSError as exc:
        return None, str(exc)
    if path.is_symlink() or not path.is_file() or metadata.st_nlink != 1:
        return None, "不是单链接普通文件"
    try:
        return digest(path), None
    except OSError as exc:
        return None, str(exc)


def compare_project_global_authority(
    archive_project: Path, local_project: Path,
) -> dict[str, Any] | None:
    """Describe Mac/archive divergence and retain any legacy baseline evidence."""
    archive_global = archive_project / "01-global.yaml"
    local_global = local_project / "01-global.yaml"
    archive_sha256, archive_error = _optional_regular_digest(archive_global)
    local_sha256, local_error = _optional_regular_digest(local_global)
    if archive_sha256 is None and local_sha256 is None and not (
        archive_error or local_error
    ):
        return None

    baseline_path = archive_project / GLOBAL_SYNC_STATE
    baseline = None
    baseline_error = None
    if os.path.lexists(baseline_path):
        try:
            metadata = baseline_path.lstat()
            if (
                baseline_path.is_symlink()
                or not baseline_path.is_file()
                or metadata.st_nlink != 1
            ):
                raise ValueError("不是单链接普通文件")
            raw = baseline_path.read_text(encoding="ascii")
            if raw.endswith("\n"):
                raw = raw[:-1]
            if not SHA256_PATTERN.fullmatch(raw):
                raise ValueError("内容不是单个 SHA-256")
            baseline = raw
        except (OSError, UnicodeError, ValueError) as exc:
            baseline_error = str(exc)

    if archive_error or local_error or baseline_error:
        classification = "unsafe"
    elif archive_sha256 == local_sha256:
        classification = "identical"
    elif baseline is None:
        classification = "unbased-conflict"
    elif local_sha256 == baseline and archive_sha256 != baseline:
        classification = "remote-only"
    elif archive_sha256 == baseline and local_sha256 != baseline:
        classification = "local-only"
    else:
        classification = "diverged"
    return {
        "classification": classification,
        "local_sha256": local_sha256,
        "archive_sha256": archive_sha256,
        "sync_baseline_sha256": baseline,
        "local_error": local_error,
        "archive_error": archive_error,
        "sync_baseline_error": baseline_error,
    }


def sanitized_import_mode(mode: int, *, directory: bool = False) -> int:
    """Return a safe local mode derived from an archive member mode."""
    # Never import special bits or group/other write permission.  Keep useful
    # read/execute bits while guaranteeing that the local owner can manage the
    # newly imported entry.
    safe = int(mode) & 0o755
    return (safe | 0o700) if directory else (safe | 0o600)


def archive_member_modes(
    chosen: list[tuple[tarfile.TarInfo, str]],
) -> dict[str, int]:
    return {
        name: sanitized_import_mode(member.mode, directory=member.isdir())
        for member, name in chosen if member.isdir() or member.isfile()
    }


def merge_entry(source: Path, destination: Path, relative: str,
                report: dict[str, Any], member_modes: dict[str, int],
                archive_name: str) -> None:
    destination_exists = os.path.lexists(destination)
    if source.is_symlink():
        target = os.readlink(source)
        if not destination_exists:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.symlink_to(target)
            report["added"].append(relative)
        elif destination.is_symlink() and os.readlink(destination) == target:
            report["identical"].append(relative)
        else:
            report["conflicts"].append(relative)
        return
    if source.is_dir():
        if destination_exists and (destination.is_symlink() or not destination.is_dir()):
            report["conflicts"].append(relative + "/")
            return
        created = not destination_exists
        destination.mkdir(parents=True, exist_ok=True)
        if created:
            destination.chmod(member_modes.get(archive_name, 0o755))
        for child in sorted(source.iterdir(), key=lambda item: item.name):
            child_relative = f"{relative}/{child.name}" if relative else child.name
            child_archive_name = f"{archive_name}/{child.name}"
            merge_entry(
                child, destination / child.name, child_relative, report,
                member_modes, child_archive_name,
            )
        return
    if not source.is_file():
        report["errors"].append(f"unsupported local snapshot entry: {relative}")
        return
    if not destination_exists:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination, follow_symlinks=False)
        destination.chmod(member_modes.get(archive_name, 0o600))
        report["added"].append(relative)
    elif destination.is_file() and not destination.is_symlink() and digest(source) == digest(destination):
        report["identical"].append(relative)
    else:
        report["conflicts"].append(relative)


def merge_projects(
    review: Path, targets: dict[str, Path], report: dict[str, Any],
    member_modes: dict[str, int],
) -> None:
    for project, requested_target in targets.items():
        source = review / "DAY0-Prepare" / project
        # Revalidate immediately before the first destination write.  The
        # target mapping is recorded in the report and cannot silently drift
        # to another project between review and merge.
        destination = resolve_target_project(project, requested_target)
        if os.path.lexists(destination) and (
            destination.is_symlink() or not destination.is_dir()
        ):
            report["projects"][project]["errors"].append(
                f"local project path is not a real directory: {destination}"
            )
            continue
        destination_created = not os.path.lexists(destination)
        destination.mkdir(parents=True, exist_ok=True)
        if destination_created:
            destination.chmod(
                member_modes.get(f"DAY0-Prepare/{project}", 0o755)
            )
        master = destination / "02-devices_config.csv"
        new_master = not os.path.lexists(master)
        for child in sorted(source.iterdir(), key=lambda item: item.name):
            merge_entry(
                child, destination / child.name, child.name,
                report["projects"][project], member_modes,
                f"DAY0-Prepare/{project}/{child.name}",
            )
        if new_master and master.is_file() and not master.is_symlink():
            from inventory_subset import refresh_classifications, generated
            legacy = destination / "ib.csv"
            if legacy.is_file() and not generated(legacy) and legacy.resolve() != master.resolve():
                print(f"[WARN] {legacy} 为旧清单，正式 load 前请将手工范围移至操作目录")
                refresh_classifications(master, ("eth", "nvsw"))
            else:
                refresh_classifications(master)


def newest_complete_ztp_run(project: Path) -> str | None:
    output = project / "99-output-ztp"
    if not output.is_dir():
        return None
    candidates: list[tuple[float, str]] = []
    for run in output.iterdir():
        if not run.is_dir() or run.is_symlink() or run.name.startswith("."):
            continue
        report_path = run / "report.json"
        try:
            data = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict) or not isinstance(data.get("devices"), list):
            continue
        generated_at = str(data.get("generated_at") or "")
        try:
            timestamp = datetime.fromisoformat(
                generated_at.replace("Z", "+00:00")
            ).timestamp()
        except ValueError:
            timestamp = report_path.stat().st_mtime
        candidates.append((timestamp, run.name))
    return max(candidates)[1] if candidates else None


def post_import_actions(targets: dict[str, Path]) -> list[dict[str, str]]:
    actions: list[dict[str, str]] = []
    for project_name, project in targets.items():
        target = newest_complete_ztp_run(project)
        if target is None:
            continue
        output = project / "99-output-ztp"
        latest = output / "latest"
        current = os.readlink(latest) if latest.is_symlink() else ""
        if current == target:
            continue
        if os.path.lexists(latest) and not latest.is_symlink():
            actions.append({
                "project": project_name,
                "local_project": project.name,
                "target": target,
                "command": "",
                "reason": f"{latest} 不是软链接，请先人工检查",
            })
            continue
        switch_code = (
            "from pathlib import Path; "
            f"d=Path({str(output)!r}); "
            "t=d/'.latest.import'; "
            "t.unlink(missing_ok=True); "
            f"t.symlink_to({target!r}); "
            "t.replace(d/'latest')"
        )
        switch = f"python3 -c {shlex.quote(switch_code)}"
        regenerate = (
            f"python3 {shlex.quote(str(ROOT / 'monitor/generate-monitor-html.py'))}"
        )
        actions.append({
            "project": project_name,
            "local_project": project.name,
            "target": target,
            "command": f"{switch} && {regenerate}",
            "reason": (f"当前 latest={current or '（无）'}；如只需刷新页面，可在页面生成命令末尾加 "
                       "--no-p2p-convert，不重新生成 P2P 产物"),
        })
    return actions


def new_project_report() -> dict[str, Any]:
    return {
        "added": [], "identical": [], "conflicts": [], "errors": [],
        "global_sync": None,
    }


def write_report(review: Path, report: dict[str, Any]) -> None:
    (review / "import-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# Package import report", "", f"- Archive: `{report['archive']}`",
        f"- Review snapshot: `{review}`", f"- Mode: `{report['mode']}`", "",
    ]
    newer_non_project = report.get("newer_non_project_files", [])
    lines += [
        "## Non-project files", "",
        "- Imported or overwritten: 0",
        f"- Archive files newer than local: {len(newer_non_project)}", "",
    ]
    if newer_non_project:
        lines += [
            "| Path | Archive mtime | Local mtime |",
            "|---|---|---|",
        ]
        lines += [
            f"| `{item['path']}` | {item['archive_mtime']} | {item['local_mtime']} |"
            for item in newer_non_project
        ]
        lines.append("")
    mismatches = report.get("target_name_mismatches", [])
    if mismatches:
        lines += ["## Project-name confirmation", "",
                  "The archive source and local target names differ.", ""]
        lines += [
            f"- `{item['source_project']}` → `{item['target_project']}` "
            f"(`{item['target_path']}`)"
            for item in mismatches
        ]
        lines.append("")
    actions = report.get("post_import_actions", [])
    if actions:
        lines += ["## Suggested post-import actions", ""]
        for action in actions:
            display = action["project"]
            if action.get("local_project") != action["project"]:
                display += f" → {action['local_project']}"
            lines += [
                f"### {display}", "",
                f"- Suggested ZTP latest: `{action['target']}`",
                f"- Reason: {action['reason']}", "",
            ]
            if action.get("command"):
                lines += ["```bash", action["command"], "```", ""]
    for project, result in report["projects"].items():
        target = report.get("project_targets", {}).get(project, "")
        lines += [f"## {project}", "",
                  f"- Local target: `{target}`",
                  f"- Added: {len(result['added'])}",
                  f"- Identical: {len(result['identical'])}",
                  f"- Conflicts (not overwritten): {len(result['conflicts'])}",
                  f"- Errors: {len(result['errors'])}", ""]
        comparison = result.get("global_sync")
        if comparison is not None:
            lines += [
                "### 01-global.yaml comparison", "",
                f"- Classification: `{comparison['classification']}`",
                f"- Mac/local SHA-256: `{comparison['local_sha256'] or '<missing>'}`",
                f"- VM/archive SHA-256: `{comparison['archive_sha256'] or '<missing>'}`",
                "- Legacy sync baseline SHA-256 (forensics only): "
                f"`{comparison['sync_baseline_sha256'] or '<missing>'}`",
                "- Existing Mac files are never overwritten by import.", "",
            ]
        if result["conflicts"]:
            lines += ["### Conflicts", ""] + [f"- `{item}`" for item in result["conflicts"]] + [""]
        if result["errors"]:
            lines += ["### Errors", ""] + [f"- {item}" for item in result["errors"]] + [""]
    (review / "import-report.md").write_text("\n".join(lines), encoding="utf-8")


def _fd_digest(descriptor: int) -> str:
    os.lseek(descriptor, 0, os.SEEK_SET)
    result = hashlib.sha256()
    while True:
        block = os.read(descriptor, 4 * 1024 * 1024)
        if not block:
            break
        result.update(block)
    return result.hexdigest()


def _stat_identity(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
        value.st_uid, value.st_gid, value.st_size,
        value.st_mtime_ns, value.st_ctime_ns,
    )


@contextmanager
def stable_tar_archive(path: Path):
    """Open one single-link archive without following a terminal symlink."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ImportErrorSafe("归档必须是 single-link 普通文件")
        first_sha256 = _fd_digest(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            with tarfile.open(fileobj=stream, mode="r:*") as archive:
                yield archive, first_sha256
        after = os.fstat(descriptor)
        second_sha256 = _fd_digest(descriptor)
        final = os.fstat(descriptor)
        if (
            _stat_identity(before) != _stat_identity(after)
            or _stat_identity(after) != _stat_identity(final)
            or first_sha256 != second_sha256
        ):
            raise ImportErrorSafe("归档在验证期间发生变化")
    finally:
        os.close(descriptor)


def _json_object(payload: bytes, label: str) -> dict[str, Any]:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ImportErrorSafe(f"{label} 包含重复 JSON key：{key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8"), object_pairs_hook=reject_duplicates,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ImportErrorSafe(f"{label} 不是有效 UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise ImportErrorSafe(f"{label} 顶层必须是 JSON object")
    return value


def main(argv: list[str] | None = None) -> int:
    review: Path | None = None
    try:
        args = parse_args(argv)
        try:
            import exec_trace as _exec_trace
            _exec_trace.activate_for_script_cli(
                __file__,
                argv,
                project_hint=getattr(args, "project", None),
                http_root=ROOT,
            )
        except Exception:
            pass
        archive_path = args.archive.expanduser().resolve()
        if not archive_path.is_file():
            raise ImportErrorSafe(f"归档不存在：{archive_path}")
        if not archive_path.name.casefold().endswith((".tar", ".tar.gz", ".tgz")):
            raise ImportErrorSafe("只支持 .tar、.tar.gz 或 .tgz 归档")
        if args.max_expanded_gib <= 0:
            raise ImportErrorSafe("--max-expanded-gib 必须大于 0")
        review_root = args.review_root.expanduser().resolve()
        review_root.mkdir(parents=True, exist_ok=True)
        with stable_tar_archive(archive_path) as (archive, _archive_sha256):
            members = archive.getmembers()
            for member in members:
                parts = tuple(part for part in PurePosixPath(member.name).parts if part != ".")
                if "http-ztp-finished" in parts:
                    raise ImportErrorSafe(
                        "V3 http-ztp-finished 归档格式已随 REQ27 退役；请使用 tools/tar-for-download.py 生成的标准 download 归档"
                    )
            manifest_info = verify_download_archive_manifest(
                archive, members, int(args.max_expanded_gib * 1024 ** 3),
            )
            available = project_names(members)
            selected = select_projects(available)
            targets = {
                name: resolve_target_project(name, args.project)
                for name in selected
            }
            newer_non_project = find_newer_non_project_files(
                members, set(available), ROOT,
            )
            chosen = validate_members(
                members, selected, int(args.max_expanded_gib * 1024 ** 3)
            )
            member_modes = archive_member_modes(chosen)
            review = unique_review_dir(review_root, archive_path)
            try:
                safe_extract(archive, chosen, review)
            except BaseException:
                shutil.rmtree(review, ignore_errors=True)
                review = None
                raise
        report: dict[str, Any] = {
            "schema_version": 5,
            "archive": str(archive_path),
            "review": str(review),
            "mode": "review-only" if args.review_only else "merge-new-only",
            "archive_manifest_verified": manifest_info is not None,
            "services_stopped_before_archive": (
                manifest_info.get("services_stopped_before_archive")
                if manifest_info is not None else None
            ),
            "newer_non_project_files": newer_non_project,
            "project_targets": {
                name: str(target) for name, target in targets.items()
            },
            "target_name_mismatches": target_name_mismatches(targets),
            "projects": {name: new_project_report() for name in selected},
        }
        for name, target in targets.items():
            report["projects"][name]["global_sync"] = (
                compare_project_global_authority(
                    review / "DAY0-Prepare" / name, target,
                )
            )
        proceed = True
        if not args.review_only:
            proceed = confirm_mismatched_targets(
                report["target_name_mismatches"], assume_yes=args.yes,
            )
        elif report["target_name_mismatches"]:
            for item in report["target_name_mismatches"]:
                print(
                    "[WARN] review-only 发现源/目标项目名不一致："
                    f"{item['source_project']} -> {item['target_project']}"
                )
        if not args.review_only and proceed:
            merge_projects(review, targets, report, member_modes)
            report["post_import_actions"] = post_import_actions(targets)
        else:
            report["post_import_actions"] = []
            if not args.review_only:
                report["mode"] = "review-only-declined"
        write_report(review, report)
        print(f"[OK] 安全审核快照：{review}")
        for project, result in report["projects"].items():
            print(f"[TARGET] {project} -> {report['project_targets'][project]}")
            print(
                f"[RESULT] {project}: added={len(result['added'])}, "
                f"identical={len(result['identical'])}, "
                f"conflicts={len(result['conflicts'])}, errors={len(result['errors'])}"
            )
            comparison = result.get("global_sync")
            if comparison and comparison["classification"] == "remote-only":
                print(
                    "[WARN] 01-global.yaml：VM/归档端单边修改；"
                    "Mac 本地版本保持不变，请先审核两个 SHA-256"
                )
            elif comparison and comparison["classification"] in {
                "diverged", "unbased-conflict", "unsafe",
            }:
                print(
                    "[WARN] 01-global.yaml 权威来源无法自动判定；"
                    "Mac 本地版本保持不变，请查看 import-report"
                )
        print(f"[OK] 导入报告：{review / 'import-report.md'}")
        if newer_non_project:
            print(
                f"[WARN] 归档中有 {len(newer_non_project)} 个非项目文件比本地新；"
                "这些文件未导入，请查看报告"
            )
        else:
            print("[INFO] 未发现比本地更新的非项目文件")
        for action in report["post_import_actions"]:
            if action.get("command"):
                print(
                    f"[NEXT] {action['project']} 可切换 ZTP latest → "
                    f"{action['target']}（{action['reason']}）"
                )
                print(f"       {action['command']}")
            else:
                print(f"[WARN] {action['project']}: {action['reason']}")
        if args.review_only:
            print("[INFO] review-only：本地 DAY0 项目未修改")
        elif not proceed:
            print("[INFO] 用户未确认跨项目名称导入；本地 DAY0 项目未修改")
        elif any(item["conflicts"] for item in report["projects"].values()):
            print("[WARN] 存在冲突；本地文件均未覆盖，请在审核快照中比较后手工处理")
        else:
            print("[OK] 新文件已安全合并，没有覆盖任何本地文件")
        if not args.review_only and proceed:
            added_total = sum(
                len(item["added"]) for item in report["projects"].values()
            )
            identical_total = sum(
                len(item["identical"]) for item in report["projects"].values()
            )
            conflict_total = sum(
                len(item["conflicts"]) for item in report["projects"].values()
            )
            error_total = sum(
                len(item["errors"]) for item in report["projects"].values()
            )
            print("[SUMMARY] 导入结果")
            print(f"新文件：{added_total} 个，已经导入。")
            print(f"相同文件：{identical_total} 个，跳过。")
            print(
                f"冲突文件：{conflict_total} 个，"
                "保留本地版本，没有覆盖。"
            )
            if error_total:
                print(f"错误：{error_total} 个，请查看导入报告。")
        return 0
    except (OSError, EOFError, ImportErrorSafe, tarfile.TarError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        if review is not None:
            print(f"[INFO] 未完成的审核目录保留用于排查：{review}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
