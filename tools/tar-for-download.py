#!/usr/bin/env python3
"""Package management-server project data for downloading and safekeeping.

The safe default archives only the selected DAY0 project's data, including its
inputs, 99-output-* tree, logs, backups and large files, but excluding README files.
Historical result symlinks are retained, while rebuildable 99-output-*/latest links are omitted. Use
--all-day0 for every DAY0 project, or --full-workspace for the legacy workspace
archive containing common source trees as well.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import os
from pathlib import Path, PurePosixPath
import secrets
import stat
import sys
import tarfile

# Resolve the shared implementation relative to this command, not the caller's
# current directory or import path.  This also keeps file-based imports used by
# tests and higher-level tooling working.
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import operator_identity
import _package_common as package_core

ROOT = operator_identity.resolve_http_root(__file__)


HELP_EPILOG = """
操作步骤：
  1. 登录管理服务器并进入代码树根目录（如 ~/http 或 /srv/http-ztp）。
  2. 推荐直接把项目目录作为位置参数（也保留 -p/--project）。默认归档只包含
     该项目目录，不包含公共 load.py、infra、
     ztp、monitor 或 tools 源代码，因此下载到本地后不会覆盖本地代码。
  3. 项目包完整保留规划输入、99-output-*、ZTP 状态、历史监控、备份、
     大文件和历史结果内部软连接，不做文件大小过滤。README 文档、macOS 元数据、旧 old/staging、
     已下载/上传的传输归档和管理服务器 key marker 不属于项目数据，会被排除。
     Native load 的调用回执（项目的 99-output-ztp/load-records/）只留在管理服务器，不包含在任何下载包中。各 99-output-* 下
     可重建的 latest 链接不打包，避免运行中切换造成归档断链；import 会在本地
     给出切换最新完整 ZTP 报告的命令。由 load 注入的
     管理服务器公钥例外：归档内只保留同名空占位文件。
  4. 需要保存 DAY0-Prepare 下所有项目时使用 --all-day0。
  5. 只有完整迁移管理服务器时才使用 --full-workspace；此模式会包含公共
     源代码，并可通过 include 参数加入共享 image/apps/firmware，但仍排除所有 README。
  6. 脚本在输出目录先写临时文件并重新打开验证，成功后原子替换，
     最终归档权限为 0600（经 sudo 执行时自动移交发起操作员属主以便 SCP 下载），并打印路径、大小和 SHA-256。归档可能包含项目凭据、内部
     配置和日志，因此只应放在受控的管理服务器上，不得写入 Web 发布目录。
  7. 回到本地通过 SCP 下载，始终先解压到新目录查看。

常用示例：
  # 推荐：只打包当前 AIR 项目的全部数据
  cd ~/http
  python3 tools/tar-for-download.py DAY0-Prepare/2099-example-site/

  # 兼容旧写法
  python3 tools/tar-for-download.py -p 2099-example-site

  # 打包 DAY0-Prepare 下所有项目，但不包含公共工作区代码
  python3 tools/tar-for-download.py --all-day0 --force

  # 完整迁移工作区，并包含共享镜像/APT/固件
  python3 tools/tar-for-download.py --full-workspace \\
    -p 2099-example-site \\
    --include-images --include-apps --include-firmware

从本地下载：
  scp -P 21018 \\
    ubuntu@ztp-admin.example:/tmp/*-download.tar.gz \\
    .

安全解压：
  review_dir=~/Downloads/air-project-review
  mkdir -p "$review_dir"
  tar -xzf <下载的归档.tar.gz> -C "$review_dir"

权限与容量提示：
  * 请使用能读取目标项目全部文件的用户运行，通常是 root。
  * 打包前使用 df -h /tmp 检查空间。
  * 输出必须位于待打包 DAY0 目录之外，防止归档包含自身。
  * 输出文件已存在时不会覆盖，除非明确使用 --force。
"""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--all-day0", action="store_true",
        help="完整打包 DAY0-Prepare，但不包含公共工作区代码",
    )
    scope.add_argument(
        "--full-workspace", action="store_true",
        help="使用兼容模式打包工作区公共代码和 DAY0-Prepare",
    )
    parser.add_argument(
        "project_folder", nargs="?", metavar="PROJECT",
        help=("PROJECT 项目名或项目目录，例如 "
              "DAY0-Prepare/2099-example-site/"),
    )
    parser.add_argument(
        "-p", "--project",
        help="位置 PROJECT 的兼容写法；未指定时尝试读取活动项目",
    )
    parser.add_argument(
        "-o", "--output", type=Path,
        help="归档路径（默认根据范围和时间生成在 /tmp）",
    )
    parser.add_argument("--include-images", action="store_true",
                        help="仅 full-workspace：包含共享 image/ 和 ztp/image/")
    parser.add_argument("--include-apps", action="store_true",
                        help="仅 full-workspace：包含共享离线 APT apps/")
    parser.add_argument("--include-firmware", action="store_true",
                        help="仅 full-workspace：包含共享 firmware/")
    parser.add_argument(
        "--max-file-size-mib", type=int, default=package_core.DEFAULT_MAX_FILE_MIB,
        help="仅 full-workspace：限制 DAY0 之外的其他大文件（默认 50）",
    )
    parser.add_argument("--force", action="store_true", help="覆盖已有输出归档")
    args = parser.parse_args(argv)
    if args.project and args.project_folder:
        parser.error("PROJECT 位置参数与 -p/--project 不能同时使用")
    args.project = args.project or args.project_folder
    del args.project_folder
    return args


def default_output(label: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = "".join(char if char.isalnum() or char in "._-" else "_" for char in label)
    return Path("/tmp") / f"{safe}-{stamp}-download.tar.gz"


def resolve_output(value: Path | None, label: str, source: Path, *, force: bool) -> Path:
    raw_output = (value or default_output(label)).expanduser()
    if not raw_output.is_absolute():
        raw_output = Path.cwd() / raw_output
    output = raw_output.parent.resolve() / raw_output.name
    try:
        output.relative_to(source.resolve())
    except ValueError:
        pass
    else:
        raise ValueError(f"输出归档不能位于待打包目录内：{output}")
    if output.is_symlink():
        raise ValueError(f"输出归档不能是软链接：{output}")
    if output.exists():
        if not force:
            raise FileExistsError(f"输出已存在；确认后使用 --force：{output}")
        if not output.is_file():
            raise ValueError(f"--force 只能替换普通归档文件：{output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    return output


def create_day0_archive(args: argparse.Namespace) -> Path:
    project = None if args.all_day0 else package_core.resolve_project(args.project, archival=True)
    if args.all_day0:
        sources = package_core.archive_project_directories()
        if not sources:
            raise ValueError("DAY0-Prepare 下没有可归档的项目")
    else:
        assert project is not None
        sources = [project]
    missing_core = {
        item: package_core.missing_archive_project_core(item) for item in sources
    }
    source = package_core.DAY0 if args.all_day0 else sources[0]
    label = "DAY0-Prepare-all" if args.all_day0 else project.name
    output_label = "DAY0-Prepare-all" if args.all_day0 else project.name
    output = resolve_output(args.output, output_label, source, force=args.force)

    directory_flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                       | getattr(os, "O_NOFOLLOW", 0)
                       | getattr(os, "O_CLOEXEC", 0))
    if not getattr(os, "O_DIRECTORY", 0) or not getattr(os, "O_NOFOLLOW", 0):
        raise ValueError("输出目录不能被安全绑定")
    temporary_name = f".{label}-{secrets.token_hex(12)}.tar.gz"
    descriptor = None
    published_size = None
    published_sha256 = None
    projects_for_keys = sources
    managed_pubkey_set = package_core.managed_pubkey_paths(projects_for_keys)
    managed_names = {
        (Path("DAY0-Prepare") / path.relative_to(package_core.DAY0)).as_posix()
        for path in managed_pubkey_set
    }
    rehydration_limits_by_project: dict[str, tuple[tuple[str, str], ...]] = {}

    omitted: dict[str, int] = {}

    def omit(reason: str) -> None:
        omitted[reason] = omitted.get(reason, 0) + 1

    def sanitize_project_archive(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        name = info.name.removeprefix("./")
        path = PurePosixPath(name)
        if package_core.is_project_load_record(path):
            omit("private native load records")
            return None
        shared_reason = package_core.transfer_exclude_reason(path)
        if shared_reason:
            omit(shared_reason)
            return None
        if name in managed_names:
            omit("management-server public key")
            return None
        parts = path.parts
        if len(parts) >= 3 and parts[0] == "DAY0-Prepare":
            entry_class = package_core.classify_project_entry(
                PurePosixPath(*parts[2:])
            )
            if entry_class in {
                "metadata", "legacy", "runtime-security", "transport-artifact",
                "finished project history link",
            }:
                omit(entry_class)
                return None
        if (info.issym() and parts and parts[-1] == "latest"
                and any(part.startswith("99-output-") for part in parts)):
            omit("rebuildable latest link")
            return None
        return info

    parent_fd = os.open(output.parent, directory_flags)
    try:
        parent = os.fstat(parent_fd)
        visible = output.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode)
                or (parent.st_dev, parent.st_ino) != (visible.st_dev, visible.st_ino)):
            raise ValueError("输出目录身份已变化")
        descriptor = os.open(
            temporary_name,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            | getattr(os, "O_CLOEXEC", 0),
            0o600, dir_fd=parent_fd,
        )
        with os.fdopen(os.dup(descriptor), "wb") as stream, tarfile.open(
            fileobj=stream, mode="w:gz", dereference=False,
        ) as archive:
            if args.all_day0:
                archive.add(package_core.DAY0, arcname="DAY0-Prepare", recursive=False)
                for item in sources:
                    archive.add(
                        item, arcname=f"DAY0-Prepare/{item.name}", recursive=True,
                        filter=sanitize_project_archive,
                    )
            else:
                for item in sources:
                    archive.add(
                        item, arcname=f"DAY0-Prepare/{item.name}", recursive=True,
                        filter=sanitize_project_archive,
                    )
            for name in sorted(managed_names):
                placeholder = tarfile.TarInfo(name)
                placeholder.mode = 0o644
                placeholder.mtime = int(datetime.now().timestamp())
                placeholder.size = 0
                archive.addfile(placeholder)
        os.fsync(descriptor)
        stage = os.fstat(descriptor)
        named_stage = os.stat(temporary_name, dir_fd=parent_fd, follow_symlinks=False)
        if (not stat.S_ISREG(stage.st_mode) or stage.st_nlink != 1
                or (stage.st_dev, stage.st_ino) != (named_stage.st_dev, named_stage.st_ino)):
            raise ValueError("临时归档身份已变化")
        os.lseek(descriptor, 0, os.SEEK_SET)
        with os.fdopen(os.dup(descriptor), "rb") as stream, tarfile.open(
            fileobj=stream, mode="r:gz",
        ) as archive:
            reopened_members = archive.getmembers()
            names = {member.name for member in reopened_members}
            required = {
                f"DAY0-Prepare/{item.name}/{name}"
                for item, absent in missing_core.items()
                for name in package_core.ARCHIVAL_CORE_INPUTS
                if name not in absent
            }
            missing = sorted(required - names)
            if missing:
                raise RuntimeError(f"归档验证缺少：{', '.join(missing)}")
            rehydration_limits_by_project = package_core.inspect_archive_rehydration_limits(
                reopened_members, [item.name for item in sources]
            )
        visible = output.parent.lstat()
        if (visible.st_dev, visible.st_ino) != (parent.st_dev, parent.st_ino):
            raise ValueError("输出目录在归档校验后发生变化")
        package_core.chown_staged_download_to_sudo_invoker(descriptor)
        os.fchmod(descriptor, 0o600)
        os.fsync(descriptor)
        before_hash = os.fstat(descriptor)
        published_size = before_hash.st_size
        os.lseek(descriptor, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 1024 * 1024):
            digest.update(chunk)
        published_sha256 = digest.hexdigest()
        after_hash = os.fstat(descriptor)
        named_stage = os.stat(temporary_name, dir_fd=parent_fd, follow_symlinks=False)
        identity = lambda entry: (
            entry.st_dev, entry.st_ino, entry.st_mode, entry.st_nlink,
            entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns,
        )
        if (after_hash.st_nlink != 1 or identity(before_hash) != identity(after_hash)
                or identity(after_hash) != identity(named_stage)):
            raise ValueError("临时归档身份已变化")
        for item, absent in missing_core.items():
            if package_core.missing_archive_project_core(item) != absent:
                raise ValueError(f"历史项目核心文件在发布前发生变化：{item}")
        if args.force:
            try:
                existing = os.stat(output.name, dir_fd=parent_fd,
                                   follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISREG(existing.st_mode):
                    raise ValueError("--force 只能替换普通归档文件")
            os.replace(temporary_name, output.name,
                       src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        else:
            # linkat is atomic no-replace: a new file cannot silently replace
            # an output created after resolve_output checked the path.
            os.link(temporary_name, output.name,
                    src_dir_fd=parent_fd, dst_dir_fd=parent_fd,
                    follow_symlinks=False)
            os.unlink(temporary_name, dir_fd=parent_fd)
        os.fsync(parent_fd)
        visible = output.parent.lstat()
        if (visible.st_dev, visible.st_ino) != (parent.st_dev, parent.st_ino):
            raise ValueError("输出目录在发布后发生变化")
    finally:
        if descriptor is not None:
            try:
                named_stage = os.stat(temporary_name, dir_fd=parent_fd,
                                      follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                stage = os.fstat(descriptor)
                if (stage.st_dev, stage.st_ino) == (named_stage.st_dev, named_stage.st_ino):
                    os.unlink(temporary_name, dir_fd=parent_fd)
            os.close(descriptor)
        os.close(parent_fd)

    scope_text = "all DAY0 projects" if args.all_day0 else ", ".join(map(str, sources))
    print(f"[OK] Archive scope    : {scope_text}")
    print(f"[OK] Archive          : {output}")
    source_size = sum(package_core.directory_size(item) for item in sources)
    print(f"[OK] Source size      : {package_core.human_size(source_size)}")
    print(f"[OK] Archive size     : {package_core.human_size(published_size)}")
    print(f"[OK] SHA-256          : {published_sha256}")
    print(f"[OK] Omitted entries  : {sum(omitted.values())}")
    for reason, count in sorted(omitted.items()):
        print(f"     {reason:<32} {count}")
    print("[NON-DEPLOYABLE] 历史下载归档不含部署授权文件；不可用作 upload/deploy。")
    for item, absent in sorted(missing_core.items()):
        if absent:
            print(f"[NON-DEPLOYABLE] {item.name} 缺失核心文件：{', '.join(absent)}")
        for notice in package_core.format_archive_rehydration_notices(
            item,
            missing_core=absent,
            rehydrate_issues=rehydration_limits_by_project.get(item.name, ()),
        ):
            print(notice)
    return output


def validate_scope_options(args: argparse.Namespace) -> None:
    include_requested = args.include_images or args.include_apps or args.include_firmware
    if include_requested and not args.full_workspace:
        raise ValueError("include-images/apps/firmware 仅能与 --full-workspace 一起使用")
    if args.all_day0 and args.project:
        raise ValueError("--all-day0 不需要 --project；请删除 --project")


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        validate_scope_options(args)
        if args.full_workspace:
            if args.output is None:
                args.output = default_output("http-air-full-workspace")
            package_core.create_package(
                args, day0_all=True, artifact_kind="download",
            )
        else:
            create_day0_archive(args)
        return 0
    except (OSError, ValueError, RuntimeError, tarfile.TarError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
