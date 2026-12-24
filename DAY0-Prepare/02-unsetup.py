#!/usr/bin/env python3
"""撤销当前激活的项目：删除指针 DAY0-Prepare/activate-project；树里的链接保留，悬空表示没有激活的项目，再 setup 一次就恢复。

依据 R-016 §4.4 和 Q7。除指针外只删除（O14）：
  - ztp/.setup_manifest；
  - 4 个公钥目录里逐把公钥的链接（只删链接，目录里的普通文件不动）；
  - ztp/optimize/*-sample/* 的链接；
  - 旧版 setup 留下的 4 条 ztp 旧名：99-output-ib、99-output-nvl、99-output-published、AIR/output-p2p，
    以及 RETIRED_SETUP_LINKS（monitor/99-output-ufm 与已退役的 tools/*/99-output-*；位置上是真实文件或目录时报错、保留，其余照常进行，以 1 退出）。
撤销配置权威按指针所指的项目做；bringup 输出链接仅解绑/移除链接，绝不删除项目 99-output-bringup 历史记录（BU0.5）；
旧 --auto crontab 清理分支已随 O11 退役。
操作员是指针所指项目目录或代码树根目录的属主（I-006 / .18 K4）：开头打印一行身份说明。以 root 运行而身份核对不通过时
（别的用户经 sudo、sudo 发起人无效、经 sudo 而项目属主在 passwd 里查不到），拿到部署锁之后、停 monitor 之前以 1 退出，
什么都不动（--dry-run 同样）；root 直接登录而项目属主在 passwd 里查不到时打一条 WARN，照常继续。非 root 运行只多一行身份说明；
Docker（supervisor 后端）不判身份。

用法：
  python3 02-unsetup.py              # 撤销当前激活的项目
  python3 02-unsetup.py -y           # 自动删除，不询问
  python3 02-unsetup.py --dry-run    # 只显示，不实际删除
  python3 02-unsetup.py <项目>       # 只有当前激活的正是这个项目时才执行；激活的是别的项目时以 1 退出，
                                     # 没有激活的项目时以 0 退出，都不做任何改动
"""

import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import glob
import sys

HERE          = os.path.dirname(os.path.realpath(__file__))
TOOLS_DIR     = os.path.normpath(os.path.join(HERE, "..", "tools"))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)
import operator_identity
import cli_args
HTTP_BASE     = os.fspath(operator_identity.resolve_http_root(__file__))
ZTP           = os.path.join(HTTP_BASE, "ztp")
MANIFEST_FILE = os.path.join(ZTP, ".setup_manifest")
if HTTP_BASE not in sys.path:
    sys.path.insert(0, HTTP_BASE)
from ztp.tools import config_sync_authority
from deployment_lock import DeploymentLockError, deployment_lock
from project_contract import (
    ACTIVE_PROJECT_POINTER, RETIRED_SETUP_LINKS, ActiveProjectPointerError, active_project_dir,
    PROJECT_FILES_LINK_DIRS, PROJECT_FILES_LINK_NAME,
    infra_log_root_lock, managed_infra_log_project, pointer_link_target, setup_dynamic_link_patterns,
)
from ztp_service_runtime import RUNTIME_BACKEND_ENV, RuntimeContractError, stop_native_ztp_monitors

_AUTO_YES = False
_DRY_RUN  = False
_PREFLIGHT_CONFIRMED = False
_REAL_OS_GETEUID = os.geteuid
_REAL_OS_LCHOWN = os.lchown
_SCRIPT_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

RESET  = "\033[0m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"
RED    = "\033[31m"
CYAN   = "\033[36m"


def _c(color, text):
    return f"{color}{text}{RESET}"


def _inside(path, root):
    """path 是否位于 root 内（使用规范化绝对路径，不跟随末端链接）。"""
    path_abs = os.path.abspath(path)
    root_abs = os.path.abspath(root)
    return path_abs == root_abs or path_abs.startswith(root_abs + os.sep)


# O14 (owner 2026-11-07 「同意你的建议。」 via http dev): names older setups created, relative to ztp/.
LEGACY_ZTP_LINKS = (
    "config/nvos/template/99-output-ib",
    "config/nvos/template/99-output-nvl",
    "config/nvos/template/99-output-published",
    "config/cumulus/template/AIR/output-p2p",
)


def _known_ztp_project_links():
    """ztp/ 下要删除的链接（O14 + REQ19）：4 条旧名、ztp/*/project-files，以及规格表动态一节在 ztp/ 下的逐个链接。

    规格表里的固定链接不在其中：unsetup 保留它们，悬空即「没有激活的项目」（Q7）。
    """
    paths = [os.path.join(ZTP, rel) for rel in LEGACY_ZTP_LINKS]
    paths.extend(
        os.path.join(ZTP, link_dir[len("ztp/"):], PROJECT_FILES_LINK_NAME)
        for link_dir in PROJECT_FILES_LINK_DIRS
        if link_dir.startswith("ztp/")
    )
    for pattern in setup_dynamic_link_patterns():
        if pattern.startswith("ztp/"):
            paths.extend(glob.glob(os.path.join(ZTP, pattern[len("ztp/"):])))
    return [path for path in sorted(set(paths)) if os.path.islink(path)]


def _known_workspace_links():
    """ztp/ 之外要删除的链接（O14 / BU0.5 / REQ19）：规格表动态一节的逐把公钥链接、已退役的 RETIRED_SETUP_LINKS、
    PROJECT_FILES_LINK_DIRS 下的 project-files 软链接，以及非指针形式的遗留 infiniband/bringup/99-output-bringup 直连符号链接（不删历史目录）。"""
    paths = [os.path.join(HTTP_BASE, name) for name in RETIRED_SETUP_LINKS]
    paths.extend(
        os.path.join(HTTP_BASE, link_dir, PROJECT_FILES_LINK_NAME)
        for link_dir in PROJECT_FILES_LINK_DIRS
        if not link_dir.startswith("ztp/")
    )
    for pattern in setup_dynamic_link_patterns():
        if not pattern.startswith("ztp/"):
            paths.extend(glob.glob(os.path.join(HTTP_BASE, pattern)))
    bringup_rel = "infiniband/bringup/99-output-bringup"
    bringup_link = os.path.join(HTTP_BASE, bringup_rel)
    if (
        os.path.islink(bringup_link)
        and os.readlink(bringup_link) != pointer_link_target(bringup_rel, "99-output-bringup")
    ):
        paths.append(bringup_link)
    return [path for path in sorted(set(paths)) if os.path.islink(path)]


def _normalize_candidate_project_path(raw):
    path = raw
    if not os.path.isabs(path):
        here_name = os.path.basename(HERE)
        if path.startswith(here_name + os.sep) or path.startswith(here_name + "/"):
            path = path[len(here_name) + 1:]
        path = os.path.join(HERE, path)
    return os.path.realpath(path)


def _resolve_project(project):
    if not project:
        return None
    path = _normalize_candidate_project_path(project)
    if not os.path.isdir(path):
        print(_c(RED, f"[ERROR] 项目目录不存在：{path}"))
        sys.exit(1)
    if not _inside(path, HERE):
        print(_c(RED, f"[ERROR] 项目目录必须位于 {HERE} 内：{path}"))
        sys.exit(1)
    return path


def _check_active_project_filter(args, active_project):
    """Return None when allowed to proceed, or exit status 0/1 before stopping any monitor (FB3-03)."""
    expect_arg = getattr(args, "expect_project", None)
    pos_arg = getattr(args, "project", None)
    if expect_arg:
        cand = _normalize_candidate_project_path(expect_arg)
        shown_name = os.path.basename(cand) or expect_arg
        if active_project is None:
            print(_c(
                RED,
                f"[ERROR] 当前没有激活的项目（{ACTIVE_PROJECT_POINTER} 不存在），"
                f"与 --expect-project 要求的 {shown_name} 不一致；unsetup 未做任何改动",
            ))
            return 1
        if not os.path.isdir(cand) or not _inside(cand, HERE) or os.fspath(active_project) != cand:
            print(_c(
                RED,
                f"[ERROR] 当前激活的项目是 {active_project.name}，不是 {shown_name}；unsetup 未做任何改动",
            ))
            return 1
        return None

    if pos_arg:
        cand = _normalize_candidate_project_path(pos_arg)
        if not os.path.isdir(cand):
            print(_c(RED, f"[ERROR] 项目目录不存在：{cand}"))
            return 1
        if not _inside(cand, HERE):
            print(_c(RED, f"[ERROR] 项目目录必须位于 {HERE} 内：{cand}"))
            return 1
        name = os.path.basename(cand)
        if active_project is None:
            print(_c(YELLOW, f"[INFO] 没有激活的项目（{ACTIVE_PROJECT_POINTER} 不存在），{name} 未激活；无需操作"))
            return 0
        if os.fspath(active_project) != cand:
            print(_c(RED, f"[ERROR] 当前激活的项目是 {active_project.name}，不是 {name}；unsetup 未做任何改动"))
            return 1
    return None


def _parse_args(argv=None):
    parser = cli_args.create_parser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "project",
        nargs="?",
        help=(
            "可选位置项目名或目录路径；只有当前激活的正是该 DAY0 项目时才执行，无激活项目时以 0 退出。"
            "取值格式：DAY0 项目名或路径。默认卸载当前激活项目。约束：与 --expect-project 互斥。"
        ),
    )
    cli_args.add_expect_project_arg(parser)
    cli_args.add_yes_arg(parser)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅显示将删除的链接，不停止监控进程也不实际删除任何链接。取值格式：布尔开关。默认关闭。约束：只读预览。",
    )
    args = parser.parse_args(argv)
    if args.project is not None and args.expect_project is not None:
        parser.error("位置参数 project 与 --expect-project 不能同时指定")
    return args


def _restore_deleted_links(deleted):
    failures = []
    for index, (path, target) in enumerate(reversed(deleted)):
        temporary = os.path.join(
            os.path.dirname(path),
            f".{os.path.basename(path)}.unsetup-rollback.{os.getpid()}.{index}",
        )
        try:
            if os.path.lexists(path):
                raise OSError(f"回滚目标已被占用：{path}")
            if os.path.lexists(temporary):
                os.remove(temporary)
            os.symlink(target, temporary)
            os.replace(temporary, path)
        except OSError as exc:
            failures.append(str(exc))
        finally:
            if os.path.lexists(temporary):
                os.remove(temporary)
    return failures


def _withdraw_project_configuration_authorities(project):
    """Withdraw the authorities of the project the pointer selected (R-016 §4.4, R16-20)."""
    if _DRY_RUN or project is None:
        return
    current = os.path.realpath(project)
    if not _inside(current, HERE) or current == os.path.realpath(HERE):
        raise config_sync_authority.AuthorityError("teardown project authority is outside the project scope")
    for relative, method in (("manual-config-sync", False), ("configuration-methods", True)):
        config_sync_authority.withdraw_all(os.path.join(current, "99-output-ztp", relative), method=method)


def _unbind_monitor_publication_identity(operator=None):
    """R25-14: Advance monitor activation_epoch to state='unbound' under .summary-publish.lock and purge *.bin."""
    if _DRY_RUN:
        return
    mon_dir = Path(HTTP_BASE) / "monitor"
    cand_root = HTTP_BASE if (Path(HTTP_BASE) / "monitor/tools/domain_bundle_store.py").is_file() else _SCRIPT_REPO_ROOT
    if cand_root not in sys.path:
        sys.path.insert(0, cand_root)
    from monitor.tools import domain_bundle_store

    domain_bundle_store.activate_publication_identity(
        mon_dir,
        project=None,
        scope=None,
    )
    if operator is not None and hasattr(operator, "uid") and _REAL_OS_GETEUID() == 0:
        for rel_p in (
            Path("."),
            Path("data"),
            Path("status"),
            Path(".summary-publish.lock"),
            Path(".bundle-generations.json"),
            Path("data/summary.json"),
            Path("status/active-identity.json"),
            Path("monitor.html"),
        ):
            cand = mon_dir / rel_p
            if os.path.lexists(cand):
                try:
                    _REAL_OS_LCHOWN(cand, operator.uid, operator.gid)
                except OSError:
                    pass


def _entry_identity():
    """Read the pointer once and settle whom this run acts for; None (the reason printed) when it must stop.

    Returns (project, operator): the project the pointer selects (None without one) and the project owner root
    acts for (operator_identity "represent", I-006), else None.  Owner 2026-11-09 「Q-006 选 (b)」 (v3.1.2 WP-8
    with G4 (b)): on the native backend a root run the operator rule refuses stops here, before anything is
    stopped or changed; a direct root login whose project owner is missing from passwd goes on as v3.1.1 did,
    with a WARN.  A non-root run only prints the identity line; the supervisor (Docker) backend keeps v3.1.1.
    """
    # R-016 §4.4: read the project from the pointer once, before the pointer goes.
    try:
        project = active_project_dir(HTTP_BASE)
    except ActiveProjectPointerError as exc:
        print(_c(RED, f"[ERROR] {exc}；unsetup 未做任何改动，请先重新运行 setup"))
        return None
    if os.environ.get(RUNTIME_BACKEND_ENV, "systemd") != "systemd":
        return project, None
    identity = (
        operator_identity.resolve_tree_operator(HTTP_BASE)
        if project is None and os.path.isdir(HTTP_BASE)
        else operator_identity.resolve_operator(project)
    )
    print(identity.banner)
    if identity.refusal is not None and os.geteuid() == 0:
        if identity.operator is not None or "SUDO_USER" in os.environ:
            print(_c(RED, f"[ERROR] {identity.refusal}"))
            return None
        print(_c(YELLOW, f"[WARN] root 直接登录，照常继续：{identity.refusal}"))
    return project, identity.operator if identity.action == "represent" else None


def _occupied_non_symlink_paths():
    candidates = [os.path.join(HTTP_BASE, retired_rel) for retired_rel in RETIRED_SETUP_LINKS]
    for link_dir in PROJECT_FILES_LINK_DIRS:
        base_dir = os.path.join(ZTP, link_dir[len("ztp/"):]) if link_dir.startswith("ztp/") else os.path.join(HTTP_BASE, link_dir)
        candidates.append(os.path.join(base_dir, PROJECT_FILES_LINK_NAME))
    return [path for path in candidates if os.path.lexists(path) and not os.path.islink(path)]


def _preflight_and_confirm(args, entry):
    """FB3-03: 在停止任何后台监控前完成目标项目匹配校验、安全预检与用户交互确认。

    返回 None 表示已通过校验与确认，可安全停止监控并继续删除；返回 int 表示直接以该状态码结束。
    """
    global _PREFLIGHT_CONFIRMED
    active_project, _operator = entry
    early = _check_active_project_filter(args, active_project)
    if early is not None:
        return early

    log_root = os.path.join(HTTP_BASE, "infra", "logs")
    receipt = os.path.join(HTTP_BASE, "infra", ".logs-migration.json")
    if os.path.lexists(receipt):
        print(_c(RED, f"[ERROR] 日志迁移凭据未结清，拒绝 unsetup：{receipt}"))
        return 1
    if os.path.islink(log_root) and managed_infra_log_project(log_root, HERE) is None:
        print(_c(RED, f"[ERROR] infra/logs 不是规范 DAY0 项目日志链接：{log_root}"))
        return 1

    combined_candidates = _known_ztp_project_links() + _known_workspace_links()
    planned = sorted({os.path.abspath(cand_path)
                      for cand_path in combined_candidates
                      if _inside(cand_path, HTTP_BASE) and os.path.islink(cand_path)})
    occupied = _occupied_non_symlink_paths()
    for path in occupied:
        print(_c(RED, f"[ERROR] 旧链接位置上是真实文件或目录，保留不删：{os.path.relpath(path, HTTP_BASE)}"))
    status = 1 if occupied else 0
    if active_project is None:
        print(_c(YELLOW, f"[INFO] 没有激活的项目（{ACTIVE_PROJECT_POINTER} 不存在）"))
    else:
        print(_c(CYAN, f"[INFO] 当前激活的项目：{active_project}"))
        planned = [os.path.join(HTTP_BASE, ACTIVE_PROJECT_POINTER), *planned]
    manifest = active_project is not None and os.path.isfile(MANIFEST_FILE)
    if not planned and not manifest:
        print(_c(YELLOW, "\n未找到指针或 setup 的派生链接，无需操作。"))
        return status

    print(f"\n工作目录：{HTTP_BASE}")
    print(f"共找到 {len(planned)} 个要删除的链接：\n")
    for item in planned:
        print(f"  {os.path.relpath(item, HTTP_BASE)}  →  {os.readlink(item)}")
    if manifest:
        print(f"  {os.path.relpath(MANIFEST_FILE, HTTP_BASE)}（setup 清单）")
    print("树里的固定链接保留：删除指针后它们悬空，表示没有激活的项目；再 setup 一次就恢复。")

    if not _AUTO_YES and not _DRY_RUN:
        try:
            answer = input(f"\n删除以上 {len(planned)} 个链接？[y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            print("已取消。")
            return 0

    _PREFLIGHT_CONFIRMED = True
    return None


def _main_locked_impl(args, entry=None):
    """entry: _entry_identity()'s result from main; callers without it get the same function run here."""
    if entry is None:
        entry = _entry_identity()
        if entry is None:
            return 1
    active_project, _operator = entry
    early = _check_active_project_filter(args, active_project)
    if early is not None:
        return early
    log_root = os.path.join(HTTP_BASE, "infra", "logs")
    # An interrupted setup still owns this link and its original directory
    # backup.  Removing the link would strand receipt-bound recovery even if
    # the lexical target currently looks like a valid project owner.
    receipt = os.path.join(HTTP_BASE, "infra", ".logs-migration.json")
    if os.path.lexists(receipt):
        print(_c(RED, f"[ERROR] 日志迁移凭据未结清，拒绝 unsetup：{receipt}"))
        return 1
    # A manifest entry or a symlink leaf alone cannot authorize deletion.
    # Reject the entire unsetup before touching any link when the log root is
    # foreign, chained, broken, or cyclic; preserve the manifest for recovery.
    if os.path.islink(log_root) and managed_infra_log_project(log_root, HERE) is None:
        print(_c(RED, f"[ERROR] infra/logs 不是规范 DAY0 项目日志链接：{log_root}"))
        return 1

    links = sorted({os.path.abspath(path)
                    for path in (*_known_ztp_project_links(), *_known_workspace_links())
                    if _inside(path, HTTP_BASE) and os.path.islink(path)})
    # Owner rule 2026-11-03: a same-named real file is reported, never replaced or deleted; the run goes on.
    occupied = _occupied_non_symlink_paths()
    if not _PREFLIGHT_CONFIRMED:
        for path in occupied:
            print(_c(RED, f"[ERROR] 旧链接位置上是真实文件或目录，保留不删：{os.path.relpath(path, HTTP_BASE)}"))
    status = 1 if occupied else 0
    if active_project is None:
        if not _PREFLIGHT_CONFIRMED:
            print(_c(YELLOW, f"[INFO] 没有激活的项目（{ACTIVE_PROJECT_POINTER} 不存在）"))
    else:
        if not _PREFLIGHT_CONFIRMED:
            print(_c(CYAN, f"[INFO] 当前激活的项目：{active_project}"))
        # Unlinked first: from then on no project is active, whatever happens to the cleanup below.
        links.insert(0, os.path.join(HTTP_BASE, ACTIVE_PROJECT_POINTER))
    # Q5: the manifest is the derived record of the active project; it goes with the pointer.
    manifest = active_project is not None and os.path.isfile(MANIFEST_FILE)
    if not links and not manifest:
        if not _PREFLIGHT_CONFIRMED:
            print(_c(YELLOW, "\n未找到指针或 setup 的派生链接，无需操作。"))
        return status

    if not _PREFLIGHT_CONFIRMED:
        print(f"\n工作目录：{HTTP_BASE}")
        print(f"共找到 {len(links)} 个要删除的链接：\n")
        for path in links:
            print(f"  {os.path.relpath(path, HTTP_BASE)}  →  {os.readlink(path)}")
        if manifest:
            print(f"  {os.path.relpath(MANIFEST_FILE, HTTP_BASE)}（setup 清单）")
        print("树里的固定链接保留：删除指针后它们悬空，表示没有激活的项目；再 setup 一次就恢复。")

        if not _AUTO_YES and not _DRY_RUN:
            try:
                answer = input(f"\n删除以上 {len(links)} 个链接？[y/N] ").strip().lower()
            except EOFError:
                answer = ""
            if answer not in ("y", "yes"):
                print("已取消。")
                return 0

    deleted = []
    print()
    try:
        try:
            _withdraw_project_configuration_authorities(active_project)
        except (OSError, ValueError) as exc:
            print(_c(RED, f"[ERROR] 配置权威撤销失败，保留指针、链接和清单：{exc}"))
            return 1
        for path in links:
            rel_path = os.path.relpath(path, HTTP_BASE)
            target = os.readlink(path)
            if _DRY_RUN:
                print(_c(CYAN, f"  [DRY] 删除 {rel_path}  →  {target}"))
                continue
            os.remove(path)
            deleted.append((path, target))
            print(_c(GREEN, f"  [DEL] {rel_path}"))

        if _DRY_RUN:
            print(_c(CYAN, f"\n[DRY] 共 {len(links)} 个链接（未实际删除）"))
            return status

        if manifest:
            os.remove(MANIFEST_FILE)
            print(_c(CYAN, f"[INFO] 已删除清单文件：{MANIFEST_FILE}"))
        if active_project is not None:
            _unbind_monitor_publication_identity(_operator)
        print(f"\n完成：已删除 {len(deleted)} 个链接")
        return status
    except OSError as exc:
        failures = _restore_deleted_links(deleted)
        detail = f"；回滚不完整：{' | '.join(failures)}" if failures else "；已回滚"
        print(_c(RED, f"[ERROR] unsetup 删除失败：{exc}{detail}"))
        return 1


def _main_locked(args, entry=None):
    """Keep log-link removal serialized with setup and log writers."""
    lock = nullcontext() if _DRY_RUN else infra_log_root_lock(HTTP_BASE)
    with lock:
        return _main_locked_impl(args, entry)


def main(argv=None):
    global _AUTO_YES, _DRY_RUN, _PREFLIGHT_CONFIRMED
    args = _parse_args(argv)
    try:
        import exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            argv,
            project_hint=getattr(args, "project", None),
            http_root=HTTP_BASE,
        )
    except Exception:
        pass
    _AUTO_YES = args.yes
    _DRY_RUN = args.dry_run
    _PREFLIGHT_CONFIRMED = False
    try:
        with deployment_lock(HTTP_BASE, dry_run=_DRY_RUN):
            # Owner 2026-11-09 「Q-006 选 (b)」 + FB3-03: identity, active-project match,
            # and operator confirmation are all settled before any monitor is stopped.
            entry = _entry_identity()
            if entry is None:
                return 1
            if not _DRY_RUN:
                precheck = _preflight_and_confirm(args, entry)
                if precheck is not None:
                    return precheck
                stop_native_ztp_monitors(HTTP_BASE)
            return _main_locked(args, entry)
    except (DeploymentLockError, RuntimeContractError, OSError, ValueError) as exc:
        print(_c(RED, f"[ERROR] 部署/Monitor 写前保护失败：{exc}"))
        return 1
    finally:
        _PREFLIGHT_CONFIRMED = False


if __name__ == "__main__":
    raise SystemExit(main())
