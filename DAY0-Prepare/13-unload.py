#!/usr/bin/env python3
"""撤销 11-load.py 创建的管理服务器 ZTP 运行态。

默认保留项目输入、99-output-* 生成结果、ZTP 状态历史、共享镜像以及 infra
安装的软件，方便完成一次验证后快速重新 load。只有显式指定 --clear-ztp-status
或 --teardown-infra 时才删除对应数据或回滚 infra。load 发布的自定义 ZTP URL
prefix 只有在 ownership marker 和目标软链接都通过严格校验后才会成对清理。
"""

from __future__ import annotations

import argparse
import filecmp
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
TOOLS_DIR = HERE.parent / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import operator_identity  # noqa: E402
import cli_args  # noqa: E402
HTTP_ROOT = operator_identity.resolve_http_root(__file__)
ZTP_DIR = HTTP_ROOT / "ztp"
from project_contract import (  # noqa: E402
    ZTP_PREFIX_PUBLICATION_MARKER,
    ActiveProjectPointerError,
    active_project_dir,
    safe_load_global_yaml,
    ztp_prefix_publication_relative,
)
from deployment_lock import (  # noqa: E402
    DeploymentLockError,
    deployment_lock,
    inherited_lock_subprocess_kwargs,
)
from ztp_service_runtime import (  # noqa: E402
    RuntimeContractError,
    ServiceRuntimeBackend,
    runtime_backend_from_environment,
    stop_native_ztp_monitors,
)

UNSETUP_SCRIPT = HERE / "02-unsetup.py"
INFRA_TEARDOWN = HTTP_ROOT / "infra/infra-teardown.sh"
MONITOR_SCRIPT_NAME = "12-ztp-monitor.py"
MONITOR_WORKERS = (
    (HTTP_ROOT / "monitor/status/switch-collection.pid", "switch-collection-worker.py"),
    (HTTP_ROOT / "monitor/status/manual-ztp.pid", "manual-ztp-worker.py"),
)
DHCP_FILES = (
    "dhcpd.conf",
    "dhcpd_eth.hosts",
    "dhcpd_ib.hosts",
    "dhcpd_nvl.hosts",
)
SERVICES = ("isc-dhcp-server", "apache2")


class UnloadError(RuntimeError):
    pass


def info(message: str) -> None:
    print(f"[INFO]  {message}")


def ok(message: str) -> None:
    print(f"[OK]    {message}")


def warn(message: str) -> None:
    print(f"[WARN]  {message}")


def service_runtime_backend() -> ServiceRuntimeBackend:
    try:
        return runtime_backend_from_environment(os.environ)
    except RuntimeContractError as exc:
        raise UnloadError(f"服务运行后端无效：{exc}") from exc


def validate_runtime_options(
    args: argparse.Namespace, runtime_backend: ServiceRuntimeBackend,
) -> None:
    """Prevent a Supervisor container from invoking host systemd teardown."""
    if getattr(args, "stop_only", False) and runtime_backend.name == "supervisor":
        raise UnloadError(
            "Supervisor/container stop-only 必须由 infra/docker/deploy.sh stop 管理"
        )
    if runtime_backend.name == "supervisor" and args.teardown_infra:
        raise UnloadError(
            "Supervisor/container backend 不支持 --teardown-infra；"
            "请由 infra/docker/deploy.sh 管理容器生命周期"
        )


def _runtime_active(
    runtime_backend: ServiceRuntimeBackend, service: str,
) -> bool:
    try:
        return runtime_backend.is_active(service)
    except RuntimeContractError as exc:
        raise UnloadError(f"无法检查服务 {service}：{exc}") from exc


def _runtime_stop(
    runtime_backend: ServiceRuntimeBackend, service: str, *, dry_run: bool,
) -> None:
    if dry_run:
        print(f"[DRY]   {runtime_backend.name} stop {service}")
        return
    try:
        runtime_backend.stop(service)
    except RuntimeContractError as exc:
        raise UnloadError(f"停止服务 {service} 失败：{exc}") from exc


def run(
    command: list[str], *, dry_run: bool = False,
    inherited_lock_descriptor: int | None = None,
) -> None:
    display = " ".join(shlex_quote(item) for item in command)
    if dry_run:
        print(f"[DRY]   {display}")
        return
    info(f"Running: {display}")
    subprocess.run(
        command, check=True,
        **inherited_lock_subprocess_kwargs(inherited_lock_descriptor),
    )


def shlex_quote(value: str) -> str:
    import shlex
    return shlex.quote(value)


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def active_project() -> Path | None:
    """The project DAY0-Prepare/activate-project selects (R-016 §5.1); None without a pointer."""
    try:
        return active_project_dir(HTTP_ROOT)
    except ActiveProjectPointerError as exc:
        raise UnloadError(f"活动项目指针无效，请先重跑 setup：{exc}") from exc


def resolve_project(argument: str | None) -> Path | None:
    if not argument:
        return active_project()
    current_active = active_project()
    candidate = Path(argument)
    if not candidate.is_absolute():
        # Accept the same project forms as setup/load: either a bare project
        # name or DAY0-Prepare/<project> from the workspace root.
        parts = candidate.parts
        if parts and parts[0] == HERE.name:
            candidate = Path(*parts[1:])
        candidate = HERE / candidate
    if current_active is None:
        raise UnloadError(
            f"当前没有激活的项目（DAY0-Prepare/activate-project 不存在），"
            f"与请求卸载的项目 {candidate.name!r} 不一致；未停止任何服务"
        )
    if not candidate.is_dir():
        raise UnloadError(
            f"项目目录不存在：{candidate.resolve(strict=False)}"
            f"（当前激活项目为 {current_active.name}）；未停止任何服务"
        )
    candidate = candidate.resolve()
    if not _inside(candidate, HERE):
        raise UnloadError(f"项目必须位于 {HERE} 内：{candidate}")
    if candidate != current_active.resolve():
        raise UnloadError(
            f"请求卸载的项目 {candidate.name} 与当前激活项目 {current_active.name} 不一致；"
            "拒绝执行且未停止任何服务"
        )
    return candidate


def process_cmdline(pid: int) -> str | None:
    try:
        return (Path("/proc") / str(pid) / "cmdline").read_bytes().replace(
            b"\0", b" "
        ).decode("utf-8", errors="replace")
    except OSError:
        return None


def monitor_pid_files(project: Path | None) -> list[Path]:
    paths = [ZTP_DIR / "status/ztp-monitor.pid"]
    if project:
        paths.append(project / "99-output-ztp/ztp-monitor.pid")
    result: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        identity = path.resolve(strict=False)
        if identity not in seen:
            seen.add(identity)
            result.append(path)
    return result


def stop_monitor(
    project: Path | None, *, dry_run: bool,
    runtime_backend: ServiceRuntimeBackend | None = None,
) -> None:
    backend = runtime_backend or service_runtime_backend()
    if backend.name == "supervisor":
        if _runtime_active(backend, "ztp-monitor"):
            _runtime_stop(backend, "ztp-monitor", dry_run=dry_run)
            ok(
                "ZTP monitor 已停止（Supervisor）" if not dry_run
                else "将停止 ZTP monitor（Supervisor）"
            )
        else:
            info("ZTP monitor 未运行（Supervisor）")
        return
    if dry_run:
        print("[DRY]   通过 canonical PID authority 停止全部 Native ZTP monitor")
        return
    try:
        stopped = stop_native_ztp_monitors(HTTP_ROOT)
    except RuntimeContractError as exc:
        raise UnloadError(f"无法安全停止 Native ZTP monitor：{exc}") from exc
    if stopped:
        ok("已停止 Native ZTP monitor：PID=" + ",".join(map(str, stopped)))
    else:
        info("Native ZTP monitor 未运行")


def stop_monitor_workers(
    *, dry_run: bool,
    runtime_backend: ServiceRuntimeBackend | None = None,
) -> None:
    """Stop only worker processes named by their own validated PID files."""
    backend = runtime_backend or service_runtime_backend()
    if backend.name == "supervisor":
        for service in ("switch-collection", "manual-ztp"):
            if _runtime_active(backend, service):
                _runtime_stop(backend, service, dry_run=dry_run)
                ok(
                    f"worker 已停止：{service}（Supervisor）" if not dry_run
                    else f"将停止 worker：{service}（Supervisor）"
                )
            else:
                info(f"worker 未运行：{service}（Supervisor）")
        return
    for pid_file, script_name in MONITOR_WORKERS:
        if not pid_file.is_file():
            continue
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            os.kill(pid, 0)
        except (ProcessLookupError, ValueError):
            if not dry_run:
                pid_file.unlink(missing_ok=True)
            continue
        cmdline = process_cmdline(pid)
        if cmdline is None or script_name not in cmdline:
            raise UnloadError(
                f"{pid_file} 指向非 {script_name} 进程，拒绝终止 PID={pid}"
            )
        if dry_run:
            print(f"[DRY]   SIGTERM {script_name} PID={pid}")
            continue
        info(f"停止 {script_name}：PID={pid}")
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(0.1)
        else:
            raise UnloadError(f"{script_name} PID={pid} 在 5 秒内未退出")
        pid_file.unlink(missing_ok=True)


def stop_services(
    *, dry_run: bool,
    runtime_backend: ServiceRuntimeBackend | None = None,
    include_dhcp: bool = True,
) -> None:
    backend = runtime_backend or service_runtime_backend()
    target_services = (
        SERVICES
        if include_dhcp
        else tuple(service for service in SERVICES if service != "isc-dhcp-server")
    )
    if not include_dhcp:
        info("项目未启用受管 DHCP（dhcp_status=disabled），跳过停止 isc-dhcp-server")
    if backend.name == "supervisor":
        for service in target_services:
            if _runtime_active(backend, service):
                _runtime_stop(backend, service, dry_run=dry_run)
                ok(
                    f"服务已停止：{service}" if not dry_run
                    else f"将停止服务：{service}"
                )
            else:
                info(f"服务未运行：{service}")
        return
    systemctl = shutil.which("systemctl")
    if not systemctl:
        warn("未找到 systemctl，无法检查 Apache/DHCP")
        return
    for service in target_services:
        result = subprocess.run(
            [systemctl, "is-active", "--quiet", service],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if result.returncode == 0:
            run([systemctl, "stop", service], dry_run=dry_run)
            ok(f"服务已停止：{service}" if not dry_run else f"将停止服务：{service}")
        else:
            info(f"服务未运行：{service}")


def remove_ztp_prefix_publication(*, dry_run: bool) -> None:
    """Remove only the custom prefix link provably owned by this load.

    The parent directories are deliberately retained. A missing leaf, an
    invalid marker, or any path/target conflict leaves both marker and leaf
    untouched so an operator can inspect the ownership mismatch.
    """
    marker = HTTP_ROOT / ZTP_PREFIX_PUBLICATION_MARKER
    try:
        relative = ztp_prefix_publication_relative(HTTP_ROOT)
    except (OSError, ValueError) as exc:
        raise UnloadError(
            f"自定义 ZTP prefix ownership 无效，拒绝清理且未触碰路径：{exc}"
        ) from exc
    if relative is None:
        info("没有 load 管理的自定义 ZTP URL prefix")
        return

    leaf = HTTP_ROOT.joinpath(*relative.parts)
    if not os.path.lexists(leaf):
        raise UnloadError(
            f"自定义 ZTP prefix marker 存在但软链接缺失，拒绝删除 marker：{leaf}"
        )
    # The shared validator already proved the target. Capture identities and
    # revalidate immediately before mutation so a concurrently replaced path
    # is treated as a conflict rather than adopted.
    try:
        marker_stat = marker.stat()
        marker_bytes = marker.read_bytes()
        leaf_stat = leaf.lstat()
        link_target = os.readlink(leaf)
        confirmed = ztp_prefix_publication_relative(HTTP_ROOT)
        current_marker_stat = marker.stat()
        current_leaf_stat = leaf.lstat()
    except (OSError, ValueError) as exc:
        raise UnloadError(
            f"自定义 ZTP prefix 在清理前发生变化，拒绝触碰：{exc}"
        ) from exc
    if confirmed != relative:
        raise UnloadError("自定义 ZTP prefix marker 在清理前发生变化，拒绝触碰")
    if (
        (marker_stat.st_dev, marker_stat.st_ino)
        != (current_marker_stat.st_dev, current_marker_stat.st_ino)
        or marker.read_bytes() != marker_bytes
        or (leaf_stat.st_dev, leaf_stat.st_ino)
        != (current_leaf_stat.st_dev, current_leaf_stat.st_ino)
        or not leaf.is_symlink()
        or leaf.resolve(strict=True) != ZTP_DIR.resolve(strict=True)
    ):
        raise UnloadError("自定义 ZTP prefix ownership 在清理前发生变化，拒绝触碰")

    if dry_run:
        print(f"[DRY]   删除自定义 ZTP prefix 软链接：{leaf}")
        print(f"[DRY]   删除自定义 ZTP prefix marker：{marker}")
        return

    leaf.unlink()
    try:
        if (
            marker.is_symlink()
            or not marker.is_file()
            or marker.read_bytes() != marker_bytes
        ):
            raise UnloadError(
                "自定义 ZTP prefix marker 在删除软链接后发生变化；已恢复软链接"
            )
        marker.unlink()
    except (OSError, UnloadError) as exc:
        try:
            if not os.path.lexists(leaf):
                leaf.symlink_to(link_target)
        except OSError as restore_exc:
            raise UnloadError(
                f"删除 marker 失败且无法恢复 prefix 软链接：{exc}；{restore_exc}"
            ) from restore_exc
        if isinstance(exc, UnloadError):
            raise
        raise UnloadError(f"删除自定义 ZTP prefix marker 失败；已恢复软链接：{exc}") from exc
    ok(f"已删除自定义 ZTP prefix 运行态：{leaf} 和 {marker.name}")


def dhcp_source(name: str) -> Path:
    return ZTP_DIR / "config/isc-dhcp-server" / name


def project_dhcp_disabled(project: Path | None) -> bool:
    """Return True when active project's current-release.json or 01-global.yaml disables DHCP."""
    if project is None:
        return False
    rel_doc: dict | None = None
    rel_file = project / "99-output-ztp/current-release.json"
    if rel_file.is_file() and not rel_file.is_symlink():
        try:
            loaded = json.loads(rel_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                rel_doc = loaded
        except Exception:
            rel_doc = None
    if rel_doc is not None:
        dhcp_status = str(rel_doc.get("dhcp_status") or "").strip().casefold()
        if dhcp_status == "disabled":
            return True
        if dhcp_status == "enabled":
            return False

    global_file = project / "01-global.yaml"
    if global_file.is_file():
        try:
            gdoc = safe_load_global_yaml(global_file.read_text(encoding="utf-8"))
            if isinstance(gdoc, dict):
                common = gdoc.get("common")
                mgmt = common.get("mgmt") if isinstance(common, dict) else None
                if isinstance(mgmt, dict):
                    dhcp_blk = mgmt.get("dhcp-server") if "dhcp-server" in mgmt else mgmt.get("dhcp")
                    if isinstance(dhcp_blk, dict) and str(dhcp_blk.get("status") or "").strip().casefold() == "disabled":
                        return True
        except Exception:
            pass
    return False


def dhcp_file_is_load_managed(destination: Path, source: Path) -> bool:
    if destination.is_symlink():
        try:
            return _inside(destination.resolve(strict=False), HTTP_ROOT)
        except OSError:
            return False
    if not destination.is_file() or not source.is_file():
        return False
    try:
        return filecmp.cmp(destination, source.resolve(), shallow=False)
    except OSError:
        return False


def unmanaged_dhcp_runtime_files() -> list[Path]:
    unmanaged: list[Path] = []
    for name in DHCP_FILES:
        destination = Path("/etc/dhcp") / name
        if not destination.exists() and not destination.is_symlink():
            continue
        if not dhcp_file_is_load_managed(destination, dhcp_source(name)):
            unmanaged.append(destination)
    return unmanaged


def remove_dhcp_runtime_files(*, force: bool, dry_run: bool) -> list[Path]:
    retained: list[Path] = []
    for name in DHCP_FILES:
        destination = Path("/etc/dhcp") / name
        if not destination.exists() and not destination.is_symlink():
            info(f"DHCP 运行文件不存在：{destination}")
            continue
        source = dhcp_source(name)
        managed = dhcp_file_is_load_managed(destination, source)
        if not managed and not force:
            warn(
                f"内容与当前 load 输出不一致，保留 {destination}；"
                "确认无需保留后使用 --force-dhcp"
            )
            retained.append(destination)
            continue
        if dry_run:
            print(f"[DRY]   删除 DHCP 运行文件：{destination}")
        else:
            destination.unlink()
            ok(f"已删除 DHCP 运行文件：{destination}")
    return retained


def remove_project_links(
    project: Path | None, *, dry_run: bool,
    deployment_lock_descriptor: int | None = None,
) -> None:
    command = [sys.executable, str(UNSETUP_SCRIPT), "-y"]
    if dry_run:
        command.append("--dry-run")
    if project:
        command.append(str(project))
    # Even in outer dry-run mode, execute 02-unsetup.py with its own --dry-run
    # so it can enumerate the exact managed links without deleting them.
    run(
        command, dry_run=False,
        inherited_lock_descriptor=deployment_lock_descriptor,
    )


def clear_ztp_status(project: Path | None, *, dry_run: bool) -> None:
    if not project:
        raise UnloadError("--clear-ztp-status 需要活动项目或显式项目参数")
    status_dir = project / "99-output-ztp"
    if not status_dir.is_dir() or not _inside(status_dir, project):
        raise UnloadError(f"ZTP 状态目录无效：{status_dir}")
    for item in list(status_dir.iterdir()):
        if dry_run:
            print(f"[DRY]   删除 ZTP 状态：{item}")
        elif item.is_dir() and not item.is_symlink():
            shutil.rmtree(item)
        else:
            item.unlink()
    if not dry_run:
        ok(f"已清空 ZTP 状态历史：{status_dir}")


def teardown_infra(*, dry_run: bool, log_dir: Path | None = None) -> None:
    command = ["bash", str(INFRA_TEARDOWN), "--non-interactive", "--yes"]
    if log_dir is not None:
        # unsetup has removed the pointer by now (R-016 Q7): name the project's log directory.
        command += ["--log-dir", str(log_dir)]
    if dry_run:
        print("[DRY]   " + " ".join(command))
        return
    if not INFRA_TEARDOWN.is_file():
        raise UnloadError(f"infra teardown 脚本不存在：{INFRA_TEARDOWN}")
    run(command)


def confirm(args: argparse.Namespace, project: Path | None) -> bool:
    if args.yes or args.dry_run:
        return True
    if getattr(args, "stop_only", False):
        print("\n即将只停止管理服务器 ZTP 运行服务：")
        print("  - 停止 ZTP monitor、worker、isc-dhcp-server 和 apache2")
        print("  - 保留 DHCP 文件、publication、setup 链接、项目数据和已安装软件")
        print(f"  - 项目：{project or '未检测到活动项目'}")
        try:
            return input("\n输入 yes 继续 [no]：") == "yes"
        except EOFError:
            return False
    print("\n即将撤销管理服务器 ZTP 运行态：")
    print("  - 停止 ZTP monitor、isc-dhcp-server 和 apache2")
    print("  - 删除 load 管理的 /etc/dhcp 配置副本")
    print("  - 安全删除 load 管理的自定义 ZTP URL prefix 软链接和 marker")
    print("  - 删除 01-a-setup.py 管理的当前项目软链接")
    print(f"  - 项目：{project or '未检测到活动项目'}")
    print("  - 默认保留项目输入、生成结果、状态历史、镜像和已安装软件")
    if args.clear_ztp_status:
        print("  - 额外清空当前项目 99-output-ztp（不可恢复）")
    if args.teardown_infra:
        print("  - 额外执行 infra 完整回滚并卸载其记录的软件")
    try:
        return input("\n输入 yes 继续 [no]：") == "yes"
    except EOFError:
        return False


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description=__doc__,
        epilog="完整、受支持的操作流程见仓库根目录 user-manual.html 与 docs/scripts/README.md。",
    )
    parser.add_argument(
        "project",
        nargs="?",
        help=(
            "可选位置项目名或目录路径；传入时必须与 DAY0-Prepare/activate-project 当前激活项目一致。"
            "取值格式：DAY0 项目名或目录路径。默认取当前激活项目。约束：与 --expect-project 互斥。"
        ),
    )
    cli_args.add_expect_project_arg(parser)
    cli_args.add_yes_arg(parser)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="只预览将执行的停止与卸载动作，不实际停止服务或修改文件。取值格式：布尔开关。默认关闭。约束：不要求 root。",
    )
    parser.add_argument(
        "--stop-only",
        action="store_true",
        help=(
            "只停止受管 ZTP/监控/Apache/DHCP 服务，保留 DHCP 配置、publication、setup 链接与项目数据。"
            "取值格式：布尔开关。默认关闭（执行完整卸载）。"
            "约束：不能与 --force-dhcp、--clear-ztp-status 或 --teardown-infra 组合。"
        ),
    )
    cli_args.reject_retired_flag(parser, "--finish-transaction", replacement=None)
    parser.add_argument(
        "--force-dhcp",
        action="store_true",
        help=(
            "即使 /etc/dhcp 文件与当前 load 输出不一致也强制删除。"
            "取值格式：布尔开关。默认保留不一致的 /etc/dhcp 文件。约束：可能删除非 load 配置，不可与 --stop-only 组合。"
        ),
    )
    parser.add_argument(
        "--clear-ztp-status",
        action="store_true",
        help=(
            "额外清空当前项目 99-output-ztp 监控状态历史。"
            "取值格式：布尔开关。默认保留状态历史。约束：删除不可恢复，不可与 --stop-only 组合。"
        ),
    )
    parser.add_argument(
        "--teardown-infra",
        action="store_true",
        help=(
            "额外调用 infra-teardown.sh 回滚基础设施配置并卸载记录的软件包。"
            "取值格式：布尔开关。默认不回滚 infra。约束：仅支持 systemd 后端，不可与 --stop-only 组合。"
        ),
    )
    args = parser.parse_args(argv)
    if args.project is not None and args.expect_project is not None:
        parser.error("位置参数 project 与 --expect-project 不能同时指定")
    if args.stop_only and (
        args.force_dhcp or args.clear_ztp_status or args.teardown_infra
    ):
        parser.error(
            "--stop-only 不能与 --force-dhcp、--clear-ztp-status 或 "
            "--teardown-infra 组合"
        )
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    expected_arg = (
        args.expect_project
        if getattr(args, "expect_project", None) is not None
        else args.project
    )
    try:
        import exec_trace as _exec_trace
        _exec_trace.activate_for_script_cli(
            __file__,
            argv,
            project_hint=expected_arg,
            http_root=HTTP_ROOT,
        )
    except Exception:
        pass
    try:
        project = resolve_project(expected_arg)
        if not args.dry_run and os.geteuid() != 0:
            raise UnloadError("实际 unload 必须使用 root/sudo 执行；--dry-run 不要求 root")
        runtime_backend = service_runtime_backend()
        # I-006 (v3.1.2 WP-8 with G4 (b); owner 2026-11-09 「Q-006 选 (b)」): on the native backend the identity
        # line, and a root run the operator rule refuses stops here, before the confirmation, the lock and any
        # teardown step; a direct root login whose project owner is missing from passwd goes on as v3.1.1 did,
        # with a WARN.  A non-root --dry-run only prints the line; the supervisor (Docker) backend keeps v3.1.1.
        # 02-unsetup works out the operator again for its crontab cleanup.
        if runtime_backend.name == "systemd":
            identity = (
                operator_identity.resolve_tree_operator(HTTP_ROOT)
                if project is None and HTTP_ROOT.is_dir()
                else operator_identity.resolve_operator(project)
            )
            print(identity.banner)
            if identity.refusal is not None and os.geteuid() == 0:
                if identity.operator is not None or "SUDO_USER" in os.environ:
                    raise UnloadError(identity.refusal)
                warn(f"root 直接登录，照常继续：{identity.refusal}")
        if not confirm(args, project):
            info("已取消，没有修改任何内容")
            return 0
        validate_runtime_options(args, runtime_backend)

        with deployment_lock(HTTP_ROOT, dry_run=args.dry_run) as lock_descriptor:
            dhcp_disabled = project_dhcp_disabled(project)
            if not args.dry_run:
                # Confirmation intentionally happens before locking; re-resolve
                # and re-verify active-project match inside the held lock (including
                # inherited lock FD) BEFORE stopping any service (FB3-03).
                project = resolve_project(expected_arg)
                dhcp_disabled = project_dhcp_disabled(project)
                if not args.stop_only and not dhcp_disabled:
                    unmanaged = unmanaged_dhcp_runtime_files()
                    if unmanaged and not args.force_dhcp:
                        raise UnloadError(
                            "DHCP 运行文件与当前 load 输出不一致；"
                            "未停止服务也未删除任何文件："
                            + ", ".join(str(path) for path in unmanaged)
                        )

            stop_monitor(
                project, dry_run=args.dry_run,
                runtime_backend=runtime_backend,
            )
            stop_monitor_workers(
                dry_run=args.dry_run, runtime_backend=runtime_backend,
            )
            stop_services(
                dry_run=args.dry_run,
                runtime_backend=runtime_backend,
                include_dhcp=not dhcp_disabled,
            )
            retained: list[Path] = []
            if not args.stop_only:
                remove_ztp_prefix_publication(dry_run=args.dry_run)
                if dhcp_disabled:
                    info("项目已禁用 DHCP（dhcp-server.status=disabled），跳过 /etc/dhcp 检查与清理")
                else:
                    retained = remove_dhcp_runtime_files(
                        force=args.force_dhcp, dry_run=args.dry_run
                    )
                remove_project_links(
                    project, dry_run=args.dry_run,
                    deployment_lock_descriptor=lock_descriptor,
                )
                if args.clear_ztp_status:
                    clear_ztp_status(project, dry_run=args.dry_run)
                if args.teardown_infra:
                    teardown_infra(
                        dry_run=args.dry_run,
                        log_dir=None if project is None else project / "99-output-infra",
                    )
                    # infra teardown may restart a retained pre-existing Apache.
                    stop_services(
                        dry_run=args.dry_run,
                        runtime_backend=runtime_backend,
                        include_dhcp=not dhcp_disabled,
                    )

        if retained:
            raise UnloadError(
                "以下 DHCP 文件因内容不匹配而保留："
                + ", ".join(str(path) for path in retained)
            )
        if args.stop_only and args.dry_run:
            ok("stop-only dry-run 完成；未修改管理服务器")
        elif args.stop_only:
            ok("受管 ZTP 运行服务已停止；文件、publication、setup 链接和软件均保留")
        elif args.dry_run:
            ok("dry-run 完成；未修改管理服务器")
        else:
            ok("管理服务器 ZTP 运行态已卸载；项目数据和验证证据已保留")
        return 0
    except (
        DeploymentLockError, UnloadError, OSError, subprocess.SubprocessError,
    ) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
