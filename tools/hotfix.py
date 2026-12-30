#!/usr/bin/env python3
"""Native lightweight single-entry hotfix utility (`v3.1.22` P5 / `v3.1.25` WT-25-1G)."""

from __future__ import annotations

import argparse
import ast
from collections.abc import Callable, Mapping, Sequence
import contextlib
from datetime import datetime
import hashlib
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import time

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import cli_args  # noqa: E402
import deployment_lock  # noqa: E402
import fs_atomic  # noqa: E402
from monitor.tools import auto_schedule_contract  # noqa: E402
import operator_identity  # noqa: E402
import project_contract  # noqa: E402
import project_loader  # noqa: E402
import ztp_service_runtime  # noqa: E402

PRIVATE_STATE_ENV = "HTTP_ZTP_PRIVATE_STATE_ROOT"
DEFAULT_SYSTEM_HOTFIX_ROOT = Path("/var/lib/http-ztp-hotfix")
APACHE_PUBLIC_BOUNDARY_CONF = Path("/etc/apache2/conf-enabled/http-ztp-public-boundary.conf")
STALE_STATUS_MAX_AGE_SECONDS = 24 * 3600
BATCH_ID_RE = re.compile(r"^[0-9]{8}_[0-9]{6}(?:_[0-9]+)?$")
BATCH_SORT_RE = re.compile(r"^([0-9]{8}_[0-9]{6})(?:_([0-9]+))?$")

# Exact match with monitor/manual-ztp-worker.py:37-49 ACTIVE_REQUEST_STATES (Q17 + R3-05)
MANUAL_ZTP_ACTIVE_REQUEST_STATES = frozenset({
    "queued", "running", "ztp_running",
    "preview_queued", "previewing", "confirm_queued", "cancel_queued",
    "time_sync_queued", "time_sync_running",
    "config_sync_queued", "config_sync_running",
})
COLLECTION_TERMINAL_STATES = frozenset({"idle", "success", "partial", "failed", "skipped", "stopped"})

SVC_ZTP_MON: tuple[str, str] = ("ztp-monitor", "http-ztp-monitor.service")
SVC_COLL_WK: tuple[str, str] = ("switch-collection-worker", "http-ztp-collection-worker.service")
SVC_MAN_WK: tuple[str, str] = ("manual-ztp-worker", "http-ztp-manual-worker.service")

# Preserved for backward-compatible external imports (e.g. tools/http-doctor.py & legacy tests)
TIER2_RESIDENT_MAP: dict[str, tuple[str, str]] = {
    "DAY0-Prepare/12-ztp-monitor.py": SVC_ZTP_MON,
    "monitor/switch-collection-worker.py": SVC_COLL_WK,
    "monitor/tools/switch_collection_gate.py": SVC_COLL_WK,
    "monitor/tools/collection_v2_emitter.py": SVC_COLL_WK,
    "monitor/manual-ztp-worker.py": SVC_MAN_WK,
    "ztp/tools/config_sync_authority.py": SVC_MAN_WK,
}

TIER2_RESIDENT_DEPS: dict[str, tuple[tuple[str, str], ...]] = {
    "DAY0-Prepare/12-ztp-monitor.py": (SVC_ZTP_MON,),
    "monitor/switch-collection-worker.py": (SVC_COLL_WK,),
    "monitor/manual-ztp-worker.py": (SVC_MAN_WK,),
    "ztp/tools/config_sync_authority.py": (SVC_MAN_WK,),
    "tools/project_contract.py": (SVC_COLL_WK, SVC_MAN_WK, SVC_ZTP_MON),
    "tools/operator_identity.py": (SVC_COLL_WK, SVC_MAN_WK, SVC_ZTP_MON),
    "tools/credentials_fd.py": (SVC_COLL_WK, SVC_MAN_WK, SVC_ZTP_MON),
    "tools/control_auth.py": (SVC_COLL_WK, SVC_MAN_WK, SVC_ZTP_MON),
    "tools/fs_atomic.py": (SVC_COLL_WK, SVC_MAN_WK, SVC_ZTP_MON),
    "monitor/tools/auto_schedule_contract.py": (SVC_COLL_WK,),
    "monitor/tools/domain_bundle_store.py": (SVC_COLL_WK,),
    "monitor/tools/health_classifier.py": (SVC_COLL_WK,),
    "monitor/tools/switch_collection_gate.py": (SVC_COLL_WK,),
    "monitor/tools/collection_v2_emitter.py": (SVC_COLL_WK,),
}

HOST_MIRROR_MAP: dict[str, tuple[Path, int]] = {
    "monitor/ztp-monitor-control.cgi": (Path("/usr/lib/cgi-bin/ztp-monitor-control"), 0o755),
    "monitor/switch-collection-control.cgi": (Path("/usr/lib/cgi-bin/switch-collection-control"), 0o755),
    "monitor/manual-ztp-control.cgi": (Path("/usr/lib/cgi-bin/manual-ztp-control"), 0o755),
    "tools/control_auth.py": (Path("/usr/local/lib/http-ztp/control_auth.py"), 0o644),
    "tools/control-auth.py": (Path("/usr/local/lib/http-ztp/control-auth.py"), 0o755),
}

TIER3_LOAD_PREFIXES = (
    "DAY0-Prepare/01-a-setup.py",
    "DAY0-Prepare/11-load.py",
    "ztp/config/",
    "ztp/templates/",
    "ztp/tools/spx_integration.py",
    "ztp/tools/p2p_standardize.py",
    "infra/apache/",
    "index.html",
)

_CONTROL_AUTH_CORE_REL = "tools/control_auth.py"
_CONTROL_AUTH_CORE_ANCHORS: tuple[tuple[str, str], ...] = (
    ("DAY0-Prepare/11-load.py", "CONTROL_AUTH_CORE_SOURCE_SHA256"),
    ("infra/infra-setup.py", "CONTROL_AUTH_CORE_SOURCE_SHA256"),
    ("infra/infra-teardown.sh", "control_auth_core_sha256"),
    ("monitor/ztp-monitor-control.cgi", "CONTROL_AUTH_CORE_SHA256"),
)

_CONTROL_AUTH_HELPER_REL = "tools/control-auth.py"
_CONTROL_AUTH_HELPER_ANCHORS: tuple[tuple[str, str], ...] = (
    ("DAY0-Prepare/11-load.py", "CONTROL_AUTH_SOURCE_SHA256"),
    ("infra/infra-setup.py", "CONTROL_AUTH_SOURCE_SHA256"),
    ("infra/infra-teardown.sh", "control_auth_helper_sha256"),
    ("monitor/ztp-monitor-control.cgi", "CONTROL_AUTH_HELPER_SHA256"),
)

_BOUNDED_PROCESS_TARGETS: tuple[str, ...] = (
    "ztp/tools/_bounded_process.py",
    "ztp/tools/_bounded_process_launcher.py",
)
_YAML_COLLECT_ANCHOR = "ztp/backup/yaml-collect.py"

HELP_EPILOG = """
示例：
  # 显式映射 <待替换新文件>:<仓库相对目标路径>（严禁仅凭文件名猜测目标目录）
  sudo python3 tools/hotfix.py /tmp/patches/post-collect.py:ethernet/monitor/post-collect.py

  # 只读预演热修计划与静态语法/锚点守卫（零加锁零写盘）
  python3 tools/hotfix.py --dry-run /tmp/patches/post-collect.py:ethernet/monitor/post-collect.py

  # 指定项目并非交互替换（若常驻 worker 存在排队/在途请求，仍默认安全延迟重启）
  sudo python3 tools/hotfix.py -p 2099-example-site -y /tmp/patches/manual-ztp-worker.py:monitor/manual-ztp-worker.py

  # 列出历史热修批次或按批次原子回滚
  sudo python3 tools/hotfix.py --list
  sudo python3 tools/hotfix.py --rollback latest -y
"""


class HotfixError(RuntimeError):
    """Raised on any hotfix validation, lock, SHA-256 drift, or swap error."""


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description="Native 轻量单入口热修工具：整批只读预检、锁内二次验哈希、私有备份、原子替换、宿主镜像同步与回滚。",
        epilog=HELP_EPILOG,
    )
    cli_args.add_project_arg(parser)
    cli_args.add_yes_arg(parser)
    parser.add_argument(
        "--force-restart",
        action="store_true",
        help=(
            "当常驻 worker 存在排队/在途请求、状态不明或持有内存口令时允许强制重启。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，遇在途/未知请求或活动内存口令默认安全延迟重启。"
            " 约束：在途/未决交互模式须二次输入 FORCE 确认，并将受影响请求 ID 记录入备份事件日志。"
        ),
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help=(
            "只读列出本机历史热修备份批次及待重启常驻服务状态。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，执行正向热修或回滚流程。"
            " 约束：只读不加锁不写盘，与位置参数 files、--rollback、--force-restart、--dry-run 互斥。"
        ),
    )
    parser.add_argument(
        "--rollback",
        metavar="BATCH_ID",
        default=None,
        help=(
            "按指定备份批次将线上目标文件与宿主镜像原子回滚至替换前版本。"
            " 取值格式：latest 或批次号 YYYYMMDD_HHMMSS[_N]。"
            " 默认行为：默认不启用，执行正向热修流程。"
            " 约束：仅支持已完成且未回滚过的正向批次，与位置参数 files、--list 互斥。"
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "执行完整只读预检、静态语法编译、锚点守卫与生效计划预览。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，确认后加锁备份并原子替换目标文件。"
            " 约束：零加锁零写盘直接返回 0，与 --list 互斥。"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "以结构化 JSON 格式输出查询或预演结果。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，输出中文可读文本摘要。"
            " 约束：输出不包含敏感口令明文，常配合 --list 使用。"
        ),
    )
    parser.add_argument(
        "files",
        nargs="*",
        metavar="REPLACEMENT_FILE",
        help=(
            "待替换新文件路径列表（推荐格式：<源文件路径>:<仓库相对目标路径>，或在暂存树根传完整仓库相对子路径）。"
            " 取值格式：0 个或多个普通文件路径映射。"
            " 默认行为：无默认值，正向热修模式至少提供 1 个映射。"
            " 约束：位置参数仅接受文件路径，严禁传项目名（指定项目请用 -p/--project），与 --list、--rollback 互斥。"
        ),
    )
    args = parser.parse_args(argv)

    if args.list:
        if args.files or args.rollback is not None or args.force_restart or args.dry_run:
            parser.error("--list 与位置参数 files、--rollback、--force-restart、--dry-run 互斥")
    if args.rollback is not None:
        if args.files or args.list:
            parser.error("--rollback 与位置参数 files、--list 互斥")
        if args.rollback != "latest" and not BATCH_ID_RE.fullmatch(args.rollback):
            parser.error(f"--rollback 参数格式无效：{args.rollback!r}（仅支持 latest 或 YYYYMMDD_HHMMSS[_N]）")
    if not args.list and args.rollback is None and not args.files:
        parser.error("正向热修至少需要提供 1 个待替换文件映射（或使用 --list / --rollback）")

    return args


def resolve_private_state_root(
    http_root: Path,
    *,
    euid: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> Path:
    env_map = os.environ if environ is None else environ
    override = env_map.get(PRIVATE_STATE_ENV, "").strip()
    if override:
        return Path(override).expanduser().resolve(strict=False)
    uid = os.geteuid() if euid is None else euid
    if sys.platform.startswith("linux") and (uid == 0 or DEFAULT_SYSTEM_HOTFIX_ROOT.is_dir()):
        return DEFAULT_SYSTEM_HOTFIX_ROOT
    try:
        owner_uid = os.stat(http_root).st_uid
        home = Path(pwd.getpwuid(owner_uid).pw_dir)
    except (OSError, KeyError):
        home = Path.home()
    return home / ".local/state/http-ztp"


def _is_tier_1b_monitor_render_target(rel_path: str) -> bool:
    norm = PurePosixPath(rel_path).as_posix()
    return (
        norm == "monitor/generate-monitor-html.py"
        or norm.startswith("monitor/templates/")
        or norm == "monitor/tools/dot_to_html.py"
    )


def _is_day0_project_data_target(rel_path: str) -> bool:
    norm = PurePosixPath(rel_path).as_posix()
    if not norm.startswith("DAY0-Prepare/"):
        return False
    if norm.startswith("DAY0-Prepare/template/"):
        return False
    parts = PurePosixPath(norm).parts
    if len(parts) == 2 and parts[1].endswith(".py"):
        return False
    return True


def classify_target_consumer(rel_path: str, *, active_project_name: str | None = None) -> dict[str, object]:
    norm = PurePosixPath(rel_path).as_posix()
    if norm in TIER2_RESIDENT_DEPS:
        services = TIER2_RESIDENT_DEPS[norm]
        primary_service, primary_unit = services[0]
        svc_names = ", ".join(s for s, _ in services)
        return {
            "tier": 2,
            "service": primary_service,
            "unit": primary_unit,
            "services": list(services),
            "description": f"常驻服务 ({svc_names})",
        }
    if norm in TIER2_RESIDENT_MAP:
        service, unit = TIER2_RESIDENT_MAP[norm]
        return {
            "tier": 2,
            "service": service,
            "unit": unit,
            "services": [(service, unit)],
            "description": f"常驻服务 ({service})",
        }
    if norm.startswith("DAY0-Prepare/") and len(PurePosixPath(norm).parts) >= 3:
        proj_part = PurePosixPath(norm).parts[1]
        if proj_part not in {"template", "tests", "test_cases", "dumps"}:
            return {"tier": 4, "service": None, "unit": None, "description": f"项目输入文件 ({proj_part})"}
    if norm.endswith(".cgi") or any(norm == p or norm.startswith(p) for p in TIER3_LOAD_PREFIXES):
        return {"tier": 3, "service": None, "unit": None, "description": "配置生成器/模板/Web 发布项（需重新 11-load.py）"}
    if _is_tier_1b_monitor_render_target(norm):
        return {
            "tier": 1,
            "subtier": "1B",
            "service": None,
            "unit": None,
            "description": "监控页面渲染脚本/模板（下一轮采集自动生效，或可手工刷新）",
        }
    return {"tier": 1, "service": None, "unit": None, "description": "下次调用/下一轮采集自动生效脚本"}


def _read_regular_nofollow(path: Path, label: str) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        st_before = path.lstat()
    except OSError as exc:
        raise HotfixError(f"{label}不存在或无法访问：{path} ({exc})") from exc
    if stat.S_ISLNK(st_before.st_mode) or not stat.S_ISREG(st_before.st_mode):
        raise HotfixError(f"{label}必须是普通非软链接文件：{path}")
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise HotfixError(f"无法打开{label}：{path} ({exc})") from exc
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode) or (st_fd.st_dev, st_fd.st_ino) != (st_before.st_dev, st_before.st_ino):
            raise HotfixError(f"{label}文件身份发生变化：{path}")
        chunks: list[bytes] = []
        while chunk := os.read(fd, 1024 * 1024):
            chunks.append(chunk)
        return b"".join(chunks), st_fd
    finally:
        os.close(fd)


def _reject_if_project_name_token(raw: str, http_root: Path) -> None:
    cleaned = raw.strip().rstrip("/")
    if not cleaned or ":" in cleaned:
        return
    day0 = http_root / "DAY0-Prepare"
    candidate_dir = (day0 / cleaned) if "/" not in cleaned else (http_root / cleaned)
    expanded = Path(cleaned).expanduser()
    if expanded.is_dir() or (day0.is_dir() and candidate_dir.is_dir()):
        raise HotfixError(
            f"位置参数仅接受待替换文件路径，严禁传入项目名或目录（收到 {raw!r}）；指定项目请使用 -p / --project"
        )
    if "/" not in cleaned and "." not in Path(cleaned).name and not expanded.is_file():
        raise HotfixError(
            f"位置参数 {raw!r} 不是有效文件路径（严禁传项目名；指定项目请使用 -p / --project）"
        )


def _resolve_safe_repo_target_path(http_root: Path, rel_str: str) -> tuple[PurePosixPath, Path]:
    rel_target = PurePosixPath(rel_str)
    if "\\" in rel_str or rel_target.is_absolute() or not rel_target.parts or any(p in {"", ".", ".."} for p in rel_target.parts):
        raise HotfixError(f"目标相对路径越界或不合法：{rel_str!r}")
    if any(p.startswith("99-output-") for p in rel_target.parts) or rel_target.name in {".deployment.lock", ".setup_manifest"}:
        raise HotfixError(f"禁止热修替换运行态锁或输出产物路径：{rel_target.as_posix()}")
    if _is_day0_project_data_target(rel_target.as_posix()):
        raise HotfixError(
            f"禁止通过 hotfix.py 替换项目数据输入文件：{rel_target.as_posix()}；"
            "请按场景直接免 load 编辑项目文件、执行 DAY0-Prepare/11-load.py --diff 审阅后重跑 load，"
            "或使用 tools/device_lifecycle.py replace --from-csv 执行设备替换。"
        )

    root_canon = http_root.resolve(strict=True)
    cursor = root_canon
    for part in rel_target.parts[:-1]:
        cursor = cursor / part
        try:
            st_dir = cursor.lstat()
        except OSError as exc:
            raise HotfixError(f"目标父目录不存在：{cursor}") from exc
        if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
            raise HotfixError(f"拒绝穿过软链接或非实体父目录：{cursor}")

    return rel_target, cursor / rel_target.parts[-1]


def _resolve_one_spec(raw: str, http_root: Path) -> dict[str, object]:
    _reject_if_project_name_token(raw, http_root)
    src_path: Path
    rel_raw: str
    if ":" in raw and not Path(raw).expanduser().exists():
        left, right = raw.rsplit(":", 1)
        if not left.strip() or not right.strip():
            raise HotfixError(f"无效的文件映射语法：{raw!r}；应为 <源文件路径>:<仓库相对目标路径>")
        src_path = Path(left.strip()).expanduser()
        rel_raw = right.strip().lstrip("./") if right.strip().startswith("./") else right.strip()
    else:
        cand = Path(raw).expanduser()
        if cand.is_absolute():
            raise HotfixError(
                f"严禁仅凭绝对路径文件名猜测仓库目标目录：{raw!r}；请使用 {raw}:<仓库相对目标路径>"
            )
        rel_raw = raw.removeprefix("./")
        rel_check = PurePosixPath(rel_raw)
        if len(rel_check.parts) < 2:
            raise HotfixError(
                f"严禁仅凭单个文件名猜测目标目录：{raw!r}；请使用 <源文件>:<仓库相对目标路径>（如 {raw}:tools/{raw}）"
            )
        src_path = (Path.cwd() / cand)

    rel_target, dst_path = _resolve_safe_repo_target_path(http_root, rel_raw)
    new_bytes, src_st = _read_regular_nofollow(src_path, "待替换源文件")
    old_bytes, dst_st = _read_regular_nofollow(dst_path, "线上目标文件")
    if (src_st.st_dev, src_st.st_ino) == (dst_st.st_dev, dst_st.st_ino):
        raise HotfixError(f"源文件与线上目标文件为同一文件，拒绝原地自替换：{dst_path}")
    return {
        "spec": raw,
        "source_path": src_path,
        "target_rel": rel_target.as_posix(),
        "target_path": dst_path,
        "new_bytes": new_bytes,
        "new_sha256": hashlib.sha256(new_bytes).hexdigest(),
        "old_bytes": old_bytes,
        "old_sha256": hashlib.sha256(old_bytes).hexdigest(),
        "old_mode": stat.S_IMODE(dst_st.st_mode),
        "target_mode": stat.S_IMODE(dst_st.st_mode),
        "old_uid": dst_st.st_uid,
        "old_gid": dst_st.st_gid,
    }


def _validate_yaml_payload(target_rel: str, text: str, payload: bytes) -> None:
    fn = getattr(project_contract, "safe_load_global_yaml", None)
    if callable(fn):
        sig = inspect.signature(fn)
        pos_params = [
            p for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        wants_path = bool(
            pos_params and (
                "path" in pos_params[0].name.lower()
                or "file" in pos_params[0].name.lower()
                or "Path" in str(pos_params[0].annotation)
            )
        )
        needs_label = len(pos_params) >= 2 and pos_params[1].default is inspect.Parameter.empty
        if wants_path:
            with tempfile.TemporaryDirectory(prefix="hotfix-yaml-check-") as td:
                tmp_yaml = Path(td) / (PurePosixPath(target_rel).name or "check.yaml")
                tmp_yaml.write_bytes(payload)
                if needs_label:
                    fn(tmp_yaml, target_rel)
                else:
                    fn(tmp_yaml)
        else:
            if needs_label:
                fn(text, target_rel)
            else:
                fn(text)
        return

    import yaml  # type: ignore[import-not-found]
    yaml.safe_load(text)


def _validate_static_syntax(target_rel: str, payload: bytes) -> None:
    norm = PurePosixPath(target_rel).as_posix()
    suffix = PurePosixPath(norm).suffix.lower()

    if suffix in {".py", ".cgi"}:
        if b"\x00" in payload:
            raise HotfixError(f"静态语法校验失败（包含非法 NUL 字节）：{norm}")
        try:
            text = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise HotfixError(f"静态语法校验失败（非合法 UTF-8 编码）：{norm} ({exc})") from exc
        try:
            compile(text, norm, "exec", dont_inherit=True)
        except (SyntaxError, ValueError) as exc:
            raise HotfixError(f"Python/CGI 静态语法编译失败：{norm} ({exc})") from exc
        return

    if suffix == ".sh":
        if b"\x00" in payload:
            raise HotfixError(f"Shell 静态语法校验失败（包含非法 NUL 字节）：{norm}")
        if b"\r\n" in payload:
            raise HotfixError(f"Shell 静态语法校验失败（禁止 CRLF \\r\\n 换行符）：{norm}")
        try:
            text = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise HotfixError(f"Shell 静态语法校验失败（非合法 UTF-8 编码）：{norm} ({exc})") from exc
        try:
            res = subprocess.run(
                ["/bin/bash", "-n"],
                input=text,
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise HotfixError(f"无法执行 bash -n 静态语法校验：{norm} ({exc})") from exc
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise HotfixError(f"Shell (bash -n) 静态语法校验失败：{norm} ({detail})")
        return

    if suffix == ".json":
        if b"\x00" in payload:
            raise HotfixError(f"JSON 静态语法校验失败（包含非法 NUL 字节）：{norm}")
        try:
            text = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise HotfixError(f"JSON 静态语法校验失败（非合法 UTF-8 编码）：{norm} ({exc})") from exc

        def _reject_nonstandard_const(tok: str) -> object:
            raise HotfixError(f"JSON 静态语法校验失败（禁止非标准常量 {tok}）：{norm}")

        try:
            json.loads(text, parse_constant=_reject_nonstandard_const)
        except HotfixError:
            raise
        except (json.JSONDecodeError, ValueError) as exc:
            raise HotfixError(f"JSON 静态语法校验失败：{norm} ({exc})") from exc
        return

    if suffix in {".yaml", ".yml"}:
        if b"\x00" in payload:
            raise HotfixError(f"YAML 静态语法校验失败（包含非法 NUL 字节）：{norm}")
        try:
            text = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise HotfixError(f"YAML 静态语法校验失败（非合法 UTF-8 编码）：{norm} ({exc})") from exc
        try:
            _validate_yaml_payload(norm, text, payload)
        except HotfixError:
            raise
        except Exception as exc:
            raise HotfixError(f"YAML 静态语法校验失败：{norm} ({exc})") from exc


def _extract_python_top_level_literal(source_bytes: bytes, rel_path: str, const_name: str) -> object:
    try:
        tree = ast.parse(source_bytes.decode("utf-8", errors="strict"), filename=rel_path)
    except (UnicodeDecodeError, SyntaxError, ValueError) as exc:
        raise HotfixError(f"Pin-Integrity 无法解析 Python 锚点文件 {rel_path}：{exc}") from exc

    found: list[object] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == const_name:
                    try:
                        found.append(ast.literal_eval(node.value))
                    except Exception as exc:
                        raise HotfixError(f"Pin-Integrity 锚点常量不是静态字面量：{rel_path}:{const_name} ({exc})") from exc
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == const_name:
            if node.value is not None:
                try:
                    found.append(ast.literal_eval(node.value))
                except Exception as exc:
                    raise HotfixError(f"Pin-Integrity 锚点常量不是静态字面量：{rel_path}:{const_name} ({exc})") from exc

    if not found:
        raise HotfixError(f"Pin-Integrity 校验失败：{rel_path} 缺失必需锚点常量 {const_name}")
    return found[-1]


def _extract_shell_var_literal(source_bytes: bytes, rel_path: str, var_name: str) -> str:
    try:
        text = source_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise HotfixError(f"Pin-Integrity 无法解码 Shell 锚点文件 {rel_path}：{exc}") from exc

    pat = re.compile(
        rf"^(?:(?:readonly|local|export)\s+|declare(?:\s+-[A-Za-z]+)*\s+)*"
        rf"{re.escape(var_name)}=(?:\"([^\"]*)\"|'([^']*)'|([^\s#'\";]+))(?:\s*(?:#.*)?)?$"
    )
    matches: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = pat.match(stripped)
        if m:
            val = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3))
            if val is not None:
                matches.append(val)
    if not matches:
        raise HotfixError(f"Pin-Integrity 校验失败：{rel_path} 缺失必需锚点变量 {var_name}")
    return matches[-1]


def _verify_pin_integrity_guard(http_root: Path, overlay: Mapping[str, bytes]) -> None:
    cache: dict[str, bytes | None] = {}

    def eff_bytes(rel: str) -> bytes | None:
        norm = PurePosixPath(rel).as_posix()
        if norm in overlay:
            return overlay[norm]
        if norm in cache:
            return cache[norm]
        full = http_root / norm
        if not os.path.lexists(full):
            cache[norm] = None
            return None
        raw, _ = _read_regular_nofollow(full, f"Pin-Integrity 关联合同文件 ({norm})")
        cache[norm] = raw
        return raw

    touched = {PurePosixPath(k).as_posix() for k in overlay}

    # Group A & Group B: tools/control_auth.py and tools/control-auth.py with exact 4 anchor holders
    for subject_rel, anchors in (
        (_CONTROL_AUTH_CORE_REL, _CONTROL_AUTH_CORE_ANCHORS),
        (_CONTROL_AUTH_HELPER_REL, _CONTROL_AUTH_HELPER_ANCHORS),
    ):
        anchor_rels = {a_rel for a_rel, _ in anchors}
        if subject_rel not in touched and not (touched & anchor_rels):
            continue
        subj_payload = eff_bytes(subject_rel)
        if subj_payload is None:
            continue
        expected_sha = hashlib.sha256(subj_payload).hexdigest()
        for anchor_rel, const_name in anchors:
            anchor_payload = eff_bytes(anchor_rel)
            if anchor_payload is None:
                continue
            if anchor_rel.endswith(".sh"):
                pinned_val = _extract_shell_var_literal(anchor_payload, anchor_rel, const_name)
            else:
                raw_lit = _extract_python_top_level_literal(anchor_payload, anchor_rel, const_name)
                if not isinstance(raw_lit, str):
                    raise HotfixError(f"Pin-Integrity 校验失败：{anchor_rel}:{const_name} 必须为字符串常量")
                pinned_val = raw_lit
            if pinned_val != expected_sha:
                raise HotfixError(
                    f"Pin-Integrity 锚点哈希不一致：{anchor_rel} 中 {const_name}={pinned_val!r} "
                    f"!= sha256({subject_rel}) ({expected_sha})；请在同一热修批次同步更新全部持锚文件。"
                )

    # Group C: _bounded_process.py, _bounded_process_launcher.py & ztp/backup/yaml-collect.py
    group_c_set = set(_BOUNDED_PROCESS_TARGETS) | {_YAML_COLLECT_ANCHOR}
    if touched & group_c_set:
        yc_payload = eff_bytes(_YAML_COLLECT_ANCHOR)
        if yc_payload is not None:
            pinned_dict = _extract_python_top_level_literal(yc_payload, _YAML_COLLECT_ANCHOR, "_BOUNDED_SOURCE_SHA256")
            if not isinstance(pinned_dict, dict) or not pinned_dict or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in pinned_dict.items()
            ):
                raise HotfixError(
                    f"Pin-Integrity 校验失败：{_YAML_COLLECT_ANCHOR} 中 _BOUNDED_SOURCE_SHA256 必须为非空字符串字典"
                )
            matched_keys: set[str] = set()
            for bp_rel in _BOUNDED_PROCESS_TARGETS:
                p_obj = PurePosixPath(bp_rel)
                candidates = (
                    bp_rel,
                    p_obj.name,
                    f"tools/{p_obj.name}",
                    p_obj.stem,
                )
                found_key = next((c for c in candidates if c in pinned_dict), None)
                if found_key is None:
                    raise HotfixError(
                        f"Pin-Integrity 校验失败：{_YAML_COLLECT_ANCHOR} 中 _BOUNDED_SOURCE_SHA256 缺失 {bp_rel} 条目"
                    )
                matched_keys.add(found_key)
                bp_payload = eff_bytes(bp_rel)
                if bp_payload is not None:
                    actual_bp_sha = hashlib.sha256(bp_payload).hexdigest()
                    if pinned_dict[found_key] != actual_bp_sha:
                        raise HotfixError(
                            f"Pin-Integrity 锚点哈希不一致：{_YAML_COLLECT_ANCHOR} 中 _BOUNDED_SOURCE_SHA256[{found_key!r}]="
                            f"{pinned_dict[found_key]!r} != sha256({bp_rel}) ({actual_bp_sha})；请同批更新。"
                        )
            if set(pinned_dict.keys()) != matched_keys:
                extra = sorted(set(pinned_dict.keys()) - matched_keys)
                raise HotfixError(
                    f"Pin-Integrity 校验失败：{_YAML_COLLECT_ANCHOR} 中 _BOUNDED_SOURCE_SHA256 含未识别键：{extra}"
                )


def _normalize_host_mirror_map(
    raw_map: Mapping[str, object] | None,
) -> dict[str, tuple[Path, int]]:
    if raw_map is None:
        return dict(HOST_MIRROR_MAP)
    norm_map: dict[str, tuple[Path, int]] = {}
    for raw_k, raw_v in raw_map.items():
        k = PurePosixPath(str(raw_k)).as_posix()
        default_mode = HOST_MIRROR_MAP[k][1] if k in HOST_MIRROR_MAP else (0o644 if k.endswith("_auth.py") else 0o755)
        if isinstance(raw_v, tuple) and len(raw_v) == 2:
            norm_map[k] = (Path(str(raw_v[0])), int(raw_v[1]))
        elif isinstance(raw_v, (Path, str)):
            norm_map[k] = (Path(raw_v), default_mode)
        elif isinstance(raw_v, Mapping) and "path" in raw_v:
            norm_map[k] = (Path(str(raw_v["path"])), int(raw_v.get("mode", default_mode)))
        else:
            raise HotfixError(f"无效的 host_mirror_map 配置项：{raw_k!r} -> {raw_v!r}")
    return norm_map


def _verify_apache_boundary_same_tree(root: Path, raw_http_root: Path | None = None) -> None:
    conf_path = APACHE_PUBLIC_BOUNDARY_CONF
    if not conf_path.exists():
        return
    try:
        conf_text = conf_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise HotfixError(f"无法读取 Apache 公共边界配置 {conf_path}：{exc}") from exc

    meaningful_lines = [
        ln.strip() for ln in conf_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    # Also inspect comment metadata lines if they explicitly declare http_root
    has_root_hint = bool(meaningful_lines) or ("http_root" in conf_text or "/" in conf_text)
    if not conf_text.strip() or not has_root_hint:
        return

    accepted_tokens = {str(root).rstrip("/")}
    if raw_http_root is not None:
        raw_clean = str(Path(raw_http_root).expanduser()).rstrip("/")
        if raw_clean and Path(raw_clean).resolve(strict=False) == root:
            accepted_tokens.add(raw_clean)

    for tok in accepted_tokens:
        if tok and re.search(rf"(?<![A-Za-z0-9_./-]){re.escape(tok)}(?![A-Za-z0-9_-])", conf_text):
            return

    raise HotfixError(
        f"拒绝跨代码树覆盖宿主公共端点：{conf_path} 指向其他活动 http_root（不包含当前 {root}）"
    )


def _prepare_host_mirror_item(
    target_rel: str,
    mirror_path: Path,
    target_mode: int,
    new_bytes: bytes,
) -> dict[str, object] | None:
    if not os.path.lexists(mirror_path):
        return None

    m_old_bytes, m_st = _read_regular_nofollow(mirror_path, "宿主镜像端点")
    try:
        p_st = mirror_path.parent.lstat()
    except OSError as exc:
        raise HotfixError(f"宿主镜像父目录不存在：{mirror_path.parent} ({exc})") from exc
    if stat.S_ISLNK(p_st.st_mode) or not stat.S_ISDIR(p_st.st_mode):
        raise HotfixError(f"宿主镜像父目录不是实体目录：{mirror_path.parent}")

    if os.geteuid() != 0 and not os.access(mirror_path.parent, os.W_OK | os.X_OK):
        raise HotfixError(
            f"宿主镜像端点目录无写权限：{mirror_path.parent}；请使用 sudo 运行 tools/hotfix.py 以同步更新 {mirror_path}"
        )

    return {
        "target_rel": target_rel,
        "mirror_path": mirror_path,
        "target_path": mirror_path,
        "new_bytes": new_bytes,
        "new_sha256": hashlib.sha256(new_bytes).hexdigest(),
        "old_bytes": m_old_bytes,
        "old_sha256": hashlib.sha256(m_old_bytes).hexdigest(),
        "old_mode": stat.S_IMODE(m_st.st_mode),
        "target_mode": int(target_mode),
        "old_uid": m_st.st_uid,
        "old_gid": m_st.st_gid,
    }


def _read_json_safely(path: Path) -> tuple[dict[str, object] | None, str | None]:
    try:
        raw, st = _read_regular_nofollow(path, "状态文件")
        if st.st_size > 2 * 1024 * 1024:
            return None, f"{path.name} 超过大小上限"
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            return None, f"{path.name} 顶层不是 JSON 对象"
        return doc, None
    except (HotfixError, UnicodeError, json.JSONDecodeError) as exc:
        return None, str(exc)


def inspect_worker_busy_state(
    service: str,
    http_root: Path,
    *,
    active_project: Path | None = None,
    now_epoch: float | None = None,
) -> dict[str, object]:
    status_dir = http_root / "monitor/status"
    now_val = time.time() if now_epoch is None else now_epoch

    if service == "manual-ztp-worker":
        req_doc, req_err = _read_json_safely(status_dir / "manual-ztp.request.json")
        if req_err or req_doc is None or not isinstance(req_doc.get("requests"), list):
            return {"state": "uncertain", "request_ids": [], "reason": req_err or "manual-ztp.request.json 格式无效"}
        st_doc, st_err = _read_json_safely(status_dir / "manual-ztp.status.json")
        if st_err or st_doc is None or not isinstance(st_doc.get("devices"), dict):
            return {"state": "uncertain", "request_ids": [], "reason": st_err or "manual-ztp.status.json 缺失或损坏"}
        req_ids: list[str] = []
        for req in req_doc["requests"]:
            if isinstance(req, dict):
                rid = str(req.get("operation_id") or req.get("trigger_id") or req.get("hostname") or "queued-req")
                req_ids.append(rid)
            else:
                req_ids.append("malformed-queued-req")
        for host, dev in st_doc["devices"].items():
            if not isinstance(dev, dict):
                return {"state": "uncertain", "request_ids": req_ids, "reason": f"设备 {host} 状态条目损坏"}
            st_name = str(dev.get("state") or "")
            if st_name in MANUAL_ZTP_ACTIVE_REQUEST_STATES:
                rid = str(dev.get("operation_id") or dev.get("trigger_id") or f"{host}:{st_name}")
                if rid not in req_ids:
                    req_ids.append(rid)
        if req_ids:
            return {"state": "busy", "request_ids": req_ids, "reason": f"存在排队或在途请求 ({', '.join(req_ids)})"}
        updated_raw = str(st_doc.get("updated_at") or "").strip()
        if updated_raw:
            norm_iso = updated_raw[:-1] + "+00:00" if updated_raw.endswith("Z") else updated_raw
            if len(norm_iso) >= 5 and norm_iso[-5] in "+-" and norm_iso[-4:].isdigit():
                norm_iso = f"{norm_iso[:-2]}:{norm_iso[-2:]}"
            try:
                ts = datetime.fromisoformat(norm_iso).timestamp()
                if now_val - ts > STALE_STATUS_MAX_AGE_SECONDS:
                    return {"state": "uncertain", "request_ids": [], "reason": "manual-ztp.status.json 时间戳陈旧"}
            except ValueError:
                return {"state": "uncertain", "request_ids": [], "reason": "manual-ztp.status.json 时间戳无法解析"}
        return {"state": "idle", "request_ids": [], "reason": "队列为空且无活动请求"}

    if service == "switch-collection-worker":
        req_file = status_dir / "switch-collection.request"
        if os.path.lexists(req_file):
            try:
                req_st = req_file.lstat()
                if stat.S_ISLNK(req_st.st_mode) or not stat.S_ISREG(req_st.st_mode):
                    return {
                        "state": "busy",
                        "request_ids": ["request:non_regular"],
                        "reason": "switch-collection.request 不是普通非软链接文件",
                        "has_ram_passwords": False,
                        "ram_password_platforms": [],
                        "corrupt_state": True,
                    }
            except OSError as exc:
                return {
                    "state": "busy",
                    "request_ids": ["request:unreadable"],
                    "reason": str(exc),
                    "has_ram_passwords": False,
                    "ram_password_platforms": [],
                    "corrupt_state": True,
                }

        has_auto_sched = os.path.lexists(status_dir / "auto-schedule.status.json")
        has_legacy_core = (
            os.path.lexists(req_file)
            and os.path.lexists(status_dir / "switch-collection.status.json")
            and os.path.lexists(status_dir / "yaml-backup.status.json")
        )
        if not has_auto_sched and not has_legacy_core:
            return {
                "state": "uncertain",
                "request_ids": [],
                "reason": "采集队列或状态文件缺失",
                "has_ram_passwords": False,
                "ram_password_platforms": [],
                "corrupt_state": False,
            }

        auto_state = auto_schedule_contract.inspect_auto_worker_busy_and_credentials(status_dir)
        ram_platforms = list(auto_state.ram_password_platforms)
        if auto_state.busy:
            reasons = list(auto_state.busy_reasons) or ["corrupt_state"]
            return {
                "state": "busy",
                "request_ids": reasons,
                "reason": f"采集/备份在途或状态异常 ({', '.join(reasons)})",
                "has_ram_passwords": auto_state.has_ram_passwords,
                "ram_password_platforms": ram_platforms,
                "corrupt_state": auto_state.corrupt_state,
                "ufm_slow_running": auto_state.ufm_slow_running,
            }
        return {
            "state": "idle",
            "request_ids": [],
            "reason": "采集与备份队列均为空闲",
            "has_ram_passwords": auto_state.has_ram_passwords,
            "ram_password_platforms": ram_platforms,
            "corrupt_state": False,
            "ufm_slow_running": False,
        }

    # ztp-monitor: check active manual ZTP rounds waiting on monitor
    st_path = status_dir / "manual-ztp.status.json"
    if os.path.lexists(st_path):
        st_doc, st_err = _read_json_safely(st_path)
        if st_err or st_doc is None:
            return {"state": "uncertain", "request_ids": [], "reason": st_err or "manual-ztp.status.json 损坏"}
        waiting = [
            str(v.get("operation_id") or k)
            for k, v in (st_doc.get("devices") or {}).items()
            if isinstance(v, dict) and v.get("state") in MANUAL_ZTP_ACTIVE_REQUEST_STATES
        ]
        if waiting:
            return {"state": "busy", "request_ids": waiting, "reason": f"存在等待监控确认的在途操作 ({', '.join(waiting)})"}
    return {"state": "idle", "request_ids": [], "reason": "无在途监控依赖任务"}


def _atomic_swap_preserving_meta(
    target: Path,
    payload: bytes,
    *,
    mode: int,
    uid: int,
    gid: int,
    on_replaced: Callable[[], None] | None = None,
) -> None:
    tmp_name = f".hotfix-{target.name}-{secrets.token_hex(8)}.tmp"
    parent_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    fd = -1
    try:
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            0o600,
            dir_fd=parent_fd,
        )
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, target.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        if on_replaced is not None:
            on_replaced()
        os.fsync(parent_fd)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    finally:
        os.close(parent_fd)


def _verify_target_matches_original(item: Mapping[str, object]) -> bool:
    try:
        cur_bytes, cur_st = _read_regular_nofollow(Path(str(item["target_path"])), "回滚复核目标文件")
    except (HotfixError, OSError):
        return False
    return (
        cur_bytes == item["old_bytes"]
        and stat.S_IMODE(cur_st.st_mode) == int(item["old_mode"])
        and cur_st.st_uid == int(item["old_uid"])
        and cur_st.st_gid == int(item["old_gid"])
    )


def _verify_safe_rel_regular_file(base_dir: Path, rel_str: str) -> bool:
    if not isinstance(rel_str, str) or not rel_str or "\\" in rel_str:
        return False
    pure = PurePosixPath(rel_str)
    if pure.is_absolute() or not pure.parts or any(p in {"", ".", ".."} for p in pure.parts):
        return False
    try:
        cur = base_dir.resolve(strict=True)
        for part in pure.parts[:-1]:
            cur = cur / part
            st_d = cur.lstat()
            if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                return False
        leaf = cur / pure.parts[-1]
        st_f = leaf.lstat()
        return not stat.S_ISLNK(st_f.st_mode) and stat.S_ISREG(st_f.st_mode)
    except OSError:
        return False


_LOAD_PARSE_ARGS_CACHE: dict[tuple[str, int, int], Callable[[list[str]], argparse.Namespace]] = {}


def _resolve_load_parse_args_fn(project: Path) -> Callable[[list[str]], argparse.Namespace] | None:
    candidates: list[Path] = []
    if project.parent.name == "DAY0-Prepare":
        candidates.append(project.parent / "11-load.py")
    candidates.append(REPO_ROOT / "DAY0-Prepare/11-load.py")

    seen_resolved: set[Path] = set()
    for cand in candidates:
        try:
            if not cand.is_file() or cand.is_symlink():
                continue
            resolved = cand.resolve(strict=True)
            if resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)
            st = resolved.stat()
            cache_key = (os.fspath(resolved), st.st_mtime_ns, st.st_size)
            cached = _LOAD_PARSE_ARGS_CACHE.get(cache_key)
            if cached is not None:
                return cached
            raw = resolved.read_bytes()
            if b"def parse_args" not in raw:
                continue
            mod_name = f"_hotfix_load_parser_{hashlib.sha256(os.fsencode(resolved)).hexdigest()[:12]}"
            loader = importlib.machinery.SourceFileLoader(mod_name, os.fspath(resolved))
            spec = importlib.util.spec_from_loader(mod_name, loader)
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            prev = sys.modules.get(mod_name)
            sys.modules[mod_name] = mod
            try:
                spec.loader.exec_module(mod)
            finally:
                if prev is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = prev
            fn = getattr(mod, "parse_args", None)
            if callable(fn):
                _LOAD_PARSE_ARGS_CACHE[cache_key] = fn
                return fn
        except Exception:
            continue
    return None


def _reconstruct_argv_from_effective(project: Path, effective: Mapping[str, object]) -> list[str] | None:
    if effective.get("import_source_timestamp") is not None or effective.get("import_output_timestamp") is not None:
        return None

    rebuilt: list[str] = ["-p", project.name]

    exp_host_role: str | None = None
    host_role = effective.get("host_role")
    if isinstance(host_role, Mapping):
        host_role = host_role.get("value") or host_role.get("role")
    if isinstance(host_role, str) and host_role.strip():
        exp_host_role = host_role.strip()
        rebuilt.extend(["--host-role", exp_host_role])

    exp_scope: str | None = None
    scope = effective.get("scope")
    if isinstance(scope, Mapping):
        scope = scope.get("value") or scope.get("scope")
    if isinstance(scope, str) and scope.strip():
        exp_scope = scope.strip()
        rebuilt.extend(["--scope", exp_scope])

    exp_switch: str | None = None
    sw = effective.get("switch")
    if sw is None:
        sw = effective.get("switch_filter") if "switch_filter" in effective else effective.get("switches")
    if isinstance(sw, Mapping):
        sw = sw.get("value") or sw.get("raw") or sw.get("switch") or sw.get("mode")
    if isinstance(sw, str):
        if sw.strip() and sw.strip().lower() != "all":
            exp_switch = sw.strip()
            rebuilt.extend(["--switch", exp_switch])
    elif isinstance(sw, (list, tuple)):
        sw_items = [str(x).strip() for x in sw if isinstance(x, str) and str(x).strip()]
        if sw_items and [x.lower() for x in sw_items] != ["all"]:
            exp_switch = ",".join(sw_items)
            rebuilt.extend(["--switch", exp_switch])

    upg_enabled = effective.get("upgrade_enabled")
    no_upg = effective.get("no_upgrade")
    if upg_enabled is not None and not isinstance(upg_enabled, bool):
        return None
    if no_upg is not None and not isinstance(no_upg, bool):
        return None

    upg_legacy = effective.get("upgrade")
    upg_legacy_enabled: bool | None = None
    if isinstance(upg_legacy, bool):
        upg_legacy_enabled = upg_legacy
    elif isinstance(upg_legacy, Mapping) and upg_legacy.get("enabled") is not None:
        if not isinstance(upg_legacy.get("enabled"), bool):
            return None
        upg_legacy_enabled = bool(upg_legacy.get("enabled"))

    # Reject contradictory upgrade / no_upgrade flags in receipt
    if (upg_enabled is True and no_upg is True) or (upg_enabled is False and no_upg is False):
        return None
    if upg_legacy_enabled is True and (no_upg is True or upg_enabled is False):
        return None
    if upg_legacy_enabled is False and (no_upg is False or upg_enabled is True):
        return None

    exp_no_upgrade = bool(upg_enabled is False or no_upg is True or upg_legacy_enabled is False)
    if exp_no_upgrade:
        rebuilt.append("--no-upgrade")

    exp_mini_mode: str = "none"
    exp_mini_val: str | None = None
    mini = effective.get("mini")
    if isinstance(mini, Mapping):
        if mini.get("enabled") is not False and mini.get("active") is not False:
            m_val = mini.get("value") or mini.get("mode") or mini.get("profile") or mini.get("level")
            if isinstance(m_val, str) and m_val.strip() and m_val.strip().lower() not in {"none", "off", "false", "disabled"}:
                exp_mini_mode = "value"
                exp_mini_val = m_val.strip()
                rebuilt.append(f"--mini={exp_mini_val}")
            elif mini.get("enabled") is True:
                exp_mini_mode = "bare"
                rebuilt.append("--mini")
    elif mini is True:
        exp_mini_mode = "bare"
        rebuilt.append("--mini")
    elif isinstance(mini, str) and mini.strip() and mini.strip().lower() not in {"none", "off", "false", "disabled"}:
        exp_mini_mode = "value"
        exp_mini_val = mini.strip()
        rebuilt.append(f"--mini={exp_mini_val}")

    exp_p2p_file: str | None = None
    p2p_blk = effective.get("p2p")
    if isinstance(p2p_blk, Mapping) and p2p_blk.get("source") == "flag":
        raw_p2p: object = None
        for k in ("path", "relative_path", "rel_path", "project_rel_path", "repo_rel_path", "file", "p2p_file", "arg", "value"):
            if p2p_blk.get(k) is not None:
                raw_p2p = p2p_blk.get(k)
                break
        if not isinstance(raw_p2p, str) or not raw_p2p.strip():
            return None
        p2p_rel = raw_p2p.strip()
        if os.path.lexists(project / p2p_rel):
            if not _verify_safe_rel_regular_file(project, p2p_rel):
                return None
        elif project.parent.name == "DAY0-Prepare" and _verify_safe_rel_regular_file(project.parent.parent, p2p_rel):
            pass
        else:
            return None
        exp_p2p_file = p2p_rel
        rebuilt.extend(["--p2p-file", p2p_rel])

    parse_fn = _resolve_load_parse_args_fn(project)
    if parse_fn is None:
        return None
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            parsed = parse_fn(list(rebuilt))
    except (SystemExit, Exception):
        return None

    if getattr(parsed, "project", None) != project.name:
        return None
    if getattr(parsed, "host_role", None) != exp_host_role:
        return None
    if getattr(parsed, "deployment_scope", None) != (exp_scope or "all"):
        return None
    if getattr(parsed, "switch_scope", None) != exp_switch:
        return None
    if bool(getattr(parsed, "no_upgrade", False)) is not exp_no_upgrade:
        return None
    if getattr(parsed, "p2p_file", None) != exp_p2p_file:
        return None
    if exp_mini_mode == "none" and getattr(parsed, "mini", None) is not None:
        return None
    if exp_mini_mode == "value" and getattr(parsed, "mini", None) != exp_mini_val:
        return None
    if exp_mini_mode == "bare" and getattr(parsed, "mini", None) is None:
        return None

    return rebuilt


def _read_matching_load_receipt(project: Path | None) -> list[str] | None:
    if project is None:
        return None
    rec_path = project / "99-output-ztp/load-records/current_success.json"
    rel_path = project / "99-output-ztp/current-release.json"
    try:
        rec_raw, _ = _read_regular_nofollow(rec_path, "load receipt")
        rel_raw, _ = _read_regular_nofollow(rel_path, "current-release")
        rec = json.loads(rec_raw.decode("utf-8"))
        if (
            rec.get("schema_version") == 1
            and rec.get("project") == project.name
            and rec.get("result") == "committed_serving"
            and rec.get("release_manifest_sha256") == hashlib.sha256(rel_raw).hexdigest()
        ):
            inv = rec.get("invocation")
            argv = inv.get("argv") if isinstance(inv, dict) else None
            if isinstance(argv, list) and len(argv) > 0 and all(isinstance(x, str) for x in argv):
                return argv
            if argv is None:
                eff = rec.get("effective")
                if isinstance(eff, Mapping):
                    return _reconstruct_argv_from_effective(project, eff)
                return None
            if isinstance(argv, list) and len(argv) == 0:
                eff = rec.get("effective")
                if isinstance(eff, Mapping):
                    return _reconstruct_argv_from_effective(project, eff)
                return argv
    except Exception:
        return None
    return None


def _batch_sort_key(batch_id: str, started_at: str) -> tuple[str, int, str]:
    m = BATCH_SORT_RE.match(batch_id)
    if m:
        return (m.group(1), int(m.group(2)) if m.group(2) else 0, started_at)
    return (started_at, 0, batch_id)


def _scan_backup_batches(backup_root: Path) -> list[tuple[Path, dict[str, object]]]:
    if not backup_root.exists() or not backup_root.is_dir():
        return []
    records: list[tuple[Path, dict[str, object]]] = []
    try:
        entries = list(os.scandir(backup_root))
    except OSError:
        return []
    for ent in entries:
        if not ent.is_dir(follow_symlinks=False):
            continue
        b_dir = Path(ent.path)
        ev_file = b_dir / "event.json"
        if not os.path.lexists(ev_file):
            continue
        doc, err = _read_json_safely(ev_file)
        if err or doc is None:
            continue
        records.append((b_dir, doc))
    records.sort(
        key=lambda pair: _batch_sort_key(
            str(pair[1].get("batch_id") or pair[0].name),
            str(pair[1].get("started_at") or ""),
        )
    )
    return records


def _run_list_mode(root: Path, eff_state_root: Path, *, as_json: bool) -> int:
    backup_root = eff_state_root / "hotfix-backup"
    records = _scan_backup_batches(backup_root)
    batches_out: list[dict[str, object]] = []
    pending_services_set: dict[str, str] = {}

    for b_dir, ev in records:
        b_id = str(ev.get("batch_id") or b_dir.name)
        kind = str(ev.get("kind") or "apply")
        state = str(ev.get("state") or "unknown")
        started_at = str(ev.get("started_at") or "")
        completed_at = ev.get("completed_at")
        svc_states_raw = ev.get("service_states")
        svc_states = dict(svc_states_raw) if isinstance(svc_states_raw, Mapping) else {}
        pending_svcs = [str(k) for k, v in svc_states.items() if v == "等待重启"]
        for s_name in pending_svcs:
            pending_services_set[s_name] = b_id

        files_raw = ev.get("files") if isinstance(ev.get("files"), list) else []
        targets = [str(f.get("target")) for f in files_raw if isinstance(f, Mapping) and f.get("target")]
        mirrors_raw = ev.get("host_mirrors") if isinstance(ev.get("host_mirrors"), list) else []
        mirror_paths = [
            str(m.get("mirror_path") or m.get("path"))
            for m in mirrors_raw
            if isinstance(m, Mapping) and (m.get("mirror_path") or m.get("path"))
        ]

        batches_out.append({
            "batch_id": b_id,
            "kind": kind,
            "state": state,
            "started_at": started_at,
            "completed_at": completed_at,
            "operator": ev.get("operator"),
            "http_root": ev.get("http_root"),
            "project": ev.get("project"),
            "files": targets,
            "host_mirrors": mirror_paths,
            "service_states": svc_states,
            "pending_restart_services": pending_svcs,
            "rollback_of": ev.get("rollback_of"),
            "reverted_by_batch": ev.get("reverted_by_batch"),
        })

    if as_json:
        payload = {
            "schema_version": 1,
            "http_root": str(root),
            "backup_root": str(backup_root),
            "batches": batches_out,
            "pending_restart_services": list(pending_services_set.keys()),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if not batches_out:
        print(f"[HOTFIX-LIST] 暂无历史热修备份批次（{backup_root}）。")
        return 0

    print(f"[HOTFIX-LIST] 备份根目录：{backup_root}（共 {len(batches_out)} 个批次）")
    for row in batches_out:
        tags: list[str] = [f"kind={row['kind']}", f"state={row['state']}"]
        if row.get("rollback_of"):
            tags.append(f"rollback_of={row['rollback_of']}")
        if row.get("reverted_by_batch"):
            tags.append(f"reverted_by={row['reverted_by_batch']}")
        if row["pending_restart_services"]:
            tags.append(f"等待重启={','.join(row['pending_restart_services'])}")
        files_disp = ", ".join(row["files"]) if row["files"] else "(无文件)"
        print(f"  - {row['batch_id']} [{'; '.join(tags)}] {row['started_at']} -> {files_disp}")
    if pending_services_set:
        print(f"[等待重启] 历史批次标记等待重启的常驻服务：{', '.join(pending_services_set.keys())}")
    return 0


def _allocate_backup_dir(backup_root: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = backup_root / stamp
    suffix_idx = 1
    while backup_dir.exists():
        backup_dir = backup_root / f"{stamp}_{suffix_idx}"
        suffix_idx += 1
    return backup_dir


def _apply_effective_consumer_for_item(
    item: dict[str, object],
    *,
    active_proj: Path | None,
    has_synced_host_mirror: bool,
) -> None:
    t_rel = str(item["target_rel"])
    cons = classify_target_consumer(t_rel, active_project_name=active_proj.name if active_proj else None)
    if t_rel.endswith(".cgi") and has_synced_host_mirror:
        cons = {
            "tier": 1,
            "subtier": "cgi_host_mirror",
            "service": None,
            "unit": None,
            "description": "CGI 脚本与宿主端点已同步替换（即时生效，无需 11-load.py）",
        }
    item["consumer"] = cons


def _execute_locked_swaps_with_rollback(
    *,
    items: list[dict[str, object]],
    mirror_items: list[dict[str, object]],
    backup_root: Path,
    backup_dir: Path,
    event_path: Path,
    event_doc: dict[str, object],
    mid_swap_hook: Callable[[int, str], None] | None,
) -> None:
    (backup_dir / "files").mkdir(parents=True, mode=0o700)
    os.chmod(backup_root, 0o700)
    os.chmod(backup_dir, 0o700)
    for it in items:
        b_file = backup_dir / "files" / str(it["target_rel"])
        b_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fs_atomic.atomic_write_bytes(b_file, bytes(it["old_bytes"]), mode=0o600)

    if mirror_items:
        (backup_dir / "host_mirrors").mkdir(parents=True, exist_ok=True, mode=0o700)
        for hm in mirror_items:
            mb_file = backup_dir / "host_mirrors" / str(hm["target_rel"])
            mb_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fs_atomic.atomic_write_bytes(mb_file, bytes(hm["old_bytes"]), mode=0o600)

    fs_atomic.atomic_write_json(event_path, event_doc, mode=0o600)

    swap_plan: list[dict[str, object]] = []
    for it in items:
        t_rel = str(it["target_rel"])
        swap_plan.append({
            "id": t_rel,
            "hook_label": t_rel,
            "target_path": Path(str(it["target_path"])),
            "new_bytes": bytes(it["new_bytes"]),
            "old_bytes": bytes(it["old_bytes"]),
            "old_mode": int(it["old_mode"]),
            "target_mode": int(it["target_mode"]),
            "old_uid": int(it["old_uid"]),
            "old_gid": int(it["old_gid"]),
            "backup_file": backup_dir / "files" / t_rel,
        })
    for hm in mirror_items:
        m_rel = str(hm["target_rel"])
        m_path = Path(str(hm["mirror_path"]))
        swap_plan.append({
            "id": str(m_path),
            "hook_label": str(m_path),
            "target_path": m_path,
            "new_bytes": bytes(hm["new_bytes"]),
            "old_bytes": bytes(hm["old_bytes"]),
            "old_mode": int(hm["old_mode"]),
            "target_mode": int(hm["target_mode"]),
            "old_uid": int(hm["old_uid"]),
            "old_gid": int(hm["old_gid"]),
            "backup_file": backup_dir / "host_mirrors" / m_rel,
        })

    attempted: list[dict[str, object]] = []
    replaced_targets: list[str] = []
    persisted_targets: list[str] = []
    try:
        for idx, op in enumerate(swap_plan):
            op_id = str(op["id"])
            if mid_swap_hook is not None:
                mid_swap_hook(idx, str(op["hook_label"]))
            attempted.append(op)
            _atomic_swap_preserving_meta(
                Path(str(op["target_path"])),
                bytes(op["new_bytes"]),
                mode=int(op["target_mode"]),
                uid=int(op["old_uid"]),
                gid=int(op["old_gid"]),
                on_replaced=lambda _id=op_id: replaced_targets.append(_id),
            )
            persisted_targets.append(op_id)
        if os.geteuid() == 0:
            for op in swap_plan:
                if op["id"] in {"ztp/tools/_bounded_process.py", "ztp/tools/_bounded_process_launcher.py"}:
                    from tools.ssh_key_preparation import prepare_backup_dependencies
                    prepare_backup_dependencies(Path(str(op["target_path"])).parents[2])
                    break
    except BaseException as swap_exc:
        rollback_sync_failed: set[str] = set()
        replaced_set = set(replaced_targets)
        for done in reversed(attempted):
            d_id = str(done["id"])
            if d_id not in replaced_set and _verify_target_matches_original(done):
                continue
            b_src = Path(str(done["backup_file"]))
            try:
                _atomic_swap_preserving_meta(
                    Path(str(done["target_path"])),
                    b_src.read_bytes(),
                    mode=int(done["old_mode"]),
                    uid=int(done["old_uid"]),
                    gid=int(done["old_gid"]),
                )
            except OSError:
                rollback_sync_failed.add(d_id)

        unrestored_targets: list[str] = []
        for chk in swap_plan:
            c_id = str(chk["id"])
            if c_id in rollback_sync_failed or not _verify_target_matches_original(chk):
                unrestored_targets.append(c_id)

        rb_ok = len(unrestored_targets) == 0
        event_doc["replaced_targets"] = list(replaced_targets)
        event_doc["persisted_targets"] = list(persisted_targets)
        if rb_ok:
            event_doc["state"] = "rolled_back"
        else:
            event_doc["state"] = "rollback_failed"
            event_doc["unrestored_targets"] = unrestored_targets
        event_doc["error"] = str(swap_exc)
        event_doc["completed_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
        fs_atomic.atomic_write_json(event_path, event_doc, mode=0o600)
        raise HotfixError(
            f"替换中途失败，{'已从备份完整回滚本批文件' if rb_ok else '回滚异常，请立即运行 http-doctor.py 核查'}：{swap_exc}"
        ) from swap_exc

    event_doc["replaced_targets"] = list(replaced_targets)
    event_doc["persisted_targets"] = list(persisted_targets)
    event_doc["state"] = "completed"
    event_doc["completed_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    fs_atomic.atomic_write_json(event_path, event_doc, mode=0o600)


def _post_swap_consumer_guidance(
    *,
    items: list[dict[str, object]],
    args: argparse.Namespace,
    root: Path,
    active_proj: Path | None,
    runner: Callable[..., subprocess.CompletedProcess],
    input_fn: Callable[[str], str],
    event_doc: dict[str, object],
    event_path: Path,
) -> int:
    seen_services: dict[str, str] = {}
    needs_load = False
    for it in items:
        t_rel = str(it["target_rel"])
        cons = it["consumer"]  # type: ignore[assignment]
        tier = int(cons["tier"])  # type: ignore[index]
        if tier == 1:
            if _is_tier_1b_monitor_render_target(t_rel):
                print(
                    f"[已替换] {t_rel}：已替换，将在下一轮采集或下次运行时自动生效"
                    "（如需立即刷新当前监控页面可执行：python3 -B monitor/generate-monitor-html.py --no-p2p-convert）"
                )
            else:
                print(f"[已替换] {t_rel}：已替换，将在下一轮采集或下次运行时自动生效")
        elif tier == 2:
            svcs_for_item: list[tuple[str, str]] = list(
                cons.get("services") or [(str(cons["service"]), str(cons["unit"]))]  # type: ignore[union-attr,index]
            )
            svc_label = ", ".join(s for s, _ in svcs_for_item)
            print(f"[已替换] {t_rel}：文件已替换（关联常驻服务 {svc_label}）")
            for s_name, s_unit in svcs_for_item:
                seen_services[s_name] = s_unit
        else:
            print(f"[已替换] {t_rel}：文件已替换（需重新执行 11-load.py 发布生效）")
            needs_load = True

    forced_ids_all: list[str] = []
    service_states: dict[str, str] = {}
    for svc, unit in seen_services.items():
        try:
            active_res = runner(["systemctl", "is-active", "--quiet", unit], capture_output=True, text=True, check=False)
            is_running = active_res.returncode == 0
        except FileNotFoundError:
            is_running = False
        if not is_running:
            service_states[svc] = "已替换"
            print(f"[已替换] {svc} ({unit}) 当前未运行；下次启动将直接加载新代码。")
            continue

        busy_info = inspect_worker_busy_state(svc, root, active_project=active_proj)
        b_state = str(busy_info["state"])
        req_ids = list(busy_info["request_ids"])  # type: ignore[arg-type]
        ram_platforms = list(busy_info.get("ram_password_platforms") or [])  # type: ignore[arg-type]

        if b_state in {"busy", "uncertain"}:
            if not args.force_restart:
                service_states[svc] = "等待重启"
                print(
                    f"[等待重启] {svc}：{busy_info['reason']}；已默认延迟重启（队列文件完整保留未清空）。"
                )
                continue
            if not args.yes:
                if not sys.stdin.isatty():
                    service_states[svc] = "等待重启"
                    print(f"[等待重启] {svc}：非交互强制重启需同时传入 --force-restart -y。")
                    continue
                confirm_tok = input_fn(
                    f"警告：{svc} 存在在途/未决状态 ({busy_info['reason']})，输入 FORCE 确认强制重启（队列文件不会清空）："
                ).strip()
                if confirm_tok != "FORCE":
                    service_states[svc] = "等待重启"
                    print(f"[等待重启] {svc}：未确认强制重启，保持延迟重启。")
                    continue
            forced_ids_all.extend(req_ids or [f"{svc}:{b_state}"])
        else:
            if ram_platforms and not args.force_restart:
                plat_str = ", ".join(str(p) for p in ram_platforms)
                if args.yes or not sys.stdin.isatty():
                    service_states[svc] = "等待重启"
                    print(
                        f"[等待重启] {svc}：检测到活动内存备份口令 ({plat_str})，重启后内存备份口令会清空；"
                        "已安全延迟重启（如需忽略并立即重启请显式传入 --force-restart -y）。"
                    )
                    continue
                ans_pw = input_fn(
                    f"警告：{svc} 当前持有内存备份口令 ({plat_str})，重启后内存备份口令会清空（需重新输入），是否仍立即重启 {unit}? [y/N]: "
                ).strip().lower()
                if ans_pw not in {"y", "yes"}:
                    service_states[svc] = "等待重启"
                    print(f"[等待重启] {svc}：为保留内存备份口令，操作员选择延迟重启。")
                    continue
            elif not args.yes:
                ans_r = input_fn(f"{svc} 队列为空且无活动请求，是否立即重启 {unit}? [y/N]: ").strip().lower()
                if ans_r not in {"y", "yes"}:
                    service_states[svc] = "等待重启"
                    print(f"[等待重启] {svc}：操作员选择稍后手工重启。")
                    continue

            # Re-verify queue & ACTIVE_REQUEST_STATES immediately before systemctl restart!
            recheck = inspect_worker_busy_state(svc, root, active_project=active_proj)
            if recheck["state"] != "idle":
                service_states[svc] = "等待重启"
                print(f"[等待重启] {svc}：重启前二次复核发现新请求/状态变化 ({recheck['reason']})，已安全取消重启。")
                continue
            if not args.force_restart and args.yes and recheck.get("ram_password_platforms"):
                service_states[svc] = "等待重启"
                print(f"[等待重启] {svc}：重启前二次复核发现新写入的内存备份口令，已安全取消重启。")
                continue

        rst_res = runner(["systemctl", "restart", unit], capture_output=True, text=True, check=False)
        if rst_res.returncode != 0:
            service_states[svc] = "等待重启"
            fs_atomic.atomic_write_json(
                event_path,
                {**event_doc, "forced_restart_affected_requests": forced_ids_all, "service_states": service_states},
                mode=0o600,
            )
            raise HotfixError(f"重启 {unit} 失败 (rc={rst_res.returncode}): {rst_res.stderr.strip()}")
        service_states[svc] = "已重启"
        print(f"[已重启] {svc} ({unit})：systemctl restart 已完成（未触碰请求队列文件）。")
        ver_res = runner(["systemctl", "is-active", "--quiet", unit], capture_output=True, text=True, check=False)
        if ver_res.returncode == 0:
            service_states[svc] = "已验证"
            print(f"[已验证] {svc} ({unit})：服务运行态核验正常，新代码已验证生效。")

    if forced_ids_all or service_states:
        event_doc["forced_restart_affected_requests"] = forced_ids_all
        event_doc["service_states"] = service_states
        fs_atomic.atomic_write_json(event_path, event_doc, mode=0o600)

    if needs_load:
        recorded_argv = _read_matching_load_receipt(active_proj)
        if recorded_argv is not None and active_proj is not None:
            cmd_disp = shlex.join(["python3", "DAY0-Prepare/11-load.py", *recorded_argv])
            print(f"[LOAD-HINT] 检测到匹配当前项目的上次成功 load 参数：{cmd_disp}")
            if not args.yes and sys.stdin.isatty():
                ans_l = input_fn("是否按当前活动项目参数执行一次 11-load.py? [y/N]: ").strip().lower()
                if ans_l in {"y", "yes"}:
                    load_res = runner(
                        [sys.executable, "-B", str(root / "DAY0-Prepare/11-load.py"), *recorded_argv],
                        cwd=root, check=False,
                    )
                    return int(load_res.returncode)
        else:
            fallback_cmd = ["sudo", "python3", "DAY0-Prepare/11-load.py"]
            if active_proj is not None:
                fallback_cmd.extend(["-p", active_proj.name])
            print(f"[LOAD-HINT] 未找到可直接重放的匹配 load 回执；请人工执行：{shlex.join(fallback_cmd)}")
    return 0


def _print_dry_run_plan(
    *,
    mode_label: str,
    root: Path,
    active_proj: Path | None,
    items: list[dict[str, object]],
    mirror_items: list[dict[str, object]],
    as_json: bool,
    rollback_of: str | None = None,
) -> int:
    if as_json:
        doc = {
            "schema_version": 1,
            "dry_run": True,
            "mode": mode_label,
            "rollback_of": rollback_of,
            "http_root": str(root),
            "project": active_proj.name if active_proj else None,
            "files": [
                {
                    "target": str(it["target_rel"]),
                    "old_sha256": str(it["old_sha256"]),
                    "new_sha256": str(it["new_sha256"]),
                    "tier": it["consumer"]["tier"],  # type: ignore[index]
                    "description": it["consumer"]["description"],  # type: ignore[index]
                }
                for it in items
            ],
            "host_mirrors": [
                {
                    "target": str(hm["target_rel"]),
                    "mirror_path": str(hm["mirror_path"]),
                    "old_sha256": str(hm["old_sha256"]),
                    "new_sha256": str(hm["new_sha256"]),
                }
                for hm in mirror_items
            ],
        }
        print(json.dumps(doc, ensure_ascii=False, indent=2))
        return 0

    print(f"[PREFLIGHT] 部署根：{root} | 活动项目：{active_proj.name if active_proj else '（未激活）'}")
    for it in items:
        cons = it["consumer"]  # type: ignore[assignment]
        print(
            f"  - {it['target_rel']}: {str(it['old_sha256'])[:12]} -> {str(it['new_sha256'])[:12]} "
            f"[第 {cons['tier']} 类：{cons['description']}]"  # type: ignore[index]
        )
    for hm in mirror_items:
        print(
            f"  - [宿主镜像] {hm['mirror_path']}: {str(hm['old_sha256'])[:12]} -> {str(hm['new_sha256'])[:12]}"
        )
    print("[DRY-RUN] 预检、静态语法编译与锚点守卫全部通过；零加锁零写盘退出。")
    return 0


def _resolve_rollback_target_batch(
    backup_root: Path,
    batch_spec: str,
    root: Path,
) -> tuple[str, Path, dict[str, object]]:
    if batch_spec == "latest":
        records = _scan_backup_batches(backup_root)
        eligible: list[tuple[Path, dict[str, object]]] = []
        for b_dir, ev in records:
            if (
                ev.get("kind", "apply") == "apply"
                and ev.get("state") == "completed"
                and not ev.get("reverted_by_batch")
            ):
                ev_root = ev.get("http_root")
                if isinstance(ev_root, str) and ev_root.strip():
                    if Path(ev_root).resolve(strict=False) != root:
                        continue
                eligible.append((b_dir, ev))
        if not eligible:
            raise HotfixError(f"未找到可回滚的已完成正向热修批次（{backup_root}）")
        chosen_dir, chosen_ev = eligible[-1]
        chosen_id = str(chosen_ev.get("batch_id") or chosen_dir.name)
        return chosen_id, chosen_dir, chosen_ev

    target_dir = backup_root / batch_spec
    target_ev_path = target_dir / "event.json"
    if not os.path.lexists(target_ev_path):
        raise HotfixError(f"指定的回滚批次不存在：{batch_spec} ({target_ev_path})")
    ev_doc, ev_err = _read_json_safely(target_ev_path)
    if ev_err or ev_doc is None:
        raise HotfixError(f"无法读取回滚批次事件记录 {batch_spec}：{ev_err or '格式损坏'}")
    if ev_doc.get("kind", "apply") != "apply":
        raise HotfixError(f"批次 {batch_spec} 类型为 {ev_doc.get('kind')!r}，仅支持对正向 apply 批次执行回滚")
    if ev_doc.get("state") != "completed":
        raise HotfixError(f"批次 {batch_spec} 状态为 {ev_doc.get('state')!r}（非 completed），拒绝回滚")
    if ev_doc.get("reverted_by_batch"):
        raise HotfixError(f"批次 {batch_spec} 已由批次 {ev_doc.get('reverted_by_batch')} 回滚过，拒绝重复回滚")
    ev_root = ev_doc.get("http_root")
    if isinstance(ev_root, str) and ev_root.strip() and Path(ev_root).resolve(strict=False) != root:
        raise HotfixError(f"批次 {batch_spec} 属于其他代码树 ({ev_root})，与当前 {root} 不匹配")
    return str(ev_doc.get("batch_id") or batch_spec), target_dir, ev_doc


def _prepare_and_verify_rollback_items(
    *,
    root: Path,
    raw_http_root: Path | None,
    active_proj: Path | None,
    target_batch_id: str,
    target_dir: Path,
    target_ev: Mapping[str, object],
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    raw_files = target_ev.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise HotfixError(f"批次 {target_batch_id} 缺少有效的 files 备份清单")
    raw_mirrors = target_ev.get("host_mirrors") or []
    if not isinstance(raw_mirrors, list):
        raise HotfixError(f"批次 {target_batch_id} 的 host_mirrors 字段格式无效")

    if raw_mirrors:
        _verify_apache_boundary_same_tree(root, raw_http_root)

    mirror_rels: set[str] = set()
    rb_mirrors: list[dict[str, object]] = []
    for m_ent in raw_mirrors:
        if not isinstance(m_ent, Mapping):
            raise HotfixError(f"批次 {target_batch_id} 含损坏的 host_mirrors 条目")
        m_rel = PurePosixPath(str(m_ent.get("target") or "")).as_posix()
        m_path_str = str(m_ent.get("mirror_path") or m_ent.get("path") or "").strip()
        if not m_rel or not m_path_str:
            raise HotfixError(f"批次 {target_batch_id} 的 host_mirrors 条目缺少路径字段")
        m_path = Path(m_path_str)
        exp_live_sha = str(m_ent.get("new_sha256") or "")
        exp_bak_sha = str(m_ent.get("old_sha256") or "")
        restore_mode = int(str(m_ent.get("old_mode") or m_ent.get("mode") or "0755"), 8)

        mb_file = target_dir / "host_mirrors" / m_rel
        mb_bytes, _ = _read_regular_nofollow(mb_file, f"宿主镜像备份文件 ({m_rel})")
        actual_bak_sha = hashlib.sha256(mb_bytes).hexdigest()
        if actual_bak_sha != exp_bak_sha:
            raise HotfixError(
                f"回滚校验失败：宿主镜像备份文件哈希不匹配 ({mb_file}: 期望 {exp_bak_sha}，实际 {actual_bak_sha})"
            )

        live_m_bytes, live_m_st = _read_regular_nofollow(m_path, f"线上宿主镜像端点 ({m_path})")
        actual_live_sha = hashlib.sha256(live_m_bytes).hexdigest()
        if actual_live_sha != exp_live_sha:
            raise HotfixError(
                f"回滚校验失败：线上宿主镜像 {m_path} 已被后续修改（期望 {exp_live_sha}，当前 {actual_live_sha}）"
            )
        if os.geteuid() != 0 and not os.access(m_path.parent, os.W_OK | os.X_OK):
            raise HotfixError(f"宿主镜像目录无写权限：{m_path.parent}；请使用 sudo 执行回滚")

        _validate_static_syntax(m_rel, mb_bytes)
        mirror_rels.add(m_rel)
        rb_mirrors.append({
            "target_rel": m_rel,
            "mirror_path": m_path,
            "target_path": m_path,
            "new_bytes": mb_bytes,
            "new_sha256": actual_bak_sha,
            "old_bytes": live_m_bytes,
            "old_sha256": actual_live_sha,
            "old_mode": stat.S_IMODE(live_m_st.st_mode),
            "target_mode": restore_mode,
            "old_uid": live_m_st.st_uid,
            "old_gid": live_m_st.st_gid,
        })

    rb_items: list[dict[str, object]] = []
    seen_targets: set[str] = set()
    for f_ent in raw_files:
        if not isinstance(f_ent, Mapping):
            raise HotfixError(f"批次 {target_batch_id} 含损坏的 files 条目")
        raw_t = str(f_ent.get("target") or "").strip()
        rel_target, dst_path = _resolve_safe_repo_target_path(root, raw_t)
        t_rel = rel_target.as_posix()
        if t_rel in seen_targets:
            raise HotfixError(f"批次 {target_batch_id} 含重复目标路径：{t_rel}")
        seen_targets.add(t_rel)

        exp_live_sha = str(f_ent.get("new_sha256") or "")
        exp_bak_sha = str(f_ent.get("old_sha256") or "")
        restore_mode = int(str(f_ent.get("mode") or "0644"), 8)

        b_file = target_dir / "files" / t_rel
        bak_bytes, _ = _read_regular_nofollow(b_file, f"回滚备份文件 ({t_rel})")
        actual_bak_sha = hashlib.sha256(bak_bytes).hexdigest()
        if actual_bak_sha != exp_bak_sha:
            raise HotfixError(
                f"回滚校验失败：备份文件哈希被篡改或不匹配 ({b_file}: 期望 {exp_bak_sha}，实际 {actual_bak_sha})"
            )

        live_bytes, live_st = _read_regular_nofollow(dst_path, f"线上待回滚目标文件 ({t_rel})")
        actual_live_sha = hashlib.sha256(live_bytes).hexdigest()
        if actual_live_sha != exp_live_sha:
            raise HotfixError(
                f"回滚校验失败：线上文件 {t_rel} 实时哈希与该批次替换后版本不符（期望 {exp_live_sha}，当前 {actual_live_sha}）"
            )

        _validate_static_syntax(t_rel, bak_bytes)
        item: dict[str, object] = {
            "spec": f"rollback:{target_batch_id}:{t_rel}",
            "source_path": b_file,
            "target_rel": t_rel,
            "target_path": dst_path,
            "new_bytes": bak_bytes,
            "new_sha256": actual_bak_sha,
            "old_bytes": live_bytes,
            "old_sha256": actual_live_sha,
            "old_mode": stat.S_IMODE(live_st.st_mode),
            "target_mode": restore_mode,
            "old_uid": live_st.st_uid,
            "old_gid": live_st.st_gid,
        }
        _apply_effective_consumer_for_item(
            item,
            active_proj=active_proj,
            has_synced_host_mirror=(t_rel in mirror_rels),
        )
        rb_items.append(item)

    overlay = {str(it["target_rel"]): bytes(it["new_bytes"]) for it in rb_items}
    _verify_pin_integrity_guard(root, overlay)
    return rb_items, rb_mirrors


def main(
    argv: Sequence[str] | None = None,
    *,
    http_root: Path | None = None,
    state_root: Path | None = None,
    input_fn: Callable[[str], str] = input,
    command_runner: Callable[..., subprocess.CompletedProcess] | None = None,
    mid_swap_hook: Callable[[int, str], None] | None = None,
    host_mirror_map: Mapping[str, object] | None = None,
) -> int:
    args = parse_args(argv)
    runner = subprocess.run if command_runner is None else command_runner
    try:
        backend = ztp_service_runtime.runtime_backend_from_environment(os.environ)
        if backend.name != "systemd" or Path("/.dockerenv").exists():
            raise HotfixError("tools/hotfix.py 仅支持 Native systemd 模式；容器环境请重建并更新镜像")

        root = (operator_identity.resolve_http_root(__file__) if http_root is None else Path(http_root)).resolve(strict=True)
        tree_ident = operator_identity.resolve_tree_operator(root)
        if tree_ident.action == "refuse":
            raise HotfixError(tree_ident.refusal or "当前用户无权操作此代码树")

        active_proj: Path | None = None
        if args.project:
            active_proj = project_loader.resolve_project_dir(args.project, caller_file=__file__, http_root=root)
        else:
            try:
                active_proj = operator_identity.active_project(root)
            except ValueError as exc:
                raise HotfixError(f"当前激活项目指针异常：{exc}") from exc
        if active_proj is not None:
            proj_ident = operator_identity.resolve_operator(active_proj)
            if proj_ident.action == "refuse":
                raise HotfixError(proj_ident.refusal or "当前用户无权操作活动项目")

        try:
            try:
                from tools import exec_trace as _et
            except Exception:
                import exec_trace as _et  # type: ignore[no-redef]
            eff_argv = list(sys.argv) if argv is None else [__file__, *(str(x) for x in argv)]
            if "unittest" not in sys.modules or _et.resolve_trace_policy(
                project_dir=active_proj, caller_file=__file__, http_root=root
            ).get("mode") != "off":
                _et.install_entrypoint_trace(__file__, eff_argv, project_dir=active_proj, http_root=root)
        except Exception:
            pass

        eff_state_root = resolve_private_state_root(root) if state_root is None else Path(state_root)

        # Mode 1: Read-only --list [--json]
        if args.list:
            return _run_list_mode(root, eff_state_root, as_json=bool(args.json))

        eff_mirror_map = _normalize_host_mirror_map(host_mirror_map)
        op_name = tree_ident.operator.name if tree_ident.operator else f"uid-{os.geteuid()}"

        # Mode 2: --rollback {latest|<BATCH_ID>} [--dry-run]
        if args.rollback is not None:
            backup_root = eff_state_root / "hotfix-backup"
            target_batch_id, target_dir, target_ev = _resolve_rollback_target_batch(backup_root, args.rollback, root)
            rb_items, rb_mirrors = _prepare_and_verify_rollback_items(
                root=root,
                raw_http_root=http_root,
                active_proj=active_proj,
                target_batch_id=target_batch_id,
                target_dir=target_dir,
                target_ev=target_ev,
            )

            if args.dry_run:
                return _print_dry_run_plan(
                    mode_label="rollback",
                    root=root,
                    active_proj=active_proj,
                    items=rb_items,
                    mirror_items=rb_mirrors,
                    as_json=bool(args.json),
                    rollback_of=target_batch_id,
                )

            print(f"[PREFLIGHT] 回滚目标批次：{target_batch_id} | 部署根：{root} | 活动项目：{active_proj.name if active_proj else '（未激活）'}")
            for it in rb_items:
                cons = it["consumer"]  # type: ignore[assignment]
                print(
                    f"  - {it['target_rel']}: {str(it['old_sha256'])[:12]} -> {str(it['new_sha256'])[:12]} "
                    f"[第 {cons['tier']} 类：{cons['description']}]"  # type: ignore[index]
                )
            for hm in rb_mirrors:
                print(
                    f"  - [宿主镜像] {hm['mirror_path']}: {str(hm['old_sha256'])[:12]} -> {str(hm['new_sha256'])[:12]}"
                )

            if not args.yes:
                if not sys.stdin.isatty():
                    raise HotfixError("非交互终端执行热修回滚必须显式传入 -y / --yes")
                ans = input_fn(f"确认将批次 {target_batch_id} 的全部文件原子回滚至替换前版本？[y/N]: ").strip().lower()
                if ans not in {"y", "yes"}:
                    print("[INFO] 操作员已取消，未获取部署锁且未修改任何文件。")
                    return 0

            with deployment_lock.deployment_lock(root):
                # Re-verify target batch event state & all live + backup SHA-256 inside deployment_lock!
                _, locked_target_dir, locked_target_ev = _resolve_rollback_target_batch(
                    backup_root, target_batch_id, root
                )
                locked_items, locked_mirrors = _prepare_and_verify_rollback_items(
                    root=root,
                    raw_http_root=http_root,
                    active_proj=active_proj,
                    target_batch_id=target_batch_id,
                    target_dir=locked_target_dir,
                    target_ev=locked_target_ev,
                )

                new_backup_dir = _allocate_backup_dir(backup_root)
                new_event_path = new_backup_dir / "event.json"
                new_event_doc: dict[str, object] = {
                    "schema_version": 1,
                    "kind": "rollback",
                    "rollback_of": target_batch_id,
                    "batch_id": new_backup_dir.name,
                    "state": "in_progress",
                    "started_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                    "completed_at": None,
                    "operator": op_name,
                    "uid": os.geteuid(),
                    "http_root": str(root),
                    "project": active_proj.name if active_proj else None,
                    "forced_restart_affected_requests": [],
                    "service_states": {},
                    "files": [
                        {
                            "target": str(it["target_rel"]),
                            "source": str(it["source_path"]),
                            "old_sha256": str(it["old_sha256"]),
                            "new_sha256": str(it["new_sha256"]),
                            "mode": f"{int(it['target_mode']):04o}",
                        }
                        for it in locked_items
                    ],
                    "host_mirrors": [
                        {
                            "target": str(hm["target_rel"]),
                            "mirror_path": str(hm["mirror_path"]),
                            "path": str(hm["mirror_path"]),
                            "old_sha256": str(hm["old_sha256"]),
                            "new_sha256": str(hm["new_sha256"]),
                            "old_mode": f"{int(hm['old_mode']):04o}",
                            "mode": f"{int(hm['target_mode']):04o}",
                        }
                        for hm in locked_mirrors
                    ],
                }

                _execute_locked_swaps_with_rollback(
                    items=locked_items,
                    mirror_items=locked_mirrors,
                    backup_root=backup_root,
                    backup_dir=new_backup_dir,
                    event_path=new_event_path,
                    event_doc=new_event_doc,
                    mid_swap_hook=mid_swap_hook,
                )

                updated_orig_ev = dict(locked_target_ev)
                updated_orig_ev["reverted_by_batch"] = new_backup_dir.name
                fs_atomic.atomic_write_json(locked_target_dir / "event.json", updated_orig_ev, mode=0o600)

            return _post_swap_consumer_guidance(
                items=locked_items,
                args=args,
                root=root,
                active_proj=active_proj,
                runner=runner,
                input_fn=input_fn,
                event_doc=new_event_doc,
                event_path=new_event_path,
            )

        # Mode 3: Forward hotfix apply [--dry-run]
        items: list[dict[str, object]] = []
        seen_targets: set[str] = set()
        for spec in args.files:
            item = _resolve_one_spec(spec, root)
            t_rel = str(item["target_rel"])
            if t_rel in seen_targets:
                raise HotfixError(f"同一批次包含重复目标路径：{t_rel}")
            seen_targets.add(t_rel)
            items.append(item)

        # Pre-lock static syntax compilation & Pin-Integrity Guard
        for it in items:
            _validate_static_syntax(str(it["target_rel"]), bytes(it["new_bytes"]))

        overlay = {str(it["target_rel"]): bytes(it["new_bytes"]) for it in items}
        _verify_pin_integrity_guard(root, overlay)

        # Host mirror discovery & boundary check
        touches_mapped_mirror = any(str(it["target_rel"]) in eff_mirror_map for it in items)
        if touches_mapped_mirror:
            _verify_apache_boundary_same_tree(root, http_root)

        mirror_items: list[dict[str, object]] = []
        synced_mirror_rels: set[str] = set()
        for it in items:
            t_rel = str(it["target_rel"])
            if t_rel in eff_mirror_map:
                m_path, m_mode = eff_mirror_map[t_rel]
                hm_item = _prepare_host_mirror_item(t_rel, m_path, m_mode, bytes(it["new_bytes"]))
                if hm_item is not None:
                    mirror_items.append(hm_item)
                    synced_mirror_rels.add(t_rel)

        for it in items:
            _apply_effective_consumer_for_item(
                it,
                active_proj=active_proj,
                has_synced_host_mirror=(str(it["target_rel"]) in synced_mirror_rels),
            )

        if args.dry_run:
            return _print_dry_run_plan(
                mode_label="apply",
                root=root,
                active_proj=active_proj,
                items=items,
                mirror_items=mirror_items,
                as_json=bool(args.json),
            )

        print(f"[PREFLIGHT] 部署根：{root} | 活动项目：{active_proj.name if active_proj else '（未激活）'}")
        for it in items:
            cons = it["consumer"]  # type: ignore[assignment]
            print(
                f"  - {it['target_rel']}: {str(it['old_sha256'])[:12]} -> {str(it['new_sha256'])[:12]} "
                f"[第 {cons['tier']} 类：{cons['description']}]"  # type: ignore[index]
            )
        for hm in mirror_items:
            print(
                f"  - [宿主镜像] {hm['mirror_path']}: {str(hm['old_sha256'])[:12]} -> {str(hm['new_sha256'])[:12]}"
            )

        if not args.yes:
            if not sys.stdin.isatty():
                raise HotfixError("非交互终端执行热修必须显式传入 -y / --yes")
            ans = input_fn("确认备份原文件并原子替换上述全部目标？[y/N]: ").strip().lower()
            if ans not in {"y", "yes"}:
                print("[INFO] 操作员已取消，未获取部署锁且未修改任何文件。")
                return 0

        backup_root = eff_state_root / "hotfix-backup"
        backup_dir = _allocate_backup_dir(backup_root)
        event_doc: dict[str, object] = {
            "schema_version": 1,
            "kind": "apply",
            "batch_id": backup_dir.name,
            "state": "in_progress",
            "started_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "completed_at": None,
            "operator": op_name,
            "uid": os.geteuid(),
            "http_root": str(root),
            "project": active_proj.name if active_proj else None,
            "forced_restart_affected_requests": [],
            "service_states": {},
            "files": [
                {
                    "target": str(it["target_rel"]),
                    "source": str(it["source_path"]),
                    "old_sha256": str(it["old_sha256"]),
                    "new_sha256": str(it["new_sha256"]),
                    "mode": f"{int(it['old_mode']):04o}",
                }
                for it in items
            ],
            "host_mirrors": [
                {
                    "target": str(hm["target_rel"]),
                    "mirror_path": str(hm["mirror_path"]),
                    "path": str(hm["mirror_path"]),
                    "old_sha256": str(hm["old_sha256"]),
                    "new_sha256": str(hm["new_sha256"]),
                    "old_mode": f"{int(hm['old_mode']):04o}",
                    "mode": f"{int(hm['target_mode']):04o}",
                }
                for hm in mirror_items
            ],
        }
        event_path = backup_dir / "event.json"

        with deployment_lock.deployment_lock(root):
            # Re-verify inside deployment_lock that zero repo target or host mirror SHA-256 drifted since preflight!
            for it in items:
                cur_bytes, cur_st = _read_regular_nofollow(Path(str(it["target_path"])), "锁内复核目标文件")
                cur_sha = hashlib.sha256(cur_bytes).hexdigest()
                if cur_sha != it["old_sha256"] or stat.S_IMODE(cur_st.st_mode) != it["old_mode"]:
                    raise HotfixError(
                        f"目标文件自预检后已被并发修改（SHA-256 漂移：{it['old_sha256']} -> {cur_sha}）：{it['target_rel']}"
                    )
            for hm in mirror_items:
                cur_m_bytes, cur_m_st = _read_regular_nofollow(Path(str(hm["mirror_path"])), "锁内复核宿主镜像端点")
                cur_m_sha = hashlib.sha256(cur_m_bytes).hexdigest()
                if cur_m_sha != hm["old_sha256"] or stat.S_IMODE(cur_m_st.st_mode) != hm["old_mode"]:
                    raise HotfixError(
                        f"宿主镜像端点自预检后已被并发修改（SHA-256 漂移：{hm['old_sha256']} -> {cur_m_sha}）：{hm['mirror_path']}"
                    )
            _verify_pin_integrity_guard(root, overlay)

            _execute_locked_swaps_with_rollback(
                items=items,
                mirror_items=mirror_items,
                backup_root=backup_root,
                backup_dir=backup_dir,
                event_path=event_path,
                event_doc=event_doc,
                mid_swap_hook=mid_swap_hook,
            )

        return _post_swap_consumer_guidance(
            items=items,
            args=args,
            root=root,
            active_proj=active_proj,
            runner=runner,
            input_fn=input_fn,
            event_doc=event_doc,
            event_path=event_path,
        )
    except (HotfixError, project_loader.ProjectResolutionError, deployment_lock.DeploymentLockError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
