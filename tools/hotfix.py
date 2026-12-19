#!/usr/bin/env python3
"""Native lightweight single-entry hotfix utility (`v3.1.22` P5 / REQ5 / R22-1 / R3-05)."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import secrets
import shutil
import stat
import subprocess
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import cli_args  # noqa: E402
import deployment_lock  # noqa: E402
import fs_atomic  # noqa: E402
import operator_identity  # noqa: E402
import project_loader  # noqa: E402
import ztp_service_runtime  # noqa: E402

PRIVATE_STATE_ENV = "HTTP_ZTP_PRIVATE_STATE_ROOT"
DEFAULT_SYSTEM_HOTFIX_ROOT = Path("/var/lib/http-ztp-hotfix")
STALE_STATUS_MAX_AGE_SECONDS = 24 * 3600

# Exact match with monitor/manual-ztp-worker.py:37-49 ACTIVE_REQUEST_STATES (Q17 + R3-05)
MANUAL_ZTP_ACTIVE_REQUEST_STATES = frozenset({
    "queued", "running", "ztp_running",
    "preview_queued", "previewing", "confirm_queued", "cancel_queued",
    "time_sync_queued", "time_sync_running",
    "config_sync_queued", "config_sync_running",
})
COLLECTION_TERMINAL_STATES = frozenset({"idle", "success", "partial", "failed", "skipped", "stopped"})

TIER2_RESIDENT_MAP: dict[str, tuple[str, str]] = {
    "DAY0-Prepare/12-ztp-monitor.py": ("ztp-monitor", "http-ztp-monitor.service"),
    "monitor/switch-collection-worker.py": ("switch-collection-worker", "http-ztp-collection-worker.service"),
    "monitor/tools/switch_collection_gate.py": ("switch-collection-worker", "http-ztp-collection-worker.service"),
    "monitor/tools/collection_v2_emitter.py": ("switch-collection-worker", "http-ztp-collection-worker.service"),
    "monitor/manual-ztp-worker.py": ("manual-ztp-worker", "http-ztp-manual-worker.service"),
    "ztp/tools/config_sync_authority.py": ("manual-ztp-worker", "http-ztp-manual-worker.service"),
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

HELP_EPILOG = """
示例：
  # 显式映射 <待替换新文件>:<仓库相对目标路径>（严禁仅凭文件名猜测目标目录）
  sudo python3 tools/hotfix.py /tmp/patches/post-collect.py:ethernet/monitor/post-collect.py

  # 指定项目并非交互替换（若常驻 worker 存在排队/在途请求，仍默认安全延迟重启）
  sudo python3 tools/hotfix.py -p 2099-example-site -y /tmp/patches/manual-ztp-worker.py:monitor/manual-ztp-worker.py
"""


class HotfixError(RuntimeError):
    """Raised on any hotfix validation, lock, SHA-256 drift, or swap error."""


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description="Native 轻量单入口热修工具：整批只读预检、锁内二次验哈希、私有备份、原子替换与队列感知生效引导。",
        epilog=HELP_EPILOG,
    )
    cli_args.add_project_arg(parser)
    cli_args.add_yes_arg(parser)
    parser.add_argument(
        "--force-restart",
        action="store_true",
        help=(
            "当常驻 worker 存在排队/在途请求或状态不明时允许强制重启。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，遇在途/未知请求一律延迟重启并保持请求队列不清空。"
            " 约束：交互模式须二次输入 FORCE 确认，并将受影响请求 ID 记录入备份事件日志。"
        ),
    )
    parser.add_argument(
        "files",
        nargs="+",
        metavar="REPLACEMENT_FILE",
        help=(
            "待替换新文件路径列表（推荐格式：<源文件路径>:<仓库相对目标路径>，或在暂存树根传完整仓库相对子路径）。"
            " 取值格式：1 个或多个普通文件路径映射。"
            " 默认行为：无默认值，必填。"
            " 约束：位置参数仅接受文件路径，严禁传项目名（指定项目请用 -p/--project），严禁仅凭文件名猜测目标目录。"
        ),
    )
    return parser.parse_args(argv)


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


def classify_target_consumer(rel_path: str, *, active_project_name: str | None = None) -> dict[str, object]:
    norm = PurePosixPath(rel_path).as_posix()
    if norm in TIER2_RESIDENT_MAP:
        service, unit = TIER2_RESIDENT_MAP[norm]
        return {"tier": 2, "service": service, "unit": unit, "description": f"常驻服务 ({service})"}
    if norm.startswith("DAY0-Prepare/") and len(PurePosixPath(norm).parts) >= 3:
        proj_part = PurePosixPath(norm).parts[1]
        if proj_part not in {"template", "tests", "test_cases", "dumps"}:
            return {"tier": 4, "service": None, "unit": None, "description": f"项目输入文件 ({proj_part})"}
    if norm.endswith(".cgi") or any(norm == p or norm.startswith(p) for p in TIER3_LOAD_PREFIXES):
        return {"tier": 3, "service": None, "unit": None, "description": "配置生成器/模板/Web 发布项（需重新 11-load.py）"}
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


def _resolve_one_spec(raw: str, http_root: Path) -> dict[str, object]:
    _reject_if_project_name_token(raw, http_root)
    src_path: Path
    rel_target: PurePosixPath
    if ":" in raw and not Path(raw).expanduser().exists():
        left, right = raw.rsplit(":", 1)
        if not left.strip() or not right.strip():
            raise HotfixError(f"无效的文件映射语法：{raw!r}；应为 <源文件路径>:<仓库相对目标路径>")
        src_path = Path(left.strip()).expanduser()
        rel_target = PurePosixPath(right.strip().lstrip("./") if right.strip().startswith("./") else right.strip())
    else:
        cand = Path(raw).expanduser()
        if cand.is_absolute():
            raise HotfixError(
                f"严禁仅凭绝对路径文件名猜测仓库目标目录：{raw!r}；请使用 {raw}:<仓库相对目标路径>"
            )
        rel_clean = raw.removeprefix("./")
        rel_target = PurePosixPath(rel_clean)
        if len(rel_target.parts) < 2:
            raise HotfixError(
                f"严禁仅凭单个文件名猜测目标目录：{raw!r}；请使用 <源文件>:<仓库相对目标路径>（如 {raw}:tools/{raw}）"
            )
        src_path = (Path.cwd() / cand)

    if rel_target.is_absolute() or not rel_target.parts or any(p in {"", ".", ".."} for p in rel_target.parts):
        raise HotfixError(f"目标相对路径越界或不合法：{rel_target.as_posix()!r}")
    if any(p.startswith("99-output-") for p in rel_target.parts) or rel_target.name in {".deployment.lock", ".setup_manifest"}:
        raise HotfixError(f"禁止热修替换运行态锁或输出产物路径：{rel_target.as_posix()}")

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

    dst_path = cursor / rel_target.parts[-1]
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
        "old_uid": dst_st.st_uid,
        "old_gid": dst_st.st_gid,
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
        try:
            req_bytes, _ = _read_regular_nofollow(status_dir / "switch-collection.request", "采集队列文件")
            req_txt = req_bytes.decode("utf-8").strip()
        except (HotfixError, UnicodeError) as exc:
            return {"state": "uncertain", "request_ids": [], "reason": str(exc)}
        req_ids = []
        if req_txt and req_txt != "idle":
            req_ids.append(f"switch-collection:{req_txt}")
        for fname, label in (
            ("switch-collection.status.json", "collection"),
            ("yaml-backup.status.json", "yaml-backup"),
        ):
            doc, err = _read_json_safely(status_dir / fname)
            if err or doc is None:
                return {"state": "uncertain", "request_ids": req_ids, "reason": err or f"{fname} 无效"}
            st_val = str(doc.get("state") or "")
            if st_val not in COLLECTION_TERMINAL_STATES:
                req_ids.append(f"{label}:{st_val or 'unknown'}")
        for c_fname, c_label in (
            ("continuous-collection.status.json", "continuous-collection"),
            ("continuous-backup.status.json", "continuous-backup"),
        ):
            c_path = status_dir / c_fname
            if os.path.lexists(c_path):
                c_doc, c_err = _read_json_safely(c_path)
                if c_err or c_doc is None:
                    return {"state": "uncertain", "request_ids": req_ids, "reason": c_err or f"{c_fname} 损坏"}
                if c_doc.get("enabled") is True or str(c_doc.get("state") or "") not in COLLECTION_TERMINAL_STATES | {"scheduled"}:
                    if c_doc.get("enabled") is True:
                        req_ids.append(f"{c_label}:enabled")
        if req_ids:
            return {"state": "busy", "request_ids": req_ids, "reason": f"采集/备份在途或周期模式活动 ({', '.join(req_ids)})"}
        return {"state": "idle", "request_ids": [], "reason": "采集与备份队列均为空闲"}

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
            if isinstance(argv, list) and all(isinstance(x, str) for x in argv):
                return argv
    except Exception:
        return None
    return None


def main(
    argv: Sequence[str] | None = None,
    *,
    http_root: Path | None = None,
    state_root: Path | None = None,
    input_fn: Callable[[str], str] = input,
    command_runner: Callable[..., subprocess.CompletedProcess] | None = None,
    mid_swap_hook: Callable[[int, str], None] | None = None,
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

        items: list[dict[str, object]] = []
        seen_targets: set[str] = set()
        for spec in args.files:
            item = _resolve_one_spec(spec, root)
            t_rel = str(item["target_rel"])
            if t_rel in seen_targets:
                raise HotfixError(f"同一批次包含重复目标路径：{t_rel}")
            seen_targets.add(t_rel)
            item["consumer"] = classify_target_consumer(
                t_rel, active_project_name=active_proj.name if active_proj else None,
            )
            items.append(item)

        print(f"[PREFLIGHT] 部署根：{root} | 活动项目：{active_proj.name if active_proj else '（未激活）'}")
        for it in items:
            cons = it["consumer"]
            print(
                f"  - {it['target_rel']}: {str(it['old_sha256'])[:12]} -> {str(it['new_sha256'])[:12]} "
                f"[第 {cons['tier']} 类：{cons['description']}]"
            )

        if not args.yes:
            if not sys.stdin.isatty():
                raise HotfixError("非交互终端执行热修必须显式传入 -y / --yes")
            ans = input_fn("确认备份原文件并原子替换上述全部目标？[y/N]: ").strip().lower()
            if ans not in {"y", "yes"}:
                print("[INFO] 操作员已取消，未获取部署锁且未修改任何文件。")
                return 0

        eff_state_root = resolve_private_state_root(root) if state_root is None else Path(state_root)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_root = eff_state_root / "hotfix-backup"
        backup_dir = backup_root / stamp
        suffix_idx = 1
        while backup_dir.exists():
            backup_dir = backup_root / f"{stamp}_{suffix_idx}"
            suffix_idx += 1

        op_name = tree_ident.operator.name if tree_ident.operator else f"uid-{os.geteuid()}"
        event_doc: dict[str, object] = {
            "schema_version": 1,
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
        }
        event_path = backup_dir / "event.json"

        with deployment_lock.deployment_lock(root):
            # Re-verify inside deployment_lock that zero target SHA-256 drifted since preflight!
            for it in items:
                cur_bytes, cur_st = _read_regular_nofollow(Path(it["target_path"]), "锁内复核目标文件")
                cur_sha = hashlib.sha256(cur_bytes).hexdigest()
                if cur_sha != it["old_sha256"] or stat.S_IMODE(cur_st.st_mode) != it["old_mode"]:
                    raise HotfixError(
                        f"目标文件自预检后已被并发修改（SHA-256 漂移：{it['old_sha256']} -> {cur_sha}）：{it['target_rel']}"
                    )

            (backup_dir / "files").mkdir(parents=True, mode=0o700)
            os.chmod(backup_root, 0o700)
            os.chmod(backup_dir, 0o700)
            for it in items:
                b_file = backup_dir / "files" / str(it["target_rel"])
                b_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                fs_atomic.atomic_write_bytes(b_file, bytes(it["old_bytes"]), mode=0o600)
            fs_atomic.atomic_write_json(event_path, event_doc, mode=0o600)

            attempted: list[dict[str, object]] = []
            replaced_targets: list[str] = []
            persisted_targets: list[str] = []
            try:
                for idx, it in enumerate(items):
                    t_rel = str(it["target_rel"])
                    if mid_swap_hook is not None:
                        mid_swap_hook(idx, t_rel)
                    attempted.append(it)
                    _atomic_swap_preserving_meta(
                        Path(it["target_path"]),
                        bytes(it["new_bytes"]),
                        mode=int(it["old_mode"]),
                        uid=int(it["old_uid"]),
                        gid=int(it["old_gid"]),
                        on_replaced=lambda _rel=t_rel: replaced_targets.append(_rel),
                    )
                    persisted_targets.append(t_rel)
            except BaseException as swap_exc:
                rollback_sync_failed: set[str] = set()
                replaced_set = set(replaced_targets)
                for done in reversed(attempted):
                    d_rel = str(done["target_rel"])
                    if d_rel not in replaced_set and _verify_target_matches_original(done):
                        continue
                    b_src = backup_dir / "files" / d_rel
                    try:
                        _atomic_swap_preserving_meta(
                            Path(done["target_path"]),
                            b_src.read_bytes(),
                            mode=int(done["old_mode"]),
                            uid=int(done["old_uid"]),
                            gid=int(done["old_gid"]),
                        )
                    except OSError:
                        rollback_sync_failed.add(d_rel)

                unrestored_targets: list[str] = []
                for chk in items:
                    c_rel = str(chk["target_rel"])
                    if c_rel in rollback_sync_failed or not _verify_target_matches_original(chk):
                        unrestored_targets.append(c_rel)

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

        # Post-swap 4-tier consumer guidance & queue-safe worker handling
        seen_services: dict[str, str] = {}
        needs_load = False
        for it in items:
            cons = it["consumer"]
            tier = int(cons["tier"])
            if tier == 1:
                print(f"[已替换] {it['target_rel']}：已替换，将在下一轮采集或下次运行时自动生效")
            elif tier == 2:
                print(f"[已替换] {it['target_rel']}：文件已替换（关联常驻服务 {cons['service']}）")
                seen_services[str(cons["service"])] = str(cons["unit"])
            else:
                print(f"[已替换] {it['target_rel']}：文件已替换（需重新执行 11-load.py 发布生效）")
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
            req_ids = list(busy_info["request_ids"])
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
                if not args.yes:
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

            rst_res = runner(["systemctl", "restart", unit], capture_output=True, text=True, check=False)
            if rst_res.returncode != 0:
                service_states[svc] = "等待重启"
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
                cmd_disp = " ".join(["python3", "DAY0-Prepare/11-load.py", *recorded_argv])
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
                proj_hint = f" -p {active_proj.name}" if active_proj else ""
                print(f"[LOAD-HINT] 未找到可直接重放的匹配 load 回执；请人工执行：sudo python3 DAY0-Prepare/11-load.py{proj_hint}")
        return 0
    except (HotfixError, project_loader.ProjectResolutionError, deployment_lock.DeploymentLockError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
