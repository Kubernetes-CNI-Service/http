#!/usr/bin/env python3
"""Package 3-layer management-server project backup, service snapshot & archive (`v3.1.22` REQ22-B / REQ27).

Produces a self-contained `0600` `<project>-download-<YYYYMMDD>.tar.gz` containing:
  1. `DAY0-Prepare/<project>/`: complete project inputs, outputs (`99-output-*`), credentials
     (`cre.json`, `bcm-*.pem/key`), and materialized external input symlinks (`symlink-manifest.json`).
  2. `runtime-tree/`: active project's published DHCP/Cumulus/NVOS/ZTP/monitor/infra runtime files.
  3. `service-snapshot/`: host DHCP/Apache/worker configs, leases, logs, `host-summary.txt`,
     and `collection-notes.json` (recording unreadable root-only paths without crashing non-root).
  4. `archive-manifest.json`: per-regular-member byte size + SHA-256 self-verified before publish.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
for _p in (str(REPO_ROOT), str(SCRIPT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _package_common as package_core  # noqa: E402
import cli_args  # noqa: E402
import deployment_lock  # noqa: E402
from monitor.tools import domain_bundle_store  # noqa: E402
import operator_identity  # noqa: E402
import pwd  # noqa: E402
import ztp_service_runtime  # noqa: E402

ROOT = operator_identity.resolve_http_root(__file__)
ARCHIVE_MANIFEST_NAME = "archive-manifest.json"
SYMLINK_MANIFEST_NAME = "symlink-manifest.json"
PRIVATE_STATE_ENV = "HTTP_ZTP_PRIVATE_STATE_ROOT"
DISABLE_HOST_SNAPSHOT_ENV = "HTTP_ZTP_DISABLE_HOST_SERVICE_SNAPSHOT"
DEFAULT_SYSTEM_HOTFIX_ROOT = Path("/var/lib/http-ztp-hotfix")
APACHE_SITES_ENABLED_DIR = Path("/etc/apache2/sites-enabled")
CANONICAL_LOAD_RECORD_RE = re.compile(r"^(?:current_success\.json|attempt-[0-9a-f]{32}\.json)$")
DEFAULT_HOST_SNAPSHOT_PATHS: dict[str, Path] = {
    "etc/dhcp/dhcpd.conf": Path("/etc/dhcp/dhcpd.conf"),
    "var/lib/dhcp/dhcpd.leases": Path("/var/lib/dhcp/dhcpd.leases"),
    "var/log/apache2/access.log": Path("/var/log/apache2/access.log"),
    "var/log/apache2/error.log": Path("/var/log/apache2/error.log"),
}

HELP_EPILOG = """
操作步骤与安全说明：
  1. 登录管理服务器并进入部署根目录（如 ~/http 或 /srv/http-ztp）。
  2. 默认生成包含三大层 + archive-manifest.json 的自包含归档，权限固定 0600（经 sudo 执行时自动移交发起操作员属主）：
     - DAY0-Prepare/<project>/：完整保留全部输入、99-output-* 与凭据（cre.json、bcm-*.pem/key），
       自动物化允许的项目输入外链并写入 symlink-manifest.json，天然兼容 import-from-download.py 无损导回；
     - runtime-tree/：当前活动项目已发布的 DHCP、Cumulus/NVOS 配置、ZTP 与监控状态；
     - service-snapshot/：DHCP 租约、Apache 配置与日志、常驻服务状态及 host-summary.txt（非 root 遇无权限日志自动记入 collection-notes.json）。
  3. 结项下线静止封存可加 --stop-services（仅限 Native systemd 当前激活项目，全程持系统部署排他锁先停服再打包）。

常用示例：
  # 备份当前活动项目（或显式指定项目）
  sudo python3 tools/tar-for-download.py -p 2099-example-site

  # 位置参数兼容写法并覆盖同名旧归档
  sudo python3 tools/tar-for-download.py DAY0-Prepare/2099-example-site/ --overwrite

  # 结项先停服再静止封存
  sudo python3 tools/tar-for-download.py -p 2099-example-site --stop-services --yes

  # 备份 DAY0-Prepare 下所有项目（仅附带当前活动项目的 runtime-tree 快照）
  sudo python3 tools/tar-for-download.py --all-day0

从本地下载：
  scp -P 21018 ubuntu@ztp-admin.example:/tmp/*-download-*.tar.gz .
"""


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = cli_args.create_parser(
        description=__doc__,
        epilog=HELP_EPILOG,
    )
    cli_args.reject_retired_flag(
        parser,
        (
            "--full-workspace",
            "--include-images",
            "--include-apps",
            "--include-firmware",
            "--max-file-size-mib",
        ),
        replacement=None,
    )
    parser.add_argument(
        "project_folder",
        nargs="?",
        metavar="PROJECT",
        help=(
            "可选位置项目名或项目目录路径（如 DAY0-Prepare/2099-example-site/）。"
            " 取值格式：项目名或目录路径。"
            " 默认行为：未传时读取当前激活项目。"
            " 约束：严禁与 -p/--project 或 --all-day0 同时传入。"
        ),
    )
    cli_args.add_project_arg(parser)
    cli_args.add_output_file_arg(parser)
    parser.add_argument(
        "--all-day0",
        action="store_true",
        help=(
            "打包 DAY0-Prepare 下全部合格项目目录，并仅附带当前激活项目的运行态快照。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，仅打包单个目标项目。"
            " 约束：不可与 PROJECT、-p/--project 或 --stop-services 同时使用。"
        ),
    )
    parser.add_argument(
        "--stop-services",
        action="store_true",
        help=(
            "结项停服静止封存模式：在统一系统部署锁内先调用 13-unload.py --stop-only 停止受管服务再生成完整归档。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭（纯只读在线热备份，不停任何服务）。"
            " 约束：仅限 Native systemd 模式且仅支持当前激活项目，不可配 --all-day0。"
        ),
    )
    parser.add_argument(
        "--overwrite",
        dest="overwrite",
        action="store_true",
        help=(
            "允许原子替换已存在的同名普通输出归档文件。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭，目标文件已存在时拒绝覆盖。"
            " 约束：仅允许替换普通文件，拒绝软链接或目录。"
        ),
    )
    # Hidden compatibility for legacy --force callers:
    parser.add_argument("--force", dest="overwrite", action="store_true", help=argparse.SUPPRESS)
    cli_args.add_yes_arg(parser)

    args = parser.parse_args(argv)
    if args.project and args.project_folder:
        parser.error("PROJECT 位置参数与 -p/--project 不能同时使用")
    args.project = args.project or args.project_folder
    del args.project_folder
    if args.output is not None:
        args.output = Path(args.output)
    args.force = bool(args.overwrite)
    args.include_images = False
    args.include_apps = False
    args.include_firmware = False
    args.max_file_size_mib = package_core.DEFAULT_MAX_FILE_MIB
    return args


def default_output(label: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d")
    safe = "".join(char if char.isalnum() or char in "._-" else "_" for char in label)
    return Path("/tmp") / f"{safe}-download-{stamp}.tar.gz"


def validate_scope_options(args: argparse.Namespace) -> None:
    if getattr(args, "all_day0", False) and getattr(args, "project", None):
        raise ValueError("--all-day0 不需要 --project；请删除 --project")
    if getattr(args, "stop_services", False) and getattr(args, "all_day0", False):
        raise ValueError("--stop-services 仅支持当前单个激活项目，不能与 --all-day0 同时使用")


def resolve_output(
    value: Path | None,
    label: str,
    source: Path,
    *,
    force: bool,
    create_parent: bool = True,
) -> Path:
    raw_output = (Path(value) if value is not None else default_output(label)).expanduser()
    if not raw_output.is_absolute():
        raw_output = Path.cwd() / raw_output
    if value is not None:
        if sys.platform == "darwin" and raw_output == Path("/tmp") and raw_output.is_dir():
            raw_output = raw_output.resolve()
        if not raw_output.is_symlink() and raw_output.is_dir():
            raw_output = raw_output / default_output(label).name
    parent_resolved = raw_output.parent.resolve(strict=False)
    output = parent_resolved / raw_output.name
    try:
        output.relative_to(source.resolve())
    except ValueError:
        pass
    else:
        raise ValueError(f"输出归档不能位于待打包目录内：{output}")
    if os.path.lexists(output):
        if output.is_symlink():
            raise ValueError(f"输出归档不能是软链接：{output}")
        if not force:
            raise FileExistsError(f"输出已存在；确认后使用 --overwrite：{output}")
        if not output.is_file():
            raise ValueError(f"--overwrite 只能替换普通归档文件：{output}")
    if create_parent:
        raw_output.parent.mkdir(parents=True, exist_ok=True)
        output = raw_output.parent.resolve() / raw_output.name
    return output


def check_free_disk_space(
    output: Path,
    source_bytes: int,
    *,
    file_count: int = 0,
    disk_usage_fn: Callable[[Path | str], object] | None = None,
) -> int:
    anchor = output.parent
    while not os.path.lexists(anchor) and anchor != anchor.parent:
        anchor = anchor.parent
    eff_usage_fn = shutil.disk_usage if disk_usage_fn is None else disk_usage_fn
    usage = eff_usage_fn(anchor)
    free_bytes = int(getattr(usage, "free"))
    tar_overhead = 2 * 10240 + max(file_count, 16) * 2048 + 65536
    safety_margin = max(source_bytes // 10, 1024 * 1024)
    required = int(source_bytes) + tar_overhead + safety_margin
    if free_bytes < required:
        raise RuntimeError(
            f"输出目录所在挂载点磁盘剩余空间不足（{anchor}）：需要至少 "
            f"{package_core.human_size(required)}（{required} bytes），当前可用 "
            f"{package_core.human_size(free_bytes)}（{free_bytes} bytes）"
        )
    return required


def _read_regular_bytes_nofollow(path: Path) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"不是普通文件：{path}")
        chunks: list[bytes] = []
        while chunk := os.read(fd, 1024 * 1024):
            chunks.append(chunk)
        return b"".join(chunks), st
    finally:
        os.close(fd)


def _has_canonical_load_records(project: Path) -> bool:
    rec_dir = project / "99-output-ztp/load-records"
    try:
        if not rec_dir.is_dir() or rec_dir.is_symlink():
            return False
        with os.scandir(rec_dir) as entries:
            return any(
                entry.is_file(follow_symlinks=False) and CANONICAL_LOAD_RECORD_RE.fullmatch(entry.name)
                for entry in entries
            )
    except OSError:
        return False


def _is_external_symlink(link_path: Path, project_root: Path) -> bool:
    raw_target = os.readlink(link_path)
    if os.path.isabs(raw_target):
        return True
    try:
        parent_canon = link_path.parent.resolve(strict=True)
        proj_canon = project_root.resolve(strict=True)
        lexical_dest = Path(os.path.normpath(str(parent_canon / raw_target)))
        lexical_dest.relative_to(proj_canon)
    except (OSError, ValueError):
        return True
    return False


def _resolve_hotfix_state_root(http_root: Path) -> Path:
    override = os.environ.get(PRIVATE_STATE_ENV, "").strip()
    if override:
        return Path(override).expanduser().resolve(strict=False)
    if sys.platform.startswith("linux") and (os.geteuid() == 0 or DEFAULT_SYSTEM_HOTFIX_ROOT.is_dir()):
        return DEFAULT_SYSTEM_HOTFIX_ROOT
    try:
        home = Path(pwd.getpwuid(os.stat(http_root).st_uid).pw_dir)
    except (OSError, KeyError):
        home = Path.home()
    return home / ".local/state/http-ztp"


def _git_head_and_status(http_root: Path, runner: Callable[..., subprocess.CompletedProcess]) -> tuple[str | None, str]:
    if not (http_root / ".git").exists():
        return None, "not a git checkout"
    head: str | None = None
    status_txt = ""
    try:
        r_head = runner(
            ["git", "--no-optional-locks", "-C", str(http_root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if r_head.returncode == 0 and r_head.stdout.strip():
            head = r_head.stdout.strip()
        r_st = runner(
            ["git", "--no-optional-locks", "-C", str(http_root), "status", "--short"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if r_st.returncode == 0:
            status_txt = r_st.stdout.strip() or "clean"
    except OSError as exc:
        status_txt = f"unavailable ({exc})"
    return head, status_txt


def _collect_runtime_tree_files(
    http_root: Path,
    notes: dict[str, list[dict[str, str]]],
) -> list[tuple[str, bytes, int]]:
    """Collect published runtime-tree regular files safely without sockets/FIFOs."""
    collected: dict[str, tuple[bytes, int]] = {}

    def record_file(path: Path) -> None:
        try:
            rel = path.relative_to(http_root).as_posix()
        except ValueError:
            return
        arc = f"runtime-tree/{rel}"
        if arc in collected:
            return
        try:
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode):
                real = path.resolve(strict=True)
                # Skip setup links pointing back into DAY0-Prepare (already in Layer 1)
                try:
                    real.relative_to((http_root / "DAY0-Prepare").resolve(strict=False))
                    return
                except ValueError:
                    pass
                payload, rst = _read_regular_bytes_nofollow(real)
                collected[arc] = (payload, stat.S_IMODE(rst.st_mode) & 0o755 or 0o644)
                return
            if not stat.S_ISREG(st.st_mode):
                return
            payload, rst = _read_regular_bytes_nofollow(path)
            collected[arc] = (payload, stat.S_IMODE(rst.st_mode) & 0o755 or 0o644)
        except PermissionError as exc:
            notes["unreadable_paths"].append({"path": str(path), "reason": "permission_denied", "detail": str(exc)})
        except OSError:
            return

    def walk_runtime_dir(directory: Path) -> None:
        if not os.path.lexists(directory) or directory.is_symlink():
            return
        try:
            for root_dir, dirnames, filenames in os.walk(directory, topdown=True, followlinks=False):
                cur = Path(root_dir)
                dirnames[:] = sorted(d for d in dirnames if not (cur / d).is_symlink())
                for fname in sorted(filenames):
                    record_file(cur / fname)
        except PermissionError as exc:
            notes["unreadable_paths"].append({"path": str(directory), "reason": "permission_denied", "detail": str(exc)})

    dhcp_dir = http_root / "ztp/config/isc-dhcp-server"
    if dhcp_dir.is_dir():
        for pat in ("dhcpd*.conf", "dhcpd_*.hosts", "dhcp-release-manifest.json"):
            for item in sorted(dhcp_dir.glob(pat)):
                record_file(item)

    for exact in ("ztp/ztp.json", "ztp/.setup_manifest", "monitor/monitor.html", "monitor/cronjob.log"):
        record_file(http_root / exact)
    for boot in sorted((http_root / "ztp").glob("ztp-bootstrap_*.sh")) if (http_root / "ztp").is_dir() else ():
        record_file(boot)
    for fam in ("ethernet", "spectrumX", "infiniband", "nvlink"):
        record_file(http_root / fam / "monitor/cronjob.log")

    for rdir in (
        http_root / "ztp/config/cumulus/generated",
        http_root / "ztp/config/nvos/generated",
        http_root / "ztp/status",
        http_root / "monitor/status",
        http_root / "infra/logs",
    ):
        walk_runtime_dir(rdir)
    if (http_root / "monitor").is_dir():
        for st_dir in sorted((http_root / "monitor").glob("*-status")):
            walk_runtime_dir(st_dir)

    mon_dir = http_root / "monitor"
    summary_path = mon_dir / "data" / "summary.json"
    if os.path.lexists(summary_path):
        parity = domain_bundle_store.inspect_bundle_generation_parity(mon_dir)
        if parity.get("status") != "OK":
            raise ValueError(
                f"监控分块代次校验未通过 (state={parity.get('parity_state')}, "
                f"generation={parity.get('bundle_generation_id')}): {parity.get('detail')}；"
                "请先执行 `python3 -B monitor/generate-monitor-html.py --no-p2p-convert` 恢复后再打包"
            )
        record_file(summary_path)
        data_dir = mon_dir / "data"
        if data_dir.is_dir() and not data_dir.is_symlink():
            for bin_item in sorted(data_dir.glob("*.bin")):
                if not bin_item.name.startswith("."):
                    record_file(bin_item)

        sum_entry = collected.get("runtime-tree/monitor/data/summary.json")
        html_entry = collected.get("runtime-tree/monitor/monitor.html")
        if sum_entry is None or html_entry is None:
            raise ValueError(
                "监控运行态缺少可读的 monitor/data/summary.json 或 monitor/monitor.html；"
                "请先执行 `python3 -B monitor/generate-monitor-html.py --no-p2p-convert`"
            )
        try:
            sum_doc = json.loads(sum_entry[0].decode("utf-8", errors="strict"))
            html_txt = html_entry[0].decode("utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError(f"监控摘要或页面解析失败：{exc}") from exc
        if not isinstance(sum_doc, Mapping):
            raise ValueError("monitor/data/summary.json 根结构无效")
        sum_gen = str(sum_doc.get("bundle_generation_id") or "")
        m_gen = re.search(r'<meta\s+name="monitor-bundle-generation"\s+content="([^"]+)"\s*/?>', html_txt)
        html_gen = m_gen.group(1) if m_gen else ""
        if not sum_gen or sum_gen != html_gen:
            raise ValueError(
                f"归档内监控 bundle_generation_id 不一致 (summary.json={sum_gen!r}, monitor.html={html_gen!r})；"
                "请执行 `python3 -B monitor/generate-monitor-html.py --no-p2p-convert`"
            )
        domains_doc = sum_doc.get("domains")
        if isinstance(domains_doc, Mapping):
            for dom in domain_bundle_store.CANONICAL_DOMAINS:
                d_row = domains_doc.get(dom)
                if not isinstance(d_row, Mapping) or d_row.get("state") != "ready":
                    continue
                rel_bundle = str(d_row.get("bundle") or "")
                exp_sha = str(d_row.get("content_sha256") or "")
                arc_bundle = f"runtime-tree/monitor/{rel_bundle}"
                bin_entry = collected.get(arc_bundle)
                if bin_entry is None:
                    raise ValueError(
                        f"监控摘要引用的分块文件缺失或不可读：monitor/{rel_bundle} (domain={dom})"
                    )
                domain_bundle_store.decode_mdb1_bytes(bin_entry[0], expected_content_sha256=exp_sha)

    return [(arc, data, mode) for arc, (data, mode) in sorted(collected.items())]


def _collect_service_snapshot_files(
    http_root: Path,
    *,
    service_snapshot_paths: Mapping[str, Path] | None,
    runner: Callable[..., subprocess.CompletedProcess],
    notes: dict[str, list[dict[str, str]]],
) -> tuple[list[tuple[str, bytes, int]], str | None]:
    items: dict[str, tuple[bytes, int]] = {}
    is_live_linux = (
        sys.platform.startswith("linux")
        and os.environ.get(DISABLE_HOST_SNAPSHOT_ENV, "").strip().casefold() not in {"1", "true", "yes"}
    )
    path_map = dict(service_snapshot_paths) if service_snapshot_paths is not None else (
        dict(DEFAULT_HOST_SNAPSHOT_PATHS) if is_live_linux else {}
    )
    if service_snapshot_paths is None and is_live_linux:
        apache_sites = APACHE_SITES_ENABLED_DIR
        if apache_sites.is_dir():
            try:
                for entry in sorted(apache_sites.iterdir()):
                    path_map[f"etc/apache2/sites-enabled/{entry.name}"] = entry
            except PermissionError as exc:
                notes["unreadable_paths"].append({"path": str(apache_sites), "reason": "permission_denied", "detail": str(exc)})

    for arc_rel, host_file in sorted(path_map.items()):
        arc = f"service-snapshot/{arc_rel.lstrip('/')}"
        try:
            if not os.path.lexists(host_file):
                notes["missing_paths"].append({"path": str(host_file), "reason": "not_found"})
                continue
            target = host_file.resolve(strict=True) if host_file.is_symlink() else host_file
            payload, _ = _read_regular_bytes_nofollow(target)
            items[arc] = (payload, 0o600)
        except PermissionError as exc:
            notes["unreadable_paths"].append({"path": str(host_file), "reason": "permission_denied", "detail": str(exc)})
        except OSError as exc:
            notes["unreadable_paths"].append({"path": str(host_file), "reason": type(exc).__name__, "detail": str(exc)})

    git_head, git_status = _git_head_and_status(http_root, runner)
    hf_lines: list[str] = []
    hf_root = _resolve_hotfix_state_root(http_root) / "hotfix-backup"
    if os.path.lexists(hf_root):
        try:
            for b in sorted(hf_root.iterdir()):
                if (b / "event.json").is_file():
                    hf_lines.append(f"{b.name}: {(b / 'event.json').read_text(encoding='utf-8').strip()}")
        except PermissionError as exc:
            hf_lines.append(f"unreadable ({exc})")

    venvs: list[str] = []
    venv_base = Path.home() / ".venvs/http"
    if venv_base.is_dir():
        try:
            venvs = [str(p) for p in sorted(venv_base.iterdir()) if p.is_dir()]
        except OSError:
            pass

    summary_sections = [
        f"collected_at_utc: {datetime.now(timezone.utc).isoformat()}",
        f"http_root: {http_root}",
        f"euid: {os.geteuid()}",
        f"git_head: {git_head or 'unknown'}",
        f"git_status:\n{git_status}",
        f"managed_venvs: {', '.join(venvs) or 'none'}",
        f"hotfix_ledger:\n{chr(10).join(hf_lines) or 'none'}",
    ]
    if is_live_linux:
        for label, cmd in (
            ("ip_addr", ["ip", "-br", "addr"]),
            ("ip_route", ["ip", "route"]),
            ("ss_listen", ["ss", "-tulnp"]),
            ("df_h", ["df", "-h"]),
            ("systemctl_services", ["systemctl", "status", "--no-pager", "apache2", "isc-dhcp-server"]),
            ("journalctl_recent", ["journalctl", "-u", "apache2", "-u", "isc-dhcp-server", "-n", "100", "--no-pager"]),
        ):
            if not shutil.which(cmd[0]):
                notes["unavailable_commands"].append({"command": cmd[0], "reason": "binary_not_found"})
                continue
            try:
                res = runner(cmd, capture_output=True, text=True, timeout=5, check=False)
                out = (res.stdout or "") + (res.stderr or "")
                if label == "journalctl_recent":
                    items["service-snapshot/journalctl.txt"] = (out.encode("utf-8", errors="replace"), 0o600)
                elif label == "systemctl_services":
                    items["service-snapshot/services-status.txt"] = (out.encode("utf-8", errors="replace"), 0o600)
                else:
                    summary_sections.append(f"{label}:\n{out.strip()}")
            except OSError as exc:
                notes["unavailable_commands"].append({"command": " ".join(cmd), "reason": str(exc)})

    items["service-snapshot/host-summary.txt"] = (("\n\n".join(summary_sections) + "\n").encode("utf-8"), 0o600)
    notes_doc = {
        "schema_version": 1,
        "euid": os.geteuid(),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        **notes,
    }
    items["service-snapshot/collection-notes.json"] = (
        (json.dumps(notes_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        0o600,
    )
    return [(arc, data, mode) for arc, (data, mode) in sorted(items.items())], git_head


def _verify_reopened_archive_manifest(archive: tarfile.TarFile, reopened_members: list[tarfile.TarInfo]) -> dict[str, object]:
    manifest_member = next(
        (m for m in reopened_members if m.name.removeprefix("./") == ARCHIVE_MANIFEST_NAME),
        None,
    )
    if manifest_member is None or not manifest_member.isfile():
        raise RuntimeError("归档验证缺少普通文件 archive-manifest.json")
    stream = archive.extractfile(manifest_member)
    if stream is None:
        raise RuntimeError("无法读取归档内 archive-manifest.json")
    with stream:
        manifest_doc = json.loads(stream.read().decode("utf-8"))
    if not isinstance(manifest_doc, dict) or manifest_doc.get("schema_version") != 1:
        raise RuntimeError("归档内 archive-manifest.json schema 无效")
    files_list = manifest_doc.get("files")
    if not isinstance(files_list, list):
        raise RuntimeError("archive-manifest.json files 字段无效")
    expected_by_path: dict[str, tuple[int, str]] = {}
    for row in files_list:
        if not isinstance(row, dict) or row.get("path") == ARCHIVE_MANIFEST_NAME:
            raise RuntimeError("archive-manifest.json 条目不合法")
        expected_by_path[str(row["path"])] = (int(row["size"]), str(row["sha256"]))

    actual_regular: set[str] = set()
    for member in reopened_members:
        norm = member.name.removeprefix("./")
        if norm == ARCHIVE_MANIFEST_NAME or not member.isfile():
            continue
        actual_regular.add(norm)
        if norm not in expected_by_path:
            raise RuntimeError(f"archive-manifest.json 未记录普通成员：{norm}")
        exp_size, exp_sha = expected_by_path[norm]
        if member.size != exp_size:
            raise RuntimeError(f"archive-manifest.json 大小不匹配：{norm}")
        m_stream = archive.extractfile(member)
        if m_stream is None:
            raise RuntimeError(f"无法读取归档成员进行哈希自检：{norm}")
        digest = hashlib.sha256()
        read_total = 0
        with m_stream:
            while chunk := m_stream.read(1024 * 1024):
                digest.update(chunk)
                read_total += len(chunk)
        if read_total != exp_size or digest.hexdigest() != exp_sha:
            raise RuntimeError(f"archive-manifest.json SHA-256 自检失败：{norm}")
    if actual_regular != set(expected_by_path):
        missing_in_tar = sorted(set(expected_by_path) - actual_regular)
        raise RuntimeError(f"archive-manifest.json 成员缺失：{', '.join(missing_in_tar)}")
    return manifest_doc


def create_day0_archive(
    args: argparse.Namespace,
    *,
    http_root: Path | None = None,
    service_snapshot_paths: Mapping[str, Path] | None = None,
    command_runner: Callable[..., subprocess.CompletedProcess] | None = None,
    unload_runner: Callable[..., subprocess.CompletedProcess] | None = None,
    disk_usage_fn: Callable[[Path | str], object] | None = None,
    input_fn: Callable[[str], str] = input,
) -> Path:
    validate_scope_options(args)
    eff_root = (package_core.ROOT if http_root is None else Path(http_root)).resolve(strict=False)
    runner = subprocess.run if command_runner is None else command_runner
    run_unload = subprocess.run if unload_runner is None else unload_runner
    overwrite = bool(getattr(args, "overwrite", False) or getattr(args, "force", False))
    stop_services = bool(getattr(args, "stop_services", False))
    assume_yes = bool(getattr(args, "yes", False))
    all_day0 = bool(getattr(args, "all_day0", False))

    confirmed_real: Path | None = None
    confirmed_dev_ino: tuple[int, int] | None = None
    confirmed_operator_key: tuple[object, ...] | None = None
    if stop_services:
        backend = ztp_service_runtime.runtime_backend_from_environment(os.environ)
        if backend.name != "systemd" or Path("/.dockerenv").exists():
            raise ValueError("--stop-services 仅支持 Native systemd 模式；通用 Docker 请在宿主机执行 host-tools/deploy.sh archive --stop-services")
        if os.geteuid() != 0:
            raise PermissionError("--stop-services 需要停止系统级受管服务，请使用 sudo / root 运行")
        active_pre = package_core.active_project()
        if active_pre is None:
            raise ValueError("--stop-services 要求存在当前激活项目（DAY0-Prepare/activate-project）")
        target_pre = package_core.resolve_project(args.project, archival=True)
        confirmed_real = active_pre.resolve(strict=True)
        target_real = target_pre.resolve(strict=True)
        if target_real != confirmed_real:
            raise ValueError(
                f"--stop-services 仅允许针对当前激活项目（当前激活：{active_pre.name}，请求：{target_pre.name}）"
            )
        confirmed_stat = os.stat(confirmed_real, follow_symlinks=False)
        if not stat.S_ISDIR(confirmed_stat.st_mode):
            raise ValueError(f"当前激活项目不是实际目录：{confirmed_real}")
        confirmed_dev_ino = (confirmed_stat.st_dev, confirmed_stat.st_ino)
        ident = operator_identity.resolve_operator(confirmed_real)
        if ident.action == "refuse":
            raise PermissionError(ident.refusal or "当前身份无权操作活动项目")
        confirmed_operator_key = (
            ident.action,
            getattr(ident.operator, "uid", None),
            getattr(ident.operator, "gid", None),
            confirmed_stat.st_uid,
            confirmed_stat.st_gid,
        )
        if not assume_yes:
            if not sys.stdin.isatty():
                raise ValueError("非交互执行 --stop-services 必须显式传入 -y / --yes")
            ans = input_fn(
                f"即将停止当前激活项目 {active_pre.name} 的受管服务并在持锁静止态打包，输入 yes 继续 [no]："
            ).strip()
            if ans != "yes":
                raise RuntimeError("用户已取消停服封存，未停止任何服务且未生成归档")

    omitted: dict[str, int] = {}
    managed_names: set[str] = set()
    canonical_lr_projects: set[str] = set()

    def omit(reason: str) -> None:
        omitted[reason] = omitted.get(reason, 0) + 1

    def sanitize_project_archive(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        name = info.name.removeprefix("./")
        path = PurePosixPath(name)
        if package_core.is_project_load_record(path):
            parts_lr = path.parts
            proj_lr = parts_lr[1] if len(parts_lr) >= 2 else ""
            if proj_lr not in canonical_lr_projects:
                omit("private native load records")
                return None
            if len(parts_lr) > 5 or (len(parts_lr) == 5 and not CANONICAL_LOAD_RECORD_RE.fullmatch(parts_lr[4])):
                omit("non-canonical load record")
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
            entry_class = package_core.classify_project_entry(PurePosixPath(*parts[2:]))
            if entry_class in {
                "metadata", "legacy", "runtime-security", "transport-artifact",
                "finished project history link",
            }:
                omit(entry_class)
                return None
        if (
            info.issym() and parts and parts[-1] == "latest"
            and any(part.startswith("99-output-") for part in parts)
        ):
            omit("rebuildable latest link")
            return None
        return info

    def _precheck_project_archive_inputs(proj_root: Path) -> tuple[int, int]:
        """Inspect regular files and allowed external input symlinks before stopping services (`FB9-J5`)."""
        materialized_bytes = 0
        member_count = 0
        for root_dir, dirnames, filenames in os.walk(proj_root, topdown=True, followlinks=False):
            cur = Path(root_dir)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                dpath = cur / dname
                rel_d = PurePosixPath(*dpath.relative_to(proj_root).parts)
                if package_core.transfer_exclude_reason(PurePosixPath("DAY0-Prepare", proj_root.name, *rel_d.parts)):
                    continue
                if package_core.classify_project_entry(rel_d) in {
                    "metadata", "legacy", "runtime-security", "transport-artifact",
                    "finished project history link",
                }:
                    continue
                if not dpath.is_symlink():
                    kept_dirs.append(dname)
                elif _is_external_symlink(dpath, proj_root) and package_core.is_allowed_project_input_link_path(rel_d):
                    real_target = dpath.resolve(strict=True)
                    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(real_target, flags)
                    try:
                        st = os.fstat(fd)
                        if not stat.S_ISREG(st.st_mode):
                            raise ValueError(f"外部输入软链接目标不是普通文件：{dpath} -> {real_target}")
                        if st.st_size > 0:
                            os.read(fd, 1)
                        materialized_bytes += int(st.st_size) + 512
                        member_count += 1
                    finally:
                        os.close(fd)
            dirnames[:] = kept_dirs
            for fname in sorted(filenames):
                fpath = cur / fname
                rel_f = PurePosixPath(*fpath.relative_to(proj_root).parts)
                arc_p = PurePosixPath("DAY0-Prepare", proj_root.name, *rel_f.parts)
                if package_core.transfer_exclude_reason(arc_p):
                    continue
                if package_core.classify_project_entry(rel_f) in {
                    "metadata", "legacy", "runtime-security", "transport-artifact",
                    "finished project history link",
                }:
                    continue
                if fpath.is_symlink():
                    if _is_external_symlink(fpath, proj_root) and package_core.is_allowed_project_input_link_path(rel_f):
                        real_target = fpath.resolve(strict=True)
                        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
                        fd = os.open(real_target, flags)
                        try:
                            st = os.fstat(fd)
                            if not stat.S_ISREG(st.st_mode):
                                raise ValueError(f"外部输入软链接目标不是普通文件：{fpath} -> {real_target}")
                            if st.st_size > 0:
                                os.read(fd, 1)
                            materialized_bytes += int(st.st_size) + 512
                            member_count += 1
                        finally:
                            os.close(fd)
                elif fpath.is_file():
                    member_count += 1
        return materialized_bytes, member_count

    def _build_locked_or_online(*, services_stopped: bool, lock_held: bool) -> Path:
        project = None if all_day0 else package_core.resolve_project(args.project, archival=True)
        if all_day0:
            sources = package_core.archive_project_directories()
            if not sources:
                raise ValueError("DAY0-Prepare 下没有可归档的项目")
        else:
            assert project is not None
            sources = [project]

        missing_core = {item: package_core.missing_archive_project_core(item) for item in sources}
        try:
            current_active = package_core.active_project()
        except ValueError:
            current_active = None
        if lock_held and stop_services:
            if (
                current_active is None
                or project is None
                or confirmed_real is None
                or confirmed_dev_ino is None
                or confirmed_operator_key is None
            ):
                raise ValueError("持锁复核失败：当前激活项目已缺失或变化，已中止停服封存")
            cur_active_real = current_active.resolve(strict=True)
            proj_real = project.resolve(strict=True)
            cur_active_stat = os.stat(cur_active_real, follow_symlinks=False)
            proj_stat = os.stat(proj_real, follow_symlinks=False)
            if (
                cur_active_real != confirmed_real
                or proj_real != confirmed_real
                or (cur_active_stat.st_dev, cur_active_stat.st_ino) != confirmed_dev_ino
                or (proj_stat.st_dev, proj_stat.st_ino) != confirmed_dev_ino
            ):
                raise ValueError("持锁复核失败：当前激活项目或目录 inode 身份已变化，已中止停服封存")
            ident_now = operator_identity.resolve_operator(cur_active_real)
            now_key = (
                ident_now.action,
                getattr(ident_now.operator, "uid", None),
                getattr(ident_now.operator, "gid", None),
                cur_active_stat.st_uid,
                cur_active_stat.st_gid,
            )
            if ident_now.action == "refuse" or now_key != confirmed_operator_key:
                raise PermissionError(ident_now.refusal or "持锁复核失败：活动项目属主或操作员身份已变化，已中止停服封存")

        source = package_core.DAY0 if all_day0 else sources[0]
        label = "DAY0-Prepare-all" if all_day0 else sources[0].name
        output_pre = resolve_output(args.output, label, source, force=overwrite, create_parent=False)

        notes: dict[str, list[dict[str, str]]] = {
            "unreadable_paths": [],
            "missing_paths": [],
            "unavailable_commands": [],
        }
        include_runtime = (
            (current_active is not None)
            if all_day0
            else (current_active is None or current_active.resolve() == sources[0].resolve())
        )
        runtime_files = _collect_runtime_tree_files(eff_root, notes) if include_runtime else []
        snapshot_files, git_head = _collect_service_snapshot_files(
            eff_root, service_snapshot_paths=service_snapshot_paths, runner=runner, notes=notes,
        )

        est_project_bytes = sum(package_core.directory_size(item) for item in sources)
        materialized_link_bytes = 0
        project_member_count = 0
        for item in sources:
            m_bytes, m_count = _precheck_project_archive_inputs(item)
            materialized_link_bytes += m_bytes
            project_member_count += m_count
        total_member_count = project_member_count + len(runtime_files) + len(snapshot_files) + 16
        manifest_json_overhead = total_member_count * 256 + 4096
        est_extra_bytes = (
            materialized_link_bytes
            + sum(len(b) for _, b, _ in runtime_files)
            + sum(len(b) for _, b, _ in snapshot_files)
            + manifest_json_overhead
        )
        check_free_disk_space(
            output_pre,
            est_project_bytes + est_extra_bytes,
            file_count=total_member_count,
            disk_usage_fn=disk_usage_fn,
        )

        if stop_services and not services_stopped:
            assert project is not None
            return project  # sentinel returned to outer lock block before invoking 13-unload

        output = resolve_output(args.output, label, source, force=overwrite, create_parent=True)
        directory_flags = (
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        )
        if not getattr(os, "O_DIRECTORY", 0) or not getattr(os, "O_NOFOLLOW", 0):
            raise ValueError("输出目录不能被安全绑定")

        temporary_name = f".{label}-{secrets.token_hex(12)}.tar.gz"
        descriptor: int | None = None
        published_size = 0
        published_sha256 = ""
        managed_pubkey_set = package_core.managed_pubkey_paths(sources)
        managed_names.clear()
        managed_names.update(
            (Path("DAY0-Prepare") / p.relative_to(package_core.DAY0)).as_posix()
            for p in managed_pubkey_set
        )
        canonical_lr_projects.clear()
        canonical_lr_projects.update(item.name for item in sources if _has_canonical_load_records(item))
        omitted.clear()
        manifest_files: dict[str, dict[str, object]] = {}
        materialized_by_project: dict[str, list[dict[str, object]]] = {item.name: [] for item in sources}
        has_credentials = False

        def _add_bytes_member(archive: tarfile.TarFile, arcname: str, payload: bytes, mode: int) -> None:
            norm = arcname.removeprefix("./")
            ti = tarfile.TarInfo(norm)
            ti.type = tarfile.REGTYPE
            ti.mode = mode
            ti.mtime = int(datetime.now().timestamp())
            ti.size = len(payload)
            archive.addfile(ti, io.BytesIO(payload))
            if norm != ARCHIVE_MANIFEST_NAME:
                manifest_files[norm] = {
                    "path": norm,
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }

        def _walk_project_into_tar(archive: tarfile.TarFile, proj_root: Path, cur_dir: Path, arc_prefix: str) -> None:
            nonlocal has_credentials
            dir_info = sanitize_project_archive(archive.gettarinfo(str(cur_dir), arcname=arc_prefix))
            if dir_info is None:
                return
            archive.addfile(dir_info)
            with os.scandir(cur_dir) as dir_it:
                dir_entries = sorted(dir_it, key=lambda e: e.name)
            for entry in dir_entries:
                child_path = Path(entry.path)
                child_arc = f"{arc_prefix}/{entry.name}"
                rel_in_proj = PurePosixPath(*PurePosixPath(child_arc).parts[2:])
                if (
                    len(rel_in_proj.parts) == 3
                    and rel_in_proj.parts[:2] == ("99-output-ztp", "load-records")
                    and not (entry.is_file(follow_symlinks=False) and CANONICAL_LOAD_RECORD_RE.fullmatch(entry.name))
                ):
                    omit("private native load records")
                    continue
                raw_info = archive.gettarinfo(str(child_path), arcname=child_arc)
                checked = sanitize_project_archive(raw_info)
                if checked is None:
                    continue
                if entry.name == "cre.json" or entry.name.endswith((".key", ".pem", ".service-account.json")):
                    has_credentials = True
                if checked.isdir():
                    _walk_project_into_tar(archive, proj_root, child_path, child_arc)
                elif checked.issym():
                    if (
                        _is_external_symlink(child_path, proj_root)
                        and package_core.is_allowed_project_input_link_path(rel_in_proj)
                    ):
                        real_target = child_path.resolve(strict=True)
                        payload, rst = _read_regular_bytes_nofollow(real_target)
                        mode = (stat.S_IMODE(rst.st_mode) & 0o755) | 0o600
                        _add_bytes_member(archive, child_arc, payload, mode)
                        materialized_by_project[proj_root.name].append({
                            "path": rel_in_proj.as_posix(),
                            "original_link_target": os.readlink(child_path),
                            "resolved_source": str(real_target),
                            "size": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest(),
                        })
                    else:
                        archive.addfile(checked)
                elif checked.islnk():
                    archive.addfile(checked)
                elif checked.isfile():
                    payload, _ = _read_regular_bytes_nofollow(child_path)
                    checked.size = len(payload)
                    archive.addfile(checked, io.BytesIO(payload))
                    manifest_files[child_arc] = {
                        "path": child_arc,
                        "size": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }

        parent_fd = os.open(output.parent, directory_flags)
        try:
            parent = os.fstat(parent_fd)
            visible = output.parent.lstat()
            if not stat.S_ISDIR(parent.st_mode) or (parent.st_dev, parent.st_ino) != (visible.st_dev, visible.st_ino):
                raise ValueError("输出目录身份已变化")
            descriptor = os.open(
                temporary_name,
                os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                0o600,
                dir_fd=parent_fd,
            )
            with os.fdopen(os.dup(descriptor), "wb") as stream, tarfile.open(
                fileobj=stream, mode="w:gz", dereference=False,
            ) as archive:
                if all_day0:
                    archive.add(package_core.DAY0, arcname="DAY0-Prepare", recursive=False)
                for item in sources:
                    _walk_project_into_tar(archive, item, item, f"DAY0-Prepare/{item.name}")
                    if materialized_by_project[item.name]:
                        sym_doc = {
                            "schema_version": 1,
                            "project": item.name,
                            "materialized_symlinks": materialized_by_project[item.name],
                        }
                        _add_bytes_member(
                            archive,
                            f"DAY0-Prepare/{item.name}/{SYMLINK_MANIFEST_NAME}",
                            (json.dumps(sym_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                            0o600,
                        )
                for name in sorted(managed_names):
                    _add_bytes_member(archive, name, b"", 0o644)
                for r_arc, r_bytes, r_mode in runtime_files:
                    _add_bytes_member(archive, r_arc, r_bytes, r_mode)
                for s_arc, s_bytes, s_mode in snapshot_files:
                    _add_bytes_member(archive, s_arc, s_bytes, s_mode)

                manifest_doc = {
                    "schema_version": 1,
                    "format": "http-ztp-download-v3.1.22",
                    "project": None if all_day0 else sources[0].name,
                    "projects": [item.name for item in sources],
                    "all_day0": all_day0,
                    "git_head": git_head,
                    "revision": "v3.1.24",
                    "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "services_stopped_before_archive": bool(services_stopped),
                    "files": [manifest_files[k] for k in sorted(manifest_files)],
                }
                _add_bytes_member(
                    archive,
                    ARCHIVE_MANIFEST_NAME,
                    (json.dumps(manifest_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                    0o600,
                )

            os.fsync(descriptor)
            stage = os.fstat(descriptor)
            named_stage = os.stat(temporary_name, dir_fd=parent_fd, follow_symlinks=False)
            if (
                not stat.S_ISREG(stage.st_mode) or stage.st_nlink != 1
                or (stage.st_dev, stage.st_ino) != (named_stage.st_dev, named_stage.st_ino)
            ):
                raise ValueError("临时归档身份已变化")
            os.lseek(descriptor, 0, os.SEEK_SET)
            with os.fdopen(os.dup(descriptor), "rb") as stream, tarfile.open(
                fileobj=stream, mode="r:gz",
            ) as archive:
                reopened_members = archive.getmembers()
                names = {member.name.removeprefix("./") for member in reopened_members}
                required = {
                    f"DAY0-Prepare/{item.name}/{name}"
                    for item, absent in missing_core.items()
                    for name in package_core.ARCHIVAL_CORE_INPUTS
                    if name not in absent
                }
                missing = sorted(required - names)
                if missing:
                    raise RuntimeError(f"归档验证缺少：{', '.join(missing)}")
                _verify_reopened_archive_manifest(archive, reopened_members)
                rehydration_limits_by_project = package_core.inspect_archive_rehydration_limits(
                    reopened_members, [item.name for item in sources],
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
            ident_fn = lambda e: (
                e.st_dev, e.st_ino, e.st_mode, e.st_nlink, e.st_size, e.st_mtime_ns, e.st_ctime_ns,
            )
            if (
                after_hash.st_nlink != 1
                or ident_fn(before_hash) != ident_fn(after_hash)
                or ident_fn(after_hash) != ident_fn(named_stage)
            ):
                raise ValueError("临时归档身份已变化")
            for item, absent in missing_core.items():
                if package_core.missing_archive_project_core(item) != absent:
                    raise ValueError(f"历史项目核心文件在发布前发生变化：{item}")
            if overwrite:
                try:
                    existing = os.stat(output.name, dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    if not stat.S_ISREG(existing.st_mode):
                        raise ValueError("--overwrite 只能替换普通归档文件")
                os.replace(temporary_name, output.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            else:
                os.link(
                    temporary_name, output.name,
                    src_dir_fd=parent_fd, dst_dir_fd=parent_fd, follow_symlinks=False,
                )
                os.unlink(temporary_name, dir_fd=parent_fd)
            os.fsync(parent_fd)
            visible = output.parent.lstat()
            if (visible.st_dev, visible.st_ino) != (parent.st_dev, parent.st_ino):
                raise ValueError("输出目录在发布后发生变化")
        finally:
            if descriptor is not None:
                try:
                    named_stage = os.stat(temporary_name, dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    stage = os.fstat(descriptor)
                    if (stage.st_dev, stage.st_ino) == (named_stage.st_dev, named_stage.st_ino):
                        os.unlink(temporary_name, dir_fd=parent_fd)
                os.close(descriptor)
            os.close(parent_fd)

        scope_text = "all DAY0 projects" if all_day0 else ", ".join(map(str, sources))
        print(f"[OK] Archive scope    : {scope_text}")
        print(f"[OK] Archive          : {output}")
        print(f"[OK] Source size      : {package_core.human_size(est_project_bytes)}")
        print(f"[OK] Archive size     : {package_core.human_size(published_size)}")
        print(f"[OK] SHA-256          : {published_sha256}")
        print(f"[OK] Services stopped : {services_stopped}")
        print(f"[OK] Omitted entries  : {sum(omitted.values())}")
        for reason, count in sorted(omitted.items()):
            print(f"     {reason:<32} {count}")
        print("[NON-DEPLOYABLE] 下载备份归档仅用于项目留档、导回与排障，不可直接用于代码部署。")
        if has_credentials or not all_day0:
            print(
                "[NOTICE] 归档包含完整项目配置与敏感凭据（如 cre.json / bcm-*.pem/key），"
                "权限已设为 0600，请妥善保管切勿提交至 Git 或放入公开目录。"
            )
        for item, absent in sorted(missing_core.items()):
            if absent:
                print(f"[NON-DEPLOYABLE] {item.name} 缺失核心文件：{', '.join(absent)}")
            mat_names = tuple(row["path"] for row in materialized_by_project.get(item.name, ()))
            for notice in package_core.format_archive_rehydration_notices(
                item,
                missing_core=absent,
                rehydrate_issues=rehydration_limits_by_project.get(item.name, ()),
                materialized_links=mat_names,
            ):
                print(notice)
        return output

    if not stop_services:
        return _build_locked_or_online(services_stopped=False, lock_held=False)

    # FB7-C2: Acquire deployment_lock FIRST, validate inside lock, pass inherited FD to 13-unload.py --stop-only,
    # and hold deployment_lock CONTINUOUSLY until the verified 0600 archive is atomically published!
    with deployment_lock.deployment_lock(eff_root) as lock_fd:
        checked_proj = _build_locked_or_online(services_stopped=False, lock_held=True)
        unload_script = eff_root / "DAY0-Prepare/13-unload.py"
        unload_cmd = [sys.executable, "-B", str(unload_script), str(checked_proj), "--stop-only", "--yes"]
        inherit_kw = deployment_lock.inherited_lock_subprocess_kwargs(lock_fd)
        unload_res = run_unload(unload_cmd, capture_output=True, text=True, check=False, **inherit_kw)
        if unload_res.returncode != 0:
            detail = (unload_res.stderr or unload_res.stdout or "").strip()
            raise RuntimeError(f"13-unload.py --stop-only 执行失败（exit={unload_res.returncode}）：{detail}")
        try:
            return _build_locked_or_online(services_stopped=True, lock_held=True)
        except BaseException as exc:
            raise RuntimeError(
                f"受管服务已停止但归档生成失败（未产出残包）：{exc}；"
                f"如需恢复服务请执行：sudo python3 DAY0-Prepare/11-load.py -p {checked_proj.name} --start-services"
            ) from exc


def _install_trace_quiet(argv: Sequence[str] | None, *, project_arg: str | Path | None = None) -> None:
    eff_argv = list(sys.argv) if argv is None else [__file__, *(str(x) for x in argv)]
    head = eff_argv[1 : eff_argv.index("--")] if "--" in eff_argv[1:] else eff_argv[1:]
    if any(tok in {"-h", "--help", "--version"} for tok in head):
        return
    try:
        try:
            from tools import exec_trace as _et
        except Exception:
            import exec_trace as _et  # type: ignore[no-redef]
        if project_arg is not None and str(project_arg) not in eff_argv:
            eff_argv = [eff_argv[0], "-p", str(project_arg), *eff_argv[1:]]
        if "unittest" in sys.modules:
            pol = _et.resolve_trace_policy(
                cli_project=str(project_arg) if project_arg is not None else None,
                caller_file=__file__,
                http_root=ROOT,
            )
            if pol.get("mode") == "off":
                return
        _et.install_entrypoint_trace(__file__, eff_argv, http_root=ROOT)
    except Exception:
        pass


def main(argv: Sequence[str] | None = None, **kwargs: object) -> int:
    try:
        args = parse_args(argv)
        validate_scope_options(args)
        _install_trace_quiet(argv, project_arg=getattr(args, "project", None))
        create_day0_archive(args, **kwargs)  # type: ignore[arg-type]
        return 0
    except (OSError, ValueError, RuntimeError, tarfile.TarError, deployment_lock.DeploymentLockError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
