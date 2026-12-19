#!/usr/bin/env python3
"""Container entrypoint and Supervisor service launcher for generic Ubuntu 24.04 HTTP-ZTP (v3.1.22 P2).

Initializes container runtime directories, validates paired Monitor control-auth
helpers, dynamically renders `/etc/apache2/conf-enabled/http-ztp-public-boundary.conf`
and listener VirtualHosts via `infra/apache/boundary.py` for `<HTTP_ROOT>` and the
active project's `01-global.yaml`, and runs `supervisord` as container PID 1.
Never mutates `/etc/hosts`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Mapping, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import cli_args  # noqa: E402

DEFAULT_HTTP_ROOT = Path("/srv/http-ztp")
DEFAULT_BOUNDARY_CONF = Path("/etc/apache2/conf-enabled/http-ztp-public-boundary.conf")
DEFAULT_LISTENERS_CONF = Path("/etc/apache2/conf-enabled/http-ztp-listeners.conf")
DEFAULT_CGI_BIN_DIR = Path("/usr/lib/cgi-bin")
DEFAULT_STATE_DIR = Path("/var/lib/http-ztp")
DEFAULT_DHCP_CONF = Path("/etc/dhcp/dhcpd.conf")
DEFAULT_DHCP_LEASES = Path("/var/lib/dhcp/dhcpd.leases")
CONTROL_AUTH_HELPER = Path("/usr/local/lib/http-ztp/control-auth.py")
CONTROL_AUTH_CORE = Path("/usr/local/lib/http-ztp/control_auth.py")
SUPERVISOR_MANAGED_SERVICES = (
    "ztp-monitor",
    "switch-collection",
    "manual-ztp",
    "dhcpd",
    "apache2",
)
CGI_INSTALL_MAP: tuple[tuple[str, str], ...] = (
    ("monitor/ztp-monitor-control.cgi", "ztp-monitor-control"),
    ("monitor/switch-collection-control.cgi", "switch-collection-control"),
    ("monitor/manual-ztp-control.cgi", "manual-ztp-control"),
)


class EntrypointError(RuntimeError):
    """Raised when a container bootstrap or service launch invariant fails."""


def _atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def resolve_container_http_root(explicit: str | Path | None = None, environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    raw = str(explicit or env.get("HTTP_ZTP_ROOT") or DEFAULT_HTTP_ROOT).strip()
    boundary_mod = _load_boundary_module(Path(raw))
    validated = boundary_mod.validate_http_root(raw)
    return Path(validated)


def _load_boundary_module(http_root: Path):
    candidate = http_root / "infra/apache/boundary.py"
    if not candidate.is_file():
        candidate = ROOT / "infra/apache/boundary.py"
    if not candidate.is_file():
        raise EntrypointError(f"missing Apache boundary renderer: {candidate}")
    spec = importlib.util.spec_from_file_location("_docker_apache_boundary", candidate)
    if spec is None or spec.loader is None:
        raise EntrypointError(f"cannot load Apache boundary module: {candidate}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _resolve_active_or_named_project(http_root: Path, project_name: str | None = None) -> Path | None:
    day0 = http_root / "DAY0-Prepare"
    if project_name:
        cand = Path(project_name)
        target = cand if cand.is_absolute() else (day0 / cand.name)
        if target.is_dir():
            return target.resolve()
        raise EntrypointError(f"project directory does not exist in container: {target}")
    pointer = day0 / "activate-project"
    if pointer.is_symlink():
        resolved = pointer.resolve(strict=False)
        if resolved.is_dir():
            return resolved
    env_proj = str(os.environ.get("HTTP_ZTP_PROJECT_NAME") or "").strip()
    if env_proj and (day0 / env_proj).is_dir():
        return (day0 / env_proj).resolve()
    return None


def _parse_http_endpoints_from_global(global_file: Path | None) -> tuple[list[str], int, bool]:
    if global_file is None or not global_file.is_file():
        return [], 80, False
    import yaml

    doc = yaml.safe_load(global_file.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return [], 80, False
    mgmt = (doc.get("common") or {}).get("mgmt") if isinstance(doc.get("common"), dict) else None
    http_cfg = mgmt.get("http") if isinstance(mgmt, dict) else None
    if not isinstance(http_cfg, dict):
        return [], 80, False
    enabled = str(http_cfg.get("status") or "disabled").strip().casefold() == "enabled"
    raw_port = http_cfg.get("port", 80)
    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise EntrypointError(f"invalid common.mgmt.http.port: {raw_port!r}") from exc
    if port < 1 or port > 65535:
        raise EntrypointError(f"common.mgmt.http.port out of range: {port}")
    raw_addr = http_cfg.get("address")
    addrs: list[str] = []
    if isinstance(raw_addr, str) and raw_addr.strip():
        addrs = [raw_addr.strip()]
    elif isinstance(raw_addr, list):
        addrs = [str(item).strip() for item in raw_addr if str(item).strip()]
    validated_addrs: list[str] = []
    for addr in addrs:
        ip_obj = ipaddress.ip_address(addr)
        if ip_obj.version != 4 or ip_obj.is_unspecified:
            raise EntrypointError(f"Apache listener must be a specific IPv4 address: {addr!r}")
        if str(ip_obj) not in validated_addrs:
            validated_addrs.append(str(ip_obj))
    return validated_addrs, port, enabled


def render_apache_listeners_conf(addresses: Sequence[str], port: int) -> str:
    lines = [
        "# Managed dynamically by docker/entrypoint.py; wildcard binds are forbidden.",
    ]
    for ip_str in addresses:
        lines.append(f"Listen {ip_str}:{port}")
    for ip_str in addresses:
        lines.extend(
            [
                "",
                f"<VirtualHost {ip_str}:{port}>",
                f"    ServerName {ip_str}",
                "    DocumentRoot /var/www/html",
                "    ErrorLog /var/log/apache2/error.log",
                "    CustomLog /var/log/apache2/access.log combined",
                *(
                    [f"    SetEnv CONTROL_SERVICE_PORT {port}"]
                    if port != 80
                    else []
                ),
                "</VirtualHost>",
            ]
        )
    lines.append("")
    return "\n".join(lines)


def render_and_install_apache_configs(
    *,
    http_root: Path,
    project_dir: Path | None = None,
    boundary_conf_path: Path | None = None,
    listeners_conf_path: Path | None = None,
    cgi_bin_dir: Path | None = None,
) -> str:
    """Dynamically render Apache public boundary and listener configs without touching `/etc/hosts`."""
    eff_boundary_conf = DEFAULT_BOUNDARY_CONF if boundary_conf_path is None else boundary_conf_path
    eff_listeners_conf = DEFAULT_LISTENERS_CONF if listeners_conf_path is None else listeners_conf_path
    eff_cgi_bin_dir = DEFAULT_CGI_BIN_DIR if cgi_bin_dir is None else cgi_bin_dir
    bound_root = str(http_root.resolve()) if http_root.exists() else str(http_root)
    boundary_mod = _load_boundary_module(http_root)
    global_file = (project_dir / "01-global.yaml") if project_dir is not None else None
    prefix = boundary_mod.read_ztp_url_prefix_from_global(global_file)
    spx_enabled = boundary_mod.read_spx_bootstrap_from_global(global_file)
    rendered = boundary_mod.render_apache_public_boundary(
        bound_root,
        ztp_url_prefix=prefix,
        spx_bootstrap=spx_enabled,
    )
    _atomic_write_text(eff_boundary_conf, rendered, mode=0o644)

    addrs, port, enabled = _parse_http_endpoints_from_global(global_file)
    listeners_text = render_apache_listeners_conf(addrs if enabled else (), port)
    _atomic_write_text(eff_listeners_conf, listeners_text, mode=0o644)

    eff_cgi_bin_dir.mkdir(parents=True, exist_ok=True)
    for rel_src, dest_name in CGI_INSTALL_MAP:
        src_path = http_root / rel_src
        if src_path.is_file():
            dest_path = eff_cgi_bin_dir / dest_name
            _atomic_write_text(dest_path, src_path.read_text(encoding="utf-8"), mode=0o755)

    return hashlib.sha256(rendered.encode("utf-8")).hexdigest()


def ensure_runtime_directories(http_root: Path) -> None:
    dirs_and_modes = (
        (Path("/run/http-ztp"), 0o700),
        (Path("/run/http-ztp/askpass"), 0o700),
        (Path("/run/apache2"), 0o755),
        (Path("/var/lock/apache2"), 0o755),
        (Path("/var/log/http-ztp"), 0o750),
        (Path("/var/log/http-ztp/apache2"), 0o750),
        (Path("/var/log/apache2"), 0o750),
        (DEFAULT_STATE_DIR, 0o700),
        (Path("/var/lib/dhcp"), 0o755),
        (Path("/var/spool/rsyslog"), 0o755),
        (Path("/var/www/html"), 0o755),
        (http_root / "monitor/status", 0o755),
    )
    for path, mode in dirs_and_modes:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, mode)
    if not DEFAULT_DHCP_LEASES.exists():
        DEFAULT_DHCP_LEASES.write_text("", encoding="utf-8")
        os.chmod(DEFAULT_DHCP_LEASES, 0o644)


def verify_and_provision_control_auth(http_root: Path, *, runner=subprocess.run) -> None:
    src_wrapper = http_root / "tools/control-auth.py"
    src_core = http_root / "tools/control_auth.py"
    for src, installed, expected_mode in (
        (src_wrapper, CONTROL_AUTH_HELPER, 0o755),
        (src_core, CONTROL_AUTH_CORE, 0o644),
    ):
        if not src.is_file() or not installed.is_file():
            raise EntrypointError(f"missing control-auth file: {installed}")
        st = installed.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise EntrypointError(f"installed control-auth must be a single-link regular file: {installed}")
        if stat.S_IMODE(st.st_mode) != expected_mode:
            raise EntrypointError(f"unexpected mode on {installed}: {oct(stat.S_IMODE(st.st_mode))}")
        if not hmac.compare_digest(src.read_bytes(), installed.read_bytes()):
            raise EntrypointError(f"source/installed byte mismatch for {installed}")

    for subcmd in ("monitor-authority-provision", "monitor-authority-attest", "ensure", "validate"):
        res = runner(
            [str(CONTROL_AUTH_HELPER), subcmd],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise EntrypointError(f"control-auth {subcmd} failed (rc={res.returncode}): {detail}")


def ensure_container_management_ssh_key(ssh_dir: Path = Path("/root/.ssh")) -> None:
    ssh_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ssh_dir, 0o700)
    priv = ssh_dir / "id_ed25519"
    pub = ssh_dir / "id_ed25519.pub"
    if priv.is_file() and pub.is_file():
        os.chmod(priv, 0o600)
        os.chmod(pub, 0o644)
        return
    if priv.exists() or pub.exists():
        raise EntrypointError(f"incomplete SSH key pair in {ssh_dir}")
    from tools import ssh_keys

    ssh_keys.generate_ed25519_pair(ssh_dir, comment="root@http-ztp-container")


def clear_stale_worker_pids(http_root: Path) -> None:
    for rel in (
        "ztp/status/ztp-monitor.pid",
        "monitor/status/switch-collection.pid",
        "monitor/status/manual-ztp.pid",
    ):
        cand = http_root / rel
        try:
            st = cand.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(st.st_mode):
            cand.unlink(missing_ok=True)


def _supervisor_running_services(runner=subprocess.run) -> list[str]:
    res = runner(["supervisorctl", "status"], capture_output=True, text=True, check=False, timeout=10)
    active: list[str] = []
    for line in (res.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in SUPERVISOR_MANAGED_SERVICES and parts[1] == "RUNNING":
            active.append(parts[0])
    return active


def record_active_runtime_state(
    *,
    http_root: Path,
    project_dir: Path,
    deployment_scope: str,
    state_dir: Path = DEFAULT_STATE_DIR,
    runner=subprocess.run,
) -> dict[str, object]:
    boundary_sha = render_and_install_apache_configs(http_root=http_root, project_dir=project_dir)
    addrs, port, enabled = _parse_http_endpoints_from_global(project_dir / "01-global.yaml")
    active_services = _supervisor_running_services(runner=runner)
    if "apache2" in active_services:
        runner(["supervisorctl", "signal", "HUP", "apache2"], capture_output=True, text=True, check=False, timeout=10)
    payload: dict[str, object] = {
        "schema_version": 1,
        "active": True,
        "project": project_dir.name,
        "deployment_scope": deployment_scope,
        "boundary_sha256": boundary_sha,
        "services": active_services,
        "http_endpoints": [f"{ip}:{port}" for ip in addrs] if enabled else [],
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    _atomic_write_text(
        state_dir / "active-runtime.json",
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        mode=0o600,
    )
    return payload


def stop_control_services(*, state_dir: Path = DEFAULT_STATE_DIR, runner=subprocess.run) -> None:
    for svc in SUPERVISOR_MANAGED_SERVICES:
        runner(["supervisorctl", "stop", svc], capture_output=True, text=True, check=False, timeout=15)
    state_file = state_dir / "active-runtime.json"
    if state_file.is_file():
        try:
            doc = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            doc = {}
        if isinstance(doc, dict):
            doc["active"] = False
            doc["services"] = []
            doc["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            _atomic_write_text(state_file, json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n", 0o600)


def resume_services(*, http_root: Path, state_dir: Path = DEFAULT_STATE_DIR, runner=subprocess.run) -> int:
    state_file = state_dir / "active-runtime.json"
    if not state_file.is_file():
        return 0
    try:
        doc = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[WARN] active-runtime.json unreadable on resume: {exc}", file=sys.stderr)
        return 0
    if not isinstance(doc, dict) or not doc.get("active"):
        return 0
    project_name = str(doc.get("project") or "").strip()
    proj_dir = _resolve_active_or_named_project(http_root, project_name or None)
    if proj_dir is None:
        return 0
    render_and_install_apache_configs(http_root=http_root, project_dir=proj_dir)
    for svc in doc.get("services") or []:
        if svc in SUPERVISOR_MANAGED_SERVICES:
            runner(["supervisorctl", "start", svc], capture_output=True, text=True, check=False, timeout=15)
    return 0


def exec_service(service_name: str, *, http_root: Path) -> int:
    from tools import ztp_service_runtime

    proj_dir = _resolve_active_or_named_project(http_root)
    if service_name == "apache2":
        render_and_install_apache_configs(http_root=http_root, project_dir=proj_dir)
        chk = subprocess.run(["/usr/sbin/apache2ctl", "configtest"], capture_output=True, text=True, check=False)
        if chk.returncode != 0:
            raise EntrypointError(f"Apache configtest failed: {(chk.stderr or chk.stdout).strip()}")
        os.execv("/usr/sbin/apache2ctl", ("/usr/sbin/apache2ctl", "-D", "FOREGROUND"))

    if service_name == "dhcpd":
        if proj_dir is None:
            raise EntrypointError("cannot start dhcpd without an active project")
        subnet_csv = proj_dir / "02-dhcp-subnet_config.csv"
        if not DEFAULT_DHCP_CONF.is_file():
            raise EntrypointError(f"missing {DEFAULT_DHCP_CONF}")
        chk = subprocess.run(
            ["/usr/sbin/dhcpd", "-4", "-t", "-cf", str(DEFAULT_DHCP_CONF)],
            capture_output=True,
            text=True,
            check=False,
        )
        if chk.returncode != 0:
            raise EntrypointError(f"DHCP configtest failed: {(chk.stderr or chk.stdout).strip()}")
        link_res = subprocess.run(["ip", "-d", "-j", "link", "show"], capture_output=True, text=True, check=True)
        addr_res = subprocess.run(["ip", "-j", "-4", "address", "show"], capture_output=True, text=True, check=True)
        plan = ztp_service_runtime.plan_dhcp_runtime(
            subnet_csv,
            link_snapshot=link_res.stdout,
            address_snapshot=addr_res.stdout,
            dhcp_enabled=True,
            ztp_enabled=True,
        )
        argv = ztp_service_runtime.build_dhcpd_argv(
            plan.listener_names,
            config=str(DEFAULT_DHCP_CONF),
            leases=str(DEFAULT_DHCP_LEASES),
        )
        os.execv(argv[0], argv)

    python_bin = "/opt/http-ztp/venv/bin/python"
    if not Path(python_bin).is_file():
        python_bin = sys.executable
    scope = str(os.environ.get("HTTP_ZTP_SCOPE") or "prod").strip().casefold()
    if scope not in {"prod", "air"}:
        scope = "prod"
    interval = str(os.environ.get("HTTP_ZTP_MONITOR_INTERVAL") or "30").strip()

    if service_name == "ztp-monitor":
        if proj_dir is None:
            raise EntrypointError("cannot start ztp-monitor without an active project")
        status_dir = http_root / "ztp/status"
        status_dir.mkdir(parents=True, exist_ok=True)
        pid_file = status_dir / "ztp-monitor.pid"
        argv = (
            python_bin,
            "-u",
            str(http_root / "DAY0-Prepare/12-ztp-monitor.py"),
            str(proj_dir),
            "--watch",
            interval,
            "--generate-html",
            "--request-collection-on-complete",
            "--known-hosts",
            str(status_dir / "ztp-known-hosts"),
            "--dhcp-leases",
            str(DEFAULT_DHCP_LEASES),
            "--scope",
            scope,
        )
    elif service_name == "switch-collection":
        pid_file = http_root / "monitor/status/switch-collection.pid"
        argv = (python_bin, "-u", str(http_root / "monitor/switch-collection-worker.py"), "--scope", scope)
    elif service_name == "manual-ztp":
        pid_file = http_root / "monitor/status/manual-ztp.pid"
        argv = (python_bin, "-u", str(http_root / "monitor/manual-ztp-worker.py"), "--scope", scope)
    else:
        raise EntrypointError(f"unsupported managed service: {service_name!r}")

    pid_file.parent.mkdir(parents=True, exist_ok=True)
    with ztp_service_runtime.monitor_pid_lock(pid_file):
        ztp_service_runtime.write_monitor_pid_record_locked(pid_file, os.getpid())
    os.chdir(http_root)
    os.execv(argv[0], argv)


def run_logrotate_loop(interval_seconds: int = 300) -> int:
    stop = False

    def _handle_signal(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    conf = Path("/etc/logrotate.d/http-ztp")
    state_path = DEFAULT_STATE_DIR / "logrotate.status"
    while not stop:
        if conf.is_file() and Path("/usr/sbin/logrotate").is_file():
            subprocess.run(
                ["/usr/sbin/logrotate", "-s", str(state_path), str(conf)],
                capture_output=True,
                text=True,
                check=False,
            )
        for _ in range(max(1, interval_seconds)):
            if stop:
                break
            time.sleep(1)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        prog="docker/entrypoint.py",
        description="Bootstrap and supervise the generic Ubuntu 24.04 HTTP-ZTP container runtime.",
    )
    parser.add_argument(
        "--http-root",
        default=None,
        help=(
            "指定容器内 HTTP-ZTP 代码根目录绝对路径。"
            " 取值格式：安全绝对路径（如 /srv/http-ztp）。"
            " 默认行为：读取 HTTP_ZTP_ROOT 环境变量或默认 /srv/http-ztp。"
            " 约束：严禁指向 /root 或将代码树直接作为 Apache DocumentRoot。"
        ),
    )
    sub = parser.add_subparsers(dest="action")

    sub.add_parser("serve", help="初始化容器运行目录、校验凭据与动态 Apache 边界并作为 PID 1 启动 supervisord。")

    p_prep = sub.add_parser("prepare-load", help="在容器内执行 11-load.py 前按目标项目动态渲染 Apache 边界与监听器配置。")
    cli_args.add_project_arg(p_prep)
    cli_args.add_deployment_scope_arg(p_prep, choices=("all", "prod", "air"), default="all")

    p_post = sub.add_parser("post-load", help="在 11-load.py 成功后记录容器活动运行态并刷新 Apache 边界配置。")
    cli_args.add_project_arg(p_post)
    cli_args.add_deployment_scope_arg(p_post, choices=("all", "prod", "air"), default="all")

    sub.add_parser("stop-control-services", help="停止容器内全部受管业务与后台 worker 服务（用于静止归档或卸载）。")
    sub.add_parser("resume-services", help="容器重启后按最近一次已激活运行态恢复 Apache/DHCP/worker 服务。")
    sub.add_parser("run-logrotate-loop", help="由 supervisord 托管周期执行容器内日志轮转。")

    p_exec = sub.add_parser("exec-service", help="由 supervisord 调用启动单个受管服务进程。")
    p_exec.add_argument(
        "service",
        choices=SUPERVISOR_MANAGED_SERVICES,
        help=(
            "要启动的容器受管服务名称。"
            " 可选值：ztp-monitor、switch-collection、manual-ztp、dhcpd、apache2。"
            " 默认行为：无默认值（必填位置参数）。"
            " 约束：仅由容器内 supervisord 子程序配置调用。"
        ),
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    action = args.action or "serve"
    try:
        http_root = resolve_container_http_root(args.http_root)
        if action == "serve":
            ensure_runtime_directories(http_root)
            verify_and_provision_control_auth(http_root)
            ensure_container_management_ssh_key()
            clear_stale_worker_pids(http_root)
            proj_dir = _resolve_active_or_named_project(http_root)
            render_and_install_apache_configs(http_root=http_root, project_dir=proj_dir)
            os.execv("/usr/bin/supervisord", ("/usr/bin/supervisord", "-n", "-c", "/etc/supervisor/supervisord.conf"))
        if action == "prepare-load":
            proj_dir = _resolve_active_or_named_project(http_root, args.project)
            render_and_install_apache_configs(http_root=http_root, project_dir=proj_dir)
            return 0
        if action == "post-load":
            proj_dir = _resolve_active_or_named_project(http_root, args.project)
            if proj_dir is None:
                raise EntrypointError("post-load requires an active or explicit project directory")
            record_active_runtime_state(
                http_root=http_root,
                project_dir=proj_dir,
                deployment_scope=args.deployment_scope,
            )
            return 0
        if action == "stop-control-services":
            stop_control_services()
            return 0
        if action == "resume-services":
            return resume_services(http_root=http_root)
        if action == "run-logrotate-loop":
            return run_logrotate_loop()
        if action == "exec-service":
            return exec_service(args.service, http_root=http_root)
        raise EntrypointError(f"unknown action: {action}")
    except (EntrypointError, OSError, ValueError) as exc:
        print(f"[ERROR] container entrypoint failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
