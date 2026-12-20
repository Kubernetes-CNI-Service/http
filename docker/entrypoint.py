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


def _parse_dhcp_enabled_from_global(global_file: Path | None) -> bool:
    if global_file is None or not global_file.is_file():
        return False
    import yaml

    doc = yaml.safe_load(global_file.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return False
    mgmt = (doc.get("common") or {}).get("mgmt") if isinstance(doc.get("common"), dict) else None
    if not isinstance(mgmt, dict):
        return False
    dhcp_cfg = mgmt.get("dhcp-server") if isinstance(mgmt.get("dhcp-server"), dict) else mgmt.get("dhcp")
    if not isinstance(dhcp_cfg, dict):
        return False
    return str(dhcp_cfg.get("status") or "disabled").strip().casefold() == "enabled"


def _read_committed_release_info(project_dir: Path | None) -> dict[str, object]:
    if project_dir is None:
        return {}
    rel_file = project_dir / "99-output-ztp/current-release.json"
    if not rel_file.is_file() or rel_file.is_symlink():
        return {}
    try:
        doc = json.loads(rel_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _resolve_worker_scope(deployment_scope: str, ztp_monitor_scope: str = "auto", fallback_scope: str = "prod") -> str:
    dep = str(deployment_scope or "all").strip().casefold()
    mon = str(ztp_monitor_scope or "auto").strip().casefold()
    if mon in {"prod", "air"}:
        if dep in {"prod", "air"} and dep != mon:
            raise EntrypointError(f"deployment_scope={dep} conflicts with ztp_monitor_scope={mon}")
        return mon
    if dep in {"prod", "air"}:
        return dep
    fb = str(fallback_scope or "prod").strip().casefold()
    return fb if fb in {"prod", "air"} else "prod"


def persist_runtime_env(
    *,
    state_dir: Path | None = None,
    project_name: str = "",
    deployment_scope: str = "all",
    ztp_monitor_scope: str = "auto",
    worker_scope: str | None = None,
    ztp_monitor_interval: int = 30,
    switch_collection_poll: int = 2,
    manual_ztp_poll: int = 2,
    manual_ztp_jobs: int = 8,
    start_services: bool = False,
    start_ztp_monitor: bool = False,
    release_id: str = "",
) -> dict[str, object]:
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
    dep = str(deployment_scope or "all").strip().casefold()
    if dep not in {"all", "prod", "air"}:
        raise EntrypointError(f"invalid deployment_scope: {deployment_scope!r}")
    mon = str(ztp_monitor_scope or "auto").strip().casefold()
    if mon not in {"auto", "prod", "air"}:
        raise EntrypointError(f"invalid ztp_monitor_scope: {ztp_monitor_scope!r}")
    eff_worker_scope = _resolve_worker_scope(dep, mon, fallback_scope=worker_scope or "prod")
    if int(ztp_monitor_interval) < 5 or int(ztp_monitor_interval) > 86400:
        raise EntrypointError(f"ztp_monitor_interval out of range (5..86400): {ztp_monitor_interval}")
    if int(switch_collection_poll) < 1 or int(manual_ztp_poll) < 1 or int(manual_ztp_jobs) < 1:
        raise EntrypointError("worker polling intervals and jobs must be positive integers")

    payload: dict[str, object] = {
        "schema_version": 1,
        "project": str(project_name or "").strip(),
        "deployment_scope": dep,
        "ztp_monitor_scope": mon,
        "worker_scope": eff_worker_scope,
        "ztp_monitor_interval": int(ztp_monitor_interval),
        "switch_collection_poll": int(switch_collection_poll),
        "manual_ztp_poll": int(manual_ztp_poll),
        "manual_ztp_jobs": int(manual_ztp_jobs),
        "start_services": bool(start_services),
        "start_ztp_monitor": bool(start_ztp_monitor),
        "release_id": str(release_id or "").strip(),
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    _atomic_write_text(
        eff_state_dir / "runtime-env.json",
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        mode=0o600,
    )
    return payload


def load_runtime_env(
    *,
    state_dir: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, object]:
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
    env = os.environ if environ is None else environ
    env_file = eff_state_dir / "runtime-env.json"
    if env_file.exists():
        if env_file.is_symlink():
            raise EntrypointError(f"refusing symlinked runtime-env.json: {env_file}")
        try:
            doc = json.loads(env_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise EntrypointError(f"unreadable runtime-env.json: {exc}") from exc
        if not isinstance(doc, dict):
            raise EntrypointError("runtime-env.json must be a JSON object")
        w_scope = str(doc.get("worker_scope") or "").strip().casefold()
        if w_scope not in {"prod", "air"}:
            raise EntrypointError(f"invalid worker_scope in runtime-env.json: {w_scope!r}")
        interval = int(doc.get("ztp_monitor_interval") or 30)
        if interval < 5 or interval > 86400:
            raise EntrypointError(f"invalid ztp_monitor_interval in runtime-env.json: {interval}")
        return {
            "project": str(doc.get("project") or ""),
            "deployment_scope": str(doc.get("deployment_scope") or "all"),
            "ztp_monitor_scope": str(doc.get("ztp_monitor_scope") or "auto"),
            "worker_scope": w_scope,
            "ztp_monitor_interval": interval,
            "switch_collection_poll": int(doc.get("switch_collection_poll") or 2),
            "manual_ztp_poll": int(doc.get("manual_ztp_poll") or 2),
            "manual_ztp_jobs": int(doc.get("manual_ztp_jobs") or 8),
            "start_services": bool(doc.get("start_services")),
            "start_ztp_monitor": bool(doc.get("start_ztp_monitor")),
            "release_id": str(doc.get("release_id") or ""),
        }

    raw_scope = str(env.get("HTTP_ZTP_SCOPE") or "prod").strip().casefold()
    if raw_scope not in {"prod", "air"}:
        raw_scope = "prod"
    try:
        raw_interval = int(str(env.get("HTTP_ZTP_MONITOR_INTERVAL") or "30").strip())
    except ValueError:
        raw_interval = 30
    return {
        "project": str(env.get("HTTP_ZTP_PROJECT_NAME") or "").strip(),
        "deployment_scope": str(env.get("HTTP_ZTP_DEPLOYMENT_SCOPE") or "all").strip().casefold(),
        "ztp_monitor_scope": "auto",
        "worker_scope": raw_scope,
        "ztp_monitor_interval": raw_interval,
        "switch_collection_poll": 2,
        "manual_ztp_poll": 2,
        "manual_ztp_jobs": 8,
        "start_services": False,
        "start_ztp_monitor": False,
        "release_id": "",
    }


def ensure_initial_runtime_env(
    *,
    state_dir: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Initialize `runtime-env.json` on first container boot without overwriting across `docker restart`."""
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
    env_file = eff_state_dir / "runtime-env.json"
    if env_file.is_file() and not env_file.is_symlink():
        try:
            return load_runtime_env(state_dir=eff_state_dir, environ=environ)
        except (EntrypointError, ValueError):
            pass
    env = os.environ if environ is None else environ
    dep = str(env.get("HTTP_ZTP_DEPLOYMENT_SCOPE") or "all").strip().casefold()
    if dep not in {"all", "prod", "air"}:
        dep = "all"
    w_scope = str(env.get("HTTP_ZTP_SCOPE") or ("air" if dep == "air" else "prod")).strip().casefold()
    if w_scope not in {"prod", "air"}:
        w_scope = "prod"
    try:
        interval = int(str(env.get("HTTP_ZTP_MONITOR_INTERVAL") or "30").strip())
    except ValueError:
        interval = 30
    if interval < 5 or interval > 86400:
        interval = 30
    if state_dir is None and not eff_state_dir.exists() and not os.access(eff_state_dir.parent, os.W_OK):
        return load_runtime_env(state_dir=eff_state_dir, environ=environ)
    return persist_runtime_env(
        state_dir=eff_state_dir,
        project_name=str(env.get("HTTP_ZTP_PROJECT_NAME") or "").strip(),
        deployment_scope=dep,
        ztp_monitor_scope="auto",
        worker_scope=w_scope,
        ztp_monitor_interval=interval,
    )


def _supervisor_service_states(runner=None) -> tuple[int, dict[str, str]]:
    eff_runner = subprocess.run if runner is None else runner
    res = eff_runner(["supervisorctl", "status"], capture_output=True, text=True, check=False, timeout=10)
    states: dict[str, str] = {}
    for line in (res.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            states[parts[0]] = parts[1].upper()
    return res.returncode, states


def _supervisor_running_services(runner=None) -> list[str]:
    _rc, states = _supervisor_service_states(runner=runner)
    return [svc for svc in SUPERVISOR_MANAGED_SERVICES if states.get(svc) == "RUNNING"]


def derive_expected_services(
    project_dir: Path,
    *,
    start_services: bool = True,
    start_ztp_monitor: bool = False,
    observed_states: Mapping[str, str] | None = None,
    worker_scope: str | None = None,
) -> list[str]:
    global_file = project_dir / "01-global.yaml"
    addrs, _port, http_enabled = _parse_http_endpoints_from_global(global_file)
    dhcp_enabled = _parse_dhcp_enabled_from_global(global_file)
    rel_info = _read_committed_release_info(project_dir)
    if rel_info:
        if "http_status" in rel_info:
            http_enabled = str(rel_info.get("http_status") or "").strip().casefold() == "enabled"
        if "dhcp_status" in rel_info:
            dhcp_enabled = str(rel_info.get("dhcp_status") or "").strip().casefold() == "enabled"

    configured: list[str] = []
    if http_enabled and (addrs or rel_info.get("http_status") == "enabled"):
        configured.append("apache2")
    if dhcp_enabled:
        configured.append("dhcpd")

    obs = observed_states or {}
    if start_ztp_monitor and "apache2" in configured and "dhcpd" in configured:
        for w_svc in ("ztp-monitor", "switch-collection", "manual-ztp"):
            configured.append(w_svc)
    elif start_ztp_monitor and "apache2" in configured and not dhcp_enabled:
        configured.append("switch-collection")
    elif start_services:
        if "apache2" in configured and not dhcp_enabled and worker_scope in {"prod", "air"}:
            configured.append("switch-collection")
        for w_svc in ("ztp-monitor", "switch-collection", "manual-ztp"):
            if obs.get(w_svc) == "RUNNING" and w_svc not in configured:
                configured.append(w_svc)

    # Preserve canonical Supervisor service order
    ordered = [svc for svc in ("apache2", "dhcpd", "ztp-monitor", "switch-collection", "manual-ztp") if svc in configured]
    return ordered


def record_active_runtime_state(
    *,
    http_root: Path,
    project_dir: Path,
    deployment_scope: str,
    state_dir: Path | None = None,
    start_services: bool = True,
    start_ztp_monitor: bool = False,
    runner=None,
) -> dict[str, object]:
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
    eff_runner = subprocess.run if runner is None else runner
    boundary_sha = render_and_install_apache_configs(http_root=http_root, project_dir=project_dir)
    addrs, port, enabled = _parse_http_endpoints_from_global(project_dir / "01-global.yaml")
    dhcp_enabled_global = _parse_dhcp_enabled_from_global(project_dir / "01-global.yaml")
    _sup_rc, observed_states = _supervisor_service_states(runner=eff_runner)
    observed_running = [svc for svc in SUPERVISOR_MANAGED_SERVICES if observed_states.get(svc) == "RUNNING"]
    if "apache2" in observed_running:
        eff_runner(["supervisorctl", "signal", "HUP", "apache2"], capture_output=True, text=True, check=False, timeout=10)

    eff_worker_scope: str | None = None
    if not dhcp_enabled_global:
        if deployment_scope in {"prod", "air"}:
            eff_worker_scope = deployment_scope
        elif (eff_state_dir / "runtime-env.json").is_file():
            try:
                rt_doc = json.loads((eff_state_dir / "runtime-env.json").read_text(encoding="utf-8"))
                if isinstance(rt_doc, dict) and str(rt_doc.get("ztp_monitor_scope") or "") in {"prod", "air"}:
                    eff_worker_scope = str(rt_doc["ztp_monitor_scope"])
            except (OSError, json.JSONDecodeError):
                pass

    configured_services = derive_expected_services(
        project_dir,
        start_services=start_services,
        start_ztp_monitor=start_ztp_monitor,
        observed_states=observed_states,
        worker_scope=eff_worker_scope,
    )
    start_error = ""
    if (
        start_services
        and not dhcp_enabled_global
        and "switch-collection" in configured_services
        and observed_states.get("switch-collection") != "RUNNING"
    ):
        start_proc = eff_runner(
            ["supervisorctl", "start", "switch-collection"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        start_rc = int(getattr(start_proc, "returncode", 0))
        start_out = str(getattr(start_proc, "stdout", "") or "")
        start_err = str(getattr(start_proc, "stderr", "") or "")
        start_combined = f"{start_out}\n{start_err}".strip()
        for poll_idx in range(6):
            _post_rc, post_states = _supervisor_service_states(runner=eff_runner)
            if post_states:
                observed_states = post_states
            if observed_states.get("switch-collection") != "STARTING":
                break
            if poll_idx < 5:
                time.sleep(0.05)
        observed_running = [svc for svc in SUPERVISOR_MANAGED_SERVICES if observed_states.get(svc) == "RUNNING"]
        sw_state = observed_states.get("switch-collection", "MISSING")
        if start_rc != 0 or "error" in start_combined.casefold() or sw_state != "RUNNING":
            start_error = (
                start_combined
                or f"failed to start switch-collection under supervisor (rc={start_rc}, state={sw_state})"
            )

    rel_info = _read_committed_release_info(project_dir)
    release_id = str(rel_info.get("release_id") or "").strip()
    expected_services = list(configured_services) if start_services else []
    mode = "start_failed" if start_error else ("active" if start_services else "configured_only")

    payload: dict[str, object] = {
        "schema_version": 1,
        "active": bool(start_services and not start_error),
        "mode": mode,
        "project": project_dir.name,
        "release_id": release_id,
        "deployment_scope": deployment_scope,
        "boundary_sha256": boundary_sha,
        "expected_services": expected_services,
        "configured_services": configured_services,
        "services": expected_services,
        "observed_services": {k: v for k, v in observed_states.items() if k in SUPERVISOR_MANAGED_SERVICES or k in {"rsyslog", "logrotate"}},
        "observed_running": observed_running,
        "all_control_services_stopped": False,
        "http_endpoints": [f"{ip}:{port}" for ip in addrs] if enabled else [],
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if start_error:
        payload["last_error"] = start_error
        payload["failed_start_services"] = {"switch-collection": observed_states.get("switch-collection", "MISSING")}
    _atomic_write_text(
        eff_state_dir / "active-runtime.json",
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        mode=0o600,
    )
    if start_error:
        raise EntrypointError(start_error)
    return payload


def stop_control_services(
    *,
    state_dir: Path | None = None,
    runner=None,
    verify_status: bool | None = None,
) -> dict[str, object]:
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
    eff_runner = subprocess.run if runner is None else runner
    stop_errors: dict[str, str] = {}
    saw_not_running = False
    for svc in SUPERVISOR_MANAGED_SERVICES:
        res = eff_runner(["supervisorctl", "stop", svc], capture_output=True, text=True, check=False, timeout=15)
        rc = int(getattr(res, "returncode", 0))
        out_txt = str(getattr(res, "stdout", "") or "")
        err_txt = str(getattr(res, "stderr", "") or "")
        combined = f"{out_txt}\n{err_txt}".strip()
        lowered = combined.casefold()
        if "not running" in lowered:
            saw_not_running = True
            continue
        if rc != 0 or "error" in lowered:
            stop_errors[svc] = combined or f"supervisorctl stop {svc} exited {rc}"

    should_check_status = (runner is None or runner is subprocess.run) if verify_status is None else bool(verify_status)
    observed_states: dict[str, str] = {}
    status_query_ok = False
    if should_check_status or stop_errors or saw_not_running:
        try:
            st_rc, observed_states = _supervisor_service_states(runner=eff_runner)
            status_query_ok = st_rc in {0, 3} and bool(observed_states)
        except Exception:
            status_query_ok = False

    state_file = eff_state_dir / "active-runtime.json"
    prior_doc: dict[str, object] = {}
    if state_file.is_file():
        try:
            loaded = json.loads(state_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prior_doc = loaded
        except (OSError, json.JSONDecodeError):
            prior_doc = {}

    still_active: list[str] = []
    verified_stopped: list[str] = []
    if status_query_ok:
        for svc in SUPERVISOR_MANAGED_SERVICES:
            st = observed_states.get(svc, "MISSING")
            if st in {"RUNNING", "STARTING", "STOPPING", "BACKOFF"}:
                still_active.append(svc)
            elif st in {"STOPPED", "EXITED"} and svc not in stop_errors:
                verified_stopped.append(svc)
            elif st == "STOPPED" and svc in stop_errors:
                # Explicitly confirmed stopped by supervisorctl status despite non-zero stop return
                stop_errors.pop(svc, None)
                verified_stopped.append(svc)
            else:
                still_active.append(svc)
    elif should_check_status and not status_query_ok:
        still_active = list(SUPERVISOR_MANAGED_SERVICES)
    elif stop_errors:
        prior_svcs = [str(s) for s in (prior_doc.get("expected_services") or prior_doc.get("services") or [])]
        still_active = [
            svc for svc in SUPERVISOR_MANAGED_SERVICES
            if svc in stop_errors or svc in prior_svcs
        ]
        verified_stopped = [svc for svc in SUPERVISOR_MANAGED_SERVICES if svc not in still_active]
    else:
        verified_stopped = list(SUPERVISOR_MANAGED_SERVICES)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if stop_errors or still_active:
        recovery_cmd = "docker exec http-ztp supervisorctl status && host-tools/deploy.sh load --start-services"
        err_doc = dict(prior_doc)
        err_doc.update(
            {
                "active": True,
                "mode": "stop_failed",
                "all_control_services_stopped": False,
                "services": still_active,
                "stopped_services": verified_stopped,
                "failed_stop_services": stop_errors,
                "recovery_hint": recovery_cmd,
                "updated_at": now_iso,
            }
        )
        if state_file.is_file() or eff_state_dir.is_dir():
            _atomic_write_text(state_file, json.dumps(err_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n", 0o600)
        raise EntrypointError(
            f"failed to stop all control services (still_active={still_active}, stopped={verified_stopped}, "
            f"errors={stop_errors}); recover via: {recovery_cmd}"
        )

    ok_doc = dict(prior_doc)
    ok_doc.update(
        {
            "active": False,
            "mode": "stopped",
            "all_control_services_stopped": True,
            "services": [],
            "stopped_services": verified_stopped,
            "failed_stop_services": {},
            "updated_at": now_iso,
        }
    )
    if state_file.is_file() or eff_state_dir.is_dir():
        _atomic_write_text(state_file, json.dumps(ok_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n", 0o600)
    return ok_doc


def verify_services_stopped(*, state_dir: Path | None = None, runner=None) -> dict[str, object]:
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
    st_rc, observed_states = _supervisor_service_states(runner=runner)
    if st_rc not in {0, 3}:
        raise EntrypointError(f"supervisorctl status failed during stop verification (rc={st_rc})")
    running = [
        f"{svc}={observed_states.get(svc)}"
        for svc in SUPERVISOR_MANAGED_SERVICES
        if observed_states.get(svc) in {"RUNNING", "STARTING", "STOPPING", "BACKOFF"}
    ]
    if running:
        raise EntrypointError(f"control services are still active: {', '.join(running)}")
    state_file = eff_state_dir / "active-runtime.json"
    if state_file.is_file():
        doc = json.loads(state_file.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and (doc.get("active") is True or doc.get("all_control_services_stopped") is False):
            raise EntrypointError("active-runtime.json does not confirm stopped state")
    return {"all_control_services_stopped": True, "services": observed_states}


def precheck_archive_ready(*, http_root: Path, project_name: str, stop_services: bool = False) -> dict[str, object]:
    proj_dir = _resolve_active_or_named_project(http_root, project_name)
    if proj_dir is None or not proj_dir.is_dir():
        raise EntrypointError(f"archive target project does not exist in container: {project_name!r}")
    if stop_services:
        pointer = http_root / "DAY0-Prepare/activate-project"
        if pointer.is_symlink():
            active_resolved = pointer.resolve(strict=False)
            if active_resolved.is_dir() and active_resolved != proj_dir.resolve():
                raise EntrypointError(
                    f"--stop-services archive project ({proj_dir.name}) does not match active project ({active_resolved.name})"
                )
    tar_mod_path = http_root / "tools/tar-for-download.py"
    if not tar_mod_path.is_file():
        tar_mod_path = ROOT / "tools/tar-for-download.py"
    spec = importlib.util.spec_from_file_location("_docker_tar_precheck", tar_mod_path)
    if spec is None or spec.loader is None:
        raise EntrypointError(f"cannot load tar-for-download module: {tar_mod_path}")
    tar_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tar_mod)
    link_bytes, member_count = tar_mod._precheck_project_archive_inputs(proj_dir)
    return {"project": proj_dir.name, "materialized_link_bytes": link_bytes, "member_count": member_count}


def resume_services(*, http_root: Path, state_dir: Path | None = None, runner=None) -> int:
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
    eff_runner = subprocess.run if runner is None else runner
    state_file = eff_state_dir / "active-runtime.json"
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
    target_services = doc.get("expected_services") if "expected_services" in doc else doc.get("services")
    for svc in target_services or []:
        if svc in SUPERVISOR_MANAGED_SERVICES:
            eff_runner(["supervisorctl", "start", svc], capture_output=True, text=True, check=False, timeout=15)
    return 0


def exec_service(service_name: str, *, http_root: Path, state_dir: Path | None = None) -> int:
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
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
    rt_env = load_runtime_env(state_dir=eff_state_dir)
    scope = str(rt_env["worker_scope"])
    interval = str(rt_env["ztp_monitor_interval"])
    collection_poll = int(rt_env.get("switch_collection_poll") or 2)
    manual_poll = int(rt_env.get("manual_ztp_poll") or 2)
    manual_jobs = int(rt_env.get("manual_ztp_jobs") or 8)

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
        extra_sw = () if collection_poll == 2 else ("--poll", str(collection_poll))
        argv = (python_bin, "-u", str(http_root / "monitor/switch-collection-worker.py"), "--scope", scope, *extra_sw)
    elif service_name == "manual-ztp":
        pid_file = http_root / "monitor/status/manual-ztp.pid"
        extra_man = (
            *(() if manual_poll == 2 else ("--poll", str(manual_poll))),
            *(() if manual_jobs == 8 else ("--jobs", str(manual_jobs))),
        )
        argv = (python_bin, "-u", str(http_root / "monitor/manual-ztp-worker.py"), "--scope", scope, *extra_man)
    else:
        raise EntrypointError(f"unsupported managed service: {service_name!r}")

    pid_file.parent.mkdir(parents=True, exist_ok=True)
    with ztp_service_runtime.monitor_pid_lock(pid_file):
        ztp_service_runtime.write_monitor_pid_record_locked(pid_file, os.getpid())
    try:
        if eff_state_dir.is_dir() or (eff_state_dir / "runtime-env.json").is_file():
            _atomic_write_text(
                eff_state_dir / f"worker-{service_name}.json",
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "service": service_name,
                        "argv": list(argv),
                        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    },
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                mode=0o600,
            )
    except OSError:
        pass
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

    def _add_load_runtime_args(p: argparse.ArgumentParser) -> None:
        cli_args.add_project_arg(p)
        cli_args.add_deployment_scope_arg(p, choices=("all", "prod", "air"), default="all")
        p.add_argument(
            "--ztp-monitor-scope",
            choices=("auto", "prod", "air"),
            default="auto",
            help="ZTP 监控与采集 worker 运行范围。可选值：auto、prod、air。默认行为：auto。",
        )
        p.add_argument(
            "--monitor-interval",
            type=int,
            default=30,
            help="ZTP 后台监控轮询秒数。取值格式：5..86400 整数。默认行为：30。",
        )
        p.add_argument(
            "--collection-poll",
            type=int,
            default=2,
            help="Switch 收集 worker 队列轮询秒数。取值格式：正整数。默认行为：2。",
        )
        p.add_argument(
            "--manual-ztp-poll",
            type=int,
            default=2,
            help="Manual ZTP worker 队列轮询秒数。取值格式：正整数。默认行为：2。",
        )
        p.add_argument(
            "--manual-ztp-jobs",
            type=int,
            default=8,
            help="Manual ZTP worker 并发任务数。取值格式：正整数。默认行为：8。",
        )
        p.add_argument(
            "--start-services",
            action="store_true",
            help="标记本次 load 请求启动 Apache/DHCP 服务。默认行为：关闭。",
        )
        p.add_argument(
            "--configured-only",
            action="store_true",
            help="标记本次 load 仅生成发布配置而不启动业务服务。默认行为：关闭。",
        )
        p.add_argument(
            "--start-ztp-monitor",
            action="store_true",
            help="标记本次 load 请求启动 ZTP 监控及配套控制 worker。默认行为：关闭。",
        )

    p_prep = sub.add_parser("prepare-load", help="在容器内执行 11-load.py 前持久化运行参数并渲染 Apache 边界与监听器配置。")
    _add_load_runtime_args(p_prep)

    p_post = sub.add_parser("post-load", help="在 11-load.py 成功后记录容器期望与实测服务状态并刷新 Apache 边界配置。")
    _add_load_runtime_args(p_post)

    sub.add_parser("stop-control-services", help="停止容器内全部受管业务与后台 worker 服务并核验终态（用于静止归档或卸载）。")
    sub.add_parser("verify-stopped", help="只读核验容器内全部受管业务与后台 worker 服务已处于停止态。")

    p_arch = sub.add_parser("precheck-archive", help="在停服前核验容器内目标归档项目与外链物化可读性。")
    cli_args.add_project_arg(p_arch)
    p_arch.add_argument(
        "--stop-services",
        action="store_true",
        help="要求目标项目与当前激活项目一致（用于停服静止归档预检）。默认行为：关闭。",
    )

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
            ensure_initial_runtime_env()
            proj_dir = _resolve_active_or_named_project(http_root)
            render_and_install_apache_configs(http_root=http_root, project_dir=proj_dir)
            os.execv("/usr/bin/supervisord", ("/usr/bin/supervisord", "-n", "-c", "/etc/supervisor/supervisord.conf"))
        if action == "prepare-load":
            proj_dir = _resolve_active_or_named_project(http_root, args.project)
            if args.start_ztp_monitor and args.deployment_scope == "all" and args.ztp_monitor_scope == "auto":
                raise EntrypointError(
                    "--start-ztp-monitor with --deployment-scope all requires explicit --ztp-monitor-scope prod|air"
                )
            persist_runtime_env(
                project_name=proj_dir.name if proj_dir is not None else str(args.project or ""),
                deployment_scope=args.deployment_scope,
                ztp_monitor_scope=args.ztp_monitor_scope,
                ztp_monitor_interval=args.monitor_interval,
                switch_collection_poll=args.collection_poll,
                manual_ztp_poll=args.manual_ztp_poll,
                manual_ztp_jobs=args.manual_ztp_jobs,
                start_services=bool(args.start_services or args.start_ztp_monitor),
                start_ztp_monitor=bool(args.start_ztp_monitor),
            )
            render_and_install_apache_configs(http_root=http_root, project_dir=proj_dir)
            return 0
        if action == "post-load":
            proj_dir = _resolve_active_or_named_project(http_root, args.project)
            if proj_dir is None:
                raise EntrypointError("post-load requires an active or explicit project directory")
            rel_info = _read_committed_release_info(proj_dir)
            release_id = str(rel_info.get("release_id") or "").strip()
            eff_start = False if args.configured_only else True
            if args.start_services or args.start_ztp_monitor:
                eff_start = True
            persist_runtime_env(
                project_name=proj_dir.name,
                deployment_scope=args.deployment_scope,
                ztp_monitor_scope=args.ztp_monitor_scope,
                ztp_monitor_interval=args.monitor_interval,
                switch_collection_poll=args.collection_poll,
                manual_ztp_poll=args.manual_ztp_poll,
                manual_ztp_jobs=args.manual_ztp_jobs,
                start_services=eff_start,
                start_ztp_monitor=bool(args.start_ztp_monitor),
                release_id=release_id,
            )
            record_active_runtime_state(
                http_root=http_root,
                project_dir=proj_dir,
                deployment_scope=args.deployment_scope,
                start_services=eff_start,
                start_ztp_monitor=bool(args.start_ztp_monitor),
            )
            return 0
        if action == "stop-control-services":
            stop_control_services(verify_status=True)
            return 0
        if action == "verify-stopped":
            verify_services_stopped()
            return 0
        if action == "precheck-archive":
            precheck_archive_ready(
                http_root=http_root,
                project_name=str(args.project or ""),
                stop_services=bool(args.stop_services),
            )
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
