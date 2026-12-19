#!/usr/bin/env python3
"""Healthcheck contract for the generic Ubuntu 24.04 HTTP-ZTP container (v3.1.22 P2).

Verifies paired Monitor control-auth helpers, dynamically validates
`/etc/apache2/conf-enabled/http-ztp-public-boundary.conf` against
`infra/apache/boundary.py` for `<HTTP_ROOT>` and the active project's
`01-global.yaml` (`ztp_url_prefix` + `spx_bootstrap`), checks Supervisor
control-plane health, and validates active Apache/DHCP services when loaded.
Never mutates `/etc/hosts` or runtime files.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from typing import Mapping, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import cli_args  # noqa: E402

DEFAULT_HTTP_ROOT = Path("/srv/http-ztp")
DEFAULT_BOUNDARY_CONF = Path("/etc/apache2/conf-enabled/http-ztp-public-boundary.conf")
DEFAULT_STATE_DIR = Path("/var/lib/http-ztp")
DEFAULT_DHCP_CONF = Path("/etc/dhcp/dhcpd.conf")
CONTROL_AUTH_HELPER = Path("/usr/local/lib/http-ztp/control-auth.py")


class HealthCheckError(RuntimeError):
    """Raised when any container health invariant fails."""


def _load_boundary_module(http_root: Path):
    candidate = http_root / "infra/apache/boundary.py"
    if not candidate.is_file():
        candidate = ROOT / "infra/apache/boundary.py"
    if not candidate.is_file():
        raise HealthCheckError(f"missing Apache boundary module: {candidate}")
    spec = importlib.util.spec_from_file_location("_healthcheck_apache_boundary", candidate)
    if spec is None or spec.loader is None:
        raise HealthCheckError(f"cannot load Apache boundary spec: {candidate}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_supervisor_status(output: str) -> dict[str, str]:
    states: dict[str, str] = {}
    for line in str(output or "").splitlines():
        fields = line.split()
        if len(fields) >= 2:
            states[fields[0]] = fields[1].upper()
    return states


def _probe_tcp_endpoint(endpoint: str, timeout: float = 3.0) -> None:
    host, sep, raw_port = endpoint.rpartition(":")
    if not sep or not host:
        raise HealthCheckError(f"invalid HTTP endpoint format: {endpoint!r}")
    port = int(raw_port)
    try:
        conn = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise HealthCheckError(f"Apache endpoint {endpoint} is unreachable: {exc}") from exc
    conn.close()


def _resolve_active_project_dir(http_root: Path, active_state: Mapping[str, object] | None) -> Path | None:
    pointer = http_root / "DAY0-Prepare/activate-project"
    if pointer.is_symlink():
        resolved = pointer.resolve(strict=False)
        if resolved.is_dir():
            return resolved
    if active_state and active_state.get("active"):
        proj_name = str(active_state.get("project") or "").strip()
        if proj_name:
            cand = http_root / "DAY0-Prepare" / proj_name
            if cand.is_dir():
                return cand.resolve()
    return None


def evaluate_container_health(
    *,
    http_root: Path | None = None,
    boundary_conf_path: Path = DEFAULT_BOUNDARY_CONF,
    state_dir: Path = DEFAULT_STATE_DIR,
    require_active: bool = False,
    serving_only: bool = False,
    runner=subprocess.run,
) -> dict[str, object]:
    raw_root = str(http_root or os.environ.get("HTTP_ZTP_ROOT") or DEFAULT_HTTP_ROOT).strip()
    target_root = Path(raw_root)
    boundary_mod = _load_boundary_module(target_root)
    bound_root = boundary_mod.validate_http_root(
        str(target_root.resolve()) if target_root.exists() else raw_root
    )

    # 1. Verify Monitor control-auth and read-only cache authority attestation
    for subcmd in ("validate", "monitor-authority-attest"):
        res = runner(
            [str(CONTROL_AUTH_HELPER), subcmd],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise HealthCheckError(f"control-auth {subcmd} failed (rc={res.returncode}): {detail}")

    status_res = runner(
        [str(CONTROL_AUTH_HELPER), "status"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if status_res.returncode != 0:
        raise HealthCheckError("control-auth status check failed")
    try:
        auth_status = json.loads(status_res.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise HealthCheckError(f"invalid control-auth status JSON: {exc}") from exc
    if not isinstance(auth_status, dict) or auth_status.get("valid") is not True:
        raise HealthCheckError("control-auth credentials are not valid")

    # 2. Read optional active runtime record and resolve active project
    active_file = state_dir / "active-runtime.json"
    active_state: dict[str, object] | None = None
    if active_file.is_file():
        try:
            loaded = json.loads(active_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise HealthCheckError(f"active-runtime.json is unreadable: {exc}") from exc
        if not isinstance(loaded, dict):
            raise HealthCheckError("active-runtime.json must be a JSON object")
        active_state = loaded

    proj_dir = _resolve_active_project_dir(target_root, active_state)
    is_active = bool(active_state and active_state.get("active"))
    if require_active and (not is_active or proj_dir is None):
        raise HealthCheckError("active runtime required, but no active project is loaded")

    # 3. Dynamically verify Apache public boundary policy via `infra/apache/boundary.py`
    if not boundary_conf_path.is_file():
        raise HealthCheckError(f"Apache boundary config is missing: {boundary_conf_path}")
    global_file = (proj_dir / "01-global.yaml") if proj_dir is not None else None
    expected_prefix = boundary_mod.read_ztp_url_prefix_from_global(global_file)
    expected_spx = boundary_mod.read_spx_bootstrap_from_global(global_file)
    expected_boundary = boundary_mod.render_apache_public_boundary(
        bound_root,
        ztp_url_prefix=expected_prefix,
        spx_bootstrap=expected_spx,
    )
    actual_boundary = boundary_conf_path.read_text(encoding="utf-8")
    expected_sha = hashlib.sha256(expected_boundary.encode("utf-8")).hexdigest()
    actual_sha = hashlib.sha256(actual_boundary.encode("utf-8")).hexdigest()
    if actual_boundary != expected_boundary:
        raise HealthCheckError(
            f"Apache boundary configuration drift detected: actual={actual_sha}, expected={expected_sha}"
        )

    # 4. Verify Supervisor daemon and core programs
    sup_res = runner(
        ["supervisorctl", "status"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if sup_res.returncode not in (0, 3):
        raise HealthCheckError(f"supervisorctl status failed (rc={sup_res.returncode})")
    states = parse_supervisor_status(sup_res.stdout)
    for core_prog in ("rsyslog", "logrotate"):
        st = states.get(core_prog, "MISSING")
        if st != "RUNNING":
            raise HealthCheckError(f"core supervisor service {core_prog} is {st}, expected RUNNING")

    expected_services: list[str] = []
    if is_active and active_state is not None:
        raw_svcs = active_state.get("services") or []
        if isinstance(raw_svcs, list):
            expected_services = [str(s) for s in raw_svcs]
        for svc in expected_services:
            st = states.get(svc, "MISSING")
            if st != "RUNNING":
                raise HealthCheckError(f"active service {svc} is {st}, expected RUNNING")
        if "apache2" in expected_services:
            if not serving_only:
                chk = runner(
                    ["/usr/sbin/apache2ctl", "configtest"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                if chk.returncode != 0:
                    raise HealthCheckError(f"Apache configtest failed: {(chk.stderr or chk.stdout).strip()}")
            for ep in active_state.get("http_endpoints") or []:
                _probe_tcp_endpoint(str(ep))
        if "dhcpd" in expected_services and not serving_only:
            chk = runner(
                ["/usr/sbin/dhcpd", "-4", "-t", "-cf", str(DEFAULT_DHCP_CONF)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if chk.returncode != 0:
                raise HealthCheckError(f"DHCP configtest failed: {(chk.stderr or chk.stdout).strip()}")

    return {
        "healthy": True,
        "http_root": bound_root,
        "active": is_active,
        "active_project": proj_dir.name if proj_dir is not None else None,
        "ztp_url_prefix": expected_prefix,
        "boundary_sha256": expected_sha,
        "services": states,
        "control_auth": auth_status,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        prog="docker/healthcheck.py",
        description="Verify generic Ubuntu 24.04 HTTP-ZTP container control-plane and active service health.",
    )
    parser.add_argument(
        "--http-root",
        default=None,
        help=(
            "指定待核验的容器内 HTTP-ZTP 代码根目录绝对路径。"
            " 取值格式：安全绝对路径。"
            " 默认行为：读取 HTTP_ZTP_ROOT 环境变量或默认 /srv/http-ztp。"
            " 约束：只读核验，不修改任何配置文件。"
        ),
    )
    parser.add_argument(
        "--require-active",
        action="store_true",
        help=(
            "要求容器已完成至少一次 11-load.py 激活并处于活动服务状态。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭（未执行 load 的初始空闲控制面亦视为健康）。"
            " 约束：由 deploy.sh load 与 deploy.sh health --require-active 调用。"
        ),
    )
    parser.add_argument(
        "--serving-only",
        action="store_true",
        help=(
            "仅核验进程存活、Apache 边界哈希与端口可达，跳过重量级 apache2ctl/dhcpd 语法子进程。"
            " 取值格式：布尔开关（无参数值）。"
            " 默认行为：默认关闭（完整执行配置语法核验）。"
            " 约束：不影响 control-auth 与动态边界哈希强校验。"
        ),
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = evaluate_container_health(
            http_root=Path(args.http_root) if args.http_root else None,
            require_active=bool(args.require_active),
            serving_only=bool(args.serving_only),
        )
        sys.stdout.write(json.dumps(report, ensure_ascii=True, sort_keys=True) + "\n")
        return 0
    except (HealthCheckError, OSError, ValueError) as exc:
        print(f"[ERROR] unhealthy ZTP container: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
