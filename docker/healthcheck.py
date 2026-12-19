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
import time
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


def parse_supervisor_pids(output: str) -> dict[str, int]:
    pids: dict[str, int] = {}
    for line in str(output or "").splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[1].upper() == "RUNNING" and fields[2].lower() == "pid":
            raw_pid = fields[3].rstrip(",")
            if raw_pid.isdigit():
                pids[fields[0]] = int(raw_pid)
    return pids


def _normalize_service_name(name: str) -> str:
    norm = str(name or "").strip()
    return "dhcpd" if norm == "isc-dhcp-server" else norm


def _verify_worker_runtime_args(
    *,
    state_dir: Path,
    proj_dir: Path | None,
    running_workers: Sequence[str],
    pids: Mapping[str, int],
) -> None:
    rt_file = state_dir / "runtime-env.json"
    if not rt_file.exists():
        return
    if rt_file.is_symlink():
        raise HealthCheckError(f"refusing symlinked runtime-env.json: {rt_file}")
    try:
        rt_doc = json.loads(rt_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HealthCheckError(f"runtime-env.json is unreadable: {exc}") from exc
    if not isinstance(rt_doc, dict):
        raise HealthCheckError("runtime-env.json must be a JSON object")

    exp_scope = str(rt_doc.get("worker_scope") or "").strip().casefold()
    if exp_scope not in {"prod", "air"}:
        raise HealthCheckError(f"invalid worker_scope in runtime-env.json: {exp_scope!r}")
    exp_interval = str(int(rt_doc.get("ztp_monitor_interval") or 30))
    exp_sw_poll = int(rt_doc.get("switch_collection_poll") or 2)
    exp_man_poll = int(rt_doc.get("manual_ztp_poll") or 2)

    for svc in running_workers:
        if svc not in {"ztp-monitor", "switch-collection", "manual-ztp"}:
            continue
        observed_argv: list[str] | None = None
        pid = pids.get(svc)
        if pid is not None:
            proc_cmdline = Path("/proc") / str(pid) / "cmdline"
            if proc_cmdline.is_file():
                try:
                    raw_bytes = proc_cmdline.read_bytes()
                    if raw_bytes:
                        parts = [tok.decode("utf-8", errors="replace") for tok in raw_bytes.rstrip(b"\x00").split(b"\x00")]
                        if any(svc.replace("-", "_") in p or svc in p or "12-ztp-monitor.py" in p for p in parts):
                            observed_argv = parts
                except OSError:
                    pass
        if observed_argv is None:
            rec_file = state_dir / f"worker-{svc}.json"
            if rec_file.is_file() and not rec_file.is_symlink():
                try:
                    rec_doc = json.loads(rec_file.read_text(encoding="utf-8"))
                    if isinstance(rec_doc, dict) and isinstance(rec_doc.get("argv"), list):
                        observed_argv = [str(x) for x in rec_doc["argv"]]
                except (OSError, json.JSONDecodeError) as exc:
                    raise HealthCheckError(f"unreadable {rec_file.name}: {exc}") from exc
        if not observed_argv:
            continue

        if "--scope" not in observed_argv:
            raise HealthCheckError(f"running worker {svc} missing --scope argument: {observed_argv}")
        sc_idx = observed_argv.index("--scope")
        actual_scope = observed_argv[sc_idx + 1] if sc_idx + 1 < len(observed_argv) else ""
        if actual_scope != exp_scope:
            raise HealthCheckError(
                f"running worker {svc} scope mismatch: actual={actual_scope!r}, expected={exp_scope!r}"
            )
        if svc == "ztp-monitor":
            if "--watch" not in observed_argv:
                raise HealthCheckError(f"running worker ztp-monitor missing --watch argument: {observed_argv}")
            w_idx = observed_argv.index("--watch")
            actual_watch = observed_argv[w_idx + 1] if w_idx + 1 < len(observed_argv) else ""
            if actual_watch != exp_interval:
                raise HealthCheckError(
                    f"running worker ztp-monitor watch interval mismatch: actual={actual_watch!r}, expected={exp_interval!r}"
                )
            if proj_dir is not None and str(proj_dir) not in observed_argv:
                raise HealthCheckError(
                    f"running worker ztp-monitor project mismatch: expected {proj_dir} in {observed_argv}"
                )
        elif svc == "switch-collection" and exp_sw_poll != 2:
            if "--poll" not in observed_argv or observed_argv[observed_argv.index("--poll") + 1] != str(exp_sw_poll):
                raise HealthCheckError(f"running worker switch-collection poll mismatch: expected {exp_sw_poll}")
        elif svc == "manual-ztp" and exp_man_poll != 2:
            if "--poll" not in observed_argv or observed_argv[observed_argv.index("--poll") + 1] != str(exp_man_poll):
                raise HealthCheckError(f"running worker manual-ztp poll mismatch: expected {exp_man_poll}")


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
    boundary_conf_path: Path | None = None,
    state_dir: Path | None = None,
    require_active: bool = False,
    serving_only: bool = False,
    startup_wait_seconds: float = 8.0,
    poll_interval_seconds: float = 0.25,
    runner=None,
) -> dict[str, object]:
    eff_boundary_conf = DEFAULT_BOUNDARY_CONF if boundary_conf_path is None else boundary_conf_path
    eff_state_dir = DEFAULT_STATE_DIR if state_dir is None else state_dir
    eff_runner = subprocess.run if runner is None else runner
    raw_root = str(http_root or os.environ.get("HTTP_ZTP_ROOT") or DEFAULT_HTTP_ROOT).strip()
    target_root = Path(raw_root)
    boundary_mod = _load_boundary_module(target_root)
    bound_root = boundary_mod.validate_http_root(
        str(target_root.resolve()) if target_root.exists() else raw_root
    )

    # 1. Verify Monitor control-auth and read-only cache authority attestation
    for subcmd in ("validate", "monitor-authority-attest"):
        res = eff_runner(
            [str(CONTROL_AUTH_HELPER), subcmd],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise HealthCheckError(f"control-auth {subcmd} failed (rc={res.returncode}): {detail}")

    status_res = eff_runner(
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
    active_file = eff_state_dir / "active-runtime.json"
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
    mode = "inactive"
    is_active = False
    expected_services: list[str] = []
    if active_state is not None:
        raw_mode = str(active_state.get("mode") or "").strip().casefold()
        is_active = bool(active_state.get("active"))
        mode = raw_mode or ("active" if is_active else "inactive")
        raw_svcs = active_state.get("expected_services") if "expected_services" in active_state else active_state.get("services")
        if isinstance(raw_svcs, list):
            expected_services = [_normalize_service_name(str(s)) for s in raw_svcs if str(s).strip()]

    if require_active:
        if proj_dir is None or not is_active or mode != "active" or not expected_services:
            raise HealthCheckError(
                f"active runtime required, got active={is_active}, mode={mode!r}, "
                f"project={proj_dir.name if proj_dir is not None else None!r}, expected_services={expected_services!r}"
            )
    elif is_active and mode == "active" and not expected_services:
        raise HealthCheckError("active runtime state has empty expected_services")

    # 3. Dynamically verify Apache public boundary policy via `infra/apache/boundary.py`
    if not eff_boundary_conf.is_file():
        raise HealthCheckError(f"Apache boundary config is missing: {eff_boundary_conf}")
    global_file = (proj_dir / "01-global.yaml") if proj_dir is not None else None
    expected_prefix = boundary_mod.read_ztp_url_prefix_from_global(global_file)
    expected_spx = boundary_mod.read_spx_bootstrap_from_global(global_file)
    expected_boundary = boundary_mod.render_apache_public_boundary(
        bound_root,
        ztp_url_prefix=expected_prefix,
        spx_bootstrap=expected_spx,
    )
    actual_boundary = eff_boundary_conf.read_text(encoding="utf-8")
    expected_sha = hashlib.sha256(expected_boundary.encode("utf-8")).hexdigest()
    actual_sha = hashlib.sha256(actual_boundary.encode("utf-8")).hexdigest()
    if actual_boundary != expected_boundary:
        raise HealthCheckError(
            f"Apache boundary configuration drift detected: actual={actual_sha}, expected={expected_sha}"
        )

    # 4. Verify Supervisor daemon, core programs, and expected services (bounded wait ONLY for transient STARTING)
    required_running = ["rsyslog", "logrotate", *(expected_services if (is_active and mode == "active") else [])]
    deadline = time.monotonic() + max(0.0, float(startup_wait_seconds))
    states: dict[str, str] = {}
    pids: dict[str, int] = {}
    while True:
        sup_res = eff_runner(
            ["supervisorctl", "status"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if sup_res.returncode not in (0, 3):
            raise HealthCheckError(f"supervisorctl status failed (rc={sup_res.returncode})")
        states = parse_supervisor_status(sup_res.stdout)
        pids = parse_supervisor_pids(sup_res.stdout)

        # Any service in FATAL or BACKOFF is an immediate terminal failure (e.g. apache2=FATAL)!
        for prog_name, prog_state in sorted(states.items()):
            if prog_state in {"FATAL", "BACKOFF"}:
                raise HealthCheckError(f"supervisor service {prog_name} is {prog_state}")

        starting_only = False
        for req_svc in required_running:
            st = states.get(req_svc, "MISSING")
            if st == "RUNNING":
                continue
            if st == "STARTING":
                starting_only = True
                continue
            raise HealthCheckError(f"required supervisor service {req_svc} is {st}, expected RUNNING")

        if not starting_only:
            break
        if time.monotonic() >= deadline:
            still_starting = [s for s in required_running if states.get(s) == "STARTING"]
            raise HealthCheckError(
                f"supervisor service(s) remained STARTING past {startup_wait_seconds}s: {', '.join(still_starting)}"
            )
        time.sleep(max(0.01, float(poll_interval_seconds)))

    if is_active and mode == "active" and active_state is not None:
        if "apache2" in expected_services:
            if not serving_only:
                chk = eff_runner(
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
            chk = eff_runner(
                ["/usr/sbin/dhcpd", "-4", "-t", "-cf", str(DEFAULT_DHCP_CONF)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if chk.returncode != 0:
                raise HealthCheckError(f"DHCP configtest failed: {(chk.stderr or chk.stdout).strip()}")

    running_workers = [
        w for w in ("ztp-monitor", "switch-collection", "manual-ztp")
        if states.get(w) == "RUNNING" or w in expected_services
    ]
    if running_workers:
        _verify_worker_runtime_args(
            state_dir=eff_state_dir,
            proj_dir=proj_dir,
            running_workers=running_workers,
            pids=pids,
        )

    return {
        "healthy": True,
        "http_root": bound_root,
        "active": is_active,
        "mode": mode,
        "active_project": proj_dir.name if proj_dir is not None else None,
        "expected_services": expected_services,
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
