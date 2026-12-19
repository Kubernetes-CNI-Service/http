#!/usr/bin/env python3
"""IB switch family adapter for one-stop bringup (v3.1.19 BU1.2 / v3.1.21).

Orchestrates ``infiniband/bringup/xdr-initial-setup/initial-setup.py``,
``infiniband/bringup/xdr-upgrade/upgrade.py`` (one component per call:
``os -> bios -> cpld``), and ``infiniband/monitor/cron.sh``:
- Detached child execution (``start_new_session=True``, ``stdin=subprocess.DEVNULL``)
  writing stdout/stderr directly to per-invocation console logs;
- Inherited anonymous pipe descriptor custody for ``--credentials-fd`` (``.10 L1``),
  never placing secrets in ``argv``, ``env``, or files;
- Structured result classification from ``summary.json``, ``run-report.json``,
  and ``[HTTP_ZTP_TASK_RESULT]`` payloads, treating runtime guard contention
  (``exit 75`` + ``ALREADY_RUNNING``) as deferred/retryable rather than failure.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Callable

from tools import bringup_state
from tools import credentials_fd as cred_fd_mod
from tools import device_identity
from tools import hostname_ranges

IB_STAGES = bringup_state.IB_STAGES
IB_UPGRADE_COMPONENTS = ("os", "bios", "cpld")
EXIT_LOCK_BUSY = 75

DISPOSITION_FINISHED = "finished"
DISPOSITION_READY = "ready"
DISPOSITION_RETRYABLE = "retryable"
DISPOSITION_NOT_READY = "not-ready"
DISPOSITION_MANUAL = "manual"
DISPOSITION_DEFERRED = "deferred"

_INITIAL_SETUP_SUCCESS_CATEGORIES = frozenset(
    {
        "CHECKED_AND_CONFIGURED",
        "CHECKED_EXISTING_CONFIGURATION",
        "CHECKED_EXISTING_KEYS_VERIFIED",
        "CHECKED_EXISTING_KEYS_REFRESHED",
        "CHECKED_EXISTING_KEY_INSTALL_COMPLETED",
    }
)
_INITIAL_SETUP_NOT_READY_CATEGORIES = frozenset(
    {
        "SKIPPED_LINK_DOWN",
        "SKIPPED_NEIGHBOR_UNRESOLVED",
        "SKIPPED_OOB_UNREACHABLE",
        "SKIPPED_PORT_STATE_UNKNOWN",
        "FAILED_DIRECT_LOGIN_NETWORK",
        "FAILED_DIRECT_SSH_NETWORK",
    }
)
_INITIAL_SETUP_MANUAL_CATEGORIES = frozenset(
    {
        "BLOCKED_NETWORK_CONFLICT",
        "SKIPPED_MAC_MISMATCH",
        "FAILED_IDENTITY_MISMATCH",
        "SKIPPED_CABLE_CHECK_FAILED",
        "SKIPPED_OOB_IDENTITY_CONFLICT",
        "SKIPPED_INPUT_INCOMPLETE",
        "SKIPPED_INVENTORY_MAC_UNAVAILABLE",
        "SKIPPED_JUMP_ADDRESS_INVALID",
        "FAILED_SHARED_INPUT",
        "FAILED_TARGET_HOST_KEY_CHANGED",
        "FAILED_DIRECT_SSH_HOST_KEY",
        "FAILED_AUTHENTICATION",
        "FAILED_DIRECT_SSH_AUTHENTICATION",
        "FAILED_OOB_JUMP_AUTHENTICATION",
    }
)
_INITIAL_SETUP_AUTH_REJECTED_CATEGORIES = frozenset(
    {
        "FAILED_AUTHENTICATION",
        "FAILED_DIRECT_SSH_AUTHENTICATION",
        "FAILED_OOB_JUMP_AUTHENTICATION",
    }
)
_INITIAL_SETUP_RETRYABLE_CATEGORIES = frozenset(
    {
        "FAILED_AFTER_WRITE_UNVERIFIED",
        "FAILED_OOB_JUMP_UNREACHABLE",
        "FAILED_OOB_IPV4_READINESS",
        "FAILED_INITIAL_CONFIGURATION",
        "FAILED_BASE_CONFIGURATION",
        "FAILED_SERVICES_CONFIGURATION",
        "FAILED_PUBLIC_KEYS",
        "FAILED_CONFIG_BACKUP",
        "FAILED_CHECK_OR_LOGIN",
        "FAILED_SCRIPT_EXECUTION",
        "FAILED_DIRECT_SSH_CHECK",
        "UNVERIFIED_CONFIGURATION",
        "SKIPPED_OOB_SNAPSHOT_FAILED",
        "SKIPPED_OOB_ADDRESS_UNVERIFIED",
        "SKIPPED_DEPENDENCY_UNVERIFIED",
        "SKIPPED_LLDP_SPINE_IDENTITY",
        "SKIPPED_NO_LLDP_SPINE",
        "SKIPPED_NO_QUALIFIED_SPINE",
    }
)

_UPGRADE_CONNECTIVITY_SKIP_REASONS = frozenset(
    {
        "CONNECT_FAILED",
        "CONNECT_TIMEOUT",
        "HANDSHAKE_FAILED",
        "TCP_UNREACHABLE",
        "UNREACHABLE",
        "PING_FAILED",
    }
)
_UPGRADE_AUTH_REJECTED_REASONS = frozenset(
    {
        "AUTH_REJECTED",
        "PASSWORD_REJECTED",
        "PASSWORD_REJECTED_HOLD",
        "DISTRIBUTION_SOURCE_AUTH_FAILED",
    }
)

_STRUCTURED_RESULTS_RE = re.compile(r"^Structured results:\s*(.+\.json)\s*$", re.MULTILINE)
_RUN_EVIDENCE_RE = re.compile(r"^\[RUN\] evidence:\s*(.+?)\s*$", re.MULTILINE)
_FINAL_EVIDENCE_RE = re.compile(r"^evidence:\s*(.+?)\s*$", re.MULTILINE)
_TASK_RESULT_PREFIX = "[HTTP_ZTP_TASK_RESULT] "


@dataclass(frozen=True)
class ChildInvocationResult:
    """Completed detached child execution metadata (free of credential values)."""

    argv: tuple[str, ...]
    cwd: Path
    returncode: int
    console_log: Path
    started_at: float
    finished_at: float
    started_ns: int
    timed_out: bool = False


@dataclass(frozen=True)
class DeviceStageOutcome:
    """Normalized per-device outcome from a family child script invocation."""

    hostname: str
    disposition: str
    reason: str
    category: str = ""
    evidence_path: str | None = None
    auth_rejected: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class BatchStageOutcome:
    """Aggregate result of one child script invocation across requested devices."""

    stage: str
    returncode: int
    console_log: str
    evidence_path: str | None
    outcomes: Mapping[str, DeviceStageOutcome]
    lock_busy: bool = False
    channel_input_error: bool = False
    hold_reason: str | None = None
    input_digests: Mapping[str, str] = field(default_factory=dict)


def _normalize_host_key(hostname: str) -> str:
    return device_identity.short_key(hostname)


def _resolve_p2p_path(project_dir: Path) -> Path:
    preferred = project_dir / "p2p.xlsx"
    if preferred.is_file():
        return preferred
    candidates = [
        path
        for path in sorted(project_dir.glob("*.xlsx"))
        if path.is_file() and not path.name.startswith((".", "~$"))
    ]
    if len(candidates) == 1:
        return candidates[0]
    return preferred


def resolve_ibsw_log_dir(http_root: Path, project_dir: Path) -> Path:
    """Return the initial-setup log directory (via setup link when active, else project dir)."""
    script_logs = http_root / "infiniband" / "bringup" / "xdr-initial-setup" / "xdr-initial-setup-logs"
    project_logs = project_dir / "99-output-ib_nvl" / "bringup" / "xdr-initial-setup-logs"
    if script_logs.is_symlink() and script_logs.exists():
        try:
            if script_logs.resolve(strict=True) == project_logs.resolve(strict=False):
                return script_logs
        except OSError:
            pass
    project_logs.mkdir(parents=True, exist_ok=True, mode=0o700)
    return project_logs


def resolve_upgrade_log_root(project_dir: Path) -> Path:
    """Return <project>/99-output-ib_nvl/bringup/xdr-upgrade-logs."""
    root = project_dir / "99-output-ib_nvl" / "bringup" / "xdr-upgrade-logs"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return root


def open_credentials_pipe(payload: Mapping[str, object]) -> int:
    """Write a single UTF-8 JSON credential object into a sealed anonymous pipe and return read_fd."""
    cleaned: dict[str, object] = {}
    for key, value in payload.items():
        if value is None:
            continue
        if key not in cred_fd_mod.KEY_TYPES:
            raise ValueError(f"unregistered credential key: {key}")
        if isinstance(value, str) and value == "":
            continue
        if isinstance(value, Mapping) and not value:
            continue
        cleaned[key] = dict(value) if isinstance(value, Mapping) else value

    encoded = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > cred_fd_mod.MAX_BYTES:
        raise ValueError(f"credential payload exceeds {cred_fd_mod.MAX_BYTES} bytes")

    read_fd, write_fd = os.pipe()
    try:
        while read_fd < 3:
            promoted_fd = os.dup(read_fd)
            os.close(read_fd)
            read_fd = promoted_fd
        os.set_inheritable(read_fd, False)
        os.set_inheritable(write_fd, False)
        view = memoryview(encoded)
        offset = 0
        while offset < len(view):
            written = os.write(write_fd, view[offset:])
            if written <= 0:
                raise OSError("credential pipe write made no progress")
            offset += written
    except BaseException:
        try:
            os.close(read_fd)
        except OSError:
            pass
        raise
    finally:
        try:
            os.close(write_fd)
        except OSError:
            pass
    return read_fd


def build_clean_child_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Construct a clean child environment preserving runtime/test paths without secrets."""
    src = os.environ if base_env is None else base_env
    allowed_keys = (
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "TMPDIR",
        "HTTP_TEST_OWNED_ROOT",
        "PYTHONPYCACHEPREFIX",
        "PYTHONPATH",
        "PYTHONNOUSERSITE",
        "PYTHONDONTWRITEBYTECODE",
        "HTTP_ZTP_ROOT_PARENT",
        "HTTP_ZTP_DEPLOYMENT_LOCK",
        "SSH_AUTH_SOCK",
    )
    env = {key: src[key] for key in allowed_keys if key in src}
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    return env


def run_detached_child(
    command_builder: Callable[[int | None], Sequence[str]],
    *,
    cwd: Path,
    console_log: Path,
    credentials_payload: Mapping[str, object] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
    stop_event: threading.Event | None = None,
    register_child: Callable[[subprocess.Popen[bytes] | None], None] | None = None,
) -> ChildInvocationResult:
    """Execute a child process in a new session with stdin=/dev/null and pipe FD custody."""
    console_log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    log_fd = os.open(console_log, log_flags, 0o600)
    cred_read_fd: int | None = None
    started_at = time.time()
    started_ns = time.time_ns()
    timed_out = False

    try:
        if credentials_payload is not None:
            cred_read_fd = open_credentials_pipe(credentials_payload)
        argv = tuple(str(part) for part in command_builder(cred_read_fd))
        pass_fds = (cred_read_fd,) if cred_read_fd is not None else ()
        child_env = build_clean_child_env(env)

        with os.fdopen(log_fd, "wb") as log_stream:
            log_fd = -1
            proc = subprocess.Popen(
                argv,
                cwd=str(cwd),
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=log_stream,
                stderr=subprocess.STDOUT,
                close_fds=True,
                pass_fds=pass_fds,
                start_new_session=True,
            )
            if cred_read_fd is not None:
                os.close(cred_read_fd)
                cred_read_fd = None
            if register_child is not None:
                register_child(proc)
            try:
                deadline = None if timeout is None else (time.monotonic() + timeout)
                while True:
                    wait_slice = 0.2
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            timed_out = True
                            try:
                                os.killpg(proc.pid, signal.SIGTERM)
                            except OSError:
                                proc.terminate()
                            try:
                                proc.wait(timeout=5.0)
                            except subprocess.TimeoutExpired:
                                try:
                                    os.killpg(proc.pid, signal.SIGKILL)
                                except OSError:
                                    proc.kill()
                                proc.wait()
                            break
                        wait_slice = min(wait_slice, remaining)
                    try:
                        proc.wait(timeout=wait_slice)
                        break
                    except subprocess.TimeoutExpired:
                        if stop_event is not None and stop_event.is_set():
                            # Graceful 2-stage stop: wait unless second interrupt kills child group.
                            continue
                rc = proc.returncode if proc.returncode is not None else 1
                if rc < 0:
                    rc = 128 - rc
            finally:
                if register_child is not None:
                    register_child(None)
    finally:
        if cred_read_fd is not None:
            try:
                os.close(cred_read_fd)
            except OSError:
                pass
        if log_fd >= 0:
            try:
                os.close(log_fd)
            except OSError:
                pass

    return ChildInvocationResult(
        argv=argv,
        cwd=cwd,
        returncode=rc,
        console_log=console_log,
        started_at=started_at,
        finished_at=time.time(),
        started_ns=started_ns,
        timed_out=timed_out,
    )


def build_ibsw_initial_setup_credentials(
    *,
    ib_target_password: str | None = None,
    nvos_initial_password: str | None = None,
    jump_passwords: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Build strict initial-setup credential pipe payload (only initial-setup keys)."""
    payload: dict[str, object] = {}
    if ib_target_password:
        payload["ib_target_password"] = ib_target_password
    if nvos_initial_password:
        payload["nvos_initial_password"] = nvos_initial_password
    if jump_passwords:
        payload["jump_passwords"] = dict(jump_passwords)
    return payload


def build_ibsw_upgrade_credentials(
    *,
    switch_password: str,
    scp_password: str | None = None,
    jump_passwords: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Build strict upgrade.py credential pipe payload."""
    payload: dict[str, object] = {"switch_password": switch_password}
    if scp_password:
        payload["scp_password"] = scp_password
    if jump_passwords:
        payload["jump_passwords"] = dict(jump_passwords)
    return payload


def format_device_selector(devices: Sequence[str]) -> str:
    """Validate and format a non-empty device list as a canonical selector string."""
    cleaned = [str(host).strip() for host in devices if str(host).strip()]
    if not cleaned:
        raise ValueError("devices list must not be empty")
    selector_text = ",".join(cleaned)
    hostname_ranges.parse_selector(selector_text, option="--devices")
    return selector_text


def build_initial_setup_command(
    *,
    http_root: Path,
    project_dir: Path,
    devices: Sequence[str],
    apply: bool,
    config_mode: str = "patch",
    report_path: Path,
    credentials_fd: int | None = None,
    direct_access: str | None = None,
    ignore_cable_check: bool = False,
    connect_timeout: int | None = None,
    jobs: int | None = None,
    inventory_checked: bool = True,
    python_executable: str | None = None,
) -> list[str]:
    """Build exact argv for xdr-initial-setup/initial-setup.py."""
    if config_mode not in {"patch", "replace"}:
        raise ValueError(f"invalid config_mode: {config_mode!r}")
    selector = format_device_selector(devices)
    script = http_root / "infiniband" / "bringup" / "xdr-initial-setup" / "initial-setup.py"
    log_dir = report_path.parent
    snapshot_dir = log_dir / "initial-setup-ethernet-snapshots"
    target_cache = log_dir / "initial-setup-targets.json"
    p2p_path = _resolve_p2p_path(project_dir)
    py = python_executable or sys.executable

    cmd = [
        py,
        "-B",
        str(script),
        "--project-dir",
        str(project_dir),
        "--ib-csv",
        str(project_dir / "ib.csv"),
        "--p2p",
        str(p2p_path),
        "--config-mode",
        config_mode,
        "--devices",
        selector,
        "--report",
        str(report_path),
        "--snapshot-dir",
        str(snapshot_dir),
        "--target-cache",
        str(target_cache),
    ]
    if inventory_checked:
        cmd.append("--inventory-checked")
    if apply:
        cmd.extend(["--apply", "--yes"])
    if direct_access:
        cmd.extend(["--direct-access", direct_access])
    if ignore_cable_check:
        cmd.append("--ignore-cable-check")
    if connect_timeout is not None:
        cmd.extend(["--connect-timeout", str(int(connect_timeout))])
    if jobs is not None:
        cmd.extend(["--jobs", str(int(jobs))])
    if credentials_fd is not None:
        cmd.extend(["--credentials-fd", str(int(credentials_fd))])
    return cmd


def build_upgrade_command(
    *,
    http_root: Path,
    project_dir: Path,
    devices: Sequence[str],
    apply: bool,
    component: str | None = None,
    components: Sequence[str] | None = None,
    credentials_fd: int | None = None,
    method: str | None = None,
    push: bool = False,
    mgmt_server: str | None = None,
    mgmt_user: str | None = None,
    mgmt_port: int | None = None,
    scp_known_hosts: str | None = None,
    server_link: str | None = None,
    inventory_checked: bool = True,
    python_executable: str | None = None,
) -> list[str]:
    """Build exact argv for xdr-upgrade/upgrade.py (one component per apply call; no --skip-canary)."""
    selector = format_device_selector(devices)
    if apply:
        if components is not None:
            raise ValueError("upgrade --apply accepts only single component, not components")
        if component not in IB_UPGRADE_COMPONENTS:
            raise ValueError(f"upgrade --apply requires single component in {IB_UPGRADE_COMPONENTS}, got {component!r}")
    else:
        if component is not None and component not in IB_UPGRADE_COMPONENTS:
            raise ValueError(f"invalid upgrade component: {component!r}")
        if components is not None:
            for item in components:
                if item not in IB_UPGRADE_COMPONENTS:
                    raise ValueError(f"invalid upgrade component in plan: {item!r}")

    script = http_root / "infiniband" / "bringup" / "xdr-upgrade" / "upgrade.py"
    py = python_executable or sys.executable
    cmd = [
        py,
        "-B",
        str(script),
        "--project",
        str(project_dir),
        "--devices",
        selector,
    ]
    if inventory_checked:
        cmd.append("--inventory-checked")
    if apply:
        cmd.extend(["--upgrade", "--yes", f"--{component}"])
    else:
        cmd.append("--plan")
        if component is not None:
            cmd.append(f"--{component}")
        elif components is not None and tuple(components) != IB_UPGRADE_COMPONENTS:
            for item in components:
                cmd.append(f"--{item}")
    if push:
        cmd.append("--push")
    elif method:
        cmd.extend(["--method", method])
    if mgmt_server:
        cmd.extend(["--mgmt-server", mgmt_server])
    if mgmt_user:
        cmd.extend(["--mgmt-user", mgmt_user])
    if mgmt_port is not None:
        cmd.extend(["--mgmt-port", str(int(mgmt_port))])
    if scp_known_hosts:
        cmd.extend(["--scp-known-hosts", scp_known_hosts])
    if server_link:
        cmd.extend(["--server-link", server_link])
    if credentials_fd is not None:
        cmd.extend(["--credentials-fd", str(int(credentials_fd))])
    return cmd


def build_collect_command(
    *,
    http_root: Path,
    devices: Sequence[str],
    wait_lock_seconds: int = 1800,
    credentials_fd: int | None = None,
) -> list[str]:
    """Build exact argv for infiniband/monitor/cron.sh collection batch."""
    selector = format_device_selector(devices)
    script = http_root / "infiniband" / "monitor" / "cron.sh"
    cmd = [
        "bash",
        str(script),
        "--devices",
        selector,
        "--wait-lock",
        str(int(wait_lock_seconds)),
    ]
    if credentials_fd is not None:
        cmd.extend(["--credentials-fd", str(int(credentials_fd))])
    return cmd


def _read_console_text(console_log: Path, max_bytes: int = 2 * 1024 * 1024) -> str:
    try:
        with console_log.open("rb") as stream:
            data = stream.read(max_bytes)
        return data.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _is_runtime_lock_busy(returncode: int, console_text: str) -> bool:
    return returncode == EXIT_LOCK_BUSY and "ALREADY_RUNNING" in console_text


def _locate_initial_setup_summary(
    console_text: str,
    report_parent: Path,
    started_ns: int,
) -> Path | None:
    matches = _STRUCTURED_RESULTS_RE.findall(console_text)
    for raw_path in reversed(matches):
        candidate = Path(raw_path.strip())
        if candidate.name == "summary.json" and candidate.is_file() and not candidate.is_symlink():
            return candidate
    if "ALREADY_RUNNING" in console_text:
        return None
    if report_parent.is_dir():
        candidates: list[tuple[int, Path]] = []
        for summary_file in report_parent.glob("devices-*/summary.json"):
            try:
                st = summary_file.lstat()
            except OSError:
                continue
            if not summary_file.is_symlink() and st.st_mtime_ns >= started_ns:
                candidates.append((st.st_mtime_ns, summary_file))
        if candidates:
            candidates.sort(key=lambda item: item[0])
            return candidates[-1][1]
    return None


def classify_initial_setup_run(
    *,
    requested_devices: Sequence[str],
    returncode: int,
    console_log: Path,
    report_path: Path,
    apply: bool,
    config_mode: str = "patch",
    started_ns: int = 0,
    summary_path_override: Path | None = None,
) -> BatchStageOutcome:
    """Classify per-device initial_setup outcomes primarily from summary.json."""
    console_text = _read_console_text(console_log)
    summary_path = summary_path_override or _locate_initial_setup_summary(
        console_text, report_path.parent, started_ns
    )

    if summary_path is None and _is_runtime_lock_busy(returncode, console_text):
        outcomes = {
            host: DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_DEFERRED,
                reason="deferred: IB runtime lock busy (exit 75 ALREADY_RUNNING)",
                category="ALREADY_RUNNING",
            )
            for host in requested_devices
        }
        return BatchStageOutcome(
            stage="initial_setup",
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=None,
            outcomes=outcomes,
            lock_busy=True,
        )

    decoded: dict[str, object] | None = None
    if summary_path is not None:
        try:
            raw = json.loads(summary_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("records"), dict):
                decoded = raw
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            decoded = None

    if decoded is None:
        reason = f"initial-setup exited {returncode} without valid summary.json (log: {console_log})"
        outcomes = {
            host: DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_MANUAL,
                reason=reason,
                category="MISSING_SUMMARY",
            )
            for host in requested_devices
        }
        return BatchStageOutcome(
            stage="initial_setup",
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=str(summary_path) if summary_path is not None else None,
            outcomes=outcomes,
            channel_input_error=(returncode == 2),
        )

    raw_records = decoded["records"]
    assert isinstance(raw_records, dict)
    by_norm: dict[str, dict[str, object]] = {}
    for key, rec in raw_records.items():
        if isinstance(rec, dict):
            rec_host = str(rec.get("hostname") or key)
            by_norm[_normalize_host_key(rec_host)] = rec
            by_norm[str(key).strip().casefold()] = rec

    direct_rows = decoded.get("direct_rows")
    direct_by_norm: dict[str, list[dict[str, object]]] = {}
    if isinstance(direct_rows, list):
        for row in direct_rows:
            if isinstance(row, dict) and row.get("hostname"):
                direct_by_norm.setdefault(_normalize_host_key(str(row["hostname"])), []).append(row)

    ev_str = str(summary_path)
    outcomes: dict[str, DeviceStageOutcome] = {}
    for host in requested_devices:
        rec = by_norm.get(_normalize_host_key(host)) or by_norm.get(host.casefold())
        if rec is None:
            outcomes[host] = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_MANUAL,
                reason=f"device missing from initial-setup summary.json ({ev_str})",
                category="UNMAPPED",
                evidence_path=ev_str,
            )
            continue

        outcome = str(rec.get("outcome") or "NOT_ATTEMPTED")
        category = str(rec.get("category") or outcome)
        attention = rec.get("attention_category")
        att_str = str(attention) if attention else ""
        verified_complete = bool(rec.get("verified_complete"))
        conflicts = rec.get("conflicts") if isinstance(rec.get("conflicts"), list) else []
        existing_cfg = (
            rec.get("existing_configuration")
            if isinstance(rec.get("existing_configuration"), list)
            else []
        )
        ztp_info = rec.get("ztp") if isinstance(rec.get("ztp"), dict) else {}
        rec_reason = str(rec.get("reason") or "").strip()
        writes_attempted = bool(rec.get("writes_attempted"))
        direct_pass = any(
            r.get("status") == "PASS" for r in direct_by_norm.get(_normalize_host_key(host), [])
        )

        notes: list[str] = []
        if existing_cfg:
            notes.append("existing config: " + ", ".join(str(x) for x in existing_cfg[:4]))
        if isinstance(ztp_info, dict) and ztp_info.get("status") == "success":
            notes.append("ZTP provisioned (status=success)")

        extra: dict[str, object] = {
            "outcome": outcome,
            "verified_complete": verified_complete,
            "existing_configuration": list(existing_cfg),
            "conflicts": list(conflicts),
            "ztp": dict(ztp_info),
            "config_mode": config_mode,
            "direct_ssh_pass": direct_pass,
        }

        auth_rejected = (
            category in _INITIAL_SETUP_AUTH_REJECTED_CATEGORIES
            or att_str in _INITIAL_SETUP_AUTH_REJECTED_CATEGORIES
        )

        if apply:
            if verified_complete or (
                outcome in {"CONFIGURED", "ALREADY_CONFIGURED"}
                and category in _INITIAL_SETUP_SUCCESS_CATEGORIES
                and not att_str
            ):
                summary_note = "; ".join(notes) if notes else (
                    "configured (replace)" if config_mode == "replace" else "initial_setup verified"
                )
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_FINISHED,
                    reason=summary_note,
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            elif outcome == "NOT_ATTEMPTED" or category == "NOT_ATTEMPTED":
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_READY,
                    reason=rec_reason or "not attempted in this batch",
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            elif (
                category in _INITIAL_SETUP_NOT_READY_CATEGORIES
                or (category == "FAILED_OOB_JUMP_UNREACHABLE" and not writes_attempted)
            ):
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_NOT_READY,
                    reason=rec_reason or category,
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            elif (
                (config_mode == "patch" and bool(conflicts))
                or category in _INITIAL_SETUP_MANUAL_CATEGORIES
                or att_str in _INITIAL_SETUP_MANUAL_CATEGORIES
                or category in {"BLOCKED_PASSWORD_CHANGE_REQUIRED", "CHECKED_HOST_KEY_REFRESH_PENDING"}
            ):
                conflict_desc = (
                    "; ".join(str(c) for c in conflicts) if conflicts else (rec_reason or att_str or category)
                )
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=conflict_desc,
                    category=att_str or category,
                    evidence_path=ev_str,
                    auth_rejected=auth_rejected,
                    extra=extra,
                )
            elif category in _INITIAL_SETUP_RETRYABLE_CATEGORIES or att_str in _INITIAL_SETUP_RETRYABLE_CATEGORIES:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_RETRYABLE,
                    reason=rec_reason or att_str or category,
                    category=att_str or category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            else:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=rec_reason or f"unrecognized initial-setup category {category}",
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
        else:
            # Read-only P3 precheck (CHECK_ONLY mode).
            if (
                category in _INITIAL_SETUP_NOT_READY_CATEGORIES
                or category == "FAILED_OOB_JUMP_UNREACHABLE"
            ):
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_NOT_READY,
                    reason=rec_reason or category,
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            elif (
                (config_mode == "patch" and bool(conflicts))
                or category in _INITIAL_SETUP_MANUAL_CATEGORIES
                or att_str in _INITIAL_SETUP_MANUAL_CATEGORIES
            ):
                conflict_desc = (
                    "; ".join(str(c) for c in conflicts) if conflicts else (rec_reason or att_str or category)
                )
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=conflict_desc,
                    category=att_str or category,
                    evidence_path=ev_str,
                    auth_rejected=auth_rejected,
                    extra=extra,
                )
            elif config_mode == "replace":
                if outcome in {"ALREADY_CONFIGURED", "CHECK_ONLY", "PASSWORD_CHANGE_REQUIRED", "CONFIGURED"}:
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_READY,
                        reason="整份替换 (replace mode)",
                        category=category,
                        evidence_path=ev_str,
                        extra=extra,
                    )
                else:
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_MANUAL,
                        reason=rec_reason or category,
                        category=category,
                        evidence_path=ev_str,
                        extra=extra,
                    )
            else:
                # patch precheck
                needs_change = bool(rec.get("needs_change"))
                if (
                    verified_complete
                    or (
                        outcome == "ALREADY_CONFIGURED"
                        and category in _INITIAL_SETUP_SUCCESS_CATEGORIES
                        and not needs_change
                        and not att_str
                    )
                ):
                    summary_note = "; ".join(notes) if notes else "already compliant"
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_FINISHED,
                        reason=summary_note,
                        category=category,
                        evidence_path=ev_str,
                        extra=extra,
                    )
                elif outcome in {"CHECK_ONLY", "PASSWORD_CHANGE_REQUIRED", "ALREADY_CONFIGURED"} or category in {
                    "CHECKED_NEEDS_CONFIGURATION",
                    "CHECKED_HOST_KEY_REFRESH_PENDING",
                    "BLOCKED_PASSWORD_CHANGE_REQUIRED",
                }:
                    ready_note = "; ".join(notes) if notes else (rec_reason or "needs initial setup")
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_READY,
                        reason=ready_note,
                        category=category,
                        evidence_path=ev_str,
                        extra=extra,
                    )
                else:
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_MANUAL,
                        reason=rec_reason or category,
                        category=category,
                        evidence_path=ev_str,
                        auth_rejected=auth_rejected,
                        extra=extra,
                    )

    return BatchStageOutcome(
        stage="initial_setup",
        returncode=returncode,
        console_log=str(console_log),
        evidence_path=ev_str,
        outcomes=outcomes,
    )


def _locate_upgrade_run_dir(
    console_text: str,
    upgrade_log_root: Path,
    started_ns: int,
    *,
    excluded_run_dirs: Mapping[str, int] | set[str] | frozenset[str] | None = None,
) -> Path | None:
    if "ALREADY_RUNNING" in console_text:
        return None
    try:
        root_resolved = upgrade_log_root.resolve(strict=True)
    except OSError:
        return None
    for regex in (_RUN_EVIDENCE_RE, _FINAL_EVIDENCE_RE):
        matches = regex.findall(console_text)
        for raw_dir in reversed(matches):
            candidate = Path(raw_dir.strip())
            try:
                if candidate.is_symlink() or not candidate.is_dir():
                    continue
                cand_resolved = candidate.resolve(strict=True)
                if cand_resolved.parent != root_resolved:
                    continue
                rep_file = cand_resolved / "run-report.json"
                st = rep_file.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                continue
            if isinstance(excluded_run_dirs, Mapping):
                prev_mtime = excluded_run_dirs.get(cand_resolved.name)
                if prev_mtime is not None and st.st_mtime_ns <= prev_mtime:
                    continue
            elif excluded_run_dirs is not None:
                if cand_resolved.name in excluded_run_dirs or candidate.name in excluded_run_dirs:
                    continue
            if started_ns > 0 and st.st_mtime_ns < started_ns:
                continue
            return cand_resolved
    return None


def _upgrade_versions_match(observed_target: str, expected_target: str) -> bool:
    return observed_target.strip().replace("-", ".").casefold() == expected_target.strip().replace("-", ".").casefold()


def classify_upgrade_run(
    *,
    requested_devices: Sequence[str],
    returncode: int,
    console_log: Path,
    upgrade_log_root: Path,
    apply: bool,
    component: str | None = None,
    started_ns: int = 0,
    run_dir_override: Path | None = None,
    excluded_run_dirs: Mapping[str, int] | Iterable[str] | None = None,
    expected_target_version: str | None = None,
) -> BatchStageOutcome:
    """Classify per-device upgrade outcomes strictly from this invocation's bound run-report.json."""
    stage_label = component or "upgrade_plan"
    console_text = _read_console_text(console_log)
    excluded_arg: Mapping[str, int] | frozenset[str] | None
    if isinstance(excluded_run_dirs, Mapping):
        excluded_arg = dict(excluded_run_dirs)
    elif excluded_run_dirs is not None:
        excluded_arg = frozenset(excluded_run_dirs)
    else:
        excluded_arg = None
    run_dir: Path | None = None
    if run_dir_override is not None:
        try:
            if not run_dir_override.is_symlink() and run_dir_override.is_dir():
                rep_cand = run_dir_override / "run-report.json"
                rep_st = rep_cand.lstat()
                if (
                    stat.S_ISREG(rep_st.st_mode)
                    and not stat.S_ISLNK(rep_st.st_mode)
                    and (started_ns <= 0 or rep_st.st_mtime_ns >= started_ns)
                ):
                    run_dir = run_dir_override
        except OSError:
            run_dir = None
    else:
        run_dir = _locate_upgrade_run_dir(
            console_text, upgrade_log_root, started_ns, excluded_run_dirs=excluded_arg,
        )
    report_path = (run_dir / "run-report.json") if run_dir is not None else None

    if (report_path is None or not report_path.is_file()) and _is_runtime_lock_busy(returncode, console_text):
        outcomes = {
            host: DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_DEFERRED,
                reason="deferred: IB runtime lock busy (exit 75 ALREADY_RUNNING)",
                category="ALREADY_RUNNING",
            )
            for host in requested_devices
        }
        return BatchStageOutcome(
            stage=stage_label,
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=None,
            outcomes=outcomes,
            lock_busy=True,
        )

    decoded: dict[str, object] | None = None
    if report_path is not None and report_path.is_file():
        try:
            raw = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("devices"), list):
                decoded = raw
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            decoded = None

    input_digests: dict[str, str] = {}
    plan_binding_error: str | None = None
    if run_dir is not None and os.path.lexists(run_dir / "plan.json"):
        plan_file = run_dir / "plan.json"
        try:
            if plan_file.is_symlink() or not plan_file.is_file():
                plan_binding_error = f"unsafe plan.json in {run_dir}"
            else:
                plan_doc = json.loads(plan_file.read_text(encoding="utf-8"))
                if not isinstance(plan_doc, dict):
                    plan_binding_error = f"invalid plan.json object in {run_dir}"
                else:
                    inputs = plan_doc.get("inputs")
                    if isinstance(inputs, dict):
                        for k in ("csv_sha256", "global_sha256"):
                            if isinstance(inputs.get(k), str):
                                input_digests[k] = inputs[k]
                    expected_mode = "upgrade" if apply else "plan"
                    if decoded is not None and plan_doc.get("run_id") != decoded.get("run_id"):
                        plan_binding_error = "plan.json run_id does not match run-report.json"
                    elif plan_doc.get("mode") != expected_mode:
                        plan_binding_error = f"plan.json mode={plan_doc.get('mode')!r} != {expected_mode!r}"
                    elif apply and component and plan_doc.get("selected") != [component]:
                        plan_binding_error = f"plan.json selected={plan_doc.get('selected')!r} != [{component!r}]"
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            plan_binding_error = f"unreadable plan.json in {run_dir}: {exc}"

    if plan_binding_error is not None:
        outcomes = {
            host: DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_MANUAL,
                reason=f"upgrade report binding rejected: {plan_binding_error}",
                category="UNBOUND_RUN_REPORT",
                evidence_path=str(report_path) if report_path is not None else None,
            )
            for host in requested_devices
        }
        return BatchStageOutcome(
            stage=stage_label,
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=str(report_path) if report_path is not None else None,
            outcomes=outcomes,
            input_digests=input_digests,
        )

    if decoded is None:
        auth_err = "PASSWORD_REJECTED" in console_text or "AUTH_REJECTED" in console_text
        reason = f"upgrade.py exited {returncode} without valid run-report.json (log: {console_log})"
        outcomes = {
            host: DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_MANUAL,
                reason=reason,
                category="MISSING_RUN_REPORT",
                auth_rejected=auth_err,
            )
            for host in requested_devices
        }
        return BatchStageOutcome(
            stage=stage_label,
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=str(report_path) if report_path is not None else None,
            outcomes=outcomes,
            channel_input_error=(returncode == 2 and not auth_err),
            input_digests=input_digests,
        )

    ev_str = str(report_path)
    hold_raw = decoded.get("hold")
    hold_reason = str(hold_raw) if hold_raw else None
    pw_rejected_set = {
        _normalize_host_key(str(h))
        for h in (decoded.get("password_rejected_by") or [])
        if str(h).strip()
    }

    by_norm: dict[str, dict[str, object]] = {}
    for row in decoded["devices"]:  # type: ignore[index]
        if isinstance(row, dict) and row.get("hostname"):
            h_str = str(row["hostname"])
            by_norm[_normalize_host_key(h_str)] = row
            by_norm[h_str.casefold()] = row

    outcomes: dict[str, DeviceStageOutcome] = {}
    for host in requested_devices:
        row = by_norm.get(_normalize_host_key(host)) or by_norm.get(host.casefold())
        if row is None:
            outcomes[host] = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_MANUAL,
                reason=f"device missing from upgrade run-report.json ({ev_str})",
                category="UNMAPPED",
                evidence_path=ev_str,
            )
            continue

        category = str(row.get("category") or "UNKNOWN")
        reason = str(row.get("reason") or "").strip()
        components_list = row.get("components") if isinstance(row.get("components"), list) else []
        comp_map: dict[str, dict[str, object]] = {}
        for comp_item in components_list:
            if isinstance(comp_item, dict) and comp_item.get("component"):
                comp_map[str(comp_item["component"])] = comp_item

        auth_rejected = (
            _normalize_host_key(host) in pw_rejected_set
            or reason in _UPGRADE_AUTH_REJECTED_REASONS
        )
        extra: dict[str, object] = {
            "components": comp_map,
            "performed": row.get("performed") if isinstance(row.get("performed"), list) else [],
            "health": row.get("health"),
        }

        if apply:
            comp_entry = comp_map.get(component or "") if component else None
            cur_ver = str(comp_entry.get("current") or "").strip() if isinstance(comp_entry, dict) else ""
            tgt_ver = str(comp_entry.get("target") or "").strip() if isinstance(comp_entry, dict) else ""
            comp_result = str(comp_entry.get("result") or "").strip() if isinstance(comp_entry, dict) else ""
            if category in {"UPGRADED", "AT_TARGET"} and hold_reason is None and not auth_rejected:
                if (
                    not component
                    or not isinstance(comp_entry, dict)
                    or comp_result not in {"UPGRADED", "AT_TARGET"}
                    or not tgt_ver
                    or tgt_ver == "?"
                ):
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_MANUAL,
                        reason=(
                            f"upgrade run-report.json lacks verified {component or 'component'} completion entry "
                            f"(result={comp_result or 'missing'}, target={tgt_ver or 'missing'})"
                        ),
                        category="INCOMPLETE_COMPONENT_EVIDENCE",
                        evidence_path=ev_str,
                        extra=extra,
                    )
                elif expected_target_version and not _upgrade_versions_match(tgt_ver, expected_target_version):
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_MANUAL,
                        reason=(
                            f"upgrade run-report.json {component} target version {tgt_ver!r} "
                            f"does not match requested target {expected_target_version!r}"
                        ),
                        category="INCOMPLETE_COMPONENT_EVIDENCE",
                        evidence_path=ev_str,
                        extra=extra,
                    )
                else:
                    ver_note = (
                        f"upgraded ({cur_ver or '?'} -> {tgt_ver})"
                        if comp_result == "UPGRADED" or category == "UPGRADED"
                        else f"already at target ({cur_ver or tgt_ver})"
                    )
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_FINISHED,
                        reason=ver_note,
                        category=category,
                        evidence_path=ev_str,
                        extra=extra,
                    )
            elif hold_reason is not None:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=f"upgrade HOLD ({hold_reason}): {reason or category}",
                    category=category,
                    evidence_path=ev_str,
                    auth_rejected=auth_rejected,
                    extra=extra,
                )
            elif auth_rejected:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=reason or "authentication rejected during upgrade",
                    category=category,
                    evidence_path=ev_str,
                    auth_rejected=True,
                    extra=extra,
                )
            elif category == "FAILED":
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_RETRYABLE,
                    reason=reason or "upgrade failed before installation (safe to rerun)",
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            elif category == "SKIPPED":
                if reason in _UPGRADE_CONNECTIVITY_SKIP_REASONS:
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_NOT_READY,
                        reason=reason,
                        category=category,
                        evidence_path=ev_str,
                        extra=extra,
                    )
                else:
                    outcomes[host] = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_MANUAL,
                        reason=reason or "skipped in precheck",
                        category=category,
                        evidence_path=ev_str,
                        extra=extra,
                    )
            elif category == "NOT_EXECUTED" and (decoded.get("aborted") or decoded.get("stopped")):
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_READY,
                    reason=reason or "stopped before execution",
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            else:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=reason or category,
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
        else:
            # Read-only --plan precheck across selected components.
            if auth_rejected:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=reason or "switch password rejected",
                    category=category,
                    evidence_path=ev_str,
                    auth_rejected=True,
                    extra=extra,
                )
            elif category == "SKIPPED" and reason in _UPGRADE_CONNECTIVITY_SKIP_REASONS:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_NOT_READY,
                    reason=reason,
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            elif category in {"REVIEW_REQUIRED", "HEALTH_BLOCKED", "BLOCKED", "SKIPPED"}:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=reason or category,
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            elif category == "AT_TARGET":
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_FINISHED,
                    reason="all components already at target",
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )
            else:
                outcomes[host] = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_READY,
                    reason=reason or "upgrade plan ready",
                    category=category,
                    evidence_path=ev_str,
                    extra=extra,
                )

    return BatchStageOutcome(
        stage=stage_label,
        returncode=returncode,
        console_log=str(console_log),
        evidence_path=ev_str,
        outcomes=outcomes,
        hold_reason=hold_reason,
        input_digests=input_digests,
    )


def classify_collection_run(
    *,
    requested_devices: Sequence[str],
    returncode: int,
    console_log: Path,
) -> BatchStageOutcome:
    """Classify per-device collection outcomes from cron.sh [HTTP_ZTP_TASK_RESULT] JSON."""
    console_text = _read_console_text(console_log)
    payload: dict[str, object] | None = None
    for line in reversed(console_text.splitlines()):
        stripped = line.strip()
        if stripped.startswith(_TASK_RESULT_PREFIX):
            raw_json = stripped[len(_TASK_RESULT_PREFIX) :]
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict) and parsed.get("task") == "switch_collection":
                    payload = parsed
                    break
            except json.JSONDecodeError:
                continue

    if payload is None:
        if returncode == EXIT_LOCK_BUSY:
            outcomes = {
                host: DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_DEFERRED,
                    reason="deferred: collection lock busy (exit 75)",
                    category="ALREADY_RUNNING",
                )
                for host in requested_devices
            }
            return BatchStageOutcome(
                stage="collect",
                returncode=returncode,
                console_log=str(console_log),
                evidence_path=str(console_log),
                outcomes=outcomes,
                lock_busy=True,
            )
        disp = DISPOSITION_MANUAL if returncode == 2 else DISPOSITION_RETRYABLE
        reason = f"cron.sh exited {returncode} without [HTTP_ZTP_TASK_RESULT] (log: {console_log})"
        outcomes = {
            host: DeviceStageOutcome(
                hostname=host,
                disposition=disp,
                reason=reason,
                category="COLLECTION_ERROR",
            )
            for host in requested_devices
        }
        return BatchStageOutcome(
            stage="collect",
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=str(console_log),
            outcomes=outcomes,
            channel_input_error=(returncode == 2),
        )

    failed_by_norm: dict[str, str] = {}
    failed_list = payload.get("failed_devices")
    if isinstance(failed_list, list):
        for item in failed_list:
            if isinstance(item, dict) and item.get("hostname"):
                h_name = str(item["hostname"])
                op = str(item.get("operation") or "collection")
                rsn = str(item.get("reason") or "collection failed")
                failed_by_norm[_normalize_host_key(h_name)] = f"{op}: {rsn}"
                failed_by_norm[h_name.casefold()] = f"{op}: {rsn}"

    state_val = str(payload.get("state") or "")
    outcomes: dict[str, DeviceStageOutcome] = {}
    for host in requested_devices:
        fail_reason = failed_by_norm.get(_normalize_host_key(host)) or failed_by_norm.get(host.casefold())
        if fail_reason is not None:
            outcomes[host] = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_RETRYABLE,
                reason=fail_reason,
                category="COLLECTION_DEVICE_FAILED",
                evidence_path=str(console_log),
            )
        elif state_val == "failed" or (returncode != 0 and state_val not in {"success", "partial"}):
            outcomes[host] = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_RETRYABLE,
                reason=f"collection batch state={state_val or returncode}",
                category="COLLECTION_BATCH_FAILED",
                evidence_path=str(console_log),
            )
        else:
            outcomes[host] = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_FINISHED,
                reason="collected",
                category="COLLECTED",
                evidence_path=str(console_log),
            )

    return BatchStageOutcome(
        stage="collect",
        returncode=returncode,
        console_log=str(console_log),
        evidence_path=str(console_log),
        outcomes=outcomes,
    )
