#!/usr/bin/env python3
"""UFM server family adapter for one-stop bringup (v3.1.19 BU1.2 / v3.1.21).

Orchestrates ``infiniband/bringup/ufm-setup-upgrade/ufm-setup-upgrade.py``
(stages: ``config -> upgrade -> ha -> collect``) and ``infiniband/monitor/cron.sh``:
- Detached child execution (``start_new_session=True``, ``stdin=subprocess.DEVNULL``)
  and inherited pipe FD credential custody (``--credentials-fd``, ``.10 L1``);
- Enforces UFM subcommand credential rules (``ufm_factory_password`` is permitted
  only for ``check`` / ``config-upgrade`` and omitted for ``ha-setup`` / ``ha-post-config``);
- Classifies per-node ``config``, ``upgrade``, and paired ``ha`` outcomes primarily
  from ``result.json``, treating ``exit 75`` (``EXIT_LOCKED``) as deferred/retryable
  and respecting 2-node HA pairing vs single-node UFM HA skip.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys

from tools import bringup_family_ibsw as ibsw_family
from tools import bringup_state
from tools import device_identity
from tools import hostname_ranges

UFM_STAGES = bringup_state.UFM_STAGES
EXIT_LOCK_BUSY = ibsw_family.EXIT_LOCK_BUSY

DISPOSITION_FINISHED = ibsw_family.DISPOSITION_FINISHED
DISPOSITION_READY = ibsw_family.DISPOSITION_READY
DISPOSITION_RETRYABLE = ibsw_family.DISPOSITION_RETRYABLE
DISPOSITION_NOT_READY = ibsw_family.DISPOSITION_NOT_READY
DISPOSITION_MANUAL = ibsw_family.DISPOSITION_MANUAL
DISPOSITION_DEFERRED = ibsw_family.DISPOSITION_DEFERRED

DeviceStageOutcome = ibsw_family.DeviceStageOutcome
BatchStageOutcome = ibsw_family.BatchStageOutcome

_UFM_RUN_DIR_RE = re.compile(r"^运行目录:\s*(.+?)\s*$", re.MULTILINE)

_UFM_NOT_READY_STATUSES = frozenset(
    {
        "UNREACHABLE",
        "JUMP_UNREACHABLE",
        "TIMEOUT",
    }
)
_UFM_AUTH_REJECTED_STATUSES = frozenset(
    {
        "AUTH_REJECTED",
        "LEAF_AUTH_REJECTED",
    }
)
_UFM_HARD_MANUAL_STATUSES = frozenset(
    {
        "INPUT_INCOMPLETE",
        "ADDRESS_CONFLICT",
        "CABLE_CHECK_FAILED",
        "IDENTITY_MISMATCH",
        "HOSTKEY_CONFLICT",
        "AUTH_REJECTED",
        "LEAF_AUTH_REJECTED",
        "NEW_PASSWORD_REJECTED",
        "PASSWORD_CHANGE_UNKNOWN",
        "JUMP_ADDRESS_INVALID",
        "REFUSED",
        "SESSION_TIMEOUT",
        "UNKNOWN",
        "STEP_FAILED_UPGRADE",
        "POST_UPGRADE_ACCESS_FAILED",
    }
)
_UFM_HA_DONE_STATUSES = frozenset(
    {
        "HA_CONFIGURED",
        "HA_SKIPPED_NO_VERSION",
        "HA_POST_CONFIGURED",
        "HA_POST_UP_TO_DATE",
    }
)
_UFM_HA_RETRYABLE_STATUSES = frozenset(
    {
        "HA_NOT_READY",
        "WAITING_PEER",
        "NOT_READY",
        "UNREACHABLE",
        "JUMP_UNREACHABLE",
        "TIMEOUT",
    }
)


@dataclass(frozen=True)
class UfmNodePhaseOutcome:
    """Combined config, upgrade, and optional check-time HA verdict for one UFM node."""

    hostname: str
    node_status: str
    config: DeviceStageOutcome
    upgrade: DeviceStageOutcome
    ha_check_outcome: str | None = None
    ha_check_detail: str = ""
    evidence_path: str | None = None


@dataclass(frozen=True)
class UfmConfigUpgradeBatchOutcome:
    """Aggregate result of a UFM check or config-upgrade invocation."""

    command: str
    returncode: int
    console_log: str
    evidence_path: str | None
    nodes: Mapping[str, UfmNodePhaseOutcome]
    ha_subcommand: str = "ha-setup"
    ha_reason: str = ""
    lock_busy: bool = False
    channel_input_error: bool = False
    input_digests: Mapping[str, str] = field(default_factory=dict)


def _normalize_host_key(hostname: str) -> str:
    return device_identity.short_key(hostname)


def resolve_ufm_input_and_logs(http_root: Path, project_dir: Path) -> tuple[Path | None, Path]:
    """Determine (--input-dir override or None when setup tool bridges match, ufm logs dir)."""
    tool_dir = http_root / "infiniband" / "bringup" / "ufm-setup-upgrade"
    tool_ib_csv = tool_dir / "ib.csv"
    proj_ib_csv = project_dir / "ib.csv"
    if tool_ib_csv.exists() and proj_ib_csv.exists():
        try:
            if tool_ib_csv.resolve(strict=True) == proj_ib_csv.resolve(strict=True):
                logs = tool_dir / "ufm-setup-upgrade-logs"
                if logs.is_symlink() and not logs.exists():
                    target = project_dir / "99-output-ib_nvl" / "bringup" / "ufm-setup-upgrade-logs"
                    target.mkdir(parents=True, exist_ok=True, mode=0o700)
                else:
                    logs.mkdir(parents=True, exist_ok=True, mode=0o700)
                return None, logs
        except OSError:
            pass
    logs = project_dir / "ufm-setup-upgrade-logs"
    logs.mkdir(parents=True, exist_ok=True, mode=0o700)
    return project_dir, logs


def format_ufm_node_selector(nodes: Sequence[str]) -> str:
    """Validate and format a non-empty UFM node list for --node."""
    cleaned = [str(host).strip() for host in nodes if str(host).strip()]
    if not cleaned:
        raise ValueError("UFM nodes list must not be empty")
    selector_text = ",".join(cleaned)
    hostname_ranges.parse_selector(selector_text, option="--node")
    return selector_text


def build_ufm_credentials(
    *,
    command: str,
    ufm_root_password: str,
    ufm_factory_password: str | None = None,
    jump_passwords: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Build strict UFM credential pipe payload respecting first-login vs HA rules."""
    if not ufm_root_password:
        raise ValueError("ufm_root_password must be non-empty")
    payload: dict[str, object] = {"ufm_root_password": ufm_root_password}
    if command in {"check", "config-upgrade"}:
        if ufm_factory_password and ufm_factory_password != ufm_root_password:
            payload["ufm_factory_password"] = ufm_factory_password
    elif command not in {"ha-setup", "ha-post-config"}:
        raise ValueError(f"unsupported UFM command: {command!r}")
    if jump_passwords:
        payload["jump_passwords"] = dict(jump_passwords)
    return payload


def select_ufm_ha_subcommand(ha_check_outcome: str | None) -> str:
    """Map P3 check's ha_config outcome to 'skip' | 'ha-setup' | 'ha-post-config' | 'manual'."""
    if ha_check_outcome == "SKIPPED":
        return "skip"
    if ha_check_outcome == "OK":
        return "ha-post-config"
    if ha_check_outcome in {"MISMATCH", "UNHEALTHY", "UNKNOWN"}:
        return "manual"
    return "ha-setup"


def build_ufm_command(
    *,
    http_root: Path,
    project_dir: Path,
    command: str,
    nodes: Sequence[str] | None = None,
    apply: bool = False,
    credentials_fd: int | None = None,
    direct_access: str | None = None,
    ignore_cable_check: bool = False,
    connect_timeout: int | None = None,
    inventory_checked: bool = True,
    explicit_input_dir: Path | None = None,
    python_executable: str | None = None,
) -> list[str]:
    """Build exact argv for ufm-setup-upgrade.py (check | config-upgrade | ha-setup | ha-post-config)."""
    if command not in {"check", "config-upgrade", "ha-setup", "ha-post-config"}:
        raise ValueError(f"invalid UFM subcommand: {command!r}")
    if command in {"config-upgrade", "ha-setup", "ha-post-config"} and not apply:
        raise ValueError(f"{command} requires apply=True")
    if command == "check" and apply:
        raise ValueError("UFM check is read-only and cannot take apply=True")

    script = http_root / "infiniband" / "bringup" / "ufm-setup-upgrade" / "ufm-setup-upgrade.py"
    py = python_executable or sys.executable
    input_dir, _logs = (
        (explicit_input_dir, explicit_input_dir / "ufm-setup-upgrade-logs")
        if explicit_input_dir is not None
        else resolve_ufm_input_and_logs(http_root, project_dir)
    )

    cmd = [py, "-B", str(script)]
    if input_dir is not None:
        cmd.extend(["--input-dir", str(input_dir)])
    cmd.append(command)
    if nodes is not None and command not in {"ha-setup", "ha-post-config"}:
        cmd.extend(["--node", format_ufm_node_selector(nodes)])
    if inventory_checked:
        cmd.append("--inventory-checked")
    if direct_access:
        cmd.extend(["--direct-access", direct_access])
    if ignore_cable_check:
        cmd.append("--ignore-cable-check")
    if connect_timeout is not None:
        cmd.extend(["--connect-timeout", str(max(1, min(60, int(connect_timeout))))])
    if credentials_fd is not None:
        cmd.extend(["--credentials-fd", str(int(credentials_fd))])
    if apply:
        cmd.extend(["--apply", "--yes"])
    return cmd


def _locate_ufm_result_json(
    console_text: str,
    logs_dir: Path,
    command: str,
    started_ns: int,
) -> Path | None:
    matches = _UFM_RUN_DIR_RE.findall(console_text)
    for raw_dir in reversed(matches):
        candidate = Path(raw_dir.strip()) / "result.json"
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    if logs_dir.is_dir():
        candidates: list[tuple[int, Path]] = []
        for res_file in logs_dir.glob(f"*-{command}*/result.json"):
            try:
                st = res_file.lstat()
            except OSError:
                continue
            if not res_file.is_symlink() and st.st_mtime_ns >= started_ns:
                candidates.append((st.st_mtime_ns, res_file))
        if candidates:
            candidates.sort(key=lambda item: item[0])
            return candidates[-1][1]
    return None


def classify_ufm_config_upgrade_run(
    *,
    requested_nodes: Sequence[str],
    command: str,
    returncode: int,
    console_log: Path,
    logs_dir: Path,
    started_ns: int = 0,
    result_path_override: Path | None = None,
) -> UfmConfigUpgradeBatchOutcome:
    """Classify per-node config + upgrade outcomes from UFM check or config-upgrade result.json."""
    if command not in {"check", "config-upgrade"}:
        raise ValueError(f"expected 'check' or 'config-upgrade', got {command!r}")
    apply = command == "config-upgrade"
    console_text = ibsw_family._read_console_text(console_log)
    result_path = result_path_override or _locate_ufm_result_json(
        console_text, logs_dir, command, started_ns
    )

    if result_path is None and returncode == EXIT_LOCK_BUSY:
        nodes_out = {
            host: UfmNodePhaseOutcome(
                hostname=host,
                node_status="LOCKED",
                config=DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_DEFERRED,
                    reason="deferred: UFM lock busy (exit 75)",
                    category="LOCKED",
                ),
                upgrade=DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_DEFERRED,
                    reason="deferred: UFM lock busy (exit 75)",
                    category="LOCKED",
                ),
            )
            for host in requested_nodes
        }
        return UfmConfigUpgradeBatchOutcome(
            command=command,
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=None,
            nodes=nodes_out,
            lock_busy=True,
        )

    decoded: dict[str, object] | None = None
    if result_path is not None:
        try:
            raw = json.loads(result_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("nodes"), list):
                decoded = raw
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            decoded = None

    if decoded is None:
        reason = f"ufm-setup-upgrade {command} exited {returncode} without valid result.json (log: {console_log})"
        nodes_out = {
            host: UfmNodePhaseOutcome(
                hostname=host,
                node_status="MISSING_RESULT",
                config=DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=reason,
                    category="MISSING_RESULT",
                ),
                upgrade=DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_NOT_READY,
                    reason=reason,
                    category="MISSING_RESULT",
                ),
            )
            for host in requested_nodes
        }
        return UfmConfigUpgradeBatchOutcome(
            command=command,
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=str(result_path) if result_path is not None else None,
            nodes=nodes_out,
            channel_input_error=(returncode == 2),
        )

    ev_str = str(result_path)
    raw_digests = decoded.get("input_sha256")
    input_digests = (
        {str(k): str(v) for k, v in raw_digests.items() if isinstance(v, str)}
        if isinstance(raw_digests, dict)
        else {}
    )

    by_norm: dict[str, dict[str, object]] = {}
    for item in decoded["nodes"]:  # type: ignore[index]
        if isinstance(item, dict) and item.get("hostname"):
            h_str = str(item["hostname"])
            by_norm[_normalize_host_key(h_str)] = item
            by_norm[h_str.casefold()] = item

    nodes_out: dict[str, UfmNodePhaseOutcome] = {}
    observed_ha_outcomes: list[tuple[str, str]] = []

    for host in requested_nodes:
        node = by_norm.get(_normalize_host_key(host)) or by_norm.get(host.casefold())
        if node is None:
            nodes_out[host] = UfmNodePhaseOutcome(
                hostname=host,
                node_status="UNMAPPED",
                config=DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=f"UFM node missing from result.json ({ev_str})",
                    category="UNMAPPED",
                    evidence_path=ev_str,
                ),
                upgrade=DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_NOT_READY,
                    reason="blocked by config",
                    category="UNMAPPED",
                    evidence_path=ev_str,
                ),
                evidence_path=ev_str,
            )
            continue

        status = str(node.get("status") or "UNKNOWN")
        detail = str(node.get("detail") or "").strip()
        phases = node.get("phases") if isinstance(node.get("phases"), dict) else {}
        cfg_phase = phases.get("config") if isinstance(phases.get("config"), dict) else {}
        upg_phase = phases.get("upgrade") if isinstance(phases.get("upgrade"), dict) else {}
        cfg_status = str(cfg_phase.get("status") or "NOT_RUN")
        cfg_reason = str(cfg_phase.get("reason") or detail or status)
        upg_status = str(upg_phase.get("status") or "NOT_RUN")
        upg_reason = str(upg_phase.get("reason") or detail or status)
        facts = node.get("facts") if isinstance(node.get("facts"), dict) else {}
        deferred_failures = (
            facts.get("deferred_failures")
            if isinstance(facts.get("deferred_failures"), list)
            else []
        )
        steps = node.get("steps") if isinstance(node.get("steps"), list) else []
        ha_step = next(
            (s for s in steps if isinstance(s, dict) and s.get("step") == "ha_config"),
            None,
        )
        ha_check_outcome = str(ha_step["outcome"]) if isinstance(ha_step, dict) and ha_step.get("outcome") else None
        ha_check_detail = str(ha_step.get("detail") or "") if isinstance(ha_step, dict) else ""
        if ha_check_outcome is not None:
            observed_ha_outcomes.append((ha_check_outcome, ha_check_detail))

        auth_rejected = status in _UFM_AUTH_REJECTED_STATUSES

        if status in _UFM_NOT_READY_STATUSES:
            cfg_out = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_NOT_READY,
                reason=detail or status,
                category=status,
                evidence_path=ev_str,
            )
            upg_out = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_NOT_READY,
                reason="waiting for config",
                category=upg_status,
                evidence_path=ev_str,
            )
        elif apply:
            # config-upgrade --apply --yes
            if cfg_status == "DONE" and not deferred_failures and status not in {
                "INPUT_INCOMPLETE",
                "ADDRESS_CONFLICT",
                "CABLE_CHECK_FAILED",
                "IDENTITY_MISMATCH",
                "HOSTKEY_CONFLICT",
                "AUTH_REJECTED",
                "LEAF_AUTH_REJECTED",
                "NEW_PASSWORD_REJECTED",
                "PASSWORD_CHANGE_UNKNOWN",
                "JUMP_ADDRESS_INVALID",
            }:
                cfg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_FINISHED,
                    reason=cfg_reason,
                    category=cfg_status,
                    evidence_path=ev_str,
                )
            elif status in _UFM_HARD_MANUAL_STATUSES and status not in {
                "STEP_FAILED_UPGRADE",
                "POST_UPGRADE_ACCESS_FAILED",
            }:
                cfg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=detail or cfg_reason,
                    category=status,
                    evidence_path=ev_str,
                    auth_rejected=auth_rejected,
                )
            elif status == "NOT_ATTEMPTED":
                cfg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_READY,
                    reason=detail or "not attempted",
                    category=status,
                    evidence_path=ev_str,
                )
            else:
                def_msg = (
                    "; ".join(f"{f.get('step')}: {f.get('detail')}" for f in deferred_failures if isinstance(f, dict))
                    if deferred_failures
                    else ""
                )
                cfg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_RETRYABLE,
                    reason=def_msg or cfg_reason or detail,
                    category=status,
                    evidence_path=ev_str,
                )

            if cfg_out.disposition != DISPOSITION_FINISHED:
                upg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_NOT_READY,
                    reason="waiting for config",
                    category=upg_status,
                    evidence_path=ev_str,
                )
            elif upg_status in {"DONE", "NOT_NEEDED"} and status in {"UPGRADED", "UP_TO_DATE", "CONFIGURED", "COMPLIANT"}:
                upg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_FINISHED,
                    reason=upg_reason,
                    category=upg_status,
                    evidence_path=ev_str,
                )
            elif status == "UPGRADE_IN_PROGRESS" or upg_status == "IN_PROGRESS":
                upg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_RETRYABLE,
                    reason=upg_reason or detail or "upgrade in progress",
                    category="UPGRADE_IN_PROGRESS",
                    evidence_path=ev_str,
                )
            elif status in {"STEP_FAILED_UPGRADE", "POST_UPGRADE_ACCESS_FAILED"} or upg_status == "FAILED":
                upg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=upg_reason or detail or status,
                    category=status,
                    evidence_path=ev_str,
                )
            else:
                upg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_RETRYABLE,
                    reason=upg_reason or detail or status,
                    category=status,
                    evidence_path=ev_str,
                )
        else:
            # Read-only check mode
            if status in _UFM_HARD_MANUAL_STATUSES:
                cfg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_MANUAL,
                    reason=detail or cfg_reason,
                    category=status,
                    evidence_path=ev_str,
                    auth_rejected=auth_rejected,
                )
                upg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_NOT_READY,
                    reason="blocked by config",
                    category=upg_status,
                    evidence_path=ev_str,
                )
            elif cfg_status == "DONE" and not deferred_failures:
                cfg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_FINISHED,
                    reason=cfg_reason,
                    category=cfg_status,
                    evidence_path=ev_str,
                )
                if upg_status in {"DONE", "NOT_NEEDED"}:
                    upg_out = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_FINISHED,
                        reason=upg_reason,
                        category=upg_status,
                        evidence_path=ev_str,
                    )
                elif upg_status in {"WOULD_CHANGE", "IN_PROGRESS"}:
                    upg_out = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_READY,
                        reason=upg_reason,
                        category=upg_status,
                        evidence_path=ev_str,
                    )
                else:
                    upg_out = DeviceStageOutcome(
                        hostname=host,
                        disposition=DISPOSITION_READY,
                        reason=upg_reason,
                        category=upg_status,
                        evidence_path=ev_str,
                    )
            else:
                cfg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_READY,
                    reason=cfg_reason if cfg_status != "NOT_RUN" else (detail or "needs configuration"),
                    category=status,
                    evidence_path=ev_str,
                )
                upg_out = DeviceStageOutcome(
                    hostname=host,
                    disposition=DISPOSITION_NOT_READY,
                    reason=upg_reason if upg_status != "NOT_RUN" else "after config",
                    category=upg_status,
                    evidence_path=ev_str,
                )

        nodes_out[host] = UfmNodePhaseOutcome(
            hostname=host,
            node_status=status,
            config=cfg_out,
            upgrade=upg_out,
            ha_check_outcome=ha_check_outcome,
            ha_check_detail=ha_check_detail,
            evidence_path=ev_str,
        )

    ha_subcommand = "ha-setup"
    ha_reason = ""
    if observed_ha_outcomes:
        # Priority: MISMATCH/UNHEALTHY/UNKNOWN -> manual; SKIPPED -> skip; OK -> ha-post-config; else ha-setup.
        outcomes_only = [item[0] for item in observed_ha_outcomes]
        if any(o in {"MISMATCH", "UNHEALTHY", "UNKNOWN"} for o in outcomes_only):
            ha_subcommand = "manual"
            ha_reason = next(
                d for o, d in observed_ha_outcomes if o in {"MISMATCH", "UNHEALTHY", "UNKNOWN"}
            )
        elif all(o == "SKIPPED" for o in outcomes_only):
            ha_subcommand = "skip"
            ha_reason = observed_ha_outcomes[0][1] or "global 未声明 servers.ufm.version，不做 HA"
        elif all(o == "OK" for o in outcomes_only):
            ha_subcommand = "ha-post-config"
            ha_reason = observed_ha_outcomes[0][1]
        else:
            ha_subcommand = "ha-setup"
            ha_reason = observed_ha_outcomes[0][1]

    return UfmConfigUpgradeBatchOutcome(
        command=command,
        returncode=returncode,
        console_log=str(console_log),
        evidence_path=ev_str,
        nodes=nodes_out,
        ha_subcommand=ha_subcommand,
        ha_reason=ha_reason,
        input_digests=input_digests,
    )


def classify_ufm_ha_run(
    *,
    requested_nodes: Sequence[str],
    subcommand: str,
    returncode: int,
    console_log: Path,
    logs_dir: Path,
    started_ns: int = 0,
    result_path_override: Path | None = None,
) -> BatchStageOutcome:
    """Classify paired UFM HA outcomes from ha-setup or ha-post-config result.json."""
    if subcommand not in {"ha-setup", "ha-post-config"}:
        raise ValueError(f"expected 'ha-setup' or 'ha-post-config', got {subcommand!r}")
    console_text = ibsw_family._read_console_text(console_log)
    result_path = result_path_override or _locate_ufm_result_json(
        console_text, logs_dir, subcommand, started_ns
    )

    if result_path is None and returncode == EXIT_LOCK_BUSY:
        outcomes = {
            host: DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_DEFERRED,
                reason="deferred: UFM lock busy (exit 75)",
                category="LOCKED",
            )
            for host in requested_nodes
        }
        return BatchStageOutcome(
            stage="ha",
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=None,
            outcomes=outcomes,
            lock_busy=True,
        )

    decoded: dict[str, object] | None = None
    if result_path is not None:
        try:
            raw = json.loads(result_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("nodes"), list):
                decoded = raw
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            decoded = None

    if decoded is None:
        reason = f"ufm-setup-upgrade {subcommand} exited {returncode} without valid result.json (log: {console_log})"
        outcomes = {
            host: DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_MANUAL,
                reason=reason,
                category="MISSING_RESULT",
            )
            for host in requested_nodes
        }
        return BatchStageOutcome(
            stage="ha",
            returncode=returncode,
            console_log=str(console_log),
            evidence_path=str(result_path) if result_path is not None else None,
            outcomes=outcomes,
            channel_input_error=(returncode == 2),
        )

    ev_str = str(result_path)
    raw_digests = decoded.get("input_sha256")
    input_digests = (
        {str(k): str(v) for k, v in raw_digests.items() if isinstance(v, str)}
        if isinstance(raw_digests, dict)
        else {}
    )

    by_norm: dict[str, dict[str, object]] = {}
    for item in decoded["nodes"]:  # type: ignore[index]
        if isinstance(item, dict) and item.get("hostname"):
            h_str = str(item["hostname"])
            by_norm[_normalize_host_key(h_str)] = item
            by_norm[h_str.casefold()] = item

    # Determine individual node statuses first; if ANY node suffered a post-modification
    # or hard HA failure (e.g. HA_EXISTS, HA_CONFIG_FAILED, HA_SYNC_FAILED, HA_START_FAILED,
    # HA_UNHEALTHY, HA_POST_CONFIG_FAILED), BOTH nodes in the pair become manual (§6.3 / §7.3).
    raw_statuses: dict[str, tuple[str, str, bool]] = {}
    any_pair_manual = False
    pair_manual_reasons: list[str] = []

    for host in requested_nodes:
        node = by_norm.get(_normalize_host_key(host)) or by_norm.get(host.casefold())
        if node is None:
            any_pair_manual = True
            pair_manual_reasons.append(f"{host}: missing from {subcommand} result.json")
            raw_statuses[host] = ("UNMAPPED", "missing from result.json", False)
            continue
        st = str(node.get("status") or "UNKNOWN")
        dt = str(node.get("detail") or st).strip()
        auth_rej = st in _UFM_AUTH_REJECTED_STATUSES
        raw_statuses[host] = (st, dt, auth_rej)
        if st not in _UFM_HA_DONE_STATUSES and st not in _UFM_HA_RETRYABLE_STATUSES:
            any_pair_manual = True
            pair_manual_reasons.append(f"{host} ({st}): {dt}")

    all_done = bool(raw_statuses) and all(
        st in _UFM_HA_DONE_STATUSES for st, _dt, _ar in raw_statuses.values()
    )

    outcomes: dict[str, DeviceStageOutcome] = {}
    shared_manual_reason = "; ".join(pair_manual_reasons)
    for host in requested_nodes:
        st, dt, auth_rej = raw_statuses[host]
        if any_pair_manual:
            outcomes[host] = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_MANUAL,
                reason=shared_manual_reason or dt,
                category=st,
                evidence_path=ev_str,
                auth_rejected=auth_rej,
            )
        elif all_done:
            outcomes[host] = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_FINISHED,
                reason=dt or st,
                category=st,
                evidence_path=ev_str,
            )
        else:
            outcomes[host] = DeviceStageOutcome(
                hostname=host,
                disposition=DISPOSITION_RETRYABLE,
                reason=dt or st,
                category=st,
                evidence_path=ev_str,
            )

    return BatchStageOutcome(
        stage="ha",
        returncode=returncode,
        console_log=str(console_log),
        evidence_path=ev_str,
        outcomes=outcomes,
        input_digests=input_digests,
    )
