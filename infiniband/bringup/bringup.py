#!/usr/bin/env python3
"""One-stop IB switch & UFM bringup CLI orchestrator (v3.1.19 BU1.3 / v3.1.21 Y21-1).

Canonical script: ``infiniband/bringup/bringup.py``
Symlink entries:  ``ethernet/bringup/bringup.py``, ``nvlink/bringup/bringup.py``

Flow:
- P1: Local project, operator identity, inventory subset (R-016), and non-blocking
  ``.bringup.lock`` precheck (exit 75 if locked);
- P2: Single upfront credential collection via ``--credentials-fd`` pipe or TTY;
- P3: Parallel read-only precheck across IB (``initial-setup`` + ``upgrade --plan``)
  and UFM (``ufm-setup-upgrade check``) channels, reconciling ``device-state.json``;
- P4: Execution plan output (``plan.json``) and explicit ``yes`` confirmation;
- E/C/R: Parallel IBSW (``initial_setup -> os -> bios -> cpld``) and UFM
  (``config -> upgrade -> ha``) execution + ``cron.sh`` collection, updating
  ``<project>/99-output-bringup/device-state.json`` atomically through a single writer.
  Default (Y21-1) runs the current round (at most 1 short retry for transient errors),
  collects completed devices, prints Completed / Incomplete / Manual-Required summary,
  and exits; ``--watch`` enables bounded periodic polling.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from contextlib import ExitStack, contextmanager
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import fcntl
import getpass
import json
import os
from pathlib import Path
import signal
import stat
import sys
import threading
import time

_RAW_FILE = Path(os.path.abspath(__file__))
_RESOLVED_FILE = Path(__file__).resolve()
HTTP_ROOT = _RESOLVED_FILE.parents[2]
TOOLS_DIR = HTTP_ROOT / "tools"
for _sys_entry in (str(HTTP_ROOT), str(TOOLS_DIR)):
    if _sys_entry not in sys.path:
        sys.path.insert(0, _sys_entry)

EXIT_OK = 0
EXIT_INCOMPLETE_OR_MANUAL = 1
EXIT_USAGE_OR_PRECHECK = 2
EXIT_LOCK_BUSY = 75
EXIT_INTERRUPTED = 130

NOT_READY_POLL_SECONDS = 30 * 60
LOCK_BUSY_DEFER_SECONDS = 5 * 60
COLLECT_INTERVAL_SECONDS = 30 * 60
DEFAULT_SHORT_RETRY_SECONDS = 1.0
DEFAULT_MAX_WATCH_ROUNDS = 64


class _ParserExitError(Exception):
    def __init__(self, code: int, message: str = "") -> None:
        super().__init__(message)
        self.code = code


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise _ParserExitError(EXIT_USAGE_OR_PRECHECK, message)


def build_parser() -> argparse.ArgumentParser:
    parser = _StrictArgumentParser(
        prog="bringup.py",
        description=(
            "Orchestrate IB switch (initial_setup -> os -> bios -> cpld -> collect) "
            "and UFM (config -> upgrade -> ha -> collect) bringup with persistent state."
        ),
        allow_abbrev=False,
    )
    parser.add_argument(
        "--project-dir",
        metavar="PATH",
        default=None,
        help=(
            "DAY0 project directory containing 01-global.yaml, 02-devices_config.csv, "
            "and ib.csv; accepts an existing directory path; defaults to active project "
            "at DAY0-Prepare/activate-project; read-only in --status/--plan."
        ),
    )
    parser.add_argument(
        "--devices",
        metavar="EXPR",
        default=None,
        help=(
            "Device hostname selector expression (comma-separated literals, *, [001-039], "
            "[a-d]); filters IB switches and UFM nodes in inventory order; defaults to all "
            "eligible devices in ib.csv; incompatible with empty strings."
        ),
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--plan",
        action="store_true",
        help=(
            "Run P1-P3 read-only prechecks, write plan.json, print the execution plan, "
            "and exit without modifying any device; boolean flag (default: off); "
            "mutually exclusive with --apply and --status."
        ),
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help=(
            "Run P1-P3 prechecks, confirm the P4 plan, and execute parallel IB + UFM "
            "bringup channels; boolean flag (default action when neither --plan nor "
            "--status is given); mutually exclusive with --plan and --status."
        ),
    )
    mode_group.add_argument(
        "--status",
        action="store_true",
        help=(
            "Read-only progress inspection of 99-output-bringup/device-state.json and "
            "live .bringup.lock; boolean flag (default: off); acquires no locks, prompts "
            "for no credentials, and is mutually exclusive with --plan/--apply/--yes/--watch."
        ),
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help=(
            "Confirm execution plan automatically at P4 without prompting for 'yes'; "
            "boolean flag (default: off, requires interactive 'yes'); never bypasses "
            "authentication, inventory, or lock checks; invalid with --status."
        ),
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help=(
            "Enable bounded periodic polling for unreachable (not-ready) and backoff "
            "retry stages until all in-scope devices reach a terminal state; boolean flag "
            "(default: off, exits after current round per Y21-1); valid only for apply."
        ),
    )
    parser.add_argument(
        "--credentials-fd",
        type=int,
        metavar="FD",
        default=None,
        help=(
            "Inherited open pipe file descriptor (integer >= 3) providing one UTF-8 JSON "
            "credential object; defaults to None (interactive TTY prompt); closed after "
            "one read and invalid with --status."
        ),
    )
    parser.add_argument(
        "--config-mode",
        choices=("patch", "replace"),
        default="patch",
        help=(
            "IB switch initial-setup configuration mode; allowed values: 'patch' (fill "
            "missing settings and halt on conflicts) or 'replace' (full NVOS YAML "
            "replacement); defaults to 'patch'; forwarded to initial-setup.py."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help=(
            "Emit machine-readable JSON document on stdout for --status, --plan, or "
            "final --apply report; boolean flag (default: off, prints human tables); "
            "compatible with all modes."
        ),
    )
    parser.add_argument(
        "--only",
        choices=("ib", "ufm"),
        default=None,
        help=(
            "Restrict execution to a single channel; allowed values: 'ib' (IB switches "
            "only) or 'ufm' (UFM appliances only); defaults to None (run all present "
            "channels); invalid with --status."
        ),
    )
    parser.add_argument(
        "--skip-upgrade",
        action="store_true",
        help=(
            "Mark IB os/bios/cpld and UFM upgrade stages skipped after initial/config "
            "completion; boolean flag (default: off); invalid with --status."
        ),
    )
    parser.add_argument(
        "--skip-ha",
        action="store_true",
        help=(
            "Skip 2-node UFM HA setup/post-config stage and proceed directly to collect; "
            "boolean flag (default: off); invalid with --status."
        ),
    )
    parser.add_argument(
        "--direct-access",
        metavar="EXPR",
        default=None,
        help=(
            "Hostname selector or 'all' forwarded to initial-setup.py and "
            "ufm-setup-upgrade.py for direct management-network login; defaults to None; "
            "invalid with --status."
        ),
    )
    parser.add_argument(
        "--ignore-cable-check",
        action="store_true",
        help=(
            "Forward --ignore-cable-check to initial-setup.py and ufm-setup-upgrade.py; "
            "boolean flag (default: off); invalid with --status."
        ),
    )
    parser.add_argument(
        "--connect-timeout",
        type=int,
        metavar="SECONDS",
        default=None,
        help=(
            "SSH connection timeout in seconds (integer 1..60) forwarded to child "
            "bringup scripts; defaults to child script built-in timeout; invalid with --status."
        ),
    )
    return parser


@dataclass
class CredentialVault:
    """In-memory credential holder; repr never exposes secret values."""

    ib_target_password: str | None = field(default=None, repr=False)
    switch_password: str | None = field(default=None, repr=False)
    nvos_initial_password: str | None = field(default=None, repr=False)
    scp_password: str | None = field(default=None, repr=False)
    ufm_root_password: str | None = field(default=None, repr=False)
    ufm_factory_password: str | None = field(default=None, repr=False)
    jump_passwords: Mapping[str, str] = field(default_factory=dict, repr=False)

    def __repr__(self) -> str:
        return "CredentialVault(<redacted>)"


@dataclass(frozen=True)
class InventorySelection:
    all_ib_hosts: tuple[str, ...]
    all_ufm_hosts: tuple[str, ...]
    selected_ib_hosts: tuple[str, ...]
    selected_ufm_hosts: tuple[str, ...]
    jump_hosts: tuple[str, ...]
    addresses: Mapping[str, str]
    ib_upgrade_components: tuple[str, ...]
    ib_upgrade_targets: Mapping[str, str] = field(default_factory=dict)
    device_identities: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    ufm_upgrade_target: str | None = None


_TRACE_PROPAGATE_ENV_KEYS = (
    "HTTP_TRACE",
    "HTTP_TRACE_SESSION_ID",
    "HTTP_TRACE_ACTIVE_DIR",
    "HTTP_TRACE_NO_PROJECT_DIR",
)


def _install_trace_quiet(
    caller_file: str | os.PathLike[str],
    argv: Sequence[str] | None,
    *,
    project_dir: Path | None = None,
    http_root: Path | None = None,
) -> None:
    eff_argv = (
        list(sys.argv)
        if argv is None
        else [os.fspath(caller_file), *(str(x) for x in argv)]
    )
    head = eff_argv[1 : eff_argv.index("--")] if "--" in eff_argv[1:] else eff_argv[1:]
    if any(a in {"-h", "--help", "--version"} for a in head):
        return
    try:
        try:
            from tools import exec_trace as _et
        except Exception:
            import exec_trace as _et  # type: ignore[no-redef]
        if "unittest" in sys.modules:
            pol = _et.resolve_trace_policy(
                project_dir=project_dir,
                caller_file=caller_file,
                http_root=http_root,
            )
            if pol.get("mode") == "off":
                return
        _et.install_entrypoint_trace(
            caller_file,
            eff_argv,
            project_dir=project_dir,
            http_root=http_root,
        )
    except Exception:
        pass


def _record_trace_subprocess(
    argv: Sequence[object],
    *,
    returncode: int | None = None,
    elapsed_ms: int | None = None,
    timed_out: bool = False,
) -> None:
    try:
        try:
            from tools import exec_trace as _et
        except Exception:
            import exec_trace as _et  # type: ignore[no-redef]
        _et.record_subprocess(
            argv,
            returncode=returncode,
            elapsed_ms=elapsed_ms,
            timed_out=timed_out,
        )
    except Exception:
        pass


def _ensure_child_trace_env_bridge(ibsw_mod: object) -> None:
    orig_fn = getattr(ibsw_mod, "build_clean_child_env", None)
    if orig_fn is None or getattr(orig_fn, "_et2_trace_wrapped", False):
        return

    def _wrapped_clean_child_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
        out_env = dict(orig_fn(base_env))
        src = os.environ if base_env is None else base_env
        for key in _TRACE_PROPAGATE_ENV_KEYS:
            val = src.get(key)
            if val is not None and str(val).strip() != "":
                out_env[key] = str(val)
        return out_env

    setattr(_wrapped_clean_child_env, "_et2_trace_wrapped", True)
    setattr(ibsw_mod, "build_clean_child_env", _wrapped_clean_child_env)


def _extract_ufm_upgrade_target(global_doc: Mapping[str, object]) -> str | None:
    servers = global_doc.get("servers")
    if isinstance(servers, Sequence) and not isinstance(servers, (str, bytes)):
        for rec in servers:
            if isinstance(rec, Mapping) and isinstance(rec.get("ufm"), Mapping):
                srv_ufm = rec["ufm"]
                upg = srv_ufm.get("upgrade")
                if isinstance(upg, Mapping):
                    for k in ("target_version", "version"):
                        v = upg.get(k)
                        if isinstance(v, str) and v.strip():
                            return v.strip()
    ufm_top = global_doc.get("ufm")
    if isinstance(ufm_top, Mapping):
        top_upg = ufm_top.get("upgrade")
        if isinstance(top_upg, Mapping):
            for k in ("target_version", "version"):
                v = top_upg.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip()
    if isinstance(servers, Sequence) and not isinstance(servers, (str, bytes)):
        for rec in servers:
            if isinstance(rec, Mapping) and isinstance(rec.get("ufm"), Mapping):
                v = rec["ufm"].get("version")
                if isinstance(v, str) and v.strip():
                    return v.strip()
    if isinstance(ufm_top, Mapping):
        v = ufm_top.get("version")
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def detect_entry_network(entry_path: str | os.PathLike[str] | None = None) -> str:
    """Infer network family ('ib' | 'eth' | 'nvl') from un-resolved entry path."""
    if entry_path is not None:
        lexical = Path(os.path.abspath(os.fspath(entry_path)))
    else:
        argv0 = Path(os.path.abspath(sys.argv[0])) if sys.argv else _RAW_FILE
        lexical = argv0 if argv0.name == "bringup.py" else _RAW_FILE
    family_dir = lexical.parent.parent.name.casefold()
    if family_dir == "ethernet":
        return "eth"
    if family_dir == "nvlink":
        return "nvl"
    return "ib"


def _resolve_project_dir(http_root: Path, explicit_project_dir: str | None) -> Path:
    from tools import operator_identity

    if explicit_project_dir is not None:
        raw = explicit_project_dir.strip()
        if not raw:
            raise ValueError("--project-dir must not be empty")
        try:
            resolved = Path(raw).expanduser().resolve(strict=True)
        except OSError as exc:
            raise ValueError(f"--project-dir does not exist: {explicit_project_dir}") from exc
        if not resolved.is_dir():
            raise ValueError(f"--project-dir is not a directory: {explicit_project_dir}")
        return resolved

    try:
        active = operator_identity.active_project(http_root)
    except Exception as exc:
        raise ValueError(f"invalid active project pointer: {exc}") from exc
    if active is None:
        raise ValueError(
            "no active DAY0 project; run DAY0-Prepare/01-a-setup.py <project> or pass --project-dir"
        )
    return Path(active).resolve(strict=True)


def _read_upgrade_live_events(project_dir: Path) -> dict[str, str]:
    """Read latest per-switch phase from newest xdr-upgrade-logs/*/events.jsonl (tolerant of partial EOF)."""
    logs_root = project_dir / "99-output-ib_nvl" / "bringup" / "xdr-upgrade-logs"
    if not logs_root.is_dir() or logs_root.is_symlink():
        return {}
    candidates = sorted(
        (p for p in logs_root.glob("*/events.jsonl") if p.is_file() and not p.is_symlink()),
        key=lambda p: p.stat().st_mtime_ns,
    )
    if not candidates:
        return {}
    latest: dict[str, str] = {}
    try:
        raw_lines = candidates[-1].read_bytes().splitlines()
    except OSError:
        return {}
    for raw_line in raw_lines[-500:]:
        if not raw_line.strip():
            continue
        try:
            ev = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(ev, dict) and ev.get("hostname") and ev.get("event"):
            comp = f"{ev['component']}:" if ev.get("component") else ""
            latest[str(ev["hostname"])] = f"{comp}{ev['event']}"
    return latest


def _run_status_mode(project_dir: Path, *, json_output: bool, out_stream=sys.stdout) -> int:
    from tools import bringup_state

    running = bringup_state.is_bringup_running(project_dir)
    try:
        doc = bringup_state.load_device_state(project_dir)
    except bringup_state.DeviceStateError as exc:
        print(f"ERROR: invalid device-state.json: {exc}", file=sys.stderr)
        return EXIT_INCOMPLETE_OR_MANUAL

    if doc is None:
        payload = {
            "project_dir": str(project_dir),
            "initialized": False,
            "running": running,
        }
        if json_output:
            print(json.dumps(payload, ensure_ascii=False, indent=2), file=out_stream)
        else:
            status_word = "running" if running else "not running"
            print(f"Bringup status ({project_dir.name}): {status_word}; no device-state.json yet.", file=out_stream)
        return EXIT_OK

    summary = bringup_state.summarize_device_state(doc, running=running)
    live_events = _read_upgrade_live_events(project_dir) if running else {}
    if json_output:
        payload = dict(summary)
        payload["initialized"] = True
        payload["project_dir"] = str(project_dir)
        payload["devices"] = doc["devices"]
        if live_events:
            payload["live_upgrade_events"] = live_events
        print(json.dumps(payload, ensure_ascii=False, indent=2), file=out_stream)
        return EXIT_OK

    run_label = "RUNNING" if running else "NOT RUNNING"
    print(
        f"=== Bringup Status [{run_label}] project={project_dir.name} "
        f"run_id={doc.get('run_id') or '-'} mode={doc.get('config_mode')} ===",
        file=out_stream,
    )
    devices = doc["devices"]
    assert isinstance(devices, dict)
    for host, entry in devices.items():
        if not entry.get("in_scope", True):
            continue
        fam = entry["family"]
        stages = entry["stages"]
        parts = []
        halted = False
        for sname in bringup_state.FAMILY_STAGES[fam]:
            sinfo = stages[sname]
            st = sinfo["state"]
            if halted and st == bringup_state.STATE_NOT_READY:
                parts.append(f"{sname}=—")
                continue
            att = f"(#{sinfo['attempts']})" if sinfo.get("attempts") else ""
            parts.append(f"{sname}={st}{att}")
            if st == bringup_state.STATE_MANUAL:
                halted = True
        live_tag = f" [live: {live_events[host]}]" if host in live_events else ""
        print(f"  {host:24s} [{fam:3s}] " + " | ".join(parts) + live_tag, file=out_stream)
    return EXIT_OK


def _load_and_verify_inventory(
    project_dir: Path,
    *,
    devices_expr: str | None,
    only_channel: str | None,
    skip_upgrade: bool,
) -> InventorySelection:
    from tools import hostname_ranges
    from tools import inventory_subset
    from tools import project_contract

    master_csv = project_dir / "02-devices_config.csv"
    ib_csv = project_dir / "ib.csv"
    local = Path.cwd() / "ib.csv"
    if local.exists() and not local.is_symlink() and local.parent.resolve() != project_dir.resolve():
        inventory_subset.validate_local(local, project_dir)
        ib_csv = local
    if not master_csv.is_file():
        raise ValueError(f"missing master inventory: {master_csv}")
    if not ib_csv.is_file():
        raise ValueError(f"missing IB inventory: {ib_csv}")

    if ib_csv.resolve(strict=True) != master_csv.resolve(strict=True):
        mismatches = inventory_subset.compare(ib_csv, master_csv)
        if mismatches:
            lines = [
                f"INVENTORY MISMATCH: {m.hostname}; {m.column}; "
                f"ib.csv={m.subset_value}; 02={m.master_value}; {m.kind}"
                for m in mismatches
            ]
            raise ValueError("\n".join(lines))

    device_identities: dict[str, dict[str, str]] = {}
    try:
        from tools import devices_csv

        for drow in devices_csv.read_columns(master_csv):
            device_identities[drow.hostname] = {
                "eth0_mac": drow.eth0_mac,
                "sn": drow.sn,
            }
    except Exception:
        pass

    ib_hosts: list[str] = []
    ufm_hosts: list[str] = []
    jump_hosts: list[str] = []
    addresses: dict[str, str] = {}
    with ib_csv.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        header: list[str] | None = None
        for raw_row in reader:
            cells = [c.strip() for c in raw_row]
            if not any(cells):
                continue
            if header is None:
                header = cells
                if "hostname" not in header or "type" not in header:
                    raise ValueError(f"{ib_csv} header must include hostname and type")
                continue
            lower_hdr = [c.casefold() for c in header]
            host_idx = header.index("hostname")
            type_idx = header.index("type")
            ip_idx = header.index("eth0_ip") if "eth0_ip" in header else -1
            mac_idx = lower_hdr.index("eth0_mac") if "eth0_mac" in lower_hdr else -1
            sn_idx = lower_hdr.index("sn") if "sn" in lower_hdr else -1
            hostname = cells[host_idx] if host_idx < len(cells) else ""
            dev_type = (cells[type_idx] if type_idx < len(cells) else "").casefold()
            eth0_ip = cells[ip_idx] if 0 <= ip_idx < len(cells) else ""
            if not hostname or hostname.casefold() == "na":
                continue
            addresses[hostname] = eth0_ip
            if hostname not in device_identities:
                device_identities[hostname] = {
                    "eth0_mac": cells[mac_idx] if 0 <= mac_idx < len(cells) else "",
                    "sn": cells[sn_idx] if 0 <= sn_idx < len(cells) else "",
                }
            if dev_type == "ib":
                ib_hosts.append(hostname)
            elif dev_type == "server_ufm":
                ufm_hosts.append(hostname)
            elif dev_type.endswith("jump"):
                jump_hosts.append(hostname)

    if len(ufm_hosts) > 2:
        raise ValueError(f"UFM supports at most 2 server_ufm rows in ib.csv, found {len(ufm_hosts)}")

    candidate_ib = [] if only_channel == "ufm" else list(ib_hosts)
    candidate_ufm = [] if only_channel == "ib" else list(ufm_hosts)
    combined_candidates = candidate_ib + candidate_ufm
    if not combined_candidates:
        raise ValueError("no eligible IB switches or UFM nodes found in ib.csv for requested channel")

    if devices_expr is not None:
        try:
            selector = hostname_ranges.parse_selector(devices_expr, option="--devices")
            chosen = set(hostname_ranges.select(selector, combined_candidates))
        except hostname_ranges.SelectorError as exc:
            raise ValueError(str(exc)) from exc
        selected_ib = [h for h in candidate_ib if h in chosen]
        selected_ufm = [h for h in candidate_ufm if h in chosen]
    else:
        selected_ib = candidate_ib
        selected_ufm = candidate_ufm

    if not selected_ib and not selected_ufm:
        raise ValueError("no devices selected for bringup")

    ib_upgrade_components: tuple[str, ...] = ()
    ib_upgrade_targets: dict[str, str] = {}
    ufm_upgrade_target: str | None = None
    global_yaml = project_dir / "01-global.yaml"
    if not skip_upgrade and global_yaml.is_file():
        global_doc = project_contract.safe_load_global_yaml(
            global_yaml.read_text(encoding="utf-8")
        )
        if isinstance(global_doc, Mapping):
            if selected_ufm:
                ufm_upgrade_target = _extract_ufm_upgrade_target(global_doc)
            if selected_ib:
                upg_spec = project_contract.validate_optional_ib_upgrade(global_doc)
                if upg_spec is not None:
                    _final_os, _pkg_root, validated_pkgs = upg_spec
                    ib_upgrade_components = tuple(
                        comp for comp in ("os", "bios", "cpld") if comp in validated_pkgs
                    )
                    if ib_upgrade_components:
                        from tools import ibsw_upgrade_contract

                        try:
                            norm_pol = ibsw_upgrade_contract.normalize_upgrade(
                                dict(global_doc), selected=ib_upgrade_components, method="http",
                            )
                            if "os" in ib_upgrade_components and norm_pol.final_os:
                                ib_upgrade_targets["os"] = norm_pol.final_os
                            if "bios" in ib_upgrade_components and norm_pol.effective_bios_version:
                                ib_upgrade_targets["bios"] = norm_pol.effective_bios_version
                            if "cpld" in ib_upgrade_components and norm_pol.cpld_targets:
                                ib_upgrade_targets["cpld"] = "+".join(
                                    f"{n}_{v}" for n, v in norm_pol.cpld_targets
                                )
                        except Exception:
                            pass

    return InventorySelection(
        all_ib_hosts=tuple(ib_hosts),
        all_ufm_hosts=tuple(ufm_hosts),
        selected_ib_hosts=tuple(selected_ib),
        selected_ufm_hosts=tuple(selected_ufm),
        jump_hosts=tuple(jump_hosts),
        addresses=addresses,
        ib_upgrade_components=ib_upgrade_components,
        ib_upgrade_targets=ib_upgrade_targets,
        device_identities=device_identities,
        ufm_upgrade_target=ufm_upgrade_target,
    )


def _load_credentials(
    *,
    credentials_fd: int | None,
    has_ib: bool,
    has_ufm: bool,
    jump_hosts: Sequence[str],
    apply_mode: bool,
) -> CredentialVault:
    from tools import credentials_fd as cred_mod

    if credentials_fd is not None:
        if credentials_fd < 3:
            raise ValueError("--credentials-fd must be >= 3")
        try:
            is_fifo = stat.S_ISFIFO(os.fstat(credentials_fd).st_mode)
        except OSError:
            is_fifo = False
        if not is_fifo:
            try:
                os.close(credentials_fd)
            except OSError:
                pass
            raise ValueError("--credentials-fd is not an open pipe descriptor")

        required: list[str] = []
        if has_ufm:
            required.append("ufm_root_password")
        optional = [k for k in cred_mod.KEY_TYPES if k not in required]
        try:
            values = cred_mod.read_credentials(credentials_fd, required=required, optional=optional)
        except cred_mod.CredentialsError as exc:
            raise ValueError(f"--credentials-fd: {exc}") from None

        ib_target = values.get("ib_target_password") or values.get("switch_password")
        sw_pw = values.get("switch_password") or values.get("ib_target_password")
        if has_ib and apply_mode and not ib_target:
            raise ValueError("--credentials-fd: credential key ib_target_password is required")
        return CredentialVault(
            ib_target_password=ib_target,
            switch_password=sw_pw,
            nvos_initial_password=values.get("nvos_initial_password"),
            scp_password=values.get("scp_password"),
            ufm_root_password=values.get("ufm_root_password"),
            ufm_factory_password=values.get("ufm_factory_password"),
            jump_passwords=dict(values.get("jump_passwords") or {}),
        )

    if not sys.stdin.isatty():
        raise ValueError("interactive password prompt requires a TTY or --credentials-fd")

    jump_map: dict[str, str] = {}
    if jump_hosts:
        shared = True
        if len(jump_hosts) > 1:
            ans = input("Use one shared password for all jump switches? [Y/n]: ").strip().casefold()
            shared = ans in {"", "y", "yes"}
        if shared:
            secret = getpass.getpass(f"Jump switch password ({len(jump_hosts)} host(s)): ")
            if not secret:
                raise ValueError("jump switch password must not be empty")
            jump_map = {h: secret for h in jump_hosts}
        else:
            for h in jump_hosts:
                secret = getpass.getpass(f"Jump switch password for {h}: ")
                if not secret:
                    raise ValueError(f"jump switch password for {h} must not be empty")
                jump_map[h] = secret

    ib_target = sw_pw = nvos_init = None
    if has_ib:
        nvos_raw = getpass.getpass("NVOS initial password [Enter for default]: ")
        nvos_init = nvos_raw if nvos_raw else None
        ib_target = getpass.getpass("IB switch target password: ")
        if not ib_target:
            raise ValueError("IB switch target password must not be empty")
        if apply_mode:
            confirm = getpass.getpass("Confirm IB switch target password: ")
            if confirm != ib_target:
                raise ValueError("IB switch target passwords do not match")
        sw_pw = ib_target

    ufm_root = ufm_factory = None
    if has_ufm:
        ufm_root = getpass.getpass("UFM root target password (<=16 bytes): ")
        if not ufm_root or len(ufm_root.encode("utf-8")) > 16:
            raise ValueError("UFM root password must be 1..16 UTF-8 bytes")
        if apply_mode:
            confirm_ufm = getpass.getpass("Confirm UFM root target password: ")
            if confirm_ufm != ufm_root:
                raise ValueError("UFM root target passwords do not match")
        fac_raw = getpass.getpass("UFM factory password [Enter for appliance default]: ")
        ufm_factory = fac_raw if fac_raw else None

    return CredentialVault(
        ib_target_password=ib_target,
        switch_password=sw_pw,
        nvos_initial_password=nvos_init,
        ufm_root_password=ufm_root,
        ufm_factory_password=ufm_factory,
        jump_passwords=jump_map,
    )


@contextmanager
def _hold_manual_operation_locks(
    project_dir: Path, hostnames: Sequence[str],
):
    """Hold non-blocking per-device .manual-operation-locks/<host>.lock when 99-output-ztp exists.

    Returns ``(acquired_hosts, busy_hosts)`` in input order. Contended ``flock``
    (``BlockingIOError`` / ``EAGAIN`` / ``EWOULDBLOCK``) marks a host busy for
    deferral; symlinks, non-regular files, or permission/I/O errors raise fail-closed.
    """
    ordered_hosts = [str(h) for h in dict.fromkeys(hostnames) if str(h).strip()]
    ztp_out = project_dir / "99-output-ztp"
    fds: list[int] = []
    acquired_set: set[str] = set()
    busy_set: set[str] = set()
    try:
        if not os.path.lexists(ztp_out):
            acquired_set.update(ordered_hosts)
        else:
            st_ztp = ztp_out.lstat()
            if stat.S_ISLNK(st_ztp.st_mode) or not stat.S_ISDIR(st_ztp.st_mode):
                raise OSError(errno.ELOOP, f"unsafe 99-output-ztp path: {ztp_out}")
            lock_dir = ztp_out / ".manual-operation-locks"
            if os.path.lexists(lock_dir):
                st_ld = lock_dir.lstat()
                if stat.S_ISLNK(st_ld.st_mode) or not stat.S_ISDIR(st_ld.st_mode):
                    raise OSError(errno.ELOOP, f"unsafe manual operation lock directory: {lock_dir}")
            else:
                lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            flags = (
                os.O_RDWR
                | os.O_CREAT
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            for host in sorted(ordered_hosts):
                lock_file = lock_dir / f"{host}.lock"
                if os.path.lexists(lock_file):
                    st_lf = lock_file.lstat()
                    if stat.S_ISLNK(st_lf.st_mode) or not stat.S_ISREG(st_lf.st_mode):
                        raise OSError(errno.EINVAL, f"unsafe manual operation lock file: {lock_file}")
                fd = os.open(lock_file, flags, 0o600)
                try:
                    st_fd = os.fstat(fd)
                    if not stat.S_ISREG(st_fd.st_mode):
                        raise OSError(errno.EINVAL, f"manual operation lock fd is not regular file: {lock_file}")
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    os.close(fd)
                    if isinstance(exc, BlockingIOError) or exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        busy_set.add(host)
                        continue
                    raise
                fds.append(fd)
                acquired_set.add(host)
        yield (
            [h for h in ordered_hosts if h in acquired_set],
            [h for h in ordered_hosts if h in busy_set],
        )
    finally:
        for fd in fds:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)


class BringupOrchestrator:
    """Coordinates P3 precheck, P4 confirmation, parallel IB/UFM channels, and collection."""

    def __init__(
        self,
        *,
        http_root: Path,
        project_dir: Path,
        run_id: str,
        args: argparse.Namespace,
        inventory: InventorySelection,
        vault: CredentialVault,
        clock_fn: Callable[[], float] = time.time,
        sleep_fn: Callable[[float], None] = time.sleep,
        short_retry_seconds: float = DEFAULT_SHORT_RETRY_SECONDS,
        max_watch_rounds: int = DEFAULT_MAX_WATCH_ROUNDS,
    ) -> None:
        from tools import bringup_family_ibsw as ibsw_mod
        from tools import bringup_family_ufm as ufm_mod
        from tools import bringup_state as bs_mod
        from tools import fs_atomic

        _ensure_child_trace_env_bridge(ibsw_mod)
        self.ibsw_mod = ibsw_mod
        self.ufm_mod = ufm_mod
        self.bs = bs_mod
        self.fs_atomic = fs_atomic
        self.http_root = http_root
        self.project_dir = project_dir
        self.run_id = run_id
        self.args = args
        self.inventory = inventory
        self.vault = vault
        self.clock_fn = clock_fn
        self.sleep_fn = sleep_fn
        self.short_retry_seconds = short_retry_seconds
        self.max_watch_rounds = max_watch_rounds

        self.run_dir = self.bs.bringup_output_dir(project_dir) / run_id
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.orch_log = self.run_dir / "bringup.log"
        self._log_lock = threading.Lock()
        self._child_lock = threading.Lock()
        self._active_children: set = set()
        self._call_seq = 0
        self.stop_event = threading.Event()
        self.channel_input_error = False
        self.ufm_ha_subcommand = "ha-setup"
        self.ufm_ha_reason = ""
        self.short_retries_used: dict[tuple[str, str], int] = {}
        self.input_digests: dict[str, dict[str, str]] = {}
        self.store: bs_mod.BringupStateStore | None = None

    def _now_iso(self) -> str:
        return self.bs.utc_now_iso(self.clock_fn())

    def _next_seq(self) -> int:
        with self._log_lock:
            self._call_seq += 1
            return self._call_seq

    def _log(self, message: str) -> None:
        line = f"[{self._now_iso()}] {message}\n"
        with self._log_lock:
            with self.orch_log.open("a", encoding="utf-8") as stream:
                stream.write(line)

    def _register_child(self, proc) -> None:
        with self._child_lock:
            if proc is not None:
                self._active_children.add(proc)
            else:
                self._active_children = {p for p in self._active_children if p.poll() is None}

    def forward_sigint_to_children(self) -> None:
        with self._child_lock:
            for proc in list(self._active_children):
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGINT)
                    except OSError:
                        pass

    def _run_child(self, command_builder, **kwargs):
        _ensure_child_trace_env_bridge(self.ibsw_mod)
        inv = self.ibsw_mod.run_detached_child(command_builder, **kwargs)
        elapsed_ms = max(0, int((inv.finished_at - inv.started_at) * 1000))
        _record_trace_subprocess(
            inv.argv,
            returncode=inv.returncode,
            elapsed_ms=elapsed_ms,
            timed_out=inv.timed_out,
        )
        return inv

    @staticmethod
    def _build_ib_upgrade_evidence(
        comp: str,
        outcome,
        comp_entry: Mapping[str, object] | None = None,
        *,
        expected_target: str | None = None,
    ) -> dict[str, object]:
        c_dict = comp_entry if isinstance(comp_entry, Mapping) else {}
        return {
            "script": "upgrade.py",
            "component": comp,
            "category": outcome.category,
            "current": str(c_dict.get("current") or ""),
            "target": str(c_dict.get("target") or expected_target or ""),
            "result": str(c_dict.get("result") or outcome.category or "AT_TARGET"),
            "evidence": outcome.evidence_path,
        }

    def _init_or_reconcile_store(self) -> None:
        bs = self.bs
        now = self._now_iso()
        sel_set = {h.casefold() for h in (*self.inventory.selected_ib_hosts, *self.inventory.selected_ufm_hosts)}
        existing = bs.load_device_state(self.project_dir)
        id_map = self.inventory.device_identities
        ib_specs = [
            {
                "hostname": h,
                "in_scope": h.casefold() in sel_set,
                "eth0_mac": (id_map.get(h) or {}).get("eth0_mac", ""),
                "sn": (id_map.get(h) or {}).get("sn", ""),
            }
            for h in self.inventory.all_ib_hosts
        ]
        ufm_specs = [
            {
                "hostname": h,
                "in_scope": h.casefold() in sel_set,
                "eth0_mac": (id_map.get(h) or {}).get("eth0_mac", ""),
                "sn": (id_map.get(h) or {}).get("sn", ""),
            }
            for h in self.inventory.all_ufm_hosts
        ]
        target_versions: dict[str, str | None] = {
            "os": None if self.args.skip_upgrade else self.inventory.ib_upgrade_targets.get("os"),
            "bios": None if self.args.skip_upgrade else self.inventory.ib_upgrade_targets.get("bios"),
            "cpld": None if self.args.skip_upgrade else self.inventory.ib_upgrade_targets.get("cpld"),
            "ufm_upgrade": None if self.args.skip_upgrade else self.inventory.ufm_upgrade_target,
        }

        if existing is None:
            doc = bs.create_initial_device_state(
                ib_devices=ib_specs,
                ufm_devices=ufm_specs,
                run_id=self.run_id,
                config_mode=self.args.config_mode,
                now=now,
            )
        else:
            doc = bs.reconcile_for_rerun(
                existing,
                config_mode=self.args.config_mode,
                ib_devices=ib_specs,
                ufm_devices=ufm_specs,
                device_identities=id_map,
                target_versions=target_versions,
                now=now,
            )
            doc["run_id"] = self.run_id
        # Stage P3 precheck state in memory only; commit device-state.json only when --apply is confirmed!
        self.store = bs.BringupStateStore(self.project_dir, doc, persist=False)

    def _complete_unconfigured_ib_upgrades(self, host: str) -> None:
        assert self.store is not None
        doc = self.store.snapshot()
        stages = doc["devices"][host]["stages"]  # type: ignore[index]
        if stages["initial_setup"]["state"] != self.bs.STATE_FINISHED:
            return
        for idx, comp in enumerate(("os", "bios", "cpld")):
            prior_ok = all(
                self.store.snapshot()["devices"][host]["stages"][p]["state"] == self.bs.STATE_FINISHED  # type: ignore[index]
                for p in ("initial_setup", *("os", "bios", "cpld")[:idx])
            )
            if not prior_ok:
                break
            if self.args.skip_upgrade or comp not in self.inventory.ib_upgrade_components:
                cur_comp = self.store.snapshot()["devices"][host]["stages"][comp]  # type: ignore[index]
                if cur_comp["state"] != self.bs.STATE_FINISHED or cur_comp.get("recheck_required"):
                    note = "skipped (--skip-upgrade)" if self.args.skip_upgrade else "not configured in 01-global.yaml"
                    ev_status = "skipped" if self.args.skip_upgrade else "not_configured"
                    self.store.set_stage_state(
                        host,
                        comp,
                        self.bs.STATE_FINISHED,
                        reason=note,
                        completed_target_version=None,
                        verified_component_evidence={"status": ev_status},
                        recheck_required=False,
                        now=self._now_iso(),
                    )

    @staticmethod
    def _snapshot_upgrade_run_dirs(upg_root: Path) -> dict[str, int]:
        if not upg_root.is_dir():
            return {}
        snap: dict[str, int] = {}
        try:
            for entry in upg_root.iterdir():
                if not entry.is_dir():
                    continue
                rep = entry / "run-report.json"
                try:
                    snap[entry.name] = rep.lstat().st_mtime_ns if os.path.lexists(rep) else 0
                except OSError:
                    snap[entry.name] = 0
        except OSError:
            return {}
        return snap

    def run_precheck(self) -> int:
        """Execute P3 parallel read-only prechecks on IB and UFM channels and write plan.json."""
        self._init_or_reconcile_store()
        assert self.store is not None
        has_ib = bool(self.inventory.selected_ib_hosts)
        has_ufm = bool(self.inventory.selected_ufm_hosts)
        precheck_rc = {"ib": -1 if has_ib else 0, "ufm": -1 if has_ufm else 0}
        precheck_err: dict[str, str] = {}

        def _ib_precheck() -> None:
            try:
                hosts = self.inventory.selected_ib_hosts
                if not hosts:
                    precheck_rc["ib"] = EXIT_OK
                    return

                snap0 = self.store.snapshot()
                init_check_hosts: list[str] = []
                ready_for_upg_plan: list[str] = []
                for h in hosts:
                    dev_entry = snap0["devices"][h]  # type: ignore[index]
                    st_map = dev_entry["stages"]
                    init_st = st_map["initial_setup"]
                    if init_st["state"] != self.bs.STATE_FINISHED or init_st.get("recheck_required"):
                        init_check_hosts.append(h)
                    else:
                        self._complete_unconfigured_ib_upgrades(h)
                        if self.inventory.ib_upgrade_components and not self.args.skip_upgrade:
                            latest_st = self.store.snapshot()["devices"][h]["stages"]  # type: ignore[index]
                            if any(
                                latest_st[c]["state"] != self.bs.STATE_FINISHED
                                or latest_st[c].get("recheck_required")
                                for c in self.inventory.ib_upgrade_components
                            ):
                                ready_for_upg_plan.append(h)

                if init_check_hosts:
                    seq = self._next_seq()
                    log_dir = self.ibsw_mod.resolve_ibsw_log_dir(self.http_root, self.project_dir)
                    report_path = log_dir / f"bringup-{self.run_id}-precheck-{seq}.report.txt"
                    console_log = log_dir / f"bringup-{self.run_id}-initial_setup-precheck-{seq}.console.log"
                    creds = self.ibsw_mod.build_ibsw_initial_setup_credentials(
                        ib_target_password=self.vault.ib_target_password,
                        nvos_initial_password=self.vault.nvos_initial_password,
                        jump_passwords=self.vault.jump_passwords,
                    )
                    inv = self._run_child(
                        lambda fd: self.ibsw_mod.build_initial_setup_command(
                            http_root=self.http_root,
                            project_dir=self.project_dir,
                            devices=init_check_hosts,
                            apply=False,
                            config_mode=self.args.config_mode,
                            report_path=report_path,
                            credentials_fd=fd,
                            direct_access=self.args.direct_access,
                            ignore_cable_check=self.args.ignore_cable_check,
                            connect_timeout=self.args.connect_timeout,
                        ),
                        cwd=self.http_root / "infiniband" / "bringup" / "xdr-initial-setup",
                        console_log=console_log,
                        credentials_payload=creds if creds else None,
                        stop_event=self.stop_event,
                        register_child=self._register_child,
                    )
                    self._log(f"P3 ib initial-setup check rc={inv.returncode} log={console_log}")
                    batch = self.ibsw_mod.classify_initial_setup_run(
                        requested_devices=init_check_hosts,
                        returncode=inv.returncode,
                        console_log=console_log,
                        report_path=report_path,
                        apply=False,
                        config_mode=self.args.config_mode,
                        started_ns=inv.started_ns,
                    )
                    if batch.lock_busy:
                        precheck_rc["ib"] = EXIT_LOCK_BUSY
                        precheck_err["ib"] = "IB runtime lock is busy during P3 precheck"
                        return
                    if batch.channel_input_error or any(o.auth_rejected for o in batch.outcomes.values()):
                        precheck_rc["ib"] = EXIT_USAGE_OR_PRECHECK
                        precheck_err["ib"] = "IB initial-setup precheck rejected credentials or inputs"
                        return

                    now = self._now_iso()
                    for host, out in batch.outcomes.items():
                        last_rec = {"script": "initial-setup.py", "returncode": inv.returncode, "evidence": out.evidence_path, "console_log": str(console_log)}
                        if out.disposition == self.ibsw_mod.DISPOSITION_FINISHED:
                            init_ev = {
                                "script": "initial-setup.py",
                                "category": out.category,
                                "config_mode": self.args.config_mode,
                                "evidence": out.evidence_path,
                            }
                            self.store.set_stage_state(
                                host,
                                "initial_setup",
                                self.bs.STATE_FINISHED,
                                reason=out.reason,
                                mode=self.args.config_mode,
                                last=last_rec,
                                completed_target_version=None,
                                verified_component_evidence=init_ev,
                                recheck_required=False,
                                now=now,
                            )
                            self._complete_unconfigured_ib_upgrades(host)
                            if self.inventory.ib_upgrade_components and not self.args.skip_upgrade:
                                ready_for_upg_plan.append(host)
                        elif out.disposition == self.ibsw_mod.DISPOSITION_NOT_READY:
                            self.store.set_stage_state(host, "initial_setup", self.bs.STATE_NOT_READY, reason=out.reason, next_at=self.clock_fn() + NOT_READY_POLL_SECONDS, last=last_rec, now=now)
                        elif out.disposition == self.ibsw_mod.DISPOSITION_MANUAL:
                            self.store.set_stage_state(host, "initial_setup", self.bs.STATE_MANUAL, reason=out.reason, last=last_rec, now=now)
                        else:
                            self.store.set_stage_state(host, "initial_setup", self.bs.STATE_READY, attempts=0, next_at=None, reason=out.reason, last=last_rec, now=now)

                if ready_for_upg_plan and self.vault.switch_password:
                    seq2 = self._next_seq()
                    upg_root = self.ibsw_mod.resolve_upgrade_log_root(self.project_dir)
                    pre_existing_upg_dirs = self._snapshot_upgrade_run_dirs(upg_root)
                    upg_console = upg_root / f"bringup-{self.run_id}-upgrade-plan-{seq2}.console.log"
                    upg_creds = self.ibsw_mod.build_ibsw_upgrade_credentials(
                        switch_password=self.vault.switch_password,
                        scp_password=self.vault.scp_password,
                        jump_passwords=self.vault.jump_passwords,
                    )
                    upg_inv = self._run_child(
                        lambda fd: self.ibsw_mod.build_upgrade_command(
                            http_root=self.http_root,
                            project_dir=self.project_dir,
                            devices=ready_for_upg_plan,
                            apply=False,
                            components=self.inventory.ib_upgrade_components,
                            credentials_fd=fd,
                        ),
                        cwd=self.http_root / "infiniband" / "bringup" / "xdr-upgrade",
                        console_log=upg_console,
                        credentials_payload=upg_creds,
                        stop_event=self.stop_event,
                        register_child=self._register_child,
                    )
                    self._log(f"P3 ib upgrade --plan rc={upg_inv.returncode} log={upg_console}")
                    upg_batch = self.ibsw_mod.classify_upgrade_run(
                        requested_devices=ready_for_upg_plan,
                        returncode=upg_inv.returncode,
                        console_log=upg_console,
                        upgrade_log_root=upg_root,
                        apply=False,
                        started_ns=upg_inv.started_ns,
                        excluded_run_dirs=pre_existing_upg_dirs,
                    )
                    if upg_batch.input_digests:
                        self.input_digests["upgrade"] = dict(upg_batch.input_digests)
                    if upg_batch.lock_busy:
                        precheck_rc["ib"] = EXIT_LOCK_BUSY
                        precheck_err["ib"] = "IB upgrade lock is busy during P3 precheck"
                        return
                    if upg_batch.channel_input_error or any(o.auth_rejected for o in upg_batch.outcomes.values()):
                        precheck_rc["ib"] = EXIT_USAGE_OR_PRECHECK
                        precheck_err["ib"] = "IB upgrade --plan rejected switch password or inputs"
                        return

                    now2 = self._now_iso()
                    for host, uout in upg_batch.outcomes.items():
                        comp_map = uout.extra.get("components") if isinstance(uout.extra, Mapping) else {}
                        comp_map = comp_map if isinstance(comp_map, Mapping) else {}
                        cur_stages = self.store.snapshot()["devices"][host]["stages"]  # type: ignore[index]
                        first_active = next(
                            (
                                c
                                for c in self.inventory.ib_upgrade_components
                                if cur_stages[c]["state"] != self.bs.STATE_FINISHED
                                or cur_stages[c].get("recheck_required")
                            ),
                            self.inventory.ib_upgrade_components[0],
                        )
                        if uout.disposition == self.ibsw_mod.DISPOSITION_MANUAL:
                            self.store.set_stage_state(host, first_active, self.bs.STATE_MANUAL, reason=uout.reason, recheck_required=False, now=now2)
                        elif uout.disposition == self.ibsw_mod.DISPOSITION_NOT_READY:
                            self.store.set_stage_state(host, first_active, self.bs.STATE_NOT_READY, reason=uout.reason, next_at=self.clock_fn() + NOT_READY_POLL_SECONDS, now=now2)
                        elif uout.disposition == self.ibsw_mod.DISPOSITION_FINISHED:
                            for c in ("os", "bios", "cpld"):
                                if c not in self.inventory.ib_upgrade_components:
                                    self.store.set_stage_state(
                                        host,
                                        c,
                                        self.bs.STATE_FINISHED,
                                        reason="not configured in 01-global.yaml",
                                        completed_target_version=None,
                                        verified_component_evidence={"status": "not_configured"},
                                        recheck_required=False,
                                        now=now2,
                                    )
                                else:
                                    tgt_v = self.inventory.ib_upgrade_targets.get(c)
                                    c_info = comp_map.get(c, {})
                                    self.store.set_stage_state(
                                        host,
                                        c,
                                        self.bs.STATE_FINISHED,
                                        reason="already at target",
                                        completed_target_version=tgt_v,
                                        verified_component_evidence=self._build_ib_upgrade_evidence(
                                            c, uout, c_info if isinstance(c_info, Mapping) else None, expected_target=tgt_v
                                        ),
                                        recheck_required=False,
                                        now=now2,
                                    )
                        else:
                            for c in ("os", "bios", "cpld"):
                                if c not in self.inventory.ib_upgrade_components:
                                    self.store.set_stage_state(
                                        host,
                                        c,
                                        self.bs.STATE_FINISHED,
                                        reason="not configured in 01-global.yaml",
                                        completed_target_version=None,
                                        verified_component_evidence={"status": "not_configured"},
                                        recheck_required=False,
                                        now=now2,
                                    )
                                    continue
                                latest_c = self.store.snapshot()["devices"][host]["stages"][c]  # type: ignore[index]
                                if latest_c["state"] == self.bs.STATE_FINISHED and not latest_c.get("recheck_required"):
                                    continue
                                c_info = comp_map.get(c, {})
                                if isinstance(c_info, Mapping) and c_info.get("result") == "AT_TARGET":
                                    tgt_v = self.inventory.ib_upgrade_targets.get(c)
                                    self.store.set_stage_state(
                                        host,
                                        c,
                                        self.bs.STATE_FINISHED,
                                        reason="already at target",
                                        completed_target_version=tgt_v,
                                        verified_component_evidence=self._build_ib_upgrade_evidence(
                                            c, uout, c_info, expected_target=tgt_v
                                        ),
                                        recheck_required=False,
                                        now=now2,
                                    )
                                else:
                                    self.store.set_stage_state(host, c, self.bs.STATE_READY, reason=uout.reason, recheck_required=False, now=now2)
                                    break
                precheck_rc["ib"] = EXIT_OK
            except BaseException as exc:
                self._log(f"P3 ib precheck exception: {type(exc).__name__}: {exc}")
                precheck_rc["ib"] = EXIT_INCOMPLETE_OR_MANUAL
                precheck_err["ib"] = f"IB precheck failed ({type(exc).__name__}): {exc}"

        def _ufm_precheck() -> None:
            try:
                hosts = self.inventory.selected_ufm_hosts
                if not hosts:
                    precheck_rc["ufm"] = EXIT_OK
                    return
                snap_u0 = self.store.snapshot()
                if all(self.bs.is_device_completed(snap_u0["devices"][h]) for h in hosts):  # type: ignore[index]
                    precheck_rc["ufm"] = EXIT_OK
                    return
                assert self.vault.ufm_root_password is not None
                seq = self._next_seq()
                explicit_input, logs_dir = self.ufm_mod.resolve_ufm_input_and_logs(self.http_root, self.project_dir)
                console_log = logs_dir / f"bringup-{self.run_id}-ufm-check-{seq}.console.log"
                creds = self.ufm_mod.build_ufm_credentials(
                    command="check",
                    ufm_root_password=self.vault.ufm_root_password,
                    ufm_factory_password=self.vault.ufm_factory_password,
                    jump_passwords=self.vault.jump_passwords,
                )
                inv = self._run_child(
                    lambda fd: self.ufm_mod.build_ufm_command(
                        http_root=self.http_root,
                        project_dir=self.project_dir,
                        command="check",
                        nodes=hosts,
                        apply=False,
                        credentials_fd=fd,
                        direct_access=self.args.direct_access,
                        ignore_cable_check=self.args.ignore_cable_check,
                        connect_timeout=self.args.connect_timeout,
                        explicit_input_dir=explicit_input,
                    ),
                    cwd=self.http_root / "infiniband" / "bringup" / "ufm-setup-upgrade",
                    console_log=console_log,
                    credentials_payload=creds,
                    stop_event=self.stop_event,
                    register_child=self._register_child,
                )
                self._log(f"P3 ufm check rc={inv.returncode} log={console_log}")
                batch = self.ufm_mod.classify_ufm_config_upgrade_run(
                    requested_nodes=hosts,
                    command="check",
                    returncode=inv.returncode,
                    console_log=console_log,
                    logs_dir=logs_dir,
                    started_ns=inv.started_ns,
                )
                if batch.input_digests:
                    self.input_digests["ufm"] = dict(batch.input_digests)
                if batch.lock_busy:
                    precheck_rc["ufm"] = EXIT_LOCK_BUSY
                    precheck_err["ufm"] = "UFM lock is busy during P3 precheck"
                    return
                if batch.channel_input_error or any(n.config.auth_rejected for n in batch.nodes.values()):
                    precheck_rc["ufm"] = EXIT_USAGE_OR_PRECHECK
                    precheck_err["ufm"] = "UFM check rejected credentials or inputs"
                    return

                self.ufm_ha_subcommand = "skip" if self.args.skip_ha else batch.ha_subcommand
                self.ufm_ha_reason = "skipped (--skip-ha)" if self.args.skip_ha else batch.ha_reason
                now = self._now_iso()
                for host, nres in batch.nodes.items():
                    cur_u = self.store.snapshot()["devices"][host]["stages"]  # type: ignore[index]
                    cfg_settled = (
                        cur_u["config"]["state"] == self.bs.STATE_FINISHED
                        and not cur_u["config"].get("recheck_required")
                    )
                    upg_settled = (
                        cur_u["upgrade"]["state"] == self.bs.STATE_FINISHED
                        and not cur_u["upgrade"].get("recheck_required")
                    )
                    cfg = nres.config
                    upg = nres.upgrade
                    if not cfg_settled:
                        if cfg.disposition == self.ufm_mod.DISPOSITION_NOT_READY:
                            self.store.set_stage_state(host, "config", self.bs.STATE_NOT_READY, reason=cfg.reason, next_at=self.clock_fn() + NOT_READY_POLL_SECONDS, now=now)
                            continue
                        if cfg.disposition == self.ufm_mod.DISPOSITION_MANUAL:
                            self.store.set_stage_state(host, "config", self.bs.STATE_MANUAL, reason=cfg.reason, now=now)
                            continue
                        if cfg.disposition == self.ufm_mod.DISPOSITION_READY:
                            self.store.set_stage_state(host, "config", self.bs.STATE_READY, attempts=0, next_at=None, reason=cfg.reason, now=now)
                            continue
                        self.store.set_stage_state(
                            host,
                            "config",
                            self.bs.STATE_FINISHED,
                            reason=cfg.reason,
                            completed_target_version=None,
                            verified_component_evidence={
                                "script": "ufm-setup-upgrade.py",
                                "stage": "config",
                                "category": cfg.category,
                                "evidence": cfg.evidence_path,
                            },
                            recheck_required=False,
                            now=now,
                        )
                    if not upg_settled:
                        if self.args.skip_upgrade or upg.disposition == self.ufm_mod.DISPOSITION_FINISHED:
                            note = "skipped (--skip-upgrade)" if self.args.skip_upgrade else upg.reason
                            ufm_ver = None if self.args.skip_upgrade else self.inventory.ufm_upgrade_target
                            ufm_ev = (
                                {"status": "skipped"}
                                if self.args.skip_upgrade
                                else {
                                    "script": "ufm-setup-upgrade.py",
                                    "stage": "upgrade",
                                    "category": upg.category,
                                    "target": ufm_ver or "",
                                    "evidence": upg.evidence_path,
                                }
                            )
                            self.store.set_stage_state(
                                host,
                                "upgrade",
                                self.bs.STATE_FINISHED,
                                reason=note,
                                completed_target_version=ufm_ver,
                                verified_component_evidence=ufm_ev,
                                recheck_required=False,
                                now=now,
                            )
                        elif upg.disposition == self.ufm_mod.DISPOSITION_MANUAL:
                            self.store.set_stage_state(host, "upgrade", self.bs.STATE_MANUAL, reason=upg.reason, recheck_required=False, now=now)
                        else:
                            self.store.set_stage_state(host, "upgrade", self.bs.STATE_READY, attempts=0, next_at=None, reason=upg.reason, recheck_required=False, now=now)

                snap = self.store.snapshot()
                if snap["ufm_cluster"]["mode"] == "ha":  # type: ignore[index]
                    ufm_pair = [
                        h for h, e in snap["devices"].items()  # type: ignore[union-attr]
                        if e["family"] == "ufm"
                    ]
                    both_pre_ha_done = len(ufm_pair) == 2 and all(
                        snap["devices"][h]["stages"]["config"]["state"] == self.bs.STATE_FINISHED  # type: ignore[index]
                        and snap["devices"][h]["stages"]["upgrade"]["state"] == self.bs.STATE_FINISHED  # type: ignore[index]
                        for h in ufm_pair
                    )
                    ha_ready = self.store.ready_devices("ufm", "ha", now=now)
                    ha_recheck = [
                        h for h in ufm_pair
                        if snap["devices"][h]["stages"]["ha"]["state"] == self.bs.STATE_FINISHED  # type: ignore[index]
                        and snap["devices"][h]["stages"]["ha"].get("recheck_required")  # type: ignore[index]
                    ]
                    if len(ha_ready) == 2:
                        if self.ufm_ha_subcommand == "skip":
                            for h in ha_ready:
                                self.store.set_stage_state(
                                    h,
                                    "ha",
                                    self.bs.STATE_FINISHED,
                                    reason=self.ufm_ha_reason or "HA skipped",
                                    verified_component_evidence={"script": "ufm-setup-upgrade.py", "stage": "ha", "subcommand": "skip"},
                                    recheck_required=False,
                                    now=now,
                                )
                        elif self.ufm_ha_subcommand == "manual":
                            for h in ha_ready:
                                self.store.set_stage_state(h, "ha", self.bs.STATE_MANUAL, reason=self.ufm_ha_reason or "existing HA requires manual review", recheck_required=False, now=now)
                    elif both_pre_ha_done and ha_recheck:
                        if self.ufm_ha_subcommand in {"skip", "ha-post-config"}:
                            for h in ufm_pair:
                                self.store.set_stage_state(
                                    h,
                                    "ha",
                                    self.bs.STATE_FINISHED,
                                    reason=self.ufm_ha_reason or "HA verified",
                                    verified_component_evidence={
                                        "script": "ufm-setup-upgrade.py",
                                        "stage": "ha",
                                        "subcommand": self.ufm_ha_subcommand,
                                        "evidence": batch.evidence_path,
                                    },
                                    recheck_required=False,
                                    now=now,
                                )
                        elif self.ufm_ha_subcommand == "manual":
                            for h in ufm_pair:
                                self.store.set_stage_state(h, "ha", self.bs.STATE_MANUAL, reason=self.ufm_ha_reason or "existing HA requires manual review", recheck_required=False, now=now)
                        else:
                            for h in ufm_pair:
                                self.store.set_stage_state(h, "ha", self.bs.STATE_READY, reason=self.ufm_ha_reason or "HA setup required", recheck_required=False, now=now)
                precheck_rc["ufm"] = EXIT_OK
            except BaseException as exc:
                self._log(f"P3 ufm precheck exception: {type(exc).__name__}: {exc}")
                precheck_rc["ufm"] = EXIT_INCOMPLETE_OR_MANUAL
                precheck_err["ufm"] = f"UFM precheck failed ({type(exc).__name__}): {exc}"

        t_ib = threading.Thread(target=_ib_precheck, name="p3-ib")
        t_ufm = threading.Thread(target=_ufm_precheck, name="p3-ufm")
        t_ib.start()
        t_ufm.start()
        t_ib.join()
        t_ufm.join()

        for chan in ("ib", "ufm"):
            if precheck_rc[chan] == EXIT_LOCK_BUSY:
                print(f"ALREADY_RUNNING: {precheck_err[chan]}", file=sys.stderr)
                return EXIT_LOCK_BUSY
        for chan in ("ib", "ufm"):
            if precheck_rc[chan] != EXIT_OK:
                err_msg = precheck_err.get(chan) or f"{chan.upper()} precheck did not complete"
                print(f"ERROR: {err_msg}", file=sys.stderr)
                return precheck_rc[chan] if precheck_rc[chan] > 0 else EXIT_INCOMPLETE_OR_MANUAL

        self._write_and_print_plan()
        return EXIT_OK

    def _write_and_print_plan(self) -> None:
        assert self.store is not None
        snap = self.store.snapshot()
        plan_doc = {
            "schema_version": 1,
            "project": self.project_dir.name,
            "project_dir": str(self.project_dir),
            "run_id": self.run_id,
            "generated_at": self._now_iso(),
            "config_mode": self.args.config_mode,
            "watch": bool(self.args.watch),
            "ufm_cluster": snap["ufm_cluster"],
            "ufm_ha_subcommand": self.ufm_ha_subcommand,
            "devices": {
                h: entry
                for h, entry in snap["devices"].items()  # type: ignore[union-attr]
                if entry.get("in_scope", True)
            },
        }
        self.fs_atomic.atomic_write_json(self.run_dir / "plan.json", plan_doc, mode=0o600)
        if self.args.json_output and self.args.plan:
            print(json.dumps(plan_doc, ensure_ascii=False, indent=2))
            return

        out = sys.stderr if self.args.json_output else sys.stdout
        print(f"================ Bringup Execution Plan ({self.project_dir.name} / {self.run_id}) ================", file=out)
        print(f"Config mode: {self.args.config_mode} | Watch: {'on' if self.args.watch else 'off (single round)'}", file=out)
        for host, entry in plan_doc["devices"].items():  # type: ignore[union-attr]
            fam = entry["family"]
            addr = self.inventory.addresses.get(host, "-")
            cols = [f"{s}:{entry['stages'][s]['state']}" for s in self.bs.FAMILY_STAGES[fam]]
            print(f"  {host:22s} ({addr:15s}) [{fam:3s}] " + "  ".join(cols), file=out)

    def _apply_stage_outcome(self, host: str, stage: str, outcome, *, console_log: Path, script_name: str, returncode: int) -> bool:
        """Persist one stage outcome; return True iff an immediate Y21-1 short retry should run."""
        assert self.store is not None
        now_epoch = self.clock_fn()
        now = self.bs.utc_now_iso(now_epoch)
        last_rec = {
            "script": script_name,
            "returncode": returncode,
            "category": outcome.category,
            "evidence": outcome.evidence_path,
            "console_log": str(console_log),
        }
        disp = outcome.disposition
        key = (host, stage)

        if disp == self.ibsw_mod.DISPOSITION_FINISHED:
            mode_arg = self.args.config_mode if stage == "initial_setup" else None
            completed_ver: str | None = None
            comp_ev: dict[str, object]
            if stage in {"os", "bios", "cpld"}:
                completed_ver = self.inventory.ib_upgrade_targets.get(stage)
                comp_map = (
                    outcome.extra.get("components")
                    if isinstance(getattr(outcome, "extra", None), Mapping)
                    else None
                )
                c_entry = comp_map.get(stage) if isinstance(comp_map, Mapping) else None
                comp_ev = self._build_ib_upgrade_evidence(
                    stage,
                    outcome,
                    c_entry if isinstance(c_entry, Mapping) else None,
                    expected_target=completed_ver,
                )
            elif stage == "upgrade":
                completed_ver = None if self.args.skip_upgrade else self.inventory.ufm_upgrade_target
                comp_ev = {
                    "script": script_name,
                    "stage": stage,
                    "category": outcome.category,
                    "target": completed_ver or "",
                    "evidence": outcome.evidence_path,
                }
            else:
                comp_ev = {
                    "script": script_name,
                    "stage": stage,
                    "category": outcome.category,
                    "evidence": outcome.evidence_path,
                }
            self.store.set_stage_state(
                host,
                stage,
                self.bs.STATE_FINISHED,
                reason=outcome.reason,
                mode=mode_arg,
                last=last_rec,
                completed_target_version=completed_ver,
                verified_component_evidence=comp_ev,
                recheck_required=False,
                now=now,
            )
            if stage == "initial_setup":
                self._complete_unconfigured_ib_upgrades(host)
            return False

        if disp == self.ibsw_mod.DISPOSITION_READY:
            self.store.set_stage_state(host, stage, self.bs.STATE_READY, next_at=None, reason=outcome.reason, last=last_rec, now=now)
            return False

        if disp == self.ibsw_mod.DISPOSITION_DEFERRED:
            if not self.args.watch and self.short_retries_used.get(key, 0) < 1:
                self.short_retries_used[key] = self.short_retries_used.get(key, 0) + 1
                self.store.set_stage_state(host, stage, self.bs.STATE_READY, next_at=None, reason=outcome.reason, last=last_rec, now=now)
                return True
            self.store.set_stage_state(host, stage, self.bs.STATE_READY, next_at=now_epoch + LOCK_BUSY_DEFER_SECONDS, reason=outcome.reason, last=last_rec, now=now)
            return False

        if disp == self.ibsw_mod.DISPOSITION_NOT_READY:
            self.store.set_stage_state(host, stage, self.bs.STATE_NOT_READY, next_at=now_epoch + NOT_READY_POLL_SECONDS, reason=outcome.reason, last=last_rec, now=now)
            return False

        if disp == self.ibsw_mod.DISPOSITION_RETRYABLE and not outcome.auth_rejected:
            snap = self.store.snapshot()
            prev_attempts = int(snap["devices"][host]["stages"][stage]["attempts"])  # type: ignore[index]
            new_attempts = prev_attempts + 1
            if new_attempts > self.bs.MAX_STAGE_ATTEMPTS:
                self.store.set_stage_state(host, stage, self.bs.STATE_MANUAL, attempts=new_attempts, reason=f"max retries exceeded: {outcome.reason}", last=last_rec, now=now)
                return False
            if not self.args.watch and self.short_retries_used.get(key, 0) < 1:
                self.short_retries_used[key] = self.short_retries_used.get(key, 0) + 1
                self.store.set_stage_state(host, stage, self.bs.STATE_READY, attempts=new_attempts, next_at=None, reason=outcome.reason, last=last_rec, now=now)
                return True
            backoff_idx = min(new_attempts - 1, len(self.bs.RETRY_BACKOFF_MINUTES) - 1)
            backoff_sec = self.bs.RETRY_BACKOFF_MINUTES[backoff_idx] * 60
            self.store.set_stage_state(host, stage, self.bs.STATE_READY, attempts=new_attempts, next_at=now_epoch + backoff_sec, reason=outcome.reason, last=last_rec, now=now)
            return False

        self.store.set_stage_state(host, stage, self.bs.STATE_MANUAL, reason=outcome.reason, last=last_rec, now=now)
        return False

    def _halt_channel_on_input_error(self, family: str, stage: str, log_path: Path) -> None:
        assert self.store is not None
        self.channel_input_error = True
        now = self._now_iso()
        snap = self.store.snapshot()
        for host, entry in snap["devices"].items():  # type: ignore[union-attr]
            if entry["family"] != family or not entry.get("in_scope", True):
                continue
            if self.bs.is_device_terminal(entry):
                continue
            for sname in self.bs.FAMILY_STAGES[family]:
                if entry["stages"][sname]["state"] != self.bs.STATE_FINISHED:
                    self.store.set_stage_state(
                        host, sname, self.bs.STATE_MANUAL,
                        reason=f"channel stopped due to {stage} input error (log: {log_path})",
                        now=now,
                    )
                    break

    def _run_ib_round(self) -> None:
        assert self.store is not None
        if not self.inventory.selected_ib_hosts or self.stop_event.is_set():
            return

        # 1. initial_setup stage (with at most 1 short retry in single-round mode).
        for _attempt in range(2):
            if self.stop_event.is_set():
                return
            ready = self.store.ready_devices("ib", "initial_setup", now=self.clock_fn())
            if not ready:
                break
            seq = self._next_seq()
            log_dir = self.ibsw_mod.resolve_ibsw_log_dir(self.http_root, self.project_dir)
            report_path = log_dir / f"bringup-{self.run_id}-initial_setup-{seq}.report.txt"
            console_log = log_dir / f"bringup-{self.run_id}-initial_setup-{seq}.console.log"
            creds = self.ibsw_mod.build_ibsw_initial_setup_credentials(
                ib_target_password=self.vault.ib_target_password,
                nvos_initial_password=self.vault.nvos_initial_password,
                jump_passwords=self.vault.jump_passwords,
            )
            inv = None
            with _hold_manual_operation_locks(self.project_dir, ready) as (acquired, busy):
                for h in acquired:
                    self.store.set_stage_state(h, "initial_setup", self.bs.STATE_IN_PROGRESS, reason="running initial-setup", now=self._now_iso())
                if acquired:
                    inv = self._run_child(
                        lambda fd, _devs=acquired: self.ibsw_mod.build_initial_setup_command(
                            http_root=self.http_root,
                            project_dir=self.project_dir,
                            devices=_devs,
                            apply=True,
                            config_mode=self.args.config_mode,
                            report_path=report_path,
                            credentials_fd=fd,
                            direct_access=self.args.direct_access,
                            ignore_cable_check=self.args.ignore_cable_check,
                            connect_timeout=self.args.connect_timeout,
                        ),
                        cwd=self.http_root / "infiniband" / "bringup" / "xdr-initial-setup",
                        console_log=console_log,
                        credentials_payload=creds if creds else None,
                        stop_event=self.stop_event,
                        register_child=self._register_child,
                    )
            busy_retries = [
                self._apply_stage_outcome(
                    b_host,
                    "initial_setup",
                    self.ibsw_mod.DeviceStageOutcome(
                        hostname=b_host,
                        disposition=self.ibsw_mod.DISPOSITION_DEFERRED,
                        reason="deferred: device locked by manual ZTP operation (.manual-operation-locks)",
                        category="MANUAL_OPERATION_LOCK_BUSY",
                    ),
                    console_log=console_log,
                    script_name="initial-setup.py",
                    returncode=EXIT_LOCK_BUSY,
                )
                for b_host in busy
            ]
            short_retry = any(busy_retries)
            if inv is not None:
                self._log(f"E ib initial_setup apply rc={inv.returncode} devices={acquired} log={console_log}")
                batch = self.ibsw_mod.classify_initial_setup_run(
                    requested_devices=acquired,
                    returncode=inv.returncode,
                    console_log=console_log,
                    report_path=report_path,
                    apply=True,
                    config_mode=self.args.config_mode,
                    started_ns=inv.started_ns,
                )
                if batch.channel_input_error and not self.stop_event.is_set():
                    self._halt_channel_on_input_error("ib", "initial_setup", console_log)
                    return
                if any(
                    [
                        self._apply_stage_outcome(
                            h,
                            "initial_setup",
                            out,
                            console_log=console_log,
                            script_name="initial-setup.py",
                            returncode=inv.returncode,
                        )
                        for h, out in batch.outcomes.items()
                    ]
                ):
                    short_retry = True
            if short_retry and not self.stop_event.is_set():
                self.sleep_fn(self.short_retry_seconds)
            else:
                break

        # 2. Sequential upgrade components: os -> bios -> cpld.
        for comp in ("os", "bios", "cpld"):
            if self.stop_event.is_set():
                return
            for h in self.inventory.selected_ib_hosts:
                self._complete_unconfigured_ib_upgrades(h)
            if self.args.skip_upgrade or comp not in self.inventory.ib_upgrade_components:
                continue
            for _attempt in range(2):
                if self.stop_event.is_set():
                    return
                ready_comp = self.store.ready_devices("ib", comp, now=self.clock_fn())
                if not ready_comp:
                    break
                assert self.vault.switch_password is not None
                seq = self._next_seq()
                upg_root = self.ibsw_mod.resolve_upgrade_log_root(self.project_dir)
                pre_existing_upg_dirs = self._snapshot_upgrade_run_dirs(upg_root)
                console_log = upg_root / f"bringup-{self.run_id}-{comp}-{seq}.console.log"
                upg_creds = self.ibsw_mod.build_ibsw_upgrade_credentials(
                    switch_password=self.vault.switch_password,
                    scp_password=self.vault.scp_password,
                    jump_passwords=self.vault.jump_passwords,
                )
                inv = None
                with _hold_manual_operation_locks(self.project_dir, ready_comp) as (acquired_comp, busy_comp):
                    for h in acquired_comp:
                        self.store.set_stage_state(h, comp, self.bs.STATE_IN_PROGRESS, reason=f"upgrading {comp}", now=self._now_iso())
                    if acquired_comp:
                        inv = self._run_child(
                            lambda fd, _c=comp, _devs=acquired_comp: self.ibsw_mod.build_upgrade_command(
                                http_root=self.http_root,
                                project_dir=self.project_dir,
                                devices=_devs,
                                apply=True,
                                component=_c,
                                credentials_fd=fd,
                            ),
                            cwd=self.http_root / "infiniband" / "bringup" / "xdr-upgrade",
                            console_log=console_log,
                            credentials_payload=upg_creds,
                            stop_event=self.stop_event,
                            register_child=self._register_child,
                        )
                busy_comp_retries = [
                    self._apply_stage_outcome(
                        b_host,
                        comp,
                        self.ibsw_mod.DeviceStageOutcome(
                            hostname=b_host,
                            disposition=self.ibsw_mod.DISPOSITION_DEFERRED,
                            reason="deferred: device locked by manual ZTP operation (.manual-operation-locks)",
                            category="MANUAL_OPERATION_LOCK_BUSY",
                        ),
                        console_log=console_log,
                        script_name="upgrade.py",
                        returncode=EXIT_LOCK_BUSY,
                    )
                    for b_host in busy_comp
                ]
                short_retry = any(busy_comp_retries)
                if inv is not None:
                    self._log(f"E ib upgrade --{comp} rc={inv.returncode} devices={acquired_comp} log={console_log}")
                    batch = self.ibsw_mod.classify_upgrade_run(
                        requested_devices=acquired_comp,
                        returncode=inv.returncode,
                        console_log=console_log,
                        upgrade_log_root=upg_root,
                        apply=True,
                        component=comp,
                        started_ns=inv.started_ns,
                        excluded_run_dirs=pre_existing_upg_dirs,
                        expected_target_version=self.inventory.ib_upgrade_targets.get(comp),
                    )
                    if batch.channel_input_error and not self.stop_event.is_set():
                        self._halt_channel_on_input_error("ib", comp, console_log)
                        return
                    if any(
                        [
                            self._apply_stage_outcome(
                                h,
                                comp,
                                out,
                                console_log=console_log,
                                script_name="upgrade.py",
                                returncode=inv.returncode,
                            )
                            for h, out in batch.outcomes.items()
                        ]
                    ):
                        short_retry = True
                if short_retry and not self.stop_event.is_set():
                    self.sleep_fn(self.short_retry_seconds)
                else:
                    break

    def _run_ufm_round(self) -> None:
        assert self.store is not None
        if not self.inventory.selected_ufm_hosts or self.stop_event.is_set():
            return
        assert self.vault.ufm_root_password is not None
        explicit_input, logs_dir = self.ufm_mod.resolve_ufm_input_and_logs(self.http_root, self.project_dir)

        # 1. config + upgrade via config-upgrade
        for _attempt in range(2):
            if self.stop_event.is_set():
                return
            now_val = self.clock_fn()
            cfg_ready = self.store.ready_devices("ufm", "config", now=now_val)
            upg_ready = [] if self.args.skip_upgrade else self.store.ready_devices("ufm", "upgrade", now=now_val)
            batch_nodes = list(dict.fromkeys([*cfg_ready, *upg_ready]))
            if not batch_nodes:
                break
            seq = self._next_seq()
            console_log = logs_dir / f"bringup-{self.run_id}-ufm-config-upgrade-{seq}.console.log"
            for h in batch_nodes:
                active_st = "config" if h in cfg_ready else "upgrade"
                self.store.set_stage_state(h, active_st, self.bs.STATE_IN_PROGRESS, reason="running config-upgrade", now=self._now_iso())
            creds = self.ufm_mod.build_ufm_credentials(
                command="config-upgrade",
                ufm_root_password=self.vault.ufm_root_password,
                ufm_factory_password=self.vault.ufm_factory_password,
                jump_passwords=self.vault.jump_passwords,
            )
            inv = self._run_child(
                lambda fd: self.ufm_mod.build_ufm_command(
                    http_root=self.http_root,
                    project_dir=self.project_dir,
                    command="config-upgrade",
                    nodes=batch_nodes,
                    apply=True,
                    credentials_fd=fd,
                    direct_access=self.args.direct_access,
                    ignore_cable_check=self.args.ignore_cable_check,
                    connect_timeout=self.args.connect_timeout,
                    explicit_input_dir=explicit_input,
                ),
                cwd=self.http_root / "infiniband" / "bringup" / "ufm-setup-upgrade",
                console_log=console_log,
                credentials_payload=creds,
                stop_event=self.stop_event,
                register_child=self._register_child,
            )
            self._log(f"E ufm config-upgrade rc={inv.returncode} nodes={batch_nodes} log={console_log}")
            batch = self.ufm_mod.classify_ufm_config_upgrade_run(
                requested_nodes=batch_nodes,
                command="config-upgrade",
                returncode=inv.returncode,
                console_log=console_log,
                logs_dir=logs_dir,
                started_ns=inv.started_ns,
            )
            if batch.channel_input_error and not self.stop_event.is_set():
                self._halt_channel_on_input_error("ufm", "config-upgrade", console_log)
                return
            short_retry = False
            for h, nres in batch.nodes.items():
                if h in cfg_ready:
                    if self._apply_stage_outcome(h, "config", nres.config, console_log=console_log, script_name="ufm-setup-upgrade.py", returncode=inv.returncode):
                        short_retry = True
                        continue
                snap_h = self.store.snapshot()["devices"][h]["stages"]  # type: ignore[index]
                if snap_h["config"]["state"] == self.bs.STATE_FINISHED:
                    if self.args.skip_upgrade:
                        self.store.set_stage_state(
                            h,
                            "upgrade",
                            self.bs.STATE_FINISHED,
                            reason="skipped (--skip-upgrade)",
                            completed_target_version=None,
                            verified_component_evidence={"status": "skipped"},
                            recheck_required=False,
                            now=self._now_iso(),
                        )
                    elif self._apply_stage_outcome(h, "upgrade", nres.upgrade, console_log=console_log, script_name="ufm-setup-upgrade.py", returncode=inv.returncode):
                        short_retry = True
            if short_retry and not self.stop_event.is_set():
                self.sleep_fn(self.short_retry_seconds)
            else:
                break

        # 2. Paired 2-node HA stage (single-node UFM already has ha=finished)
        snap = self.store.snapshot()
        if snap["ufm_cluster"]["mode"] != "ha" or self.stop_event.is_set():  # type: ignore[index]
            return
        for _attempt in range(2):
            if self.stop_event.is_set():
                return
            ha_ready = self.store.ready_devices("ufm", "ha", now=self.clock_fn())
            if len(ha_ready) < 2:
                break
            if self.args.skip_ha or self.ufm_ha_subcommand == "skip":
                for h in ha_ready:
                    self.store.set_stage_state(
                        h,
                        "ha",
                        self.bs.STATE_FINISHED,
                        reason=self.ufm_ha_reason or "HA skipped",
                        verified_component_evidence={"script": "ufm-setup-upgrade.py", "stage": "ha", "subcommand": "skip"},
                        recheck_required=False,
                        now=self._now_iso(),
                    )
                break
            if self.ufm_ha_subcommand == "manual":
                for h in ha_ready:
                    self.store.set_stage_state(h, "ha", self.bs.STATE_MANUAL, reason=self.ufm_ha_reason or "existing HA requires manual review", recheck_required=False, now=self._now_iso())
                break
            subcmd = self.ufm_ha_subcommand
            seq = self._next_seq()
            console_log = logs_dir / f"bringup-{self.run_id}-ufm-{subcmd}-{seq}.console.log"
            for h in ha_ready:
                self.store.set_stage_state(h, "ha", self.bs.STATE_IN_PROGRESS, reason=f"running {subcmd}", now=self._now_iso())
            ha_creds = self.ufm_mod.build_ufm_credentials(
                command=subcmd,
                ufm_root_password=self.vault.ufm_root_password,
                jump_passwords=self.vault.jump_passwords,
            )
            inv = self._run_child(
                lambda fd: self.ufm_mod.build_ufm_command(
                    http_root=self.http_root,
                    project_dir=self.project_dir,
                    command=subcmd,
                    apply=True,
                    credentials_fd=fd,
                    direct_access=self.args.direct_access,
                    ignore_cable_check=self.args.ignore_cable_check,
                    connect_timeout=self.args.connect_timeout,
                    explicit_input_dir=explicit_input,
                ),
                cwd=self.http_root / "infiniband" / "bringup" / "ufm-setup-upgrade",
                console_log=console_log,
                credentials_payload=ha_creds,
                stop_event=self.stop_event,
                register_child=self._register_child,
            )
            self._log(f"E ufm {subcmd} rc={inv.returncode} nodes={ha_ready} log={console_log}")
            ha_batch = self.ufm_mod.classify_ufm_ha_run(
                requested_nodes=ha_ready,
                subcommand=subcmd,
                returncode=inv.returncode,
                console_log=console_log,
                logs_dir=logs_dir,
                started_ns=inv.started_ns,
            )
            if ha_batch.channel_input_error and not self.stop_event.is_set():
                self._halt_channel_on_input_error("ufm", "ha", console_log)
                return
            short_retry = any(
                [
                    self._apply_stage_outcome(
                        h,
                        "ha",
                        out,
                        console_log=console_log,
                        script_name="ufm-setup-upgrade.py",
                        returncode=inv.returncode,
                    )
                    for h, out in ha_batch.outcomes.items()
                ]
            )
            if short_retry and not self.stop_event.is_set():
                self.sleep_fn(self.short_retry_seconds)
            else:
                break

    def _run_collection_round(self) -> None:
        assert self.store is not None
        for _attempt in range(2):
            if self.stop_event.is_set():
                return
            now_val = self.clock_fn()
            snap_col = self.store.snapshot()
            recheck_col_hosts: list[str] = []
            for h, e in snap_col["devices"].items():  # type: ignore[union-attr]
                if not e.get("in_scope", True):
                    continue
                fam = str(e["family"])
                priors = self.bs.FAMILY_STAGES[fam][:-1]
                st_map = e["stages"]
                if (
                    all(
                        st_map[p]["state"] == self.bs.STATE_FINISHED
                        and not st_map[p].get("recheck_required")
                        for p in priors
                    )
                    and st_map["collect"]["state"] == self.bs.STATE_FINISHED
                    and st_map["collect"].get("recheck_required")
                ):
                    recheck_col_hosts.append(h)

            ready_hosts = list(
                dict.fromkeys(
                    [
                        *self.store.ready_devices("ib", "collect", now=now_val),
                        *self.store.ready_devices("ufm", "collect", now=now_val),
                        *recheck_col_hosts,
                    ]
                )
            )
            if not ready_hosts:
                break
            seq = self._next_seq()
            console_log = self.run_dir / f"bringup-{self.run_id}-collect-{seq}.console.log"
            for h in ready_hosts:
                self.store.set_stage_state(h, "collect", self.bs.STATE_IN_PROGRESS, reason="running cron.sh collection", now=self._now_iso())
            can_pass_fd = (
                bool(self.vault.switch_password)
                and os.environ.get("HTTP_ZTP_RUNTIME_BACKEND") != "supervisor"
                and not os.environ.get("HTTP_ZTP_ASKPASS_TMPDIR")
            )
            col_creds = {"switch_password": self.vault.switch_password} if can_pass_fd else None
            inv = self._run_child(
                lambda fd: self.ibsw_mod.build_collect_command(
                    http_root=self.http_root,
                    devices=ready_hosts,
                    wait_lock_seconds=1800,
                    credentials_fd=fd,
                ),
                cwd=self.http_root / "infiniband" / "monitor",
                console_log=console_log,
                credentials_payload=col_creds,
                stop_event=self.stop_event,
                register_child=self._register_child,
            )
            self._log(f"C cron.sh collect rc={inv.returncode} devices={ready_hosts} log={console_log}")
            col_batch = self.ibsw_mod.classify_collection_run(
                requested_devices=ready_hosts,
                returncode=inv.returncode,
                console_log=console_log,
            )
            short_retry = any(
                [
                    self._apply_stage_outcome(
                        h,
                        "collect",
                        out,
                        console_log=console_log,
                        script_name="cron.sh",
                        returncode=inv.returncode,
                    )
                    for h, out in col_batch.outcomes.items()
                ]
            )
            if short_retry and not self.stop_event.is_set():
                self.sleep_fn(self.short_retry_seconds)
            else:
                break

    def _probe_due_not_ready(self) -> None:
        """In --watch mode, re-probe due not-ready initial stages via read-only checks."""
        assert self.store is not None
        snap = self.store.snapshot()
        now_val = self.clock_fn()
        ib_due = [
            h for h, e in snap["devices"].items()  # type: ignore[union-attr]
            if e["family"] == "ib" and e.get("in_scope", True)
            and e["stages"]["initial_setup"]["state"] == self.bs.STATE_NOT_READY
            and (e["stages"]["initial_setup"].get("next_at") is None or self.bs._parse_timestamp_epoch(e["stages"]["initial_setup"]["next_at"]) <= now_val)
        ]
        if ib_due:
            seq = self._next_seq()
            log_dir = self.ibsw_mod.resolve_ibsw_log_dir(self.http_root, self.project_dir)
            rep = log_dir / f"bringup-{self.run_id}-watch-ib-{seq}.report.txt"
            clog = log_dir / f"bringup-{self.run_id}-watch-ib-{seq}.console.log"
            creds = self.ibsw_mod.build_ibsw_initial_setup_credentials(
                ib_target_password=self.vault.ib_target_password,
                nvos_initial_password=self.vault.nvos_initial_password,
                jump_passwords=self.vault.jump_passwords,
            )
            inv = self._run_child(
                lambda fd: self.ibsw_mod.build_initial_setup_command(
                    http_root=self.http_root, project_dir=self.project_dir, devices=ib_due,
                    apply=False, config_mode=self.args.config_mode, report_path=rep, credentials_fd=fd,
                ),
                cwd=self.http_root / "infiniband" / "bringup" / "xdr-initial-setup",
                console_log=clog, credentials_payload=creds if creds else None,
                stop_event=self.stop_event, register_child=self._register_child,
            )
            batch = self.ibsw_mod.classify_initial_setup_run(
                requested_devices=ib_due, returncode=inv.returncode, console_log=clog,
                report_path=rep, apply=False, config_mode=self.args.config_mode, started_ns=inv.started_ns,
            )
            for h, out in batch.outcomes.items():
                self._apply_stage_outcome(h, "initial_setup", out, console_log=clog, script_name="initial-setup.py", returncode=inv.returncode)

        ufm_due = [
            h for h, e in snap["devices"].items()  # type: ignore[union-attr]
            if e["family"] == "ufm" and e.get("in_scope", True)
            and e["stages"]["config"]["state"] == self.bs.STATE_NOT_READY
            and (e["stages"]["config"].get("next_at") is None or self.bs._parse_timestamp_epoch(e["stages"]["config"]["next_at"]) <= now_val)
        ]
        if ufm_due and self.vault.ufm_root_password:
            seq = self._next_seq()
            exp_in, ldir = self.ufm_mod.resolve_ufm_input_and_logs(self.http_root, self.project_dir)
            clog = ldir / f"bringup-{self.run_id}-watch-ufm-{seq}.console.log"
            creds = self.ufm_mod.build_ufm_credentials(
                command="check", ufm_root_password=self.vault.ufm_root_password,
                ufm_factory_password=self.vault.ufm_factory_password, jump_passwords=self.vault.jump_passwords,
            )
            inv = self._run_child(
                lambda fd: self.ufm_mod.build_ufm_command(
                    http_root=self.http_root, project_dir=self.project_dir, command="check",
                    nodes=ufm_due, apply=False, credentials_fd=fd, explicit_input_dir=exp_in,
                ),
                cwd=self.http_root / "infiniband" / "bringup" / "ufm-setup-upgrade",
                console_log=clog, credentials_payload=creds,
                stop_event=self.stop_event, register_child=self._register_child,
            )
            ub = self.ufm_mod.classify_ufm_config_upgrade_run(
                requested_nodes=ufm_due, command="check", returncode=inv.returncode,
                console_log=clog, logs_dir=ldir, started_ns=inv.started_ns,
            )
            for h, nres in ub.nodes.items():
                self._apply_stage_outcome(h, "config", nres.config, console_log=clog, script_name="ufm-setup-upgrade.py", returncode=inv.returncode)

    def _earliest_next_wake(self) -> float | None:
        assert self.store is not None
        snap = self.store.snapshot()
        earliest: float | None = None
        for entry in snap["devices"].values():  # type: ignore[union-attr]
            if not entry.get("in_scope", True) or self.bs.is_device_terminal(entry):
                continue
            for st in entry["stages"].values():
                if st["state"] in {self.bs.STATE_READY, self.bs.STATE_NOT_READY} and st.get("next_at"):
                    ep = self.bs._parse_timestamp_epoch(st["next_at"])
                    if earliest is None or ep < earliest:
                        earliest = ep
        return earliest

    def _mark_channel_exception_manual(self, family: str, exc: BaseException) -> None:
        assert self.store is not None
        self.channel_input_error = True
        msg = f"{family.upper()} execution thread error ({type(exc).__name__}): {exc}"
        self._log(msg)
        print(f"ERROR: {msg}", file=sys.stderr)
        now = self._now_iso()
        snap = self.store.snapshot()
        for host, entry in snap["devices"].items():  # type: ignore[union-attr]
            if entry["family"] != family or not entry.get("in_scope", True) or self.bs.is_device_terminal(entry):
                continue
            for sname in self.bs.FAMILY_STAGES[family]:
                if entry["stages"][sname]["state"] != self.bs.STATE_FINISHED:
                    self.store.set_stage_state(host, sname, self.bs.STATE_MANUAL, reason=msg, now=now)
                    break

    def execute(self) -> int:
        assert self.store is not None
        self.store.enable_persistence()
        rounds = 0

        def _safe_ib_round() -> None:
            try:
                self._run_ib_round()
            except BaseException as exc:
                self._mark_channel_exception_manual("ib", exc)

        def _safe_ufm_round() -> None:
            try:
                self._run_ufm_round()
            except BaseException as exc:
                self._mark_channel_exception_manual("ufm", exc)

        while True:
            rounds += 1
            t_ib = threading.Thread(target=_safe_ib_round, name=f"e-ib-{rounds}")
            t_ufm = threading.Thread(target=_safe_ufm_round, name=f"e-ufm-{rounds}")
            t_ib.start()
            t_ufm.start()
            t_ib.join()
            t_ufm.join()
            if not self.stop_event.is_set():
                try:
                    self._run_collection_round()
                except BaseException as exc:
                    self.channel_input_error = True
                    msg = f"collection round error ({type(exc).__name__}): {exc}"
                    self._log(msg)
                    print(f"ERROR: {msg}", file=sys.stderr)

            if not self.args.watch or self.stop_event.is_set() or rounds >= self.max_watch_rounds:
                break
            if self.bs.is_all_terminal(self.store.snapshot()):
                break
            wake_at = self._earliest_next_wake()
            now_val = self.clock_fn()
            if wake_at is not None and wake_at > now_val:
                self.sleep_fn(wake_at - now_val)
            if self.stop_event.is_set():
                break
            try:
                self._probe_due_not_ready()
            except BaseException as exc:
                self.channel_input_error = True
                msg = f"watch re-probe error ({type(exc).__name__}): {exc}"
                self._log(msg)
                print(f"ERROR: {msg}", file=sys.stderr)

        return self._write_and_print_summary()

    def _write_and_print_summary(self) -> int:
        assert self.store is not None
        snap = self.store.snapshot()
        completed: list[str] = []
        incomplete: list[dict[str, str]] = []
        manual_req: list[dict[str, str]] = []

        for host, entry in snap["devices"].items():  # type: ignore[union-attr]
            if not entry.get("in_scope", True):
                continue
            fam = entry["family"]
            stages = entry["stages"]
            if self.bs.is_device_completed(entry):
                completed.append(host)
                continue
            manual_stage = next((s for s in self.bs.FAMILY_STAGES[fam] if stages[s]["state"] == self.bs.STATE_MANUAL), None)
            if manual_stage is not None:
                manual_req.append({"hostname": host, "family": fam, "stage": manual_stage, "reason": stages[manual_stage]["reason"]})
            else:
                pending_stage = next((s for s in self.bs.FAMILY_STAGES[fam] if stages[s]["state"] != self.bs.STATE_FINISHED), "unknown")
                incomplete.append({"hostname": host, "family": fam, "stage": pending_stage, "state": stages[pending_stage]["state"], "reason": stages[pending_stage]["reason"]})

        if self.stop_event.is_set():
            rc = EXIT_INTERRUPTED
        elif manual_req or incomplete or self.channel_input_error:
            rc = EXIT_INCOMPLETE_OR_MANUAL
        else:
            rc = EXIT_OK

        report_doc = {
            "schema_version": 1,
            "project": self.project_dir.name,
            "project_dir": str(self.project_dir),
            "run_id": self.run_id,
            "finished_at": self._now_iso(),
            "exit_code": rc,
            "completed": completed,
            "incomplete": incomplete,
            "manual_required": manual_req,
            "input_digests": self.input_digests,
            "summary": self.bs.summarize_device_state(snap, running=False),
        }
        self.fs_atomic.atomic_write_json(self.run_dir / "report.json", report_doc, mode=0o600)

        if self.args.json_output:
            print(json.dumps(report_doc, ensure_ascii=False, indent=2))
            return rc

        print(f"================ Bringup Summary ({self.project_dir.name} / {self.run_id}) ================")
        print(f"Completed ({len(completed)}): {', '.join(completed) if completed else 'none'}")
        print(f"Incomplete ({len(incomplete)}):")
        for item in incomplete:
            print(f"  - {item['hostname']} [{item['family']}.{item['stage']}={item['state']}]: {item['reason']}")
        print(f"Manual-Required ({len(manual_req)}):")
        for item in manual_req:
            print(f"  - {item['hostname']} [{item['family']}.{item['stage']}]: {item['reason']}")
        return rc


def run_bringup(
    argv: Sequence[str] | None = None,
    *,
    entry_path: str | os.PathLike[str] | None = None,
    http_root: Path | None = None,
    clock_fn: Callable[[], float] = time.time,
    sleep_fn: Callable[[float], None] = time.sleep,
    short_retry_seconds: float = DEFAULT_SHORT_RETRY_SECONDS,
    max_watch_rounds: int = DEFAULT_MAX_WATCH_ROUNDS,
) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except _ParserExitError as exc:
        return exc.code

    root = (http_root or HTTP_ROOT).resolve(strict=True)
    network = detect_entry_network(entry_path)
    if network in {"eth", "nvl"}:
        if args.credentials_fd is not None and args.credentials_fd >= 3:
            try:
                os.close(args.credentials_fd)
            except OSError:
                pass
        label = "ethernet" if network == "eth" else "nvlink"
        print(
            f"ERROR: {label} bringup family adapter is not yet implemented in this release; "
            "use infiniband/bringup/bringup.py for IB switches and UFM.",
            file=sys.stderr,
        )
        return EXIT_USAGE_OR_PRECHECK

    if args.status:
        forbidden = [
            flag for flag, val in (
                ("--yes", args.yes),
                ("--watch", args.watch),
                ("--credentials-fd", args.credentials_fd is not None),
                ("--only", args.only is not None),
                ("--skip-upgrade", args.skip_upgrade),
                ("--skip-ha", args.skip_ha),
                ("--direct-access", args.direct_access is not None),
                ("--ignore-cable-check", args.ignore_cable_check),
                ("--connect-timeout", args.connect_timeout is not None),
            )
            if val
        ]
        if forbidden:
            print(f"ERROR: --status cannot be combined with {', '.join(forbidden)}", file=sys.stderr)
            return EXIT_USAGE_OR_PRECHECK
    if args.plan and args.watch:
        print("ERROR: --watch cannot be combined with --plan", file=sys.stderr)
        return EXIT_USAGE_OR_PRECHECK
    if args.connect_timeout is not None and not (1 <= args.connect_timeout <= 60):
        if args.credentials_fd is not None and args.credentials_fd >= 3:
            try:
                os.close(args.credentials_fd)
            except OSError:
                pass
        print("ERROR: --connect-timeout must be between 1 and 60 seconds", file=sys.stderr)
        return EXIT_USAGE_OR_PRECHECK

    try:
        project_dir = _resolve_project_dir(root, args.project_dir)
    except ValueError as exc:
        if args.credentials_fd is not None and args.credentials_fd >= 3:
            try:
                os.close(args.credentials_fd)
            except OSError:
                pass
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_PRECHECK

    if args.status:
        _install_trace_quiet(
            entry_path or __file__,
            argv,
            project_dir=project_dir,
            http_root=root,
        )
        return _run_status_mode(project_dir, json_output=args.json_output)

    from tools import bringup_state
    from tools import deployment_lock
    from tools import operator_identity

    resolution = operator_identity.resolve_operator(project_dir)
    if resolution.action == "refuse":
        if args.credentials_fd is not None and args.credentials_fd >= 3:
            try:
                os.close(args.credentials_fd)
            except OSError:
                pass
        print(f"ERROR: {resolution.refusal}", file=sys.stderr)
        return EXIT_USAGE_OR_PRECHECK
    if operator_identity.needs_reexec(resolution) and resolution.operator is not None:
        raw_argv = list(sys.argv[1:] if argv is None else argv)
        pass_fds = (args.credentials_fd,) if args.credentials_fd is not None else ()
        return operator_identity.run_as_operator(
            resolution.operator, str(_RESOLVED_FILE), raw_argv, pass_fds=pass_fds
        )

    _install_trace_quiet(
        entry_path or __file__,
        argv,
        project_dir=project_dir,
        http_root=root,
    )

    with ExitStack() as stack:
        try:
            stack.enter_context(bringup_state.acquire_bringup_lock(project_dir))
        except bringup_state.BringupLockBusyError as exc:
            if args.credentials_fd is not None and args.credentials_fd >= 3:
                try:
                    os.close(args.credentials_fd)
                except OSError:
                    pass
            print(f"ALREADY_RUNNING: {exc}", file=sys.stderr)
            return EXIT_LOCK_BUSY
        except bringup_state.DeviceStateError as exc:
            if args.credentials_fd is not None and args.credentials_fd >= 3:
                try:
                    os.close(args.credentials_fd)
                except OSError:
                    pass
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE_OR_PRECHECK

        try:
            stack.enter_context(deployment_lock.deployment_lock(root, dry_run=True))
        except deployment_lock.DeploymentLockError as exc:
            if args.credentials_fd is not None and args.credentials_fd >= 3:
                try:
                    os.close(args.credentials_fd)
                except OSError:
                    pass
            print(f"ALREADY_RUNNING: {exc}", file=sys.stderr)
            return EXIT_LOCK_BUSY

        fd_consumed = False
        try:
            inventory = _load_and_verify_inventory(
                project_dir,
                devices_expr=args.devices,
                only_channel=args.only,
                skip_upgrade=args.skip_upgrade,
            )
            bringup_state.load_device_state(project_dir)
            fd_consumed = True
            vault = _load_credentials(
                credentials_fd=args.credentials_fd,
                has_ib=bool(inventory.selected_ib_hosts),
                has_ufm=bool(inventory.selected_ufm_hosts),
                jump_hosts=inventory.jump_hosts,
                apply_mode=not args.plan,
            )
        except (ValueError, bringup_state.DeviceStateError) as exc:
            if not fd_consumed and args.credentials_fd is not None and args.credentials_fd >= 3:
                try:
                    os.close(args.credentials_fd)
                except OSError:
                    pass
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE_OR_PRECHECK

        run_id = datetime.fromtimestamp(clock_fn(), tz=timezone.utc).strftime("%Y%m%d-%H%M%S")
        orch = BringupOrchestrator(
            http_root=root,
            project_dir=project_dir,
            run_id=run_id,
            args=args,
            inventory=inventory,
            vault=vault,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
            short_retry_seconds=short_retry_seconds,
            max_watch_rounds=max_watch_rounds,
        )

        sigint_count = {"n": 0}
        prev_handlers: dict[int, object] = {}
        if threading.current_thread() is threading.main_thread():
            def _handle_sig(signum: int, _frame: object) -> None:
                sigint_count["n"] += 1
                orch.stop_event.set()
                if sigint_count["n"] >= 2:
                    orch.forward_sigint_to_children()

            for sig in (signal.SIGINT, signal.SIGTERM):
                prev_handlers[sig] = signal.signal(sig, _handle_sig)

        try:
            p3_rc = orch.run_precheck()
            if p3_rc != EXIT_OK or args.plan:
                return p3_rc
            if orch.stop_event.is_set():
                return EXIT_INTERRUPTED

            if not args.yes:
                if not sys.stdin.isatty() and argv is None:
                    pass
                prompt_out = sys.stderr if args.json_output else sys.stdout
                print("确认按上表执行？输入 yes 开始；输入其他内容则退出，不做任何改动：", end=" ", file=prompt_out, flush=True)
                answer = sys.stdin.readline().strip()
                if answer != "yes":
                    print("Execution cancelled before any device changes.", file=sys.stderr)
                    return EXIT_USAGE_OR_PRECHECK

            return orch.execute()
        finally:
            for sig, handler in prev_handlers.items():
                signal.signal(sig, handler)  # type: ignore[arg-type]


def main(argv: Sequence[str] | None = None) -> int:
    return run_bringup(argv)


if __name__ == "__main__":
    raise SystemExit(main())
