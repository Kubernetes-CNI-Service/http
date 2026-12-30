#!/usr/bin/env python3
"""Standalone NVLink Switch (NVSW) NMX-Controller & NMX-Telemetry bringup tool (`v3.1.22` `P11`).

Safety invariants:
1. Whole-Rack / NVLink domain read-only preflight probe FIRST (`nv config show`,
   `nv show cluster`, `nv show cluster apps`, `nv show cluster apps running`).
2. Single existing healthy leader -> idempotent reuse (0 writes).
3. Multiple conflicting leaders, unhealthy existing leader, external domain leader
   (`nmxc-conn up`), unreachable rack member, or identity mismatch -> fail closed (0 writes).
4. Only when all switches in the Rack/domain are unconfigured & identity-verified
   (`eth0_mac` and/or `sn` from `devices_csv.read_columns(..., types=("nvl",))`),
   select the lowest-index physical switch (e.g. `sw01`, or validated `--leader`),
   configure `cluster` + `fm_config` + `nmx-controller`/`nmx-telemetry`, and poll
   until `nmx-controller` reaches `ok` + `CONTROL_PLANE_STATE_CONFIGURED` and
   `nmx-telemetry` reaches `ok`.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from typing import Mapping, Optional, Sequence
import urllib.parse

_RESOLVED_SELF = Path(__file__).resolve()
HTTP_ROOT = next(
    (anc for anc in _RESOLVED_SELF.parents if (anc / "DAY0-Prepare").is_dir()),
    _RESOLVED_SELF.parents[3],
)
for _p in (str(HTTP_ROOT), str(HTTP_ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools import cli_args, credentials_fd, device_identity, devices_csv, project_loader  # noqa: E402
from tools.hostname_ranges import SelectorError, parse_selector, select  # noqa: E402

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2

_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
_FM_URL_SCHEMES = frozenset({"scp", "https", "http", "file"})
_SAFE_FILE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_AUTH_FAIL_RE = re.compile(r"permission denied|authentication failed|too many authentication", re.I)
_HOST_KEY_FAIL_RE = re.compile(r"remote host identification has changed|host key verification failed", re.I)
_SWITCH_SUFFIX_RE = re.compile(
    r"^(?P<prefix>.*?)(?:[-_.]?(?:nvlsw|nvsw|nvl|sw)[-_.]?(?P<idx>\d+)|[-_.](?P<bare_idx>\d+))$",
    re.I,
)
_NATURAL_SPLIT_RE = re.compile(r"(\d+)")

PROBE_SECTIONS: tuple[tuple[str, str], ...] = (
    ("hostname", "hostname"),
    ("eth0_mac", "cat /sys/class/net/eth0/address"),
    ("platform", "nv show platform"),
    ("config_show", "nv config show"),
    ("cluster", "nv show cluster"),
    ("cluster_apps", "nv show cluster apps"),
    ("cluster_apps_running", "nv show cluster apps running"),
    ("fm_files", "nv show sdn config app nmx-controller type fm_config files"),
)


def _natural_key(text: str) -> tuple[object, ...]:
    return tuple(int(tok) if tok.isdigit() else tok.casefold() for tok in _NATURAL_SPLIT_RE.split(text))


def _redact_uri(uri: str) -> str:
    if not uri:
        return ""
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        return "<redacted-uri>"
    if "@" not in parsed.netloc:
        return uri
    userinfo, hostpart = parsed.netloc.rsplit("@", 1)
    user = userinfo.split(":", 1)[0]
    safe_netloc = f"{user}@{hostpart}" if user else hostpart
    return urllib.parse.urlunsplit((parsed.scheme, safe_netloc, parsed.path, parsed.query, parsed.fragment))


def derive_rack_and_index(hostname: str) -> tuple[str, int]:
    """Extract `(rack_domain_key, physical_switch_index)` from an NVSW hostname."""
    skey = device_identity.short_key(hostname)
    match = _SWITCH_SUFFIX_RE.fullmatch(skey)
    if match:
        prefix = match.group("prefix").strip("-_.") or "default-rack"
        idx_raw = match.group("idx") or match.group("bare_idx")
        return prefix, int(idx_raw, 10)
    return "default-rack", sys.maxsize


@dataclass(frozen=True)
class AppStatusRow:
    name: str
    status: str
    reason: str
    additional_info: str


@dataclass
class SwitchProbeResult:
    row: devices_csv.DeviceCsvRow
    rack_key: str
    physical_index: int
    probe_ok: bool = False
    error: str = ""
    remote_hostname: str = ""
    remote_eth0_mac: str = ""
    remote_sn: str = ""
    system_type: str = ""
    identity_verified: bool = False
    identity_error: str = ""
    config_cluster_enabled: bool = False
    oper_cluster_enabled: bool = False
    nmxc_conn: str = ""
    apps: dict[str, AppStatusRow] = field(default_factory=dict)
    running_apps: dict[str, AppStatusRow] = field(default_factory=dict)
    fm_files: list[str] = field(default_factory=list)

    @property
    def hostname(self) -> str:
        return self.row.hostname

    @property
    def is_leader_configured(self) -> bool:
        return bool(self.config_cluster_enabled or self.oper_cluster_enabled or self.running_apps)

    @property
    def is_leader_healthy(self) -> bool:
        if not self.config_cluster_enabled:
            return False
        source = self.running_apps or self.apps
        ctrl = source.get("nmx-controller")
        tele = source.get("nmx-telemetry")
        if ctrl is None or tele is None:
            return False
        ctrl_ok = (
            ctrl.status.casefold() == "ok"
            and "CONTROL_PLANE_STATE_CONFIGURED" in ctrl.additional_info
            and "CONTROL_PLANE_STATE_UNCONFIGURED" not in ctrl.additional_info
        )
        return ctrl_ok and tele.status.casefold() == "ok"

    def to_summary_dict(self) -> dict[str, object]:
        src = self.running_apps or self.apps
        ctrl = src.get("nmx-controller")
        tele = src.get("nmx-telemetry")
        return {
            "hostname": self.hostname,
            "eth0_ip": self.row.eth0_ip,
            "rack": self.rack_key,
            "physical_index": None if self.physical_index == sys.maxsize else self.physical_index,
            "probe_ok": self.probe_ok,
            "error": self.error,
            "identity_mode": self.row.identity_mode,
            "identity_verified": self.identity_verified,
            "identity_error": self.identity_error,
            "config_cluster_enabled": self.config_cluster_enabled,
            "oper_cluster_enabled": self.oper_cluster_enabled,
            "nmxc_conn": self.nmxc_conn,
            "is_leader_configured": self.is_leader_configured,
            "is_leader_healthy": self.is_leader_healthy,
            "nmx_controller": None if ctrl is None else {
                "status": ctrl.status, "reason": ctrl.reason, "additional_info": ctrl.additional_info,
            },
            "nmx_telemetry": None if tele is None else {
                "status": tele.status, "reason": tele.reason, "additional_info": tele.additional_info,
            },
        }


def _parse_platform_kv(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("-") or line.casefold() == "operational":
            continue
        parts = re.split(r"\s{2,}", line, maxsplit=1)
        if len(parts) == 2:
            found[parts[0].strip().casefold()] = parts[1].strip()
    return found


def _parse_config_cluster_enabled(text: str) -> bool:
    for raw in text.splitlines():
        if re.match(r"^\s*nv\s+set\s+cluster\s+state\s+enabled\s*$", raw):
            return True
    in_cluster = False
    cluster_indent = -1
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if stripped == "cluster:":
            in_cluster, cluster_indent = True, indent
            continue
        if in_cluster:
            if indent <= cluster_indent:
                in_cluster = False
            elif re.match(r"^state:\s*['\"]?enabled['\"]?\s*$", stripped, re.I):
                return True
    return False


def _parse_cluster_table(text: str) -> tuple[bool, str]:
    oper_enabled = False
    nmxc_conn = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("-") or line.casefold().startswith("operational"):
            continue
        cols = re.split(r"\s{2,}", line)
        key = cols[0].strip().casefold()
        if key == "state" and any(c.strip().casefold() == "enabled" for c in cols[1:]):
            oper_enabled = True
        elif key == "nmxc-conn" and len(cols) >= 2:
            nmxc_conn = cols[1].strip().casefold()
    return oper_enabled, nmxc_conn


def parse_cluster_apps_table(text: str) -> dict[str, AppStatusRow]:
    """Parse fixed-width `nv show cluster apps` / `nv show cluster apps running` output."""
    lines = [ln.rstrip("\r\n") for ln in text.splitlines() if ln.strip()]
    hdr_idx = -1
    sep_idx = -1
    spans: list[tuple[int, int]] = []
    for idx, line in enumerate(lines):
        if re.match(r"^\s*-+(?:\s{2,}-+)+\s*$", line) and idx > 0:
            hdr_idx, sep_idx = idx - 1, idx
            spans = [(m.start(), m.end()) for m in re.finditer(r"-+", line)]
            break
    if hdr_idx < 0 or not spans:
        return {}

    def _slice_col(row_str: str, col_i: int) -> str:
        start = spans[col_i][0]
        if start >= len(row_str):
            return ""
        if col_i + 1 >= len(spans):
            return row_str[start:].strip()
        end = spans[col_i + 1][0]
        return row_str[start:min(end, len(row_str))].strip()

    headers = [_slice_col(lines[hdr_idx], i).casefold() for i in range(len(spans))]
    c_name = headers.index("name") if "name" in headers else 0
    c_status = headers.index("status") if "status" in headers else -1
    c_reason = headers.index("reason") if "reason" in headers else -1
    c_info = next((i for i, h in enumerate(headers) if "additional" in h or "info" in h), -1)
    if c_status < 0:
        return {}

    parsed: dict[str, AppStatusRow] = {}
    for row_line in lines[sep_idx + 1:]:
        if row_line.lstrip().startswith("-"):
            continue
        name = _slice_col(row_line, c_name)
        if not name or name.casefold() in {"no data", "none"}:
            continue
        status = _slice_col(row_line, c_status)
        reason = _slice_col(row_line, c_reason) if c_reason >= 0 else ""
        info = _slice_col(row_line, c_info) if c_info >= 0 else ""
        parsed[name.casefold()] = AppStatusRow(name=name, status=status, reason=reason, additional_info=info)
    return parsed


def _parse_fm_files(text: str) -> list[str]:
    files: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("-") or line.casefold().startswith(("available", "file", "no data", "error:")):
            continue
        first = line.split()[0].strip()
        if _SAFE_FILE_TOKEN_RE.fullmatch(first):
            files.append(first)
    return files


def _verify_switch_identity(probe: SwitchProbeResult) -> tuple[bool, str]:
    st_upper = probe.system_type.upper()
    if st_upper and not (st_upper.startswith(("N", "MNV")) or "NVLINK" in st_upper):
        return False, f"remote system-type {probe.system_type!r} is not an NVLink switch"
    if not probe.row.has_ztp_identity:
        return False, f"{probe.hostname} lacks both eth0_mac and sn in CSV"
    if probe.row.eth0_mac:
        try:
            obs_mac = device_identity.normalize_mac(probe.remote_eth0_mac)
        except ValueError:
            obs_mac = ""
        if not obs_mac:
            return False, f"{probe.hostname} failed to read remote eth0 MAC (expected {probe.row.eth0_mac})"
        if obs_mac != probe.row.eth0_mac:
            return False, f"IDENTITY_MISMATCH on {probe.hostname}: eth0_mac={obs_mac} != expected {probe.row.eth0_mac}"
    if probe.row.sn:
        try:
            obs_sn = device_identity.normalize_sn(probe.remote_sn, allow_empty=True)
        except ValueError:
            obs_sn = ""
        if not obs_sn:
            return False, f"{probe.hostname} failed to read remote platform serial-number (expected {probe.row.sn})"
        if obs_sn != probe.row.sn:
            return False, f"IDENTITY_MISMATCH on {probe.hostname}: sn={obs_sn} != expected {probe.row.sn}"
    return True, ""


def _run_ssh_script(
    target_ip: str,
    script: str,
    *,
    user: str,
    connect_timeout: int,
    known_hosts: Path,
    password: Optional[str],
    total_timeout: int = 60,
) -> tuple[int, str, str]:
    base_opts = [
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "ConnectionAttempts=1",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
        "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={known_hosts}",
    ]
    key_cmd = [
        "ssh", *base_opts,
        "-o", "BatchMode=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        f"{user}@{target_ip}", "bash -s",
    ]
    try:
        done = subprocess.run(
            key_cmd, input=script, text=True, capture_output=True, timeout=total_timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"SSH timeout after {total_timeout}s"

    if done.returncode == 0 or password is None or not _AUTH_FAIL_RE.search(done.stderr or ""):
        return done.returncode, done.stdout, done.stderr

    askpass_dir = Path(tempfile.mkdtemp(prefix="nmx-askpass-"))
    os.chmod(askpass_dir, stat.S_IRWXU)
    helper = askpass_dir / "askpass"
    try:
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$NMX_SSH_PASSWORD"\n', encoding="utf-8")
        os.chmod(helper, stat.S_IRWXU)
        env = {
            **os.environ,
            "SSH_ASKPASS": os.fspath(helper),
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": os.environ.get("DISPLAY", ":0"),
            "NMX_SSH_PASSWORD": password,
        }
        pw_cmd = [
            "ssh", *base_opts,
            "-o", "BatchMode=no",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "PreferredAuthentications=keyboard-interactive,password",
            f"{user}@{target_ip}", "bash -s",
        ]
        try:
            done_pw = subprocess.run(
                pw_cmd, input=script, text=True, capture_output=True, timeout=total_timeout, env=env, check=False,
            )
            return done_pw.returncode, done_pw.stdout, done_pw.stderr
        except subprocess.TimeoutExpired:
            return 124, "", f"SSH password session timeout after {total_timeout}s"
    finally:
        helper.unlink(missing_ok=True)
        try:
            askpass_dir.rmdir()
        except OSError:
            pass


def _build_framed_script(commands: Sequence[tuple[str, str]]) -> str:
    lines = ["export LC_ALL=C"]
    for name, cmd in commands:
        lines.append(f'echo "__NMX_BEGIN__ {name}"')
        lines.append(cmd)
        lines.append(f'echo "__NMX_END__ {name} $?"')
    return "\n".join(lines) + "\n"


def _split_framed_output(stdout: str) -> dict[str, tuple[int, str]]:
    sections: dict[str, tuple[int, str]] = {}
    cur_name: Optional[str] = None
    buf: list[str] = []
    for raw in stdout.splitlines():
        if raw.startswith("__NMX_BEGIN__ "):
            cur_name = raw.split(None, 1)[1].strip()
            buf = []
        elif raw.startswith("__NMX_END__ ") and cur_name is not None:
            parts = raw.split()
            if len(parts) >= 3 and parts[1] == cur_name:
                rc = int(parts[2]) if parts[2].isdigit() else 1
                sections[cur_name] = (rc, "\n".join(buf))
                cur_name = None
        elif cur_name is not None:
            buf.append(raw)
    return sections


def probe_switch_readonly(
    row: devices_csv.DeviceCsvRow,
    *,
    rack_key: str,
    physical_index: int,
    user: str,
    connect_timeout: int,
    known_hosts: Path,
    password: Optional[str],
) -> SwitchProbeResult:
    res = SwitchProbeResult(row=row, rack_key=rack_key, physical_index=physical_index)
    if not row.eth0_ip:
        res.error = f"{row.hostname} has empty eth0_ip in CSV"
        return res
    rc, stdout, stderr = _run_ssh_script(
        row.eth0_ip,
        _build_framed_script(PROBE_SECTIONS),
        user=user,
        connect_timeout=connect_timeout,
        known_hosts=known_hosts,
        password=password,
    )
    sections = _split_framed_output(stdout)
    if not sections:
        err_line = ((stderr or "").strip().splitlines() or [f"ssh rc={rc}"])[-1]
        if _HOST_KEY_FAIL_RE.search(stderr or ""):
            err_line = (
                f"SSH host key verification failed for {row.hostname} ({row.eth0_ip}); "
                f"after confirming switch reset, re-run with --refresh-host-key {row.hostname}"
            )
        res.error = err_line
        return res

    res.probe_ok = True
    res.remote_hostname = sections.get("hostname", (1, ""))[1].strip()
    res.remote_eth0_mac = sections.get("eth0_mac", (1, ""))[1].strip()
    plat = _parse_platform_kv(sections.get("platform", (1, ""))[1])
    res.remote_sn = plat.get("serial-number", "")
    res.system_type = plat.get("system-type", "")
    res.config_cluster_enabled = _parse_config_cluster_enabled(sections.get("config_show", (1, ""))[1])
    res.oper_cluster_enabled, res.nmxc_conn = _parse_cluster_table(sections.get("cluster", (1, ""))[1])
    res.apps = parse_cluster_apps_table(sections.get("cluster_apps", (1, ""))[1])
    res.running_apps = parse_cluster_apps_table(sections.get("cluster_apps_running", (1, ""))[1])
    res.fm_files = _parse_fm_files(sections.get("fm_files", (1, ""))[1])
    res.identity_verified, res.identity_error = _verify_switch_identity(res)
    return res


def evaluate_rack_preflight(
    rack_key: str,
    probes: Sequence[SwitchProbeResult],
    *,
    explicit_leader: Optional[str] = None,
) -> dict[str, object]:
    ordered = sorted(
        probes,
        key=lambda p: (p.physical_index, _natural_key(device_identity.short_key(p.hostname)), p.row.lineno),
    )
    failed_probes = [p for p in ordered if not p.probe_ok]
    if failed_probes:
        return {
            "rack": rack_key, "ok": False, "action": "preflight_failed", "leader": None, "verified": False,
            "reason": "; ".join(f"{p.hostname}: {p.error}" for p in failed_probes),
            "existing_leaders": [], "switches": [p.to_summary_dict() for p in ordered],
        }

    bad_id = [p for p in ordered if not p.identity_verified]
    if bad_id:
        return {
            "rack": rack_key, "ok": False, "action": "identity_mismatch", "leader": None, "verified": False,
            "reason": "; ".join(p.identity_error for p in bad_id),
            "existing_leaders": [], "switches": [p.to_summary_dict() for p in ordered],
        }

    leaders = [p for p in ordered if p.is_leader_configured]
    if len(leaders) > 1:
        names = [p.hostname for p in leaders]
        return {
            "rack": rack_key, "ok": False, "action": "conflicting_leaders", "leader": None, "verified": False,
            "reason": f"multiple conflicting NMX/cluster leaders in rack {rack_key}: {', '.join(names)}",
            "existing_leaders": names, "switches": [p.to_summary_dict() for p in ordered],
        }

    if len(leaders) == 1:
        existing = leaders[0]
        if explicit_leader and existing.hostname != explicit_leader:
            return {
                "rack": rack_key, "ok": False, "action": "leader_conflict_with_existing",
                "leader": existing.hostname, "verified": False,
                "reason": (
                    f"rack {rack_key} already has active leader {existing.hostname}, "
                    f"conflicting with requested --leader {explicit_leader}"
                ),
                "existing_leaders": [existing.hostname], "switches": [p.to_summary_dict() for p in ordered],
            }
        if existing.is_leader_healthy:
            return {
                "rack": rack_key, "ok": True, "action": "reuse_existing_leader",
                "leader": existing.hostname, "verified": True,
                "reason": f"reusing healthy existing NMX leader {existing.hostname} (0 writes)",
                "existing_leaders": [existing.hostname], "switches": [p.to_summary_dict() for p in ordered],
            }
        return {
            "rack": rack_key, "ok": False, "action": "unhealthy_existing_leader",
            "leader": existing.hostname, "verified": False,
            "reason": f"existing NMX leader {existing.hostname} has cluster enabled but apps are not healthy/configured",
            "existing_leaders": [existing.hostname], "switches": [p.to_summary_dict() for p in ordered],
        }

    ext_connected = [p.hostname for p in ordered if p.nmxc_conn == "up"]
    if ext_connected:
        return {
            "rack": rack_key, "ok": False, "action": "external_leader_detected", "leader": None, "verified": False,
            "reason": (
                f"all CSV switches in rack {rack_key} have cluster disabled, "
                f"but nmxc-conn is already up on {', '.join(ext_connected)} (external leader in domain)"
            ),
            "existing_leaders": [], "switches": [p.to_summary_dict() for p in ordered],
        }

    chosen = next((p for p in ordered if p.hostname == explicit_leader), ordered[0])
    return {
        "rack": rack_key, "ok": True, "action": "configure_leader",
        "leader": chosen.hostname, "verified": False,
        "reason": f"all {len(ordered)} switch(es) in rack {rack_key} are unconfigured; selected leader {chosen.hostname}",
        "existing_leaders": [], "switches": [p.to_summary_dict() for p in ordered],
    }


def configure_and_verify_leader(
    leader_probe: SwitchProbeResult,
    *,
    user: str,
    connect_timeout: int,
    known_hosts: Path,
    password: Optional[str],
    fm_config_url: Optional[str],
    enable_manager: bool,
    verify_timeout: int,
    poll_interval: int,
) -> tuple[bool, str, SwitchProbeResult]:
    row = leader_probe.row
    # Step 1: Re-verify identity & clean pending NVUE diff immediately before writing
    pre_cmds = [
        ("hostname", "hostname"),
        ("eth0_mac", "cat /sys/class/net/eth0/address"),
        ("platform", "nv show platform"),
        ("config_diff", "nv config diff -o commands"),
        ("fm_files", "nv show sdn config app nmx-controller type fm_config files"),
    ]
    rc, out, err = _run_ssh_script(
        row.eth0_ip, _build_framed_script(pre_cmds),
        user=user, connect_timeout=connect_timeout, known_hosts=known_hosts, password=password,
    )
    secs = _split_framed_output(out)
    if not secs:
        return False, f"pre-write check failed on {row.hostname}: {(err or f'rc={rc}').strip()}", leader_probe
    recheck = SwitchProbeResult(
        row=row, rack_key=leader_probe.rack_key, physical_index=leader_probe.physical_index, probe_ok=True,
        remote_hostname=secs.get("hostname", (1, ""))[1].strip(),
        remote_eth0_mac=secs.get("eth0_mac", (1, ""))[1].strip(),
    )
    plat = _parse_platform_kv(secs.get("platform", (1, ""))[1])
    recheck.remote_sn = plat.get("serial-number", "")
    recheck.system_type = plat.get("system-type", "")
    id_ok, id_err = _verify_switch_identity(recheck)
    if not id_ok:
        return False, id_err, leader_probe
    diff_text = secs.get("config_diff", (0, ""))[1].strip()
    if diff_text:
        return False, f"refusing write on {row.hostname}: uncommitted NVUE config diff is non-empty", leader_probe
    fm_files = _parse_fm_files(secs.get("fm_files", (0, ""))[1])

    # Step 2: Enable cluster & apply NVUE configuration
    rc_en, _, err_en = _run_ssh_script(
        row.eth0_ip, "export LC_ALL=C\nnv set cluster state enabled\nnv config apply -y\n",
        user=user, connect_timeout=connect_timeout, known_hosts=known_hosts, password=password, total_timeout=120,
    )
    if rc_en != 0:
        return False, f"failed to apply cluster state enabled on {row.hostname}: {(err_en or f'rc={rc_en}').strip()}", leader_probe

    # Step 3: Probe initial cluster app state; install/generate fm_config if needed or requested
    post_en = probe_switch_readonly(
        row, rack_key=leader_probe.rack_key, physical_index=leader_probe.physical_index,
        user=user, connect_timeout=connect_timeout, known_hosts=known_hosts, password=password,
    )
    fm_installed_once = False

    def _install_fm_and_restart(avail_files: list[str]) -> Optional[str]:
        cmds: list[str] = ["export LC_ALL=C"]
        chosen_file = ""
        if fm_config_url:
            cmds.append(f"nv action fetch sdn config app nmx-controller type fm_config {shlex.quote(fm_config_url)}")
            url_leaf = Path(urllib.parse.urlsplit(fm_config_url).path).name
            if _SAFE_FILE_TOKEN_RE.fullmatch(url_leaf):
                chosen_file = url_leaf
        elif "fm_config.cfg" in avail_files:
            chosen_file = "fm_config.cfg"
        elif avail_files:
            chosen_file = avail_files[-1]
        if not chosen_file:
            rc_g, out_g, err_g = _run_ssh_script(
                row.eth0_ip,
                _build_framed_script([
                    ("gen", "nv action generate sdn config app nmx-controller type fm_config"),
                    ("fm_files", "nv show sdn config app nmx-controller type fm_config files"),
                ]),
                user=user, connect_timeout=connect_timeout, known_hosts=known_hosts, password=password, total_timeout=120,
            )
            gen_secs = _split_framed_output(out_g)
            gen_list = _parse_fm_files(gen_secs.get("fm_files", (1, ""))[1])
            if not gen_list:
                return f"failed to generate/locate fm_config on {row.hostname}: {(err_g or f'rc={rc_g}').strip()}"
            chosen_file = gen_list[-1]
        cmds.extend([
            f"nv action install sdn config app nmx-controller type fm_config files {shlex.quote(chosen_file)}",
            "nv action stop cluster apps nmx-controller",
            "nv action start cluster apps nmx-controller",
        ])
        rc_fm, _, err_fm = _run_ssh_script(
            row.eth0_ip, "\n".join(cmds) + "\n",
            user=user, connect_timeout=connect_timeout, known_hosts=known_hosts, password=password, total_timeout=180,
        )
        if rc_fm != 0:
            return f"failed to install fm_config ({chosen_file}) on {row.hostname}: {(err_fm or f'rc={rc_fm}').strip()}"
        return None

    if fm_config_url or not post_en.is_leader_healthy:
        fm_err = _install_fm_and_restart(post_en.fm_files or fm_files)
        if fm_err:
            return False, fm_err, post_en
        fm_installed_once = True

    # Step 4: Ensure nmx-telemetry running, optionally enable northbound manager ports, and save config
    finalize_cmds = ["export LC_ALL=C"]
    if "nmx-telemetry" not in post_en.running_apps:
        finalize_cmds.append("nv action start cluster apps nmx-telemetry")
    if enable_manager:
        finalize_cmds.append("nv action update cluster apps nmx-controller manager enabled")
        finalize_cmds.append("nv action update cluster apps nmx-telemetry manager enabled")
    finalize_cmds.append("nv config save")
    rc_fin, _, err_fin = _run_ssh_script(
        row.eth0_ip, "\n".join(finalize_cmds) + "\n",
        user=user, connect_timeout=connect_timeout, known_hosts=known_hosts, password=password, total_timeout=120,
    )
    if rc_fin != 0:
        return False, f"failed to finalize NMX manager/save on {row.hostname}: {(err_fin or f'rc={rc_fin}').strip()}", post_en

    # Step 5: Poll until nmx-controller reaches ok + CONTROL_PLANE_STATE_CONFIGURED & nmx-telemetry reaches ok
    deadline = time.monotonic() + verify_timeout
    latest = post_en
    while True:
        latest = probe_switch_readonly(
            row, rack_key=leader_probe.rack_key, physical_index=leader_probe.physical_index,
            user=user, connect_timeout=connect_timeout, known_hosts=known_hosts, password=password,
        )
        if latest.probe_ok and latest.is_leader_healthy:
            return True, f"configured and verified NMX leader {row.hostname}", latest
        if not fm_installed_once and latest.probe_ok:
            ctrl = (latest.running_apps or latest.apps).get("nmx-controller")
            if ctrl and "UNCONFIGURED" in ctrl.additional_info:
                fm_err = _install_fm_and_restart(latest.fm_files or fm_files)
                if fm_err:
                    return False, fm_err, latest
                fm_installed_once = True
                continue
        if time.monotonic() >= deadline:
            break
        time.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))

    return False, f"verification timed out after {verify_timeout}s waiting for healthy NMX apps on {row.hostname}", latest


def build_parser() -> argparse.ArgumentParser:
    parser = cli_args.create_parser(
        prog="nmx-setup.py",
        description=(
            "NVLink 交换机（NVSW）整 Rack / NVLink 域只读探测与单主 NMX-Controller / NMX-Telemetry 安全配置工具（P11）。"
        ),
    )
    cli_args.reject_retired_flag(parser, "--type", "--device-type / --devices")
    cli_args.reject_retired_flag(parser, "--csv", "--devices-file")
    cli_args.reject_retired_flag(parser, "--max-workers", "--jobs")
    cli_args.reject_retired_flag(parser, "--ssh-timeout", "--connect-timeout")

    proj_group = parser.add_mutually_exclusive_group()
    cli_args.add_project_dir_arg(proj_group if False else parser, mutex_group=proj_group)
    cli_args.add_project_arg(parser, mutex_group=proj_group)
    cli_args.add_devices_file_arg(parser)
    cli_args.add_devices_arg(parser, help_extra="仅定位目标 Rack；预检仍只读扫描同 Rack 全部 type=nvl 交换机防双主冲突。")

    parser.add_argument(
        "--leader", default=None, metavar="HOST",
        help=(
            "显式指定本 Rack 期望选用的 NMX 主控交换机主机名。取值格式：非空主机名或短名。"
            "默认行为：未传时若域内已有唯一健康节点则幂等复用，全未启用时选物理首台（如 sw01）。"
            "约束：须属于目标 Rack 的 type=nvl 设备；与已存在的其他启用节点冲突时零写入拒绝。"
        ),
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--plan", "--dry-run", dest="plan", action="store_true",
        help=(
            "仅执行整 Rack / NVLink 域只读探测、身份核验与计划输出，绝不执行远端写操作。"
            "取值格式：布尔开关。默认行为：未传 --apply 时默认启用此只读模式。约束：与 --apply 互斥。"
        ),
    )
    mode_group.add_argument(
        "--apply", action="store_true",
        help=(
            "在整 Rack 只读预检与身份核验全部通过且无冲突后，对选定单台 leader 配置并轮询验证 NMX-C/T。"
            "取值格式：布尔开关。默认行为：默认关闭。约束：与 --plan/--dry-run 互斥；非交互模式须配 -y/--yes。"
        ),
    )
    cli_args.add_yes_arg(parser)
    cli_args.add_connect_timeout_arg(parser, default=10, min_value=1, max_value=300)
    cli_args.add_jobs_arg(parser, default=8, min_value=1, max_value=64)
    parser.add_argument(
        "--credentials-fd", type=int, default=None, metavar="FD",
        help=(
            "从继承的管道文件描述符一次性读取 UTF-8 JSON 凭据对象（支持 switch_password / ib_target_password）后关闭。"
            "取值格式：整数文件描述符 >= 3。默认行为：优先走 SSH 公钥，需口令时在终端交互提示。"
            "约束：严禁命令行明文传密；配合 --apply 时必须同时指定 -y/--yes。"
        ),
    )
    parser.add_argument(
        "--refresh-host-key", default=None, metavar="EXPR",
        help=(
            "对已确认重装/重置的目标 NVSW 交换机清理本机 known_hosts 旧主机密钥后再建连固定新密钥。"
            "取值格式：非空主机名或范围表达式（禁用裸 *）。默认行为：严格校验主机密钥，变化即阻断。"
            "约束：仅作用于表达式命中的 type=nvl 设备。"
        ),
    )
    parser.add_argument(
        "--known-hosts", default=None, metavar="PATH",
        help=(
            "指定 SSH 主机密钥校验文件路径。取值格式：普通文件路径。默认行为：~/.ssh/known_hosts。"
            "约束：拒绝软链接。"
        ),
    )
    parser.add_argument(
        "--user", default="admin", metavar="USER",
        help="SSH 登录 NVSW 交换机的用户名。取值格式：合法 Linux 用户名。默认值：admin。约束：仅用于 type=nvl 交换机。",
    )
    parser.add_argument(
        "--fm-config-url", default=None, metavar="URL",
        help=(
            "指定供 nv action fetch sdn config app nmx-controller type fm_config 拉取安装的配置文件 URI。"
            "取值格式：scp://、https://、http:// 或 file:// URI（如 scp://user@198.51.100.10/path/fm_config.cfg）。"
            "默认行为：优先使用设备本地已有 fm_config.cfg 或自动 generate 并安装。约束：输出自动脱敏口令。"
        ),
    )
    mgr_group = parser.add_mutually_exclusive_group()
    mgr_group.add_argument(
        "--enable-manager", dest="enable_manager", action="store_true", default=True,
        help=(
            "启用 cluster 后同步开启 nmx-controller 与 nmx-telemetry 北向 manager 端口（9370/9351）。"
            "取值格式：布尔开关。默认行为：默认开启。约束：与 --no-enable-manager 互斥。"
        ),
    )
    mgr_group.add_argument(
        "--no-enable-manager", dest="enable_manager", action="store_false",
        help=(
            "仅配置本地 cluster 与 fm_config，不修改北向 manager 端口状态。"
            "取值格式：布尔开关。默认行为：默认关闭。约束：与 --enable-manager 互斥。"
        ),
    )
    parser.add_argument(
        "--verify-timeout", type=cli_args._bounded_int("--verify-timeout", 1, 600), default=180, metavar="SECONDS",
        help="配置提交后等待 nmx-controller 与 nmx-telemetry 健康收敛的最大秒数。取值格式：1..600 整数。默认值：180。约束：超时返回退出码 1。",
    )
    parser.add_argument(
        "--poll-interval", type=cli_args._bounded_int("--poll-interval", 1, 60), default=5, metavar="SECONDS",
        help="--apply 收敛核验轮询间隔秒数。取值格式：1..60 整数。默认值：5。约束：不超过 --verify-timeout。",
    )
    cli_args.add_json_arg(parser)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not _USER_RE.fullmatch(args.user):
        parser.exit(EXIT_USAGE, f"nmx-setup.py: error: 非法的 --user 用户名：{args.user!r}\n")
    if args.fm_config_url is not None:
        scheme = urllib.parse.urlsplit(args.fm_config_url).scheme.casefold()
        if scheme not in _FM_URL_SCHEMES:
            parser.exit(EXIT_USAGE, f"nmx-setup.py: error: --fm-config-url 仅支持 {sorted(_FM_URL_SCHEMES)}\n")

    known_hosts = Path(args.known_hosts).expanduser() if args.known_hosts else (Path.home() / ".ssh/known_hosts")
    if os.path.lexists(known_hosts) and known_hosts.is_symlink():
        parser.exit(EXIT_USAGE, f"nmx-setup.py: error: 拒绝软链接 known_hosts：{known_hosts}\n")

    fd_password: Optional[str] = None
    if args.credentials_fd is not None:
        if args.credentials_fd < 3:
            parser.exit(EXIT_USAGE, "nmx-setup.py: error: --credentials-fd 必须 >= 3\n")
        try:
            creds = credentials_fd.read_credentials(
                args.credentials_fd,
                required=(),
                optional=("switch_password", "ib_target_password", "scp_password"),
            )
        except credentials_fd.CredentialsError as exc:
            parser.exit(EXIT_USAGE, f"nmx-setup.py: error: --credentials-fd: {exc}\n")
        fd_password = creds.get("switch_password") or creds.get("ib_target_password")

    if args.apply and not args.yes and (args.credentials_fd is not None or not sys.stdin.isatty()):
        parser.exit(
            EXIT_USAGE,
            "nmx-setup.py: error: --apply 在非交互标准输入或配合 --credentials-fd 时必须同时指定 -y/--yes\n",
        )

    project_dir: Optional[Path] = None
    try:
        if args.devices_file and not (args.project_dir or args.project):
            csv_path = Path(args.devices_file).expanduser()
        else:
            project_dir = project_loader.resolve_project_dir(
                cli_project=args.project_dir or args.project,
                caller_file=__file__,
            )
            if args.devices_file:
                csv_path = Path(args.devices_file).expanduser()
            elif (project_dir / "02-devices_config.csv").is_file():
                from tools.inventory_subset import network_path
                csv_path = network_path(Path.cwd(), project_dir, "nvsw.csv")
            else:
                csv_path = project_dir / "nvsw.csv"
        try:
            try:
                from tools import exec_trace as _et
            except Exception:
                import exec_trace as _et  # type: ignore[no-redef]
            eff_argv = list(sys.argv) if argv is None else [__file__, *(str(x) for x in argv)]
            if "unittest" not in sys.modules or _et.resolve_trace_policy(
                project_dir=project_dir, caller_file=__file__
            ).get("mode") != "off":
                _et.install_entrypoint_trace(__file__, eff_argv, project_dir=project_dir)
        except Exception:
            pass
        if not csv_path.is_file():
            raise FileNotFoundError(f"未找到设备清单文件：{csv_path}")
        all_nvl = devices_csv.read_columns(csv_path, types=("nvl",))
    except (OSError, ValueError, project_loader.ProjectResolutionError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if not all_nvl:
        print(f"ERROR: {csv_path} 中没有任何 type=nvl 的 NVLink 交换机", file=sys.stderr)
        return EXIT_USAGE

    by_rack: dict[str, list[tuple[devices_csv.DeviceCsvRow, int]]] = {}
    rack_of_host: dict[str, str] = {}
    for row in all_nvl:
        rk, p_idx = derive_rack_and_index(row.hostname)
        by_rack.setdefault(rk, []).append((row, p_idx))
        rack_of_host[row.hostname] = rk

    all_names = [r.hostname for r in all_nvl]
    if args.devices:
        try:
            sel = parse_selector(args.devices, option="--devices")
            selected_names = set(select(sel, all_names))
        except SelectorError as exc:
            parser.exit(EXIT_USAGE, f"nmx-setup.py: error: {exc}\n")
        target_racks = sorted({rack_of_host[h] for h in selected_names}, key=_natural_key)
    else:
        target_racks = sorted(by_rack, key=_natural_key)

    explicit_leader: Optional[str] = None
    if args.leader:
        try:
            explicit_leader = device_identity.resolve(args.leader, all_names)
        except device_identity.AmbiguousNameError as exc:
            parser.exit(EXIT_USAGE, f"nmx-setup.py: error: {exc}\n")
        if explicit_leader is None:
            parser.exit(EXIT_USAGE, f"nmx-setup.py: error: --leader {args.leader!r} 不在 type=nvl 设备清单中\n")
        if len(target_racks) != 1 or rack_of_host[explicit_leader] != target_racks[0]:
            parser.exit(EXIT_USAGE, f"nmx-setup.py: error: --leader {explicit_leader} 必须属于唯一目标 Rack {target_racks}\n")

    if args.refresh_host_key:
        try:
            ref_sel = parse_selector(args.refresh_host_key, option="--refresh-host-key", allow_all=False)
            ref_names = set(select(ref_sel, all_names))
        except SelectorError as exc:
            parser.exit(EXIT_USAGE, f"nmx-setup.py: error: {exc}\n")
        if known_hosts.is_file():
            for r in all_nvl:
                if r.hostname in ref_names:
                    for key_target in filter(None, (r.eth0_ip, r.hostname)):
                        subprocess.run(
                            ["ssh-keygen", "-R", key_target, "-f", os.fspath(known_hosts)],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
                        )

    probe_tasks = [(rk, row, p_idx) for rk in target_racks for row, p_idx in by_rack[rk]]
    max_workers = min(max(1, int(args.jobs)), len(probe_tasks))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        probed_list = list(pool.map(
            lambda item: probe_switch_readonly(
                item[1], rack_key=item[0], physical_index=item[2],
                user=args.user, connect_timeout=int(args.connect_timeout),
                known_hosts=known_hosts, password=fd_password,
            ),
            probe_tasks,
        ))

    if fd_password is None and any(_AUTH_FAIL_RE.search(p.error) for p in probed_list) and sys.stdin.isatty():
        prompted = getpass.getpass("NVSW SSH password: ")
        retry_indices = [i for i, p in enumerate(probed_list) if _AUTH_FAIL_RE.search(p.error)]
        with ThreadPoolExecutor(max_workers=min(max_workers, len(retry_indices))) as pool:
            retried = list(pool.map(
                lambda idx: probe_switch_readonly(
                    probed_list[idx].row, rack_key=probed_list[idx].rack_key,
                    physical_index=probed_list[idx].physical_index,
                    user=args.user, connect_timeout=int(args.connect_timeout),
                    known_hosts=known_hosts, password=prompted,
                ),
                retry_indices,
            ))
        for idx, res in zip(retry_indices, retried):
            probed_list[idx] = res
        fd_password = prompted

    probes_by_rack: dict[str, list[SwitchProbeResult]] = {}
    for p in probed_list:
        probes_by_rack.setdefault(p.rack_key, []).append(p)

    rack_reports = [
        evaluate_rack_preflight(rk, probes_by_rack[rk], explicit_leader=explicit_leader)
        for rk in target_racks
    ]
    mode_name = "apply" if args.apply else "plan"
    all_ok = all(bool(r["ok"]) for r in rack_reports)

    if args.apply and all_ok:
        to_configure = [r for r in rack_reports if r["action"] == "configure_leader"]
        if to_configure and not args.yes:
            targets_desc = ", ".join(f"{r['rack']}->{r['leader']}" for r in to_configure)
            answer = input(f"Confirm NMX setup on {targets_desc}? Type 'yes' to continue: ").strip()
            if answer != "yes":
                print("ERROR: operator aborted before any write", file=sys.stderr)
                return EXIT_USAGE

        for report in rack_reports:
            if report["action"] != "configure_leader":
                continue
            rk = str(report["rack"])
            leader_name = str(report["leader"])
            leader_probe = next(p for p in probes_by_rack[rk] if p.hostname == leader_name)
            ok_cfg, msg_cfg, final_probe = configure_and_verify_leader(
                leader_probe,
                user=args.user,
                connect_timeout=int(args.connect_timeout),
                known_hosts=known_hosts,
                password=fd_password,
                fm_config_url=args.fm_config_url,
                enable_manager=bool(args.enable_manager),
                verify_timeout=int(args.verify_timeout),
                poll_interval=int(args.poll_interval),
            )
            report["ok"] = ok_cfg
            report["verified"] = ok_cfg
            report["action"] = "configured_leader" if ok_cfg else "apply_failed"
            report["reason"] = msg_cfg
            report["switches"] = [
                (final_probe if s["hostname"] == leader_name else p).to_summary_dict()
                for s, p in zip(report["switches"], sorted(
                    probes_by_rack[rk],
                    key=lambda x: (x.physical_index, _natural_key(device_identity.short_key(x.hostname)), x.row.lineno),
                ))
            ]
        all_ok = all(bool(r["ok"]) for r in rack_reports)

    payload = {
        "schema": "http.nmx-setup/v1",
        "mode": mode_name,
        "status": "ok" if all_ok else "failed",
        "project_dir": os.fspath(project_dir) if project_dir is not None else None,
        "devices_file": os.fspath(csv_path.resolve()),
        "fm_config_url": _redact_uri(args.fm_config_url or "") or None,
        "racks": rack_reports,
    }
    if args.json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        for r in rack_reports:
            tag = "OK" if r["ok"] else "FAIL"
            sys.stdout.write(f"[{tag}] rack={r['rack']} action={r['action']} leader={r['leader'] or '-'}: {r['reason']}\n")
    return EXIT_OK if all_ok else EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
