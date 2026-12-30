"""IB switch (NVOS ib-sw) adapter for the fleet engine: upgrade v2 (owner 2026-10-23; review 15.1-15.13).

IbFamily tells tools/fleet_engine.py what an IB upgrade consists of (os -> bios -> cpld,
OS images relayed below 10G, v1 canary rules, v1 step rendering); LiveOps acts on one
switch through tools/fleet_ssh.py sessions and returns plain facts; the engine decides.
A later nvl-sw adapter supplies its own family, check script and ops on the same engine. Reused from v1 are only pure functions: the NVOS table parsers,
version/health judgements, the configuration comparator, the step renderer and the
owned runner, plus the SFTP-only authorized_keys read/replace. Nothing here takes a
shared lock or reads another switch's evidence.
"""
from __future__ import annotations

from collections import deque
import base64
from dataclasses import dataclass, field
import hashlib
import json
import posixpath
import re
import secrets
import shlex
import stat
import subprocess
import socket
import sys
import types
from pathlib import Path

# M4 is imported by package name from the repository root (P3b :162; v3.1.7 H10a-O9 (a)).
_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[1])
if _REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, _REPOSITORY_ROOT)
from tools.device_identity import normalize_mac, normalize_sn, same_device  # noqa: E402

from ibsw_upgrade_access import _key_lines, _read_keys, _replace_keys, merge_authorized_keys, AccessHold
from ibsw_upgrade_component import _bios_upgrade_needed, _cpld_upgrade_needed, compare_bios_versions, render_declared_step
from ibsw_upgrade_contract import (compare_commands, decide_bios_auto_image_cleanup, firmware_table_has_bmc,
                                   parse_platform_serial_number, parse_readonly_firmware_info,
                                   parse_readonly_query_data, parse_system_image_state, record_readonly_query,
                                   select_os_path, ssd_check_from_firmware, _documented_firmware_fields,
                                   _documented_table_lines, _version)
from ibsw_upgrade_executor import _owned_runner_bytes
from ibsw_upgrade_observer import (_assess_component_health, _assess_component_versions, _is_nvos_initializing,
                                   _require_upgrade_health, _NativeObservationHold)
from ibsw_upgrade_schedule import declared_step_key, select_os_canaries
import fleet_distribution as dist
import fleet_engine
import fleet_ssh as ssh

SCRIPTS = Path(__file__).resolve().parents[1] / "infiniband/bringup/xdr-upgrade"
CHECK_SCRIPT = (SCRIPTS / "ibsw-check.sh").read_bytes()
CHECK_SCRIPT_WITH_PLATFORM = CHECK_SCRIPT.replace(
    b'        item identity "$LIMIT" identity\n',
    b'        item identity "$LIMIT" identity\n        item platform "$LIMIT" nv show platform\n',
)
FETCH_HELPER = (Path(__file__).resolve().parent / "fleet_fetch_helper.py").read_bytes()
VERSION_ARGV = ("nv", "show", "system", "version")
FIRMWARE_ARGV = ("nv", "show", "platform", "firmware")
HEALTH_ARGV = ("nv", "show", "system", "health")
PREINSTALL_STAGES = {
    "PACKAGE_DOWNLOAD", "WAIT_DOWNLOAD_RECORD", "PACKAGE_READY", "IMAGE_FETCH", "BIOS_FETCH", "CPLD_FETCH",
    "BIOS_AUTO_PRECHECK", "BIOS_AUTO_UNINSTALL_IMAGE", "BIOS_AUTO_ENABLE",
}
CHECK_SECONDS = 300.0
VERIFY_SECONDS = 600.0
LONG_COMMAND_SECONDS = 120.0


class DeviceError(Exception):
    """Fixed reason code; `detail` is a safe short text, never device output or a secret."""

    def __init__(self, code, detail=""):
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code, self.detail = code, detail


# ---------------------------------------------------------------- check script

def run_check(session, mode, *args, timeout=CHECK_SECONDS, script=CHECK_SCRIPT):
    """Send ibsw-check.sh over stdin; {item: (rc, stdout, stderr)}. CHECK_INCOMPLETE names in its detail the
    first item of the mode, in the script's order, that did not come back (v3.1.9 A6P G2), e.g. `precheck: staged`;
    `IBSW_CHECK_END` when every item came back but the end marker did not."""
    command = "/bin/bash -s -- " + " ".join(shlex.quote(str(value)) for value in (mode, *args))
    result = session.run(command, stdin=script, timeout=timeout)
    lines = result.stdout.split(b"\n")
    if (not result.complete or result.rc != 0 or not lines or lines[0] != b"IBSW_CHECK_BEGIN " + mode.encode()
            or b"IBSW_CHECK_END ok" not in lines):
        section = re.search(rb"^    " + re.escape(mode.encode()) + rb"\)\n(.*?);;", script, re.M | re.S)
        expected = re.findall(rb"^\s*item (\S+) ", section[1], re.M) if section else []   # the script's own names
        returned = {line.split(b" ")[1] for line in lines
                    if line.startswith(b"IBSW_ITEM ") and len(line.split(b" ")) == 5}
        missing = next((name for name in expected if name not in returned), b"IBSW_CHECK_END")
        raise DeviceError("CHECK_INCOMPLETE", f"{mode}: {missing.decode('ascii')}")
    items = {}
    for line in lines[1:]:
        if not line.startswith(b"IBSW_ITEM "):
            continue
        parts = line.split(b" ")
        if len(parts) != 5:
            raise DeviceError("CHECK_INCOMPLETE", mode)
        decode = (lambda value: b"" if value == b"-" else base64.b64decode(value, validate=True))
        items[parts[1].decode("ascii")] = (int(parts[2]), decode(parts[3]), decode(parts[4]))
    return items


def run_check_for_device(session, device, mode, *args, timeout=CHECK_SECONDS):
    need_platform = bool(getattr(device, "sn", "")) and mode in ("precheck", "dispatch", "verify")
    chosen = CHECK_SCRIPT_WITH_PLATFORM if need_platform else CHECK_SCRIPT
    return run_check(session, mode, *args, timeout=timeout, script=chosen)


def _text(items, name):
    rc, out, err = items[name]
    if rc != 0 or err:
        raise DeviceError(name.upper() + "_QUERY_FAILED")
    return out.decode("utf-8", "replace")


def _record(items, name, argv):
    rc, out, err = items[name]
    return record_readonly_query(argv, out, err, None if rc == 124 else rc)


def raw_row(command, item):
    rc, out, err = item
    return {"command": command, "stdout_base64": base64.b64encode(out).decode("ascii"),
            "stderr_base64": base64.b64encode(err).decode("ascii"), "returncode": None if rc == 124 else rc,
            "stream_complete": rc != 124}


OBSERVED_READS = (("identity", "hostname; cat /sys/class/net/eth0/address"),
                  ("platform", "nv show platform"),
                  ("boot_id", "cat /proc/sys/kernel/random/boot_id"), ("version", "nv show system version"),
                  ("firmware", "nv show platform firmware"), ("health", "nv show system health"))
DIGEST_READS = (("config_show", "nv config show -o commands"), ("config_diff", "nv config diff -o commands"))


def observation(facts):
    """G2 (v3.1.9 A6P, 问题文件 §40.1; 指导 WP-3 :246「verify 保留脱敏原始观测」): the check items one verification
    read, as raw_row rows; the configuration export and pending diff only by size and sha256 (脱敏: an export can
    hold account password hashes; the export before the upgrade is kept as before-<stage>.commands already)."""
    rows = [raw_row(command, facts.raw[name]) for name, command in OBSERVED_READS if name in facts.raw]
    for name, command in DIGEST_READS:
        if name in facts.raw:
            rc, out, err = facts.raw[name]
            rows.append(dict(command=command, returncode=None if rc == 124 else rc, stream_complete=rc != 124,
                             stdout_bytes=len(out), stdout_sha256=hashlib.sha256(out).hexdigest(),
                             stderr_bytes=len(err), stderr_sha256=hashlib.sha256(err).hexdigest()))
    return rows


# ---------------------------------------------------------------- facts and plan

@dataclass
class Run:
    name: str
    boot_id: str | None
    stdout_mtime: int | None
    alive: bool
    post_install: bool
    exit_code: str | None


@dataclass
class Facts:
    boot_id: str
    uptime: float
    now: int | None
    os_version: str
    os_record: object
    firmware_record: object
    health_record: object
    health_complete: bool
    before_commands: bytes | None
    pending_diff: bytes | None
    runs: list
    staged: dict
    uid: int | None = None
    home: str | None = None
    free_bytes: int | None = None
    capability_missing: tuple = ()
    raw: dict = field(default_factory=dict)

    def guard(self):
        """BUSY: an upgrade step is still running. PENDING: since this boot a step requested an install."""
        boot_time = (self.now - self.uptime) if self.now is not None else None
        for run in self.runs:
            if run.alive:
                return "BUSY", run.name
        for run in self.runs:
            if not run.post_install:
                continue
            if run.boot_id is not None:
                if run.boot_id == self.boot_id:
                    return "PREVIOUS_INSTALL_PENDING", run.name
            elif run.stdout_mtime is not None and boot_time is not None and run.stdout_mtime > boot_time:
                return "PREVIOUS_INSTALL_PENDING", run.name
        return None, None


def check_identity(items, device):
    rc, out, err = items["identity"]
    lines = out.decode("ascii", "replace").splitlines()
    if rc != 0 or err or len(lines) != 2:
        raise DeviceError("DEVICE_IDENTITY_QUERY_FAILED")
    if not same_device(lines[0], device.hostname):
        raise DeviceError("DEVICE_IDENTITY_MISMATCH")
    exp_mac = getattr(device, "mac", "") or ""
    exp_sn = getattr(device, "sn", "") or ""
    if not exp_mac and not exp_sn:
        raise DeviceError("DEVICE_IDENTITY_MISMATCH")
    if exp_mac:
        try:
            same_mac = normalize_mac(lines[1]) == normalize_mac(exp_mac) != ""
        except ValueError:
            same_mac = False
        if not same_mac:
            raise DeviceError("DEVICE_IDENTITY_MISMATCH")
    if exp_sn:
        if "platform" not in items:
            raise DeviceError("DEVICE_IDENTITY_QUERY_FAILED")
        p_rc, p_out, p_err = items["platform"]
        if p_rc != 0 or p_err:
            raise DeviceError("DEVICE_IDENTITY_QUERY_FAILED")
        try:
            observed_sn = parse_platform_serial_number(p_out)
            target_sn = normalize_sn(exp_sn, allow_empty=False)
        except ValueError:
            raise DeviceError("DEVICE_IDENTITY_MISMATCH") from None
        if observed_sn != target_sn:
            raise DeviceError("DEVICE_IDENTITY_MISMATCH")


def _boot(items):
    value = _text(items, "boot_id").strip()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value):
        raise DeviceError("BOOT_ID_QUERY_FAILED")
    return value


def _runs(items):
    found = []
    for line in _text(items, "runs").splitlines():
        parts = line.split(" ")
        if len(parts) != 6 or not parts[0].startswith(".ibsw-"):
            continue
        found.append(Run(parts[0], None if parts[1] == "-" else parts[1],
                         int(parts[2]) if parts[2].isdigit() else None, parts[3] == "1", parts[4] == "1",
                         None if parts[5] == "-" else parts[5]))
    return found


def _staged(items):
    staged = {}
    if "staged" not in items:
        return staged
    for line in _text(items, "staged").splitlines():
        parts = line.split(" ")
        if len(parts) == 3 and parts[1].isdigit() and re.fullmatch(r"[0-9a-f]{64}", parts[2]):
            staged[parts[0]] = (int(parts[1]), parts[2])
    return staged


def facts_from(items, device):
    check_identity(items, device)
    os_record = _record(items, "version", VERSION_ARGV)
    parsed = parse_readonly_query_data(os_record)
    if parsed.state != "TEXT_DATA_PARSED":
        raise DeviceError("OS_VERSION_PARSE_FAILED")
    facts = Facts(
        boot_id=_boot(items),
        uptime=float(_text(items, "uptime").strip() or 0) if "uptime" in items else 0.0,
        now=int(_text(items, "now").strip()) if "now" in items and items["now"][0] == 0 else None,
        os_version=dict(parsed.fields)["image_version_text"],
        os_record=os_record,
        firmware_record=_record(items, "firmware", FIRMWARE_ARGV),
        health_record=_record(items, "health", HEALTH_ARGV),
        health_complete=items["health"][0] != 124,
        before_commands=items["config_show"][1] if items["config_show"][0] == 0 and not items["config_show"][2] else None,
        pending_diff=items["config_diff"][1] if items["config_diff"][0] == 0 and not items["config_diff"][2] else None,
        runs=_runs(items) if "runs" in items else [], staged=_staged(items), raw=items)
    if "account" in items:
        facts.uid, facts.home = parse_account(items["account"][1], expected_user=None)
    if "free_kib" in items and items["free_kib"][0] == 0 and items["free_kib"][1].strip().isdigit():
        facts.free_bytes = int(items["free_kib"][1].strip()) * 1024
    if "capability" in items and items["capability"][0] != 0:
        facts.capability_missing = tuple(items["capability"][1].decode("ascii", "replace").split()[1:])
    return facts


def parse_account(payload, *, expected_user):
    try:
        lines = payload.decode("utf-8").splitlines()
        uid, fields = int(lines[0]), lines[1].split(":")
        if len(lines) != 2 or len(fields) != 7 or int(fields[2]) != uid:
            raise ValueError()
        if expected_user is not None and fields[0] != expected_user:
            raise ValueError()
        return uid, fields[5]
    except (ValueError, IndexError, UnicodeError):
        raise DeviceError("REMOTE_ACCOUNT_QUERY_FAILED") from None


@dataclass
class Plan:
    os_path: tuple = ()
    bios: bool = False
    cpld: bool = False
    issues: tuple = ()
    rows: tuple = ()

    @property
    def needed(self):
        return tuple(name for name, flag in (("os", bool(self.os_path)), ("bios", self.bios), ("cpld", self.cpld)) if flag)


def cpld_slots(firmware_stdout):
    firmware = dict(_documented_firmware_fields(_documented_table_lines(firmware_stdout), targets=("CPLD",)))
    slots = []
    for slot, value in firmware.items():
        match = re.fullmatch(r"(CPLD[0-9]+)_(REV[0-9]+)", value)
        if match is None:
            raise ValueError("unknown CPLD Actual FW")
        slots.append((slot, match[1], match[2]))
    return tuple(slots)


def plan_device(policy, selected, facts, *, available=None):
    """Which components this switch needs, like v1's initial data plan (observer.py:385-442)."""
    rows, issues = [], []
    os_path, bios, cpld = (), False, False
    row = dict(component="os", current=facts.os_version, target=policy.final_os, action="PREREQUISITE_VERIFIED", path=[])
    rows.append(row)
    if "os" in selected:
        try:
            os_path = select_os_path(policy, facts.os_version, available=available)
            row.update(action="UPGRADE_REQUIRED" if os_path else "AT_TARGET_NO_FLASH",
                       path=[facts.os_version] + [package.version for package in os_path])
        except ValueError as error:
            row["action"] = "REVIEW_REQUIRED"
            issues.append(("os", "OS_PACKAGE_ROUTE_UNAVAILABLE" if
                           str(error) == "OS stage has no available declared package; never skip a stage"
                           else "OS_UPGRADE_PATH_REJECTED"))
    elif _version(facts.os_version) != policy.final_os:
        issues.append(("os", "OS_FINAL_NOT_REACHED"))
    record = facts.firmware_record
    for component in ("bios", "cpld"):
        if component not in selected:
            continue
        entry = dict(component=component, current="UNVERIFIED", action="REVIEW_REQUIRED",
                     target=policy.effective_bios_version if component == "bios" else
                     "+".join(name + "_" + version for name, version in policy.cpld_targets))
        rows.append(entry)
        try:
            if record.returncode != 0 or record.stderr:
                raise ValueError("firmware query incomplete")
            if component == "bios":
                current = dict(_documented_firmware_fields(_documented_table_lines(record.stdout), targets=("BIOS",)))["BIOS"]
                entry["current"] = current
                bios = _bios_upgrade_needed(policy, current)
                if not bios:
                    entry["action"] = "AT_TARGET_NO_FLASH"
                elif policy.bios_auto_update and firmware_table_has_bmc(record.stdout):
                    bios = False
                    issues.append(("bios", "BIOS_AUTO_UPDATE_BMC_REJECTED"))
                else:
                    entry["action"] = "UPGRADE_REQUIRED"
            else:
                slots = cpld_slots(record.stdout)
                entry["current"] = ";".join(f"{slot}={name}_{revision}" for slot, name, revision in slots)
                cpld = _cpld_upgrade_needed(policy, slots)
                entry["action"] = "UPGRADE_REQUIRED" if cpld else "AT_TARGET_NO_FLASH"
        except ValueError:
            issues.append((component, "FIRMWARE_QUERY_FAILED" if record.returncode != 0 or record.stderr else
                           component.upper() + "_VERSION_CHECK_FAILED"))
    return Plan(tuple(os_path), bios, cpld, tuple(issues), tuple(rows))


def health_state(record, *, complete, force):
    """(observed PASS/FAIL/UNAVAILABLE, reason code or None, admitted?) using v1's health gate."""
    result = _require_upgrade_health(record, force=True, complete=complete)
    code = result["reason_code"]
    observed = "PASS" if not code else "FAIL" if code == "HEALTH_PRECHECK_NOT_OK" else "UNAVAILABLE"
    return observed, code, (not code) or force


def version_at_target(policy, step, facts):
    """04 Q-113: whether the version read back for the step's component is exactly the step's target."""
    try:
        _assess_component_versions(policy, types.SimpleNamespace(component=step.component,
                                                                 target_version=step.target_version),
                                   facts.os_record, facts.firmware_record)
    except (ValueError, KeyError):
        return False
    return True


def ssd_row(policy, facts, basis):
    if policy.ssd_version is None or _version(facts.os_version) != policy.final_os:
        return None
    return ssd_check_from_firmware(policy.ssd_version, raw_row("nv show platform firmware", facts.raw["firmware"]),
                                   verification_basis=basis)


# ---------------------------------------------------------------- authorized_keys

@dataclass(frozen=True)
class AccessBackup:
    uid: int
    home: str
    payload: bytes

    def document(self, device, management_key):
        doc = dict(schema_version=1, hostname=device.hostname, address=device.address, mac=device.mac,
                   uid=self.uid, home=self.home, management_key=management_key,
                   authorized_keys_sha256=hashlib.sha256(self.payload).hexdigest())
        if getattr(device, "sn", ""):
            doc["sn"] = device.sn
        return doc


def account(session, user):
    result = session.run('id -u; getent passwd "$(id -u)"')
    if not result.ok:
        raise DeviceError("REMOTE_ACCOUNT_QUERY_FAILED")
    return parse_account(result.stdout, expected_user=user)


def _access_error(error):
    code = getattr(error, "reason_code", None) or "AUTHORIZED_KEYS_UNSAFE"
    return DeviceError(code)


def read_keys(session, user):
    uid, home = account(session, user)
    try:
        payload, exists = _read_keys(session.sftp(), home, uid)
    except AccessHold as error:
        transport = getattr(session, "transport", None)
        if transport is not None and not transport.is_active():
            raise ssh.SshError("COMMAND_INCOMPLETE") from None
        raise _access_error(error) from None
    except Exception as error:
        if type(error) is ssh._sdk().SSHException:
            raise ssh.SshError("COMMAND_INCOMPLETE") from None
        raise
    return uid, home, payload, exists


def prepare_access(password_session, key_session_factory, *, user, management_line, management_fingerprint,
                   record_import):
    """Make sure the management key logs in, importing it with the password session if missing (v1 access.py:315-406)."""
    uid, home, payload, exists = read_keys(password_session, user)
    if management_fingerprint not in _key_lines(payload):
        try:
            desired = merge_authorized_keys(management_line, payload) if payload else management_line
            record_import(payload, desired)                    # durable request before the write
            _replace_keys(password_session.sftp(), home, uid, payload, desired, exists,
                          failure="MANAGEMENT_KEY_IMPORT_FAILED")
        except AccessHold as error:
            raise _access_error(error) from None
        payload = desired
    with key_session_factory() as session:
        verified_uid, verified_home, actual, _exists = read_keys(session, user)
    if (verified_uid, verified_home) != (uid, home):
        raise DeviceError("AUTHORIZED_KEYS_ACCOUNT_CHANGED")
    if actual != payload:
        raise DeviceError("AUTHORIZED_KEYS_CHANGED_DURING_RECOVERY")
    return AccessBackup(uid, home, payload)


def access_unchanged(session, backup, user):
    uid, home, current, _exists = read_keys(session, user)
    if (uid, home) != (backup.uid, backup.home):
        raise DeviceError("AUTHORIZED_KEYS_ACCOUNT_CHANGED")
    try:
        if merge_authorized_keys(backup.payload, current) != current:
            raise DeviceError("AUTHORIZED_KEYS_CHANGED_BEFORE_UPGRADE")
    except AccessHold as error:
        raise _access_error(error) from None


def restore_access(session, backup, user, *, record_restore):
    """Put back authorization lines that a reboot dropped; returns whether anything was written."""
    uid, home, current, exists = read_keys(session, user)
    if (uid, home) != (backup.uid, backup.home):
        raise DeviceError("AUTHORIZED_KEYS_ACCOUNT_CHANGED")
    try:
        merged = merge_authorized_keys(backup.payload, current)
        if merged == current:
            return False
        record_restore(current, merged)
        _replace_keys(session.sftp(), home, uid, current, merged, exists, failure="AUTHORIZED_KEYS_RESTORE_FAILED")
    except AccessHold as error:
        raise _access_error(error) from None
    return True


# ---------------------------------------------------------------- dispatch

@dataclass(frozen=True)
class Step:
    component: str
    package_index: int
    stage: str
    target_version: str
    script: bytes
    binding: tuple
    effect: str
    remote_dir: str = ""

    @property
    def header(self):
        return json.dumps(list(self.binding), ensure_ascii=True, separators=(",", ":"))


def render_step(policy, device, *, component, package_index, run_id, switch_dir,
                uninstall_nonrunning_image=False):
    """The v1 component section with the local method: the package is already staged and verified."""
    stage = declared_step_key(policy, component, package_index)
    rendered = render_declared_step(policy, device, component=component, package_index=package_index,
                                    run_id=run_id, method="local", switch_dir=switch_dir,
                                    uninstall_nonrunning_image=uninstall_nonrunning_image)
    stage_name = f"os-{package_index:04d}" if component == "os" else stage
    return Step(component, package_index, stage_name, rendered.target_version, rendered.script.encode("utf-8"),
                tuple(rendered.binding), rendered.expected_install_effect)


def _remote_private(item, uid, *, directory):
    if (not (stat.S_ISDIR(item.st_mode) if directory else stat.S_ISREG(item.st_mode))
            or item.st_uid != uid or stat.S_IMODE(item.st_mode) != (0o700 if directory else 0o600)):
        raise DeviceError("REMOTE_PATH_UNSAFE")


def _upload(sftp, uid, path, payload):
    handle = sftp.open(path, "wx")
    try:
        sftp.chmod(path, 0o600)
        handle.write(payload)
        handle.flush()
    finally:
        handle.close()
    _remote_private(sftp.lstat(path), uid, directory=False)
    with sftp.open(path, "rb") as handle:
        if handle.read(len(payload + b"") + 1) != payload:
            raise DeviceError("UPLOAD_READBACK_MISMATCH")


def upload_step(session, step, *, uid, run_id, hostname, switch_dir, permit_image_uninstall=False):
    """Private step directory with step.sh, runner.sh and empty logs (v1 executor.py:166-277 layout)."""
    sftp = session.sftp()
    path = "/"
    item = None
    for part in switch_dir.strip("/").split("/"):
        path = posixpath.join(path, part)
        item = sftp.lstat(path)
        if not stat.S_ISDIR(item.st_mode) or item.st_mode & 0o022:
            raise DeviceError("REMOTE_PATH_UNSAFE")
    if item is None or item.st_uid != uid:
        raise DeviceError("REMOTE_PATH_UNSAFE")
    remote_dir = posixpath.join(switch_dir, f".ibsw-{run_id}-{hostname}-{step.stage}-{secrets.token_hex(16)}")
    sftp.mkdir(remote_dir, 0o700)
    sftp.chmod(remote_dir, 0o700)
    _remote_private(sftp.lstat(remote_dir), uid, directory=True)
    remote = posixpath.join(remote_dir, "step.sh")
    _upload(sftp, uid, remote, step.script)
    binding = dict(run_id=run_id, node=dict(hostname=hostname), component=step.component, stage=step.stage,
                   script_sha256=hashlib.sha256(step.script).hexdigest())
    _upload(sftp, uid, posixpath.join(remote_dir, "runner.sh"), _owned_runner_bytes(binding, remote))
    if permit_image_uninstall:
        if not isinstance(permit_image_uninstall, dict):
            raise DeviceError("INVALID_UNINSTALL_PERMIT")
        req_fields = ("current_slot", "current_version", "target_slot", "target_version")
        if any(not str(permit_image_uninstall.get(k) or "").strip() for k in req_fields):
            raise DeviceError("INVALID_UNINSTALL_PERMIT")
        permit_bytes = (
            "UNINSTALL_APPROVED\n"
            f"current_slot={str(permit_image_uninstall['current_slot']).strip()}\n"
            f"current_version={str(permit_image_uninstall['current_version']).strip()}\n"
            f"target_slot={str(permit_image_uninstall['target_slot']).strip()}\n"
            f"target_version={str(permit_image_uninstall['target_version']).strip()}\n"
        ).encode("ascii")
        _upload(sftp, uid, posixpath.join(remote_dir, "uninstall-nonrunning-image.permit"), permit_bytes)
    for name in ("execution.stdout", "execution.stderr"):
        _upload(sftp, uid, posixpath.join(remote_dir, name), b"")
    return remote_dir


def launch_command(remote_dir):
    """`cd` stays in the foreground (v3.1.6 G8, R-047): only the runner goes to the background with its own
    redirections, so nothing holds the SSH channel and `$!` is the runner's PID."""
    quoted = shlex.quote(remote_dir)
    return (f"cd {quoted} || exit 1; /usr/bin/nohup /bin/bash runner.sh >>execution.stdout 2>>execution.stderr "
            f"</dev/null & printf '%s %s\\n' \"$(cat /proc/sys/kernel/random/boot_id)\" \"$!\" > "
            f"{quoted}/launch.record; printf 'IBSW_LAUNCH_REQUESTED\\n'")


def launch(session, remote_dir):
    """True when the switch confirmed the launch; raises SshError when that is unknown."""
    result = session.run(launch_command(remote_dir), timeout=ssh.COMMAND_SECONDS)
    return result.complete and result.rc == 0 and result.stdout == b"IBSW_LAUNCH_REQUESTED\n"


# ---------------------------------------------------------------- probing

def classify_step(text, step, boot_before):
    """Outcome of a step from its markers (review 15.2): running, exit_zero, preinstall_failed, exit_after_install."""
    header, exit_code, stages, component_stage, effect, footer = None, None, [], False, False, None
    for line in text.splitlines():
        if line.startswith("header "):
            header = line[len("header "):]
        elif line.startswith("exit "):
            tokens = line[len("exit "):].split()
            if tokens:
                if (len(tokens) == 7 and tokens[0] == "IBSW_OWNED_EXIT_V1" and tokens[3] == step.component
                        and tokens[4] == step.stage and tokens[5] == hashlib.sha256(step.script).hexdigest()
                        and re.fullmatch(r"[0-9]{1,3}", tokens[6])):
                    exit_code = int(tokens[6])
                else:
                    return "exit_after_install", "EXIT_RECORD_INVALID"
        elif line.startswith("IBSW_STAGE="):
            stages.append(line.split("=", 1)[1])
        elif line.startswith("IBSW_COMPONENT_STAGE="):
            component_stage = True
        elif line.startswith("IBSW_EXPECTED_EFFECT="):
            effect = True
        elif line.startswith("IBSW_EXECUTION_RC="):
            footer = line
    if exit_code is None:
        return "running", None
    if exit_code == 0:
        return "exit_zero", None
    if (header == step.header and stages and stages[-1] in PREINSTALL_STAGES and not component_stage
            and not effect and footer == f"IBSW_EXECUTION_RC={exit_code} IBSW_ACTIVATION_STATE=UNKNOWN"):
        return "preinstall_failed", stages[-1]
    return "exit_after_install", None


def status(session, step, boot_before):
    items = run_check(session, "status", step.remote_dir, timeout=60)
    boot = _boot(items)
    if boot != boot_before:
        return {"kind": "ok", "boot_id": boot, "outcome": "rebooted"}
    rc, out, _err = items["step"]
    if rc != 0:
        return {"kind": "ok", "boot_id": boot, "outcome": "running"}
    outcome, reason = classify_step(out.decode("utf-8", "replace"), step, boot_before)
    return {"kind": "ok", "boot_id": boot, "outcome": outcome, "reason": reason}


def ladder(session, boot_before):
    """Steps 3-5 of the reboot ladder in one session: boot_id, nvued, `nv show system version`."""
    items = run_check(session, "ladder", timeout=90)
    boot = _boot(items)
    if boot == boot_before:
        return {"kind": "boot_same", "boot_id": boot}
    rc, out, _err = items["nvued"]
    state = dict(line.split("=", 1) for line in out.decode("ascii", "replace").splitlines() if "=" in line)
    if rc != 0 or state.get("ActiveState") != "active" or state.get("SubState") != "running":
        return {"kind": "nvued_down", "boot_id": boot}
    rc, out, err = items["version"]
    if _is_nvos_initializing((out, err, rc, rc != 124)) or rc != 0 or err:
        return {"kind": "cli_down", "boot_id": boot}
    parsed = parse_readonly_query_data(record_readonly_query(VERSION_ARGV, out, err, rc))
    if parsed.state != "TEXT_DATA_PARSED":
        return {"kind": "cli_down", "boot_id": boot}
    return {"kind": "ready", "boot_id": boot, "version": dict(parsed.fields)["image_version_text"]}


def ping(address, *, run=subprocess.run):
    """reply / no_reply / error (exit 2 and other local failures are not a reboot signal)."""
    try:
        done = run(["ping", "-c", "3", "-W", "1", "-i", "0.2", "-q", address], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return "error"
    return {0: "reply", 1: "no_reply"}.get(done.returncode, "error")


def tcp22(address, *, timeout=3.0):
    try:
        with socket.create_connection((address, 22), timeout=timeout):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------- packages

def fetch(session, context, *, timeout):
    """Run the fetch helper on the switch; the context (maybe with a password) goes over stdin only."""
    code = base64.b64encode(FETCH_HELPER).decode("ascii")
    command = ("/usr/bin/python3 -c " + shlex.quote("import base64,sys;exec(base64.b64decode(sys.argv[1]))")
               + " " + code)
    result = session.run(command, stdin=(json.dumps(context, separators=(",", ":")) + "\n").encode(), timeout=timeout)
    lines = [line for line in result.stdout.decode("utf-8", "replace").splitlines()
             if line.startswith("IBSW_FETCH_RESULT=")]
    if len(lines) != 1:
        return {"ok": False, "class": "unknown", "code": "FETCH_RESULT_MISSING", "attempts": []}
    try:
        value = json.loads(lines[0].split("=", 1)[1])
    except ValueError:
        return {"ok": False, "class": "unknown", "code": "FETCH_RESULT_INVALID", "attempts": []}
    if value.get("class") not in ("source", "receiver", "unknown", "none") or type(value.get("ok")) is not bool:
        return {"ok": False, "class": "unknown", "code": "FETCH_RESULT_INVALID", "attempts": []}
    return value


# ---------------------------------------------------------------- verification

def assess(policy, step, facts, *, before, baseline_health, force_health):
    """Post-install judgement: versions, configuration and health, like v1 observer.py:980-989.

    Returns (state, reason, difference) with state VERIFIED, BIOS_FALLBACK_REQUIRED, REPAIR or UNKNOWN."""
    below_target_fallback = False
    try:
        _assess_component_versions(policy, types.SimpleNamespace(component=step.component,
                                                                 target_version=step.target_version),
                                   facts.os_record, facts.firmware_record)
    except (ValueError, KeyError) as error:
        if (str(error) == "actual BIOS is below target"
                and getattr(step, "stage", "") == "bios_auto"
                and policy.bios is not None):
            below_target_fallback = True
        else:
            return "UNKNOWN", "COMPONENT_VERSION_NOT_VERIFIED", None
    if facts.pending_diff is None or facts.pending_diff.strip():
        return "UNKNOWN", "CONFIG_PENDING_NOT_EMPTY", None
    if facts.before_commands is None or not before:
        return "UNKNOWN", "CONFIG_BACKUP_QUERY_FAILED", None
    difference = compare_commands(before.decode("utf-8", "replace"), facts.before_commands.decode("utf-8", "replace"))
    try:
        _assess_component_health(baseline_health, facts.health_record, force=force_health)
    except _NativeObservationHold as error:
        return "UNKNOWN", getattr(error, "reason_code", "HEALTH_DEGRADED"), None
    if difference.state == "PASS":
        if below_target_fallback:
            return "BIOS_FALLBACK_REQUIRED", "BIOS_AUTO_BELOW_TARGET_FALLBACK", difference
        return "VERIFIED", None, difference
    if difference.state == "REPAIR_REQUIRED":
        return "REPAIR", None, difference
    return "UNKNOWN", "CONFIG_COMPARISON_REVIEW_REQUIRED", difference


def repair(session, device, before, after, difference, *, uid, switch_dir, record):
    """Apply only the missing NVUE lines (v1 observer.py:1044-1106); never shell, never resent automatically."""
    missing = ("\n".join(difference.missing) + "\n").encode("utf-8")

    def query(command, timeout=ssh.COMMAND_SECONDS):
        result = session.run(command, timeout=timeout)
        record(command, result)
        if not result.ok:
            raise DeviceError("CONFIG_REPAIR_FAILED", command.split(" /")[0])
        return result.stdout

    if query("nv config show -o commands") != after:
        raise DeviceError("CONFIG_REPAIR_FAILED", "export changed before repair")
    if query("nv config diff -o commands").strip():
        raise DeviceError("CONFIG_REPAIR_FAILED", "foreign pending change")
    remote = posixpath.join(switch_dir, f".ibsw-v2-repair-{secrets.token_hex(16)}.commands")
    try:
        _upload(session.sftp(), uid, remote, missing)
    except Exception as error:
        if type(error) is ssh._sdk().SSHException:
            raise ssh.SshError("COMMAND_INCOMPLETE") from None
        raise
    try:
        query("nv config patch " + shlex.quote(remote))
        pending = query("nv config diff -o commands")
        patch = compare_commands(missing.decode("utf-8"), pending.decode("utf-8", "replace"))
        if patch.state != "PASS" or patch.added:
            raise DeviceError("CONFIG_REPAIR_FAILED", "pending differs from the missing lines")
        identity = session.run("hostname; cat /sys/class/net/eth0/address")
        id_items = {"identity": (identity.rc, identity.stdout, identity.stderr)}
        if getattr(device, "sn", ""):
            platform = session.run("nv show platform", timeout=ssh.COMMAND_SECONDS)
            id_items["platform"] = (platform.rc, platform.stdout, platform.stderr)
        check_identity(id_items, device)
        query("nv config apply -y", LONG_COMMAND_SECONDS)
        query("nv config save", LONG_COMMAND_SECONDS)
        repaired = query("nv config show -o commands")
        if query("nv config diff -o commands").strip() or compare_commands(
                before.decode("utf-8"), repaired.decode("utf-8", "replace")).state != "PASS":
            raise DeviceError("CONFIG_REPAIR_FAILED", "baseline not restored")
        return repaired
    finally:
        try:
            session.sftp().remove(remote)
        except Exception:
            pass


# ---------------------------------------------------------------- live operations

@dataclass(frozen=True)
class ScpServer:
    """The ztp-server account switches pull from with --method scp (password typed by the operator)."""
    host: str
    user: str
    port: int
    host_keys: str
    password: str = field(repr=False)


class LiveOps:
    """What the engine calls, one switch per call, from worker threads. `journal(name, payload)` writes the
    switch's evidence durably and is called before every remote write (write-ahead)."""

    def __init__(self, *, pins, credentials, policy, selected, run_id, switch_dir="/home/admin", force_health=False,
                 management_line=None, method="http", scp_server=None, sock_factory=None,
                 ping_run=subprocess.run, tcp_probe=tcp22, relay_timeout=1200, connector=None, dir_for=None,
                 http_origins=None, http_base=None):
        if method not in ("http", "scp", "push") or (method == "scp" and scp_server is None):
            raise ValueError("--method http, scp with the ztp-server account, or push")
        if http_origins is not None and not http_base:
            raise ValueError("http_origins needs the http_base the package URLs were built with")
        self.pins, self.creds, self.policy, self.selected = pins, credentials, policy, tuple(selected)
        self.run_id, self.switch_dir, self.force_health = run_id, switch_dir, force_health
        self.management_line, self.method, self.scp_server = management_line, method, scp_server
        self.sock_factory, self.ping_run, self.tcp_probe, self.relay_timeout = sock_factory, ping_run, tcp_probe, relay_timeout
        self.connector = connector          # tests: connector(device, method) -> session
        self.require_interactive_password = None  # entry enables only for an interactive upgrade
        self.interactive_precheck_done = None
        self._dir_for = dir_for             # tests: one directory per simulated switch
        # Several HTTP addresses (owner 2026-10-24): hostname -> origin on the switch's own network; the package
        # URLs were built with http_base. A switch without an origin is never sent to another network's address.
        self.http_origins = None if http_origins is None else dict(http_origins)
        self.http_base = http_base
        self.available_packages = None
        self.resolve_packages = None

    def bind_available_packages(self, available):
        """Engine's successful package reads, frozen before any precheck."""
        self.available_packages = available

    def dir_for(self, device):
        """The switch's package/step directory (production: --local-dir, /home/admin)."""
        return self._dir_for(device) if self._dir_for else self.switch_dir

    def http_url(self, device, url):
        """The package URL on the switch's own network (unchanged with one HTTP address)."""
        if self.http_origins is None:
            return url
        origin = self.http_origins.get(device.hostname)
        if origin is None:
            raise DeviceError("HTTP_SERVICE_ADDRESS_NONE", device.hostname)
        if not url.startswith(self.http_base + "/"):
            raise DeviceError("PACKAGE_URL_OUTSIDE_HTTP_BASE")
        return origin + url[len(self.http_base):]

    def _open(self, device, method):
        if self.connector is not None:
            return self.connector(device, method)
        return ssh.connect(device.address, self.pins, self.creds, method=method, sock_factory=self.sock_factory)

    def _connect(self, device, *, password_fallback=True):
        """(session, key_rejected): the key first, the password only after an explicit rejection."""
        try:
            return self._open(device, "key"), False
        except ssh.SshError as error:
            if error.code != "AUTH_REJECTED" or not password_fallback:
                raise
            if self.require_interactive_password is not None:
                self.require_interactive_password(device)
            if not self.creds.password:
                raise
        return self._open(device, "password"), True

    def _password(self, device):
        return self._open(device, "password")

    def precheck(self, device, *, upgrade, staged_names=(), journal):
        try:
            return self._precheck(device, upgrade=upgrade, staged_names=staged_names, journal=journal)
        finally:
            if self.interactive_precheck_done is not None:
                self.interactive_precheck_done(device)

    def _precheck(self, device, *, upgrade, staged_names, journal):
        """Read-only check, then (upgrade) the access bootstrap. A refused password raises SshError
        PASSWORD_REJECTED before anything is written; the engine then holds the other prechecks. `ssd` is the
        informational SSD row of a final OS from the same firmware output (v3.1.6 U8; None otherwise)."""
        session, key_rejected = self._connect(device)
        with session:
            items = run_check_for_device(session, device, "precheck", self.dir_for(device), *staged_names)
        facts = facts_from(items, device)
        plan = plan_device(self.policy, self.selected, facts, available=self.available_packages)
        observed, code, admitted = health_state(facts.health_record, complete=facts.health_complete,
                                                force=self.force_health)
        guard = facts.guard()
        package_error = ""
        if getattr(self, "resolve_packages", None) and plan.needed:
            if plan.os_path and any(not Path(p.path).is_file() for p in plan.os_path):
                available = frozenset(p.path for p in self.policy.os if Path(p.path).is_file())
                alternative = plan_device(self.policy, self.selected, facts, available=available)
                if alternative.os_path:
                    plan = alternative
            try:
                packages = self.resolve_packages(plan)
                checks = [info for info in packages if info.sidecar]
                if checks and upgrade and not guard[0] and admitted:
                    check_session, _ = self._connect(device)
                    with check_session:
                        for info in checks:
                            side = shlex.quote(posixpath.join(self.dir_for(device), info.file + ".sha256"))
                            check = check_session.run(
                                f"set -e; umask 077; t=$(mktemp); trap 'rm -f -- \"$t\"' EXIT; "
                                f'cat > "$t"; mv -f -- "$t" {side}; sha256sum -- {side}',
                                stdin=info.sidecar, timeout=CHECK_SECONDS)
                            if not check.ok or check.stdout.split()[:1] != [hashlib.sha256(info.sidecar).hexdigest().encode()]:
                                raise ValueError(f"SHA256 transfer failed: {info.file}")
                            journal(f"sha256-{info.file}.json", {"expected": info.sha256, "sidecar": "verified"})
            except (OSError, ValueError) as exc:
                package_error = f"PACKAGE_UNAVAILABLE {list(plan.needed)}: {exc}"
        if self.policy.family == "nvl" and facts.firmware_record.returncode == 0 and not facts.firmware_record.stderr:
            try:
                ro_fw = parse_readonly_firmware_info(facts.firmware_record.stdout)
            except ValueError:
                ro_fw = {}
            if ro_fw:
                journal("readonly-firmware.json", dict(mode="READ_ONLY_NOT_FLASHED", versions=ro_fw))
        backup = None
        held = {component for component, _code in plan.issues}   # G1: a BIOS/CPLD issue holds only itself
        if upgrade and not package_error and set(plan.needed) - held and held <= set(IbFamily.held_alone) and guard[0] is None:
            def record_import(current, desired):
                journal("access-bootstrap.json", dict(state="MANAGEMENT_KEY_IMPORT_REQUESTED",
                                                      original_base64=base64.b64encode(current).decode(),
                                                      desired_sha256=hashlib.sha256(desired).hexdigest()))
            if self.require_interactive_password is not None:
                self.require_interactive_password(device)
            with self._password(device) as password_session:   # the recovery password works before any write
                backup = prepare_access(password_session, lambda: self._connect(device, password_fallback=False)[0],
                                        user=self.creds.user, management_line=self.management_line,
                                        management_fingerprint=self.creds.key_fingerprint,
                                        record_import=record_import)
            journal("authorized_keys.before", backup.payload)
            journal("access-backup.json", backup.document(device, self.creds.key_fingerprint))
        return dict(facts=facts, plan=plan, health=dict(observed=observed, reason=code, admitted=admitted),
                    guard=guard, backup=backup, key_rejected=key_rejected, package_error=package_error,
                    ssd=ssd_row(self.policy, facts, "PREFLIGHT_OS_AT_TARGET"))   # U8: same firmware output

    def fetch(self, device, package, *, size, sha256, holder=None, url=None):
        """Pull one package into the switch: from a holder switch (scp + password) or the ztp-server;
        with method push the ztp-server writes it instead (v3.1.6 U10)."""
        if holder is None and self.method == "push":
            return self._push(device, package, size=size, sha256=sha256)
        context = dict(dest_dir=self.dir_for(device), name=package.file, size=size, sha256=sha256)
        if holder is not None:
            context.update(method="scp", host=holder.address, user=self.creds.user, port=22,
                           host_keys=self.pins.known_hosts_text(holder.address),
                           path=posixpath.join(self.dir_for(holder), package.file), timeout=int(self.relay_timeout))
            context["password"] = self.creds.password            # the switches' own admin password
            budget = self.relay_timeout + 900
        elif self.method == "http":
            context.update(method="http", url=self.http_url(device, url or package.url), attempts=4, timeout=600)
            budget = 4 * 600 + 15 + 900
        else:
            server = self.scp_server
            context.update(method="scp", host=server.host, user=server.user, port=server.port,
                           host_keys=server.host_keys, path=package.path, timeout=int(self.relay_timeout))
            context["password"] = server.password
            budget = self.relay_timeout + 900
        session, _rejected = self._connect(device)
        with session:
            return fetch(session, context, timeout=budget)

    def _push(self, device, package, *, size, sha256):
        """U10 (owner 11-20 第7条): the ztp-server writes the package over its own key session (pinned host
        key) to a temporary name, the switch reads size and sha256 of that file like the check script's
        `staged`, and only a match is renamed to the real name; otherwise the temporary file is removed. No
        switch connects back to the server. Same result shape as fetch(), plus `pushed` and the sha256."""
        directory = self.dir_for(device)
        temporary = posixpath.join(directory, f".{package.file}.push-{self.run_id}")
        session, _rejected = self._connect(device)
        with session:
            sftp = session.sftp()

            def discard():
                try:
                    sftp.remove(temporary)
                except Exception:            # the session may be gone; the next run's name differs
                    pass
            try:
                with open(package.path, "rb") as source:
                    target = sftp.open(temporary, "wx")
                    try:
                        for block in iter(lambda: source.read(1024 * 1024), b""):
                            target.write(block)
                    finally:
                        target.close()
            except Exception as error:
                if not isinstance(error, OSError) and type(error) is not ssh._sdk().SSHException:
                    raise
                discard()
                return {"ok": False, "class": "receiver", "code": "PUSH_WRITE_FAILED", "pushed": True}
            quoted = shlex.quote(temporary)
            result = session.run(f"stat -c %s -- {quoted} && sha256sum -- {quoted}", timeout=CHECK_SECONDS)
            words = result.stdout.decode("ascii", "replace").split()
            observed = words[1] if result.ok and len(words) == 3 else None
            if observed is None or words[0] != str(size) or observed != sha256:
                discard()
                return {"ok": False, "class": "unknown", "code": "PUSH_SHA256_MISMATCH", "pushed": True,
                        "sha256": observed}
            sftp.posix_rename(temporary, posixpath.join(directory, package.file))
        return {"ok": True, "class": "none", "code": "OK", "pushed": True, "sha256": observed}

    def dispatch(self, device, step, *, backup, staged, journal):
        """Re-check, upload and launch. Raises before the write-ahead record (nothing started);
        returns confirmed None when the launch outcome is unknown (treat as started). Once every re-check
        passed, one password-only login (like v1's VERIFY_RECOVERY_PASSWORD) runs before anything is
        uploaded; a refusal is FAILED PASSWORD_PREWRITE_REJECTED, nothing written (v3.1.6 G6)."""
        session, _rejected = self._connect(device, password_fallback=False)
        with session:
            items = run_check_for_device(session, device, "dispatch", self.dir_for(device), *staged)
            facts = facts_from(items, device)
            guard, where = facts.guard()
            if guard:
                return dict(state="GUARD", reason=guard, detail=where)
            plan = plan_device(self.policy, self.selected, facts, available=self.available_packages)
            component_issues = [code for comp, code in getattr(plan, "issues", ()) if comp == step.component]
            if component_issues:
                return dict(state="GUARD", reason=component_issues[0], facts=facts)
            still = (bool(plan.os_path) and plan.os_path[0].version == step.target_version if step.component == "os"
                     else plan.bios if step.component == "bios" else plan.cpld)
            if not still:
                return dict(state="AT_TARGET", facts=facts)
            if step.component != "os" and _version(facts.os_version) != self.policy.final_os:
                return dict(state="BLOCKED", reason="OS_FINAL_NOT_REACHED")
            _observed, code, admitted = health_state(facts.health_record, complete=facts.health_complete,
                                                     force=self.force_health)
            if not admitted:
                return dict(state="HEALTH_BLOCKED", reason=code)
            before = facts.before_commands
            if before is None:
                return dict(state="FAILED", reason="CONFIG_BACKUP_QUERY_FAILED")
            try:
                before.decode("utf-8")
            except UnicodeError:
                return dict(state="FAILED", reason="CONFIG_BACKUP_NOT_TEXT")
            if not before.strip():
                return dict(state="FAILED", reason="CONFIG_BACKUP_EMPTY")
            if facts.pending_diff is None or facts.pending_diff.strip():
                return dict(state="FAILED", reason="CONFIG_PENDING_NOT_EMPTY")
            for name, expected in staged.items():
                if facts.staged.get(name) != tuple(expected):
                    return dict(state="FAILED", reason="STAGED_PACKAGE_CHANGED", detail=name)
            permit_image_uninstall = False
            if getattr(step, "stage", "") == "bios_auto":
                image_res = session.run("nv show system image", timeout=ssh.COMMAND_SECONDS)
                if not image_res.complete:
                    raise ssh.SshError("COMMAND_INCOMPLETE")
                if image_res.rc != 0 or image_res.stderr:
                    journal("bios-auto-image-before.json", dict(
                        decision="HOLD", target_slot=None, reason="system image query failed",
                        raw=raw_row("nv show system image", (image_res.rc, image_res.stdout, image_res.stderr)),
                    ))
                    return dict(state="GUARD", reason="BIOS_AUTO_IMAGE_CLEANUP_HOLD", detail="system image query failed")
                image_state = parse_system_image_state(image_res.stdout)
                decision, target_slot, cleanup_reason = decide_bios_auto_image_cleanup(image_state)
                journal("bios-auto-image-before.json", dict(
                    decision=decision, target_slot=target_slot, reason=cleanup_reason,
                    slots=dict(image_state.get("slots") or {}),
                    empty_slots=list(image_state.get("empty_slots") or ()),
                    current=image_state.get("current"), next=image_state.get("next"),
                    raw=raw_row("nv show system image", (image_res.rc, image_res.stdout, image_res.stderr)),
                ))
                if decision == "HOLD":
                    return dict(state="GUARD", reason="BIOS_AUTO_IMAGE_CLEANUP_HOLD", detail=cleanup_reason)
                if decision == "UNINSTALL":
                    cur_slot = image_state["current"]
                    permit_image_uninstall = {
                        "current_slot": cur_slot,
                        "current_version": image_state["slots"][cur_slot],
                        "target_slot": target_slot,
                        "target_version": image_state["slots"].get(target_slot, ""),
                    }
            access_unchanged(session, backup, self.creds.user)
            uid, _home = account(session, self.creds.user)
            try:                                   # G6: the recovery password still works before any write
                self.password_login(device)
            except ssh.SshError as error:
                if error.code != "PASSWORD_REJECTED":
                    raise
                return dict(state="FAILED", reason="PASSWORD_PREWRITE_REJECTED")
            upload_kwargs = {"permit_image_uninstall": permit_image_uninstall} if permit_image_uninstall else {}
            remote_dir = upload_step(session, step, uid=uid, run_id=self.run_id, hostname=device.hostname,
                                     switch_dir=self.dir_for(device), **upload_kwargs)
            dispatch_record = dict(state="REQUESTED", component=step.component, stage=step.stage,
                                   target_version=step.target_version, remote_dir=remote_dir,
                                   boot_before=facts.boot_id,
                                   script_sha256=hashlib.sha256(step.script).hexdigest(),
                                   health=raw_row("nv show system health", facts.raw["health"]))   # G9
            if step.component == "bios" and self.policy.bios_auto_update and self.policy.bios is not None:
                journal(f"dispatch-{step.stage}.json", dispatch_record)
            journal("dispatch.json", dispatch_record)
            try:
                confirmed = launch(session, remote_dir)
            except ssh.SshError:
                confirmed = None
        return dict(state="DISPATCHED", remote_dir=remote_dir, boot_before=facts.boot_id, confirmed=confirmed,
                    before_commands=before, health_record=facts.health_record, facts=facts)

    def _probe_session(self, device):
        """Key first, password when the key is rejected (no restore while probing; review 15.5)."""
        return self._connect(device)

    @staticmethod
    def _probe_failure(error):
        """A refused login stays auth_fail for the probes, whether the key or the fallback password was refused."""
        return {"kind": "hostkey" if error.code == "HOST_KEY_MISMATCH" else
                "auth_fail" if error.code in ("AUTH_REJECTED", "PASSWORD_REJECTED") else "connect_fail"}

    def password_login(self, device):
        """Check the typed switch password once: a password-only login that runs `true` and writes nothing.
        Raises SshError, PASSWORD_REJECTED when the switch refuses the password (field 2026-10-24)."""
        with self._password(device) as session:
            session.run("true", timeout=ssh.COMMAND_SECONDS)

    def status(self, device, step, boot_before):
        try:
            session, _rejected = self._probe_session(device)
        except ssh.SshError as error:
            return self._probe_failure(error)
        try:
            with session:
                return status(session, step, boot_before)
        except (ssh.SshError, DeviceError):
            return {"kind": "connect_fail"}

    def ladder(self, device, boot_before, *, backup, journal):
        try:
            session, rejected = self._probe_session(device)
        except ssh.SshError as error:
            return self._probe_failure(error)
        try:
            with session:
                result = ladder(session, boot_before)
                if result["kind"] == "ready" and rejected:
                    restore_access(session, backup, self.creds.user, record_restore=lambda current, merged: journal(
                        "access-restore-requested.json", dict(state="RESTORE_REQUESTED",
                                                              current_base64=base64.b64encode(current).decode(),
                                                              desired_sha256=hashlib.sha256(merged).hexdigest())))
                    result["restored"] = True
        except ssh.SshError:
            return {"kind": "connect_fail"}
        except DeviceError as error:
            return {"kind": "connect_fail"} if error.code == "CHECK_INCOMPLETE" else {"kind": "auth_fail",
                                                                                      "reason": error.code}
        if result.get("restored"):
            try:
                with self._connect(device, password_fallback=False)[0]:
                    pass
            except ssh.SshError:
                return {"kind": "auth_fail", "reason": "KEY_LOGIN_AFTER_RESTORE_FAILED"}
        return result

    def verify(self, device, step, *, boot_after, before, baseline_health, backup, journal):
        """VERIFIED / UNKNOWN / REBOOTED, or HEALTH_PENDING when the health read `status N/A` (the engine asks
        again, v3.1.6 G7). Repairs only missing configuration, after a durable request.

        An SshError leaving here carries `repair_requested`: whether this attempt had already asked for
        repair-requested.json to be written. The engine retries a timed-out verification only when it had
        not (owner 2026-10-23), so a repair is never resent automatically. An answer with facts also carries
        `observed`, the raw reads they came from (G2, `observation`)."""
        attempt = {"repair_requested": False}
        try:
            result = self._verify_once(device, step, boot_after=boot_after, before=before,
                                       baseline_health=baseline_health, backup=backup, journal=journal,
                                       attempt=attempt)
        except ssh.SshError as error:
            error.repair_requested = attempt["repair_requested"]
            raise
        if result.get("facts") is not None:
            result["observed"] = observation(result["facts"])
        return result

    def _verify_once(self, device, step, *, boot_after, before, baseline_health, backup, journal, attempt):
        record_restore = (lambda current, merged: journal("access-restore-requested.json", dict(
            state="RESTORE_REQUESTED", current_base64=base64.b64encode(current).decode(),
            desired_sha256=hashlib.sha256(merged).hexdigest())))
        session, _rejected = self._connect(device)
        repaired = False
        with session:
            restore_access(session, backup, self.creds.user, record_restore=record_restore)
            items = run_check_for_device(session, device, "verify", timeout=VERIFY_SECONDS)
            facts = facts_from(items, device)
            if facts.boot_id != boot_after:
                return dict(state="REBOOTED", boot_id=facts.boot_id)
            if isinstance(baseline_health, dict):          # G9: saved in an earlier run's dispatch.json
                baseline_health = record_readonly_query(
                    HEALTH_ARGV, base64.b64decode(baseline_health["stdout_base64"]),
                    base64.b64decode(baseline_health["stderr_base64"]), baseline_health["returncode"])
            elif baseline_health is None:                   # G9: old evidence without it: the current health alone
                if health_state(facts.health_record, complete=facts.health_complete, force=False)[0] != "PASS":
                    return dict(state="REVIEW", reason="HEALTH_BASELINE_MISSING", facts=facts,
                                version_at_target=version_at_target(self.policy, step, facts))
                baseline_health = facts.health_record
            state, reason, difference = assess(self.policy, step, facts, before=before,
                                               baseline_health=baseline_health, force_health=self.force_health)
            if state == "REPAIR":
                attempt["repair_requested"] = True                 # set before the write: never under-reported
                journal("repair-requested.json", dict(state="REPAIR_REQUESTED", missing=list(difference.missing)))
                rows = []
                try:
                    uid, _home = account(session, self.creds.user)
                    repair(session, device, before, facts.before_commands, difference, uid=uid,
                           switch_dir=self.dir_for(device),
                           record=lambda command, result: rows.append(dict(command=command.split(" /")[0],
                                                                           rc=result.rc)))
                except (DeviceError, ssh.SshError) as error:
                    journal("repair-result.json", dict(state="UNKNOWN", reason=getattr(error, "code", "FAILED"),
                                                       commands=rows))
                    return dict(state="UNKNOWN", reason="CONFIG_REPAIR_FAILED", facts=facts,
                                version_at_target=version_at_target(self.policy, step, facts))
                journal("repair-result.json", dict(state="REPAIRED", commands=rows))
                repaired = True
                items = run_check_for_device(session, device, "verify", timeout=VERIFY_SECONDS)
                facts = facts_from(items, device)
                state, reason, _difference = assess(self.policy, step, facts, before=before,
                                                    baseline_health=baseline_health, force_health=self.force_health)
            if state not in ("VERIFIED", "BIOS_FALLBACK_REQUIRED"):
                if reason == "HEALTH_STATUS_UNAVAILABLE":     # G7: `status N/A`; the engine asks again
                    return dict(state="HEALTH_PENDING", reason=reason, facts=facts, repaired=repaired,
                                version_at_target=version_at_target(self.policy, step, facts),
                                health=raw_row("nv show system health", facts.raw["health"]))
                return dict(state="UNKNOWN", reason=reason, facts=facts, repaired=repaired,
                            version_at_target=version_at_target(self.policy, step, facts))
        with self._connect(device, password_fallback=False)[0] as key_session:   # FINAL_KEY_ACCESS_CHECK
            result = key_session.run("cat /proc/sys/kernel/random/boot_id")
            if not result.ok or result.stdout.decode("ascii", "replace").strip() != boot_after:
                return dict(state="REBOOTED", boot_id=result.stdout.decode("ascii", "replace").strip())
        if state == "BIOS_FALLBACK_REQUIRED":
            observed_bios = dict(
                _documented_firmware_fields(_documented_table_lines(facts.firmware_record.stdout), targets=("BIOS",))
            )["BIOS"]
            return dict(state="BIOS_FALLBACK_REQUIRED", reason=reason, os_version=facts.os_version,
                        observed_bios=observed_bios, repaired=repaired, facts=facts,
                        version_at_target=False, ssd=ssd_row(self.policy, facts, "POST_UPGRADE"))
        return dict(state="VERIFIED", os_version=facts.os_version, repaired=repaired, facts=facts,
                    ssd=ssd_row(self.policy, facts, "POST_UPGRADE"))

    def previous_backup(self, directory):
        """G9: the access backup an earlier run saved for this switch (access-backup.json and
        authorized_keys.before, sha256-bound), None when missing or inconsistent. Read only."""
        try:
            document = json.loads((Path(directory) / "access-backup.json").read_text(encoding="utf-8"))
            payload = (Path(directory) / "authorized_keys.before").read_bytes()
        except (OSError, ValueError):
            return None
        if hashlib.sha256(payload).hexdigest() != document.get("authorized_keys_sha256"):
            return None
        return AccessBackup(document["uid"], document["home"], payload)

    def ping(self, device):
        return ping(device.address, run=self.ping_run)

    def tcp(self, device):
        return self.tcp_probe(device.address)


# ---------------------------------------------------------------- family

class IbFamily(fleet_engine.Family):
    """IB ib-sw: os -> bios -> cpld like v1; OS images are relayed/staggered, BIOS/CPLD pulled directly."""
    name = "ib-sw"
    components = ("os", "bios", "cpld")
    required_programs = ("/bin/bash", "/usr/bin/nohup", "/usr/bin/python3", "/usr/bin/curl", "/usr/bin/scp",
                         "/usr/bin/sha256sum")
    held_alone = ("bios", "cpld")      # a BIOS/CPLD judgement error holds only that component, like v1 (G1)

    def __init__(self, policy, *, push=False):
        self.policy, self.push = policy, push

    def packages(self, selected):
        policy, wanted = self.policy, []
        if "os" in selected:
            wanted += list(policy.os)
        if "bios" in selected and policy.bios:
            wanted.append(policy.bios)
        if "cpld" in selected and policy.cpld_burn:
            wanted += [policy.cpld_burn, policy.cpld_refresh]
        return wanted

    def required_packages(self, plan):
        return list(plan.os_path) + self.packages(set(plan.needed) - {"os"})

    def optional_package_paths(self, selected):
        return frozenset(package.path for package in self.policy.os) if "os" in selected else frozenset()

    def steps(self, plan, component, infos):
        policy, StepPlan = self.policy, fleet_engine.StepPlan
        if component == "os":
            return [StepPlan("os", policy.os.index(package), (infos[package.path],), package.version)
                    for package in plan.os_path]
        if component == "bios":
            if not plan.bios:
                return []
            if policy.bios_auto_update:
                steps = [StepPlan("bios", 0, (), policy.effective_bios_version)]
                if policy.bios is not None:
                    steps.append(StepPlan("bios", 1, (infos[policy.bios.path],), policy.effective_bios_version))
                return steps
            return [StepPlan("bios", 0, (infos[policy.bios.path],), policy.effective_bios_version)]
        if component == "cpld" and plan.cpld:
            target = "+".join(name + "_" + version for name, version in policy.cpld_targets)
            return [StepPlan("cpld", 0, (infos[policy.cpld_burn.path], infos[policy.cpld_refresh.path]), target)]
        return []

    def canaries(self, component, members):
        """Validate IB OS routes through v1; engine owns generic cover and healthy choice.

        None denotes route cover, a list denotes a single whole-component canary.
        """
        if not members:
            return []
        if component == "os":
            rows = [dict(row, hostname=host) for host, plan in members for row in plan.rows if row["component"] == "os"]
            select_os_canaries(self.policy, rows, [host for host, _plan in members])
            return None
        return [members[0][0]]

    def segments(self, plan, component, infos):
        rows = {row['component']: row for row in plan.rows}
        current = rows[component]['current'] if component in rows else ''
        result = []
        for step in self.steps(plan, component, infos):
            if step.packages:
                files = tuple(p.file for p in step.packages)
                hashes = tuple(p.sha256 for p in step.packages)
            else:
                files = ("bios-auto-update",)
                hashes = (hashlib.sha256(f"bios_auto:{step.target_version}".encode("ascii")).hexdigest(),)
            result.append((component, current, step.target_version, files, hashes))
            if component != "bios":
                current = step.target_version
        return result

    def render(self, device, step_plan, *, run_id, switch_dir):
        return render_step(self.policy, device, component=step_plan.component, package_index=step_plan.package_index,
                           run_id=run_id, switch_dir=switch_dir)

    def relay(self, component):
        return component == "os"

    def space_needed(self, plan, infos):
        """Room for one OS image twice (`nv action fetch` copies it); BIOS/CPLD are small. With --push the
        BIOS/CPLD packages this switch gets are counted too, once each (v3.1.6 U10, 问题文件 :2510)."""
        need = 2 * max((infos[package.path].size for package in plan.os_path if package.path in infos), default=0)
        if self.push:
            need += sum(info.size for component in ("bios", "cpld") for step in self.steps(plan, component, infos)
                        for info in step.packages)
        return need


class IbEngine(fleet_engine.Engine):
    """Fleet engine specialization supporting package-less BIOS_AUTO and post-reboot file fallback."""

    def _start_canary_pull(self, now):
        if self.stopping or self.hold or self.phase_blocked or not self.canary_queue:
            return False
        dev = self.devs[self.canary_queue[0]]
        if dev.state != "NEED_STAGE" or dev.category is not None or not self._route_ready(dev):
            return False
        if not dev.current.packages:
            self._staged(dev, "BIOS_AUTO_NO_PACKAGE")
            return False
        return super()._start_canary_pull(now)

    def _open_sessions(self, now):
        if self.stopping or self.hold or self.phase_blocked:
            return
        for dev in sorted(self.devs.values(), key=lambda item: item.order):
            if dev.state == "NEED_STAGE" and dev.category is None and not dev.canary:
                if not dev.current.packages:
                    self._staged(dev, "BIOS_AUTO_NO_PACKAGE")
                elif dev.current.component == "bios" and dev.step_index > 0:
                    dev.need_since = min(dev.need_since, now - self.options.later_hop_batch_seconds)
        super()._open_sessions(now)

    def _on_dispatch(self, dev, event):
        if (event.error is None and event.result is not None
                and event.result.get("state") == "AT_TARGET"
                and getattr(dev.step, "stage", None) == "bios_auto"
                and dev.step_index + 1 < len(dev.steps)):
            dev.steps = dev.steps[:dev.step_index + 1]
            dev.required_steps = {idx for idx in dev.required_steps if idx <= dev.step_index}
        super()._on_dispatch(dev, event)

    def _on_verify(self, dev, event):
        if (dev.recheck is None and event.error is None and event.result is not None
                and getattr(dev.step, "stage", None) == "bios_auto"):
            result = event.result
            if result.get("state") == "VERIFIED" and dev.step_index + 1 < len(dev.steps):
                dev.steps = dev.steps[:dev.step_index + 1]
                dev.required_steps = {idx for idx in dev.required_steps if idx <= dev.step_index}
            elif result.get("state") == "BIOS_FALLBACK_REQUIRED":
                self.evidence.journal(dev.host)(f"verify-{dev.step.stage}.json", dict(
                    state=result["state"], reason=result.get("reason"),
                    os_version=result.get("os_version"),
                    observed_bios=result.get("observed_bios"),
                    repaired=result.get("repaired"), ssd=result.get("ssd"),
                    queued_seconds=round(event.waited, 3),
                    observed=result.get("observed")))
                if result.get("ssd") is not None:
                    dev.ssd_post = result["ssd"]
                dev.performed.append(dict(
                    component=dev.step.component, stage=dev.step.stage,
                    target=dev.step.target_version, warnings=list(dev.warnings),
                    verdict="FALLBACK_REQUIRED", observed_bios=result.get("observed_bios"),
                ))
                dev.verified_steps.add(dev.step_index)
                self._step_done(dev, performed=False)
                return
        super()._on_verify(dev, event)


def _nvsw_physical_sort_key(hostname: str, order: int = 0) -> tuple:
    short = str(hostname or "").strip().split(".", 1)[0].casefold()
    parts = tuple((0, int(tok)) if tok.isdigit() else (1, tok) for tok in re.split(r"(\d+)", short) if tok)
    return (parts, order)


def _is_confirmed_rack_relay_group(group: str, members: list[str]) -> bool:
    return (
        isinstance(group, str)
        and bool(group)
        and group != dist.UNKNOWN_GROUP
        and "@" in group
        and not group.startswith("@")
        and not group.endswith("@")
        and len(members) >= 2
    )


class SingleTierRackRelayScheduler:
    """Single-tier NVOS Rack relay scheduler (`Y22-3`, `< 10G` uplink).

    Contract:
      - Groups strictly by confirmed `<rack_id>@<oob_short_key>` (`@unknown` NEVER
        enters any relay group and always pulls directly from `dist.SERVER`).
      - Picks exactly 1 qualified first-hop switch per confirmed rack (lowest
        physical index, e.g. `sw01`) to fetch & SHA-verify the NVOS image from
        `dist.SERVER`.
      - Remaining selected switches in that rack (up to `fanout=8` concurrent per
        rack, `max_transfers=32` per session) SCP-pull from that single first-hop;
        followers NEVER promote to 2nd-tier holders!
      - If the first-hop fails or is unavailable, remaining switches in that rack
        fall back directly to pulling from `dist.SERVER`.
    """

    def __init__(self, groups, gate, *, holders=(), fanout=8, max_transfers=32,
                 retries=1, holder_failures=2):
        if fanout < 1 or max_transfers < 1 or retries < 0 or holder_failures < 1:
            raise ValueError("positive single-tier relay limits required")
        self.gate = gate
        self.fanout = fanout
        self.max_transfers = max_transfers
        self.retries = retries
        self.holder_failures = holder_failures

        held = set(holders)
        self.groups: dict[str, list[str]] = {}
        self.group_of: dict[str, str] = {}
        self.is_rack_relay: dict[str, bool] = {}
        self.first_hop: dict[str, str | None] = {}
        self.first_hop_ready: dict[str, bool] = {}
        self.first_hop_failed: dict[str, bool] = {}
        self.first_hop_waiting: dict[str, bool] = {}
        self.followers: dict[str, deque[str]] = {}
        self.direct_queue: dict[str, deque[str]] = {}
        self.staged_in_group: dict[str, list[str]] = {}

        for group, raw_members in groups.items():
            members = list(raw_members)
            self.groups[group] = members
            for host in members:
                self.group_of[host] = group
            self.staged_in_group[group] = [h for h in members if h in held]

            if _is_confirmed_rack_relay_group(group, members):
                ordered = [
                    h for _idx, h in sorted(
                        enumerate(members),
                        key=lambda pair: _nvsw_physical_sort_key(pair[1], pair[0]),
                    )
                ]
                prestaged_ordered = [h for h in ordered if h in held]
                chosen_hop = prestaged_ordered[0] if prestaged_ordered else ordered[0]
                hop_ready = chosen_hop in held
                self.is_rack_relay[group] = True
                self.first_hop[group] = chosen_hop
                self.first_hop_ready[group] = hop_ready
                self.first_hop_failed[group] = False
                self.first_hop_waiting[group] = not hop_ready
                self.followers[group] = deque(
                    h for h in ordered if h != chosen_hop and h not in held
                )
                self.direct_queue[group] = deque()
            else:
                self.is_rack_relay[group] = False
                self.first_hop[group] = None
                self.first_hop_ready[group] = False
                self.first_hop_failed[group] = True
                self.first_hop_waiting[group] = False
                self.followers[group] = deque()
                self.direct_queue[group] = deque(h for h in members if h not in held)

        self.load: dict[str, int] = {
            hop: 0 for hop in self.first_hop.values() if hop is not None
        }
        self.active: dict[str, str] = {}
        self.attempts: dict[str, int] = {}
        self.source_failures: dict[str, int] = {}
        self.failed: dict[str, str] = {}
        self.draining: set[str] = set()
        self.released: set[str] = set()
        self.peer_disabled = False
        self._drain()

    def _promote_followers_to_direct_fallback(self, group: str) -> None:
        self.first_hop_failed[group] = True
        self.first_hop_waiting[group] = False
        while self.followers[group]:
            self.direct_queue[group].append(self.followers[group].popleft())

    def assignments(self, now):
        started = []
        # 1) Confirmed rack first-hops pull from SERVER first
        for group in self.groups:
            if len(self.active) >= self.max_transfers:
                break
            if not self.is_rack_relay[group]:
                continue
            hop = self.first_hop[group]
            if hop is not None and self.first_hop_waiting[group] and not self.first_hop_failed[group]:
                if self.gate.available(now):
                    self.first_hop_waiting[group] = False
                    self.gate.start(now)
                    self.active[hop] = dist.SERVER
                    started.append((hop, dist.SERVER))

        # 2) Ready first-hops serve their own rack's followers (1st-tier ONLY, <= fanout)
        for group in self.groups:
            if len(self.active) >= self.max_transfers:
                break
            if not self.is_rack_relay[group] or not self.first_hop_ready[group] or self.first_hop_failed[group]:
                continue
            hop = self.first_hop[group]
            assert hop is not None
            while (
                self.followers[group]
                and self.load[hop] < self.fanout
                and len(self.active) < self.max_transfers
            ):
                rcv = self.followers[group].popleft()
                self.active[rcv] = hop
                self.load[hop] += 1
                started.append((rcv, hop))

        # 3) @unknown, single-switch groups, and direct-fallback followers pull directly from SERVER
        for group in self.groups:
            if len(self.active) >= self.max_transfers:
                break
            dq = self.direct_queue[group]
            while dq and len(self.active) < self.max_transfers:
                if not self.gate.available(now):
                    break
                rcv = dq.popleft()
                self.gate.start(now)
                self.active[rcv] = dist.SERVER
                started.append((rcv, dist.SERVER))

        self._drain()
        return started

    def finished(self, receiver, ok, *, error=dist.UNCLEAR, reason="DISTRIBUTION_FAILED", abandon=False):
        source = self.active.pop(receiver)
        group = self.group_of[receiver]
        if source == dist.SERVER:
            self.gate.finish()
        else:
            self.load[source] -= 1

        hop = self.first_hop.get(group)
        if ok:
            if receiver not in self.staged_in_group[group]:
                self.staged_in_group[group].append(receiver)
            if receiver == hop:
                self.first_hop_ready[group] = True
            self._drain()
            return

        if abandon:
            self.failed[receiver] = reason
            if receiver == hop:
                self._promote_followers_to_direct_fallback(group)
            self._drain()
            return

        if receiver == hop:
            self.attempts[receiver] = self.attempts.get(receiver, 0) + 1
            if self.attempts[receiver] > self.retries:
                self.failed[receiver] = reason
                self._promote_followers_to_direct_fallback(group)
            else:
                self.first_hop_waiting[group] = True
        elif source != dist.SERVER:
            # Follower failed SCP from first-hop: fall back directly to SERVER (never 2nd-tier relay)
            self.source_failures[source] = self.source_failures.get(source, 0) + 1
            if error == dist.SOURCE or self.source_failures[source] >= self.holder_failures:
                self._promote_followers_to_direct_fallback(group)
            self.direct_queue[group].appendleft(receiver)
        else:
            self.attempts[receiver] = self.attempts.get(receiver, 0) + 1
            if self.attempts[receiver] > self.retries:
                self.failed[receiver] = reason
            else:
                self.direct_queue[group].appendleft(receiver)
        self._drain()

    def holder_lost(self, host):
        group = self.group_of.get(host)
        if group is not None and self.first_hop.get(group) == host:
            self._promote_followers_to_direct_fallback(group)
            self._drain()

    def drop(self, host, reason="DROPPED"):
        group = self.group_of.get(host)
        if group is None:
            return
        if self.first_hop.get(group) == host and self.first_hop_waiting[group]:
            self.failed[host] = reason
            self._promote_followers_to_direct_fallback(group)
        elif host in self.followers[group]:
            self.followers[group].remove(host)
            self.failed[host] = reason
        elif host in self.direct_queue[group]:
            self.direct_queue[group].remove(host)
            self.failed[host] = reason
        self._drain()

    def _busy(self, group: str) -> bool:
        return any(self.group_of[rcv] == group for rcv in self.active)

    def _waiting_count(self, group: str) -> int:
        return (
            (1 if self.first_hop_waiting[group] else 0)
            + len(self.followers[group])
            + len(self.direct_queue[group])
        )

    def _drain(self):
        for group in self.groups:
            if self._waiting_count(group) == 0 and not self._busy(group):
                self.draining.add(group)

    def complete(self, group: str) -> bool:
        return self._waiting_count(group) == 0 and not self._busy(group)

    def serving(self, host: str) -> bool:
        return any(src == host for src in self.active.values())

    def releasable(self):
        ready = []
        for group, members in self.groups.items():
            if group in self.released or not self.complete(group):
                continue
            if any(self.serving(h) for h in members):
                continue
            ready.append(group)
        return ready

    def release(self, group: str):
        self.released.add(group)
        return list(self.staged_in_group[group])

    def done(self) -> bool:
        return all(group in self.released for group in self.groups)

    def snapshot(self):
        active_holders = [
            hop for grp, hop in self.first_hop.items()
            if hop is not None and self.first_hop_ready[grp] and not self.first_hop_failed[grp]
            and grp not in self.released
        ]
        waiting_total = sum(self._waiting_count(grp) for grp in self.groups)
        return dict(
            mode="relay",
            transfers=len(self.active),
            max_transfers=self.max_transfers,
            holders=len(active_holders),
            waiting=waiting_total,
            failed=len(self.failed),
            peer_disabled=self.peer_disabled,
            groups={
                grp: (
                    len(self.staged_in_group[grp]),
                    len(members),
                    "released" if grp in self.released else "draining" if grp in self.draining else "",
                )
                for grp, members in self.groups.items()
            },
        )


class NvswFamily(IbFamily):
    """NVLink switch (NVOS nvl-sw): os -> bios -> single-entry CPLD1; OS single-tier Rack relay below 10G."""

    name = "nvl-sw"

    def packages(self, selected):
        policy, wanted = self.policy, []
        if "os" in selected:
            wanted += list(policy.os)
        if "bios" in selected and policy.bios:
            wanted.append(policy.bios)
        if "cpld" in selected and policy.cpld_package:
            wanted.append(policy.cpld_package)
        return wanted

    def steps(self, plan, component, infos):
        if component == "cpld":
            if not plan.cpld:
                return []
            target = "+".join(name + "_" + version for name, version in self.policy.cpld_targets)
            return [fleet_engine.StepPlan("cpld", 0, (infos[self.policy.cpld_package.path],), target)]
        return super().steps(plan, component, infos)


class NvswEngine(IbEngine):
    """Fleet engine specialization for NVSW using Y22-3 SingleTierRackRelayScheduler below 10G."""

    def _open_sessions(self, now):
        if self.stopping or self.hold or self.phase_blocked:
            return
        for dev in sorted(self.devs.values(), key=lambda item: item.order):
            if dev.state == "NEED_STAGE" and dev.category is None and not dev.canary:
                if not dev.current.packages:
                    self._staged(dev, "BIOS_AUTO_NO_PACKAGE")
                elif dev.current.component == "bios" and dev.step_index > 0:
                    dev.need_since = min(dev.need_since, now - self.options.later_hop_batch_seconds)

        waiting = {}
        for dev in self.devs.values():
            if dev.state == "NEED_STAGE" and dev.category is None and not dev.canary:
                waiting.setdefault(dev.current.key, []).append(dev)
        for key, devs in waiting.items():
            later_hop = any(dev.step_index > 0 for dev in devs)
            if later_hop and now - min(dev.need_since for dev in devs) < self.options.later_hop_batch_seconds:
                continue
            names = [dev.host for dev in sorted(devs, key=lambda item: item.order)]
            groups = dist.ordered_groups(self.options.groups, names)
            staged = [
                dev.host for dev in devs
                if all(dev.facts.staged.get(info.file) == (info.size, info.sha256) for info in dev.current.packages)
                and dev.step_index == 0
            ]
            relay = self.family.relay(key[0]) and self.options.link.mode == "relay"
            window = 0
            if relay:
                scheduler = SingleTierRackRelayScheduler(
                    groups, self.gate, holders=staged,
                    fanout=self.options.relay_fanout,
                    max_transfers=self.options.relay_transfers,
                )
            else:
                window = self.options.link.window_seconds(len(names)) if self.family.relay(key[0]) else 0
                scheduler = dist.DirectScheduler(
                    {group: [h for h in hosts if h not in staged] for group, hosts in groups.items()},
                    self.gate, window=window, now=now,
                )
                for host in staged:
                    self._staged(self.devs[host], "PRE_STAGED")
            session = fleet_engine.Session(key, names, scheduler, relay)
            self.sessions.append(session)
            for dev in devs:
                dev.session = session
                if dev.state == "NEED_STAGE":
                    self._set(dev, "STAGING", session=list(key[1:]), relay=relay)
            how = (
                "single-tier rack relay" if relay else
                f"direct, window {min(window, dist.MAX_WINDOW_SECONDS)} s, cap {self.gate.cap or 'none'}"
            )
            self.say(f"[DISTRIBUTE] {key[0]} {', '.join(Path(p).name for p in key[1:])}: {len(names)} switch(es), {how}")
