"""Fixed IB SSH reader and original-request completion observer.

The only factory source is a currently held driver input leaf. Caller-provided
connections, command vectors, parsed versions and boolean evidence cannot be
adopted. Inspection never writes devices. Explicit upgrades may restore their
original authorization through ibsw_upgrade_access after fresh authentication
and identity checks. No dependency installation, trust enrollment or installer
retry occurs here; configuration recovery retains its separate guarded path.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import asdict
from importlib import metadata
import base64
import errno
import hashlib
import io
import json
import os
import re
import shlex
import socket
import threading
import time

from ibsw_upgrade_contract import (
    record_readonly_query, parse_readonly_query_data, load_global_text,
    normalize_upgrade, select_os_path, _documented_table_lines,
    _documented_firmware_fields, _version, SharedUpgradeHold,
)
from ibsw_upgrade_component import _bios_upgrade_needed, _cpld_upgrade_needed, compare_bios_versions
from ibsw_upgrade_schedule import component_order


SSH_RUNTIME_PINS = (("paramiko", "5.0.0"), ("bcrypt", "5.0.0"),
                    ("cryptography", "50.0.1"), ("invoke", "2.2.1"),
                    ("PyNaCl", "1.6.2"), ("cffi", "2.0.0"),
                    ("pycparser", "2.23"), ("typing-extensions", "4.16.0"))
_QUERY_ARGV = (("nv", "show", "system", "version"),
               ("nv", "show", "platform", "firmware"))
_IDENTITY_COMMAND = "hostname; cat /sys/class/net/eth0/address"
_TOTAL_SECONDS = 25.0
_INSPECTION_SECONDS = 120.0
_CONNECT_SECONDS = 10.0
_COMPLETION_SECONDS = 1800.0
_MAX_QUERY_BYTES = 4 * 1024 * 1024

# Fixed public diagnostics only; never native exception or device-output text.
READONLY_FAILURE_HINTS = {
    "OS_PACKAGE_ROUTE_UNAVAILABLE": "No complete OS route has readable nonempty packages for every required future stage; fix the listed local paths before retrying inspection.",
    "OS_ROUTE_NOT_PREPARED": "Alternative OS stages require this run's parent preflight and frozen route before dispatch.",
    "OS_ROUTE_CHANGED": "Live OS is outside this run's frozen device route; inspect again instead of changing routes in flight.",
    "OS_VERSION_QUERY_FAILED": "OS version query failed, returned stderr or did not complete.",
    "FIRMWARE_QUERY_FAILED": "Platform firmware query failed, returned stderr or did not complete.",
    "OS_VERSION_PARSE_FAILED": "OS version table is unrecognized, incomplete or internally inconsistent.",
    "OS_UPGRADE_PATH_REJECTED": "Current OS is not an admitted node in the declared OS upgrade path.",
    "OS_FINAL_NOT_REACHED": "Firmware-only selection requires the configured final OS to be present.",
    "FIRMWARE_PARSE_FAILED": "Firmware table or required Actual FW fields are unrecognized or missing.",
    "BIOS_VERSION_CHECK_FAILED": "BIOS observation cannot satisfy the configured target/no-downgrade rule.",
    "CPLD_VERSION_CHECK_FAILED": "CPLD observations cannot satisfy target coverage or no-downgrade rules.",
}

UPGRADE_FAILURE_HINTS = {
    'INSTALLER_EXIT_NONZERO_BEFORE_REBOOT': 'The current request reported a nonzero installer exit on the original boot. Inspect the saved download/installer diagnostics; no automatic reinstall was attempted.',
    'DOWNLOAD_FAILED_BEFORE_INSTALL': 'The original child ended during package preparation before installation. The failed device remains isolated; its active slot is released. No automatic retry was attempted.',
    'DOWNLOAD_RECORD_FAILED_BEFORE_INSTALL': 'The original child ended while awaiting its download record acknowledgement, before installation. The failed device remains isolated; its active slot is released. No automatic retry was attempted.',
    "READONLY_QUERY_TIMEOUT": "This command exhausted its independent 25-second query budget; this is not a credential rejection.",
    "READONLY_QUERY_INCOMPLETE": "The command did not provide a complete stream and exit status; no success is assumed.",
    "READONLY_QUERY_NONZERO": "The fixed read-only command returned nonzero; inspect its saved raw record and command identity.",
    "READONLY_QUERY_STDERR": "The fixed read-only command returned diagnostics on stderr; inspect its saved raw record.",
    "SSH_CONNECT_TIMEOUT": "TCP/22 connection timed out before SSH authentication.",
    "SSH_HANDSHAKE_TIMEOUT": "The SSH handshake timed out; credentials were not verified.",
    "HEALTH_PRECHECK_NOT_OK": "Pre-upgrade health is not OK/green or has active issues; installer was not dispatched. Repair the device or explicitly use --force for health only.",
    "HEALTH_STATUS_UNAVAILABLE": "The health command returned N/A; health is unknown, not healthy. Inspect the device; health-only --force must be explicit.",
    "HEALTH_DEGRADED": "New or unexplained health degradation was observed after the operation.",
    "READONLY_DEADLINE_EXCEEDED": "The bounded read-only phase budget expired; this is not evidence of an incorrect password. Check the named phase and saved evidence; no automatic installer retry is performed.",
    "OS_COVERAGE_ROUTE_CHANGED": "The live OS now requires hops outside this run's planned and canary-covered route; no new hop was dispatched. Reinspect and select coverage in a new run.",
    "OS_CANARY_ROUTE_CHANGED": "The canary's live OS path differs from its selected full coverage route; no skipped hop counts as validated. Reinspect in a new run instead of releasing peers.",
    "NVOS_CLI_NOT_READY_AFTER_5_CHECKS": "NVOS CLI still reports initialization after five readiness rounds 60 seconds apart; no installer was resent.",
    "NVUE_READINESS_CHECK_LIMIT_EXCEEDED": "The bounded readiness checks are exhausted without readiness for the current boot; manual verification is required.",
    "NVUED_NOT_RUNNING_AFTER_5_CHECKS": "nvued was not active/running after five checks 60 seconds apart; no upgrade request was resent.",
    "NVOS_CLI_INITIALIZING": "NVOS CLI still reports initialization after the nvued service gate; verification is incomplete and no installer is resent.",
    "COMPONENT_UPGRADE_PLAN_CHANGED": "A component planned for checks only now requires installation; no installer was dispatched. Reinspect and choose a real component canary.",
    "BOOT_ID_QUERY_FAILED": "The original Linux boot identity could not be read reliably; activation is not assumed.",
    "COMPONENT_FILE_UNSAFE": "An original installer file has unsafe type, ownership or mode; inspect the private safe diagnostic.",
    "COMPONENT_FILE_MISSING": "An original installer file is missing; no installer was resent.",
    "COMPONENT_FILE_CHANGED": "An original installer file changed or could not be read completely.",
    "COMPONENT_DIRECTORY_UNSAFE": "An ancestor of the original installer directory is writable or not a directory.",
    "COMPONENT_DIRECTORY_MISSING": "An original installer directory could not be found.",
    "COMPONENT_EXIT_BINDING_INVALID": "The original installer exit does not match the selected request and script.",
    "COMPONENT_SFTP_FAILED": "The original installer SFTP channel or cleanup failed.",
    "PASSWORD_PREFLIGHT_REJECTED": "The initial password-only probe was explicitly rejected; no key was imported or installer dispatched.",
    "SSH_AUTHENTICATION_REJECTED": "The server explicitly rejected this credential; no password rotation was attempted.",
    "SSH_AUTH_TRANSPORT_LOST": "The connection closed or timed out during authentication, possibly during reboot.",
    "SSH_AUTH_PROTOCOL_FAILED": "SSH authentication protocol did not complete; this is not proof of a bad password.",
    "SSH_AUTH_TIMEOUT": "Key authentication timed out; no server credential rejection was established.",
    "SSH_PASSWORD_AUTH_RESULT_UNKNOWN": "Password authentication had an ambiguous timeout/disconnect result; no repeated password guesses were made.",
    "SSH_AUTH_RESULT_UNKNOWN": "Authentication failed without explicit server rejection evidence; manual review is required.",
    "CONFIG_BACKUP_QUERY_FAILED": "Configuration export failed, returned stderr or was incomplete.",
    "CONFIG_BACKUP_EMPTY": "Configuration export was empty; no upgrade was requested.",
    "CONFIG_BACKUP_NOT_TEXT": "Configuration export was not UTF-8 text.",
    "CONFIG_PENDING_QUERY_FAILED": "Pending configuration query did not complete successfully.",
    "CONFIG_PENDING_NOT_EMPTY": "Pending device configuration exists; do not overwrite unrelated changes.",
    "HEALTH_QUERY_FAILED": "Device health query did not complete successfully.",
    "HEALTH_PARSE_FAILED": "Device health output could not be verified.",
    "CONFIG_COMPARISON_REVIEW_REQUIRED": "Post-upgrade configuration needs review; masked or unsafe missing values are not replayed.",
    "SIGNED_SESSION_CLEANUP_FAILED": "SSH session cleanup was incomplete.",
    "COMPONENT_EXIT_NOT_OBSERVED": "The original installer exit record was not observed within the bounded readback window; no installer was resent.",
    "COMPONENT_VERSION_NOT_VERIFIED": "Live versions do not establish this component's expected activation; no configuration recovery was attempted.",
}


class _NativeObservationHold(ValueError):
    def __init__(self, records=(), *, capture_raw=None, reason_code="READONLY_QUERY_FAILED"):
        super().__init__("readonly native observation HOLD; no write/current/activation permission")
        allowed = {"READONLY_QUERY_FAILED", "SSH_CONNECT_FAILED", "SSH_HANDSHAKE_FAILED",
                   "SSH_HOST_KEY_MISMATCH", "SSH_AUTHENTICATION_FAILED",
                   "DEVICE_IDENTITY_MISMATCH", "DEVICE_IDENTITY_QUERY_FAILED"} | set(READONLY_FAILURE_HINTS) | set(UPGRADE_FAILURE_HINTS)
        self.reason_code = reason_code if reason_code in allowed else "READONLY_QUERY_FAILED"
        self.records = tuple(records)
        self.capture_raw = capture_raw  # Private raw diagnostic DATA, never completion.


class _CompletionDeferred(Exception):
    """A pre-operation connection needs another bounded observation, not a write retry."""


class _CompletionBootChanged(Exception):
    """Fresh signed kernel state requires a new stabilization round, not a resend."""
    def __init__(self, boot_id):
        self.boot_id = boot_id


def _is_nvos_initializing(raw):
    """Only this complete native error is a startup wait, not a general retry."""
    expected=(b'Error: NVOS CLI is unavailable\nSystem is initializing!\n'
              b'This may take a few minutes')
    return (type(raw) is tuple and len(raw)==4 and type(raw[0]) is bytes
            and not raw[0] and type(raw[1]) is bytes and type(raw[2]) is int
            and raw[2]==1 and raw[3] is True
            and raw[1].replace(b'\r\n',b'\n').strip()==expected)


def _fixed_sdk():
    failed = False
    try:
        if any(metadata.version(name) != version for name, version in SSH_RUNTIME_PINS):
            raise ValueError("fixed optional SSH runtime unavailable")
        import paramiko
    except Exception:
        failed = True
    if failed:
        raise _NativeObservationHold()
    return paramiko


def _fingerprint(public_wire):
    return "SHA256:" + base64.b64encode(hashlib.sha256(public_wire).digest()).rstrip(b"=").decode("ascii")


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _NativeObservationHold(reason_code='READONLY_DEADLINE_EXCEEDED')
    return remaining


def _progress(leaf, component, stage):
    leaf._last_progress_stage = stage
    callback = getattr(leaf.scope, '_progress_callback', None)
    if callback is not None:
        callback(leaf.node.hostname, component, stage)


@contextmanager
def _owned_phase(owners, deadline):
    """ACK waits need an owned deadline closer; no PID/signal or retry action."""
    owners = tuple(owners)
    cleanup = []
    expired = threading.Event()
    def expire():
        expired.set()
        for owner in owners:
            if owner is None:
                continue
            try:
                owner.close()
            except BaseException as error:
                cleanup.append(error)
    timer = threading.Timer(_remaining(deadline), expire)
    original = None
    try:
        timer.daemon = True
        timer.start()
        yield expired
    except BaseException as caught:
        original = caught
    finally:
        for operation in (timer.cancel, lambda: timer.join(2)):
            try:
                operation()
            except BaseException as error:
                cleanup.append(error)
        try:
            if timer.is_alive():
                cleanup.append(ValueError("owned deadline closer did not terminate"))
                expire()  # Attempt every original owner; unknown residue HOLD.
        except BaseException as error:
            cleanup.append(error)
    interrupt = next((item for item in cleanup if not isinstance(item, Exception)), None)
    if original is not None and not isinstance(original, Exception):
        raise original
    if interrupt is not None:
        raise interrupt
    if original is not None:
        raise original
    if cleanup:
        raise ValueError("owned deadline close failed; remains HOLD")
    if expired.is_set():
        raise _NativeObservationHold(reason_code='READONLY_DEADLINE_EXCEEDED')


def _original_private_key(leaf, sdk):
    leaf.verify()
    original = leaf._identity
    expected_size = os.fstat(original.fd).st_size
    payload = os.pread(original.fd, expected_size + 1, 0)
    leaf.verify()
    if len(payload) != expected_size or os.pread(original.fd, expected_size + 1, 0) != payload:
        raise _NativeObservationHold()
    # Only the original private FD is read. SDK path reopening, default key
    # discovery and agent fallback are deliberately absent. Private material
    # stays local/in-memory, is not part of records/results/errors or repr.
    text = payload.decode("ascii")
    for key_type in (sdk.Ed25519Key, sdk.RSAKey, sdk.ECDSAKey):
        try:
            key = key_type.from_private_key(io.StringIO(text))
        except (ValueError, sdk.SSHException):
            continue
        if not key.can_sign() or _fingerprint(key.asbytes()) != leaf.management_public:
            raise _NativeObservationHold()
        leaf.verify()
        return key
    raise _NativeObservationHold()


def _read_channel(leaf, transport, command, deadline):
    """Drain raw separate streams before status; never interpret readiness EOF.

    Paramiko 5 source channel._handle_eof sets eof_received only on the remote
    protocol EOF (this reader never calls shutdown_read). Channel close or a
    dead transport alone is not complete, even if buffered reads return b''.
    """
    entered = time.monotonic()
    try:
        leaf.verify()
    except Exception as error:
        raise SharedUpgradeHold('original query inputs are no longer valid') from error
    started = time.monotonic()
    deadline = min(deadline, started + _TOTAL_SECONDS)
    budget = max(0.0, deadline-started)
    channel = None
    output, error = bytearray(), bytearray()
    status, complete, original = None, False, None
    expired = None
    def verify_stream_identity():
        try: getattr(leaf,'verify_io_identity',leaf.verify)()
        except SharedUpgradeHold: raise
        except Exception as changed:
            raise SharedUpgradeHold('original query source identity changed during collection') from changed
    try:
        channel = transport.open_session(timeout=_remaining(deadline))
        channel.settimeout(_remaining(deadline))
        with _owned_phase((channel,), deadline) as expired:
            verify_stream_identity()
            channel.exec_command(command)  # Only fixed internal literals reach here.
            verify_stream_identity()
            while True:
                verify_stream_identity()
                _remaining(deadline)
                for ready, receive, target in ((channel.recv_ready, channel.recv, output),
                                               (channel.recv_stderr_ready, channel.recv_stderr, error)):
                    if ready():
                        payload = receive(65536)
                        target.extend(payload)
                        if len(output) + len(error) > _MAX_QUERY_BYTES:
                            raise _NativeObservationHold()
                verify_stream_identity()
                if channel.closed and not channel.recv_ready() and not channel.recv_stderr_ready():
                    raw_status = channel.recv_exit_status() if channel.exit_status_ready() else -1
                    status = raw_status if raw_status >= 0 else None
                    complete = bool(channel.eof_received) and status is not None
                    break
                if not transport.is_active() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    break
                time.sleep(min(0.005, _remaining(deadline)))
    except BaseException as caught:
        original = caught
    finally:
        wire_finished=time.monotonic()
        if channel is not None:
            try:
                channel.close()
            except BaseException as cleanup:
                if original is None or (isinstance(original, Exception) and not isinstance(cleanup, Exception)):
                    original = cleanup
        try:
            leaf.verify()  # Full original-byte verification before accepting any received result.
        except BaseException as changed:
            original = changed if not isinstance(changed,Exception) else SharedUpgradeHold('original query inputs changed during collection')
    timed_out = bool((expired is not None and expired.is_set()) or wire_finished >= deadline
                     or getattr(original,'reason_code','') == 'READONLY_DEADLINE_EXCEEDED')
    leaf._last_query_diagnostic = dict(command=command, budget_seconds=round(budget,3),
        elapsed_seconds=round(max(0.0,wire_finished-started),3),
        precheck_seconds=round(max(0.0,started-entered),3),
        postcheck_seconds=round(max(0.0,time.monotonic()-wire_finished),3),
        stdout_bytes=len(output),stderr_bytes=len(error),returncode=status,
        stream_complete=bool(complete and original is None and not timed_out),
        native_errno=errno.errorcode.get(original.errno,'UNKNOWN') if isinstance(original,OSError) else None,
        reason_code='READONLY_QUERY_TIMEOUT' if timed_out else
                    'READONLY_QUERY_INCOMPLETE' if original is not None or not complete else 'QUERY_COMPLETE')
    if original is not None and not isinstance(original, Exception):
        raise original
    if isinstance(original, SharedUpgradeHold):
        raise original
    if isinstance(original,OSError) and original.errno in (errno.EMFILE,errno.ENFILE,errno.ENOMEM,errno.ENOBUFS):
        raise original
    # Ordinary failures preserve received bytes as incomplete data; no captured
    # numeric slot/status/timeout becomes a caller-supplied completion authority.
    return bytes(output), bytes(error), status, complete and original is None and not timed_out


def _connect_for_completion(leaf, deadline):
    """Bounded TCP reconnect only, before any key/auth/command is attempted.

    Retry only boot-like connection refusal/unreachability/timeouts. Failed
    sockets must close first; identity, host-key, authentication, protocol and
    cleanup failures never enter this retry loop. No install is resent.
    """
    retryable = {errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ETIMEDOUT}
    if getattr(leaf,"_cooperative_completion",False):
        connection=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            connection.settimeout(min(10.0,_remaining(deadline)))
            connection.connect((leaf.node.address,22))
            leaf.verify()
            return connection
        except BaseException:
            connection.close()
            raise
    while True:
        leaf.verify(); _remaining(deadline)
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            connection.settimeout(min(10.0, _remaining(deadline)))
            connection.connect((leaf.node.address, 22))
            leaf.verify(); _remaining(deadline)
            return connection
        except BaseException as error:
            # A close exception is never suppressed in order to retry.
            try:
                connection.close()
            except BaseException:
                if not isinstance(error, Exception):
                    raise error
                raise
            if (not isinstance(error, OSError)
                    or (not isinstance(error, TimeoutError) and error.errno not in retryable)):
                raise
            leaf.verify()
            _progress(leaf, 'ACCESS', 'WAIT_REBOOT')
            time.sleep(min(2.0, _remaining(deadline)))


def _validate_identity(leaf, identity, platform=None):
    from ibsw_upgrade_contract import normalize_sn, parse_platform_serial_number
    stdout, stderr, status, complete = identity
    if not complete or status != 0 or stderr:
        raise _NativeObservationHold(reason_code="DEVICE_IDENTITY_QUERY_FAILED")
    lines = stdout.decode("ascii").splitlines()
    if len(lines) != 2 or lines[0].casefold() != leaf.node.hostname.casefold():
        raise _NativeObservationHold(reason_code="DEVICE_IDENTITY_MISMATCH")
    exp_mac = getattr(leaf.node, "mac", "") or ""
    exp_sn = getattr(leaf.node, "sn", "") or ""
    if not exp_mac and not exp_sn:
        raise _NativeObservationHold(reason_code="DEVICE_IDENTITY_MISMATCH")
    if exp_mac:
        if (not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", lines[1])
                or lines[1].lower() != exp_mac.lower()):
            raise _NativeObservationHold(reason_code="DEVICE_IDENTITY_MISMATCH")
    if exp_sn:
        if platform is None:
            raise _NativeObservationHold(reason_code="DEVICE_IDENTITY_QUERY_FAILED")
        p_out, p_err, p_rc, p_done = platform
        if not p_done or p_rc != 0 or p_err:
            raise _NativeObservationHold(reason_code="DEVICE_IDENTITY_QUERY_FAILED")
        try:
            obs_sn = parse_platform_serial_number(p_out)
        except ValueError:
            raise _NativeObservationHold(reason_code="DEVICE_IDENTITY_MISMATCH") from None
        if obs_sn != normalize_sn(exp_sn, allow_empty=False):
            raise _NativeObservationHold(reason_code="DEVICE_IDENTITY_MISMATCH")


def _assess_component_versions(policy, dispatch, os_record, firmware_record):
    """Actual version only; no configuration recovery until activation is proven."""
    os_data = parse_readonly_query_data(os_record)
    if os_record.argv != ("nv", "show", "system", "version") or os_data.state != "TEXT_DATA_PARSED":
        raise ValueError("complete actual OS result required")
    actual_os = dict(os_data.fields)["image_version_text"]
    if dispatch.component == "os":
        if _version(actual_os) != _version(dispatch.target_version):
            raise ValueError("actual OS does not match this ordered step")
    elif dispatch.component in ("bios", "bios_auto", "cpld"):
        if _version(actual_os) != _version(policy.final_os):
            raise ValueError("actual final OS required before firmware completion")
        if (firmware_record is None or firmware_record.argv != ("nv", "show", "platform", "firmware")
                or firmware_record.returncode != 0 or firmware_record.stderr):
            raise ValueError("complete actual firmware query required")
        targets = ("BIOS",) if dispatch.component in ("bios", "bios_auto") else ("CPLD",)
        actual = dict(_documented_firmware_fields(_documented_table_lines(firmware_record.stdout), targets=targets))
        if dispatch.component in ("bios", "bios_auto"):
            if compare_bios_versions(actual["BIOS"], dispatch.target_version) < 0:
                raise ValueError("actual BIOS is below target")
        else:
            expected = {}
            for value in dispatch.target_version.split("+"):
                match = re.fullmatch(r"(CPLD[0-9]+)_(REV[0-9]+)", value)
                if match is None or match[1] in expected:
                    raise ValueError("unknown or duplicate CPLD target")
                expected[match[1]] = match[2]
            seen = set()
            for slot in actual:
                match = re.fullmatch(r"(CPLD[0-9]+)_(REV[0-9]+)", actual[slot])
                if match is None:
                    raise ValueError("unknown actual CPLD slot")
                if match[1] in expected:
                    if match[2] != expected[match[1]]:
                        raise ValueError("actual target CPLD revision differs")
                    seen.add(match[1])
            if seen != set(expected):
                raise ValueError("actual target CPLD observations incomplete")
    else:
        raise ValueError("fixed supported component required")
    return actual_os


def _require_upgrade_health(record, *, force=False, complete=True):
    """Health-only gate; force never changes the underlying observation."""
    parsed=parse_readonly_query_data(record)
    code=None
    if complete is not True or record.returncode!=0 or record.stderr:
        code='HEALTH_QUERY_FAILED'
    elif parsed.state!='TEXT_HEALTH_DATA_PARSED':
        code=('HEALTH_STATUS_UNAVAILABLE' if re.search(rb'(?m)^ *status +N/A *$',record.stdout)
              else 'HEALTH_PARSE_FAILED')
    else:
        fields=dict(parsed.fields)
        if fields['global_status']!='OK' or fields['status_led']!='green' or json.loads(fields['issues_json']):
            code='HEALTH_PRECHECK_NOT_OK'
    if code and not force:
        raise _NativeObservationHold((record,),reason_code=code)
    fields=dict(parsed.fields)
    return dict(state='FORCED' if code else 'PASS',reason_code=code,
        status=fields.get('global_status','UNAVAILABLE'),status_led=fields.get('status_led','UNAVAILABLE'),
        issue_count=len(json.loads(fields.get('issues_json','[]'))))


def _note_health(leaf,record,phase,*,complete=True,gate=True,component=None,stage=None):
    """Retain actual facts before applying an optional health-only write gate.

    Even a passing or non-gating/no-flash observation is reported. Force changes
    admission only, never observed_state, the command or its captured bytes.
    """
    from ibsw_upgrade_executor import _raw_record
    force=gate and bool(getattr(leaf.scope.parsed,'force_health',False))
    result=_require_upgrade_health(record,force=True,complete=complete)
    code=result['reason_code']
    observed=('PASS' if not code else 'FAIL' if code=='HEALTH_PRECHECK_NOT_OK' else 'UNAVAILABLE')
    result.update(hostname=leaf.node.hostname,phase=phase,component=component,stage=stage,
        observed_state=observed,state='FORCED' if code and force else observed,
        forced=bool(code and force),gate_applied=bool(gate),
        observation_id=os.urandom(16).hex(),
        raw_record=_raw_record('nv show system health',
            (record.stdout,record.stderr,record.returncode,complete)))
    if not hasattr(leaf.scope,'_health_checks'): leaf.scope._health_checks=[]
    leaf.scope._health_checks.append(result)
    if result['state']=='FORCED':
        if not hasattr(leaf.scope,'_health_overrides'): leaf.scope._health_overrides=[]
        leaf.scope._health_overrides.append(result)
        _progress(leaf,'ACCESS','HEALTH_OVERRIDE_USED')
    if code and gate and not force:
        raise _NativeObservationHold((record,),reason_code=code)
    return result


def _assess_component_health(baseline_health, health_record, *, force=False):
    health_values = []
    for record in (baseline_health, health_record):
        parsed = parse_readonly_query_data(record)
        if record.argv != ("nv", "show", "system", "health") or parsed.state != "TEXT_HEALTH_DATA_PARSED":
            _require_upgrade_health(record,force=force)
            if force: return
            raise _NativeObservationHold(reason_code='HEALTH_PARSE_FAILED')
        health_values.append(dict(parsed.fields))
    old, new = health_values
    old_issues = {tuple(item) for item in json.loads(old["issues_json"])}
    new_issues = {tuple(item) for item in json.loads(new["issues_json"])}
    if (not new_issues.issubset(old_issues)
            or (new["status_led"] != "green" and new["status_led"] != old["status_led"])):
        if not force: raise _NativeObservationHold(reason_code='HEALTH_DEGRADED')


def _assess_component_postconditions(policy, dispatch, before, after, baseline_health,
                                    os_record, firmware_record, health_record, *, force_health=False):
    """Conservative comparison only; this pure result is not native authority."""
    from ibsw_upgrade_contract import compare_commands
    actual_os = _assess_component_versions(policy, dispatch, os_record, firmware_record)
    if (type(before) is not bytes or type(after) is not bytes or not before.strip() or not after.strip()
            or compare_commands(before.decode("utf-8"), after.decode("utf-8")).state != "PASS"):
        raise ValueError("configuration incomplete, changed, masked or requires missing-only recovery")
    _assess_component_health(baseline_health, health_record,force=force_health)
    return actual_os


def _validate_component_execution_log(leaf, scope, dispatch, stdout, stderr):
    """Check original fixed script framing, not a universal vendor grammar.

    Owned child rc0 without its bound header and complete footer is not a
    completion. Known documented error outputs also prevent verification.
    Native version/config/health checks remain separately mandatory.
    """
    if (type(stdout) is not bytes or type(stderr) is not bytes
            or not stdout or len(stdout) + len(stderr) > 2 * _MAX_QUERY_BYTES):
        raise ValueError("original complete component log required")
    id_tok = getattr(leaf.node, "mac", "") or f"SN:{getattr(leaf.node, 'sn', '')}"
    binding = (scope.run_id, leaf.node.hostname, leaf.node.address, id_tok,
               dispatch.component, dispatch.target_version)
    header = json.dumps(binding,ensure_ascii=True,separators=(",",":")).encode("ascii") + b"\n"
    footer = (b"IBSW_EXECUTION_RC=0 IBSW_ACTIVATION_STATE=UNKNOWN\nIBSW_EXPECTED_EFFECT="
              + dispatch.expected_effect.encode("ascii") + b"\n")
    if not stdout.startswith(header) or not stdout.endswith(footer):
        raise ValueError("component log binding/footer incomplete")
    pattern = rb"(?im)^[ \t]*(?:ERROR:|Action failed\b|Failed to (?:install|enable|disable|update)\b|Invalid file:|WARNING: Interrupted\b)"
    if re.search(pattern,stdout) or re.search(pattern,stderr):
        raise ValueError("documented installer error in original component log")


