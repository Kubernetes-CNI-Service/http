"""Fixed component dispatch and original readback, not completion permission.

Remote support is cooperative private SFTP namespace only, not hostile same-UID
NOFOLLOW/FD-exec atomicity. No caller DTO, callback or supplied connection is
adopted as permission. Native tests require a root-owned loopback test window.
"""
import base64
import errno
import hashlib
import json
import os
import posixpath
import re
import secrets
import shlex
import stat
import time

from ibsw_upgrade_contract import record_readonly_query, parse_readonly_query_data, select_os_path, _version, SharedUpgradeHold
from ibsw_upgrade_observer import (
    _read_channel, _validate_identity,
    _IDENTITY_COMMAND, _remaining, _fixed_sdk,
    _owned_phase, _NativeObservationHold,
)


from ibsw_upgrade_contract import _fixed_layout, _shared_script_layout
_RUNNER = _shared_script_layout(__file__) / "upgrade-owned-runner.sh"

_OS_COMMAND = "nv show system version"
_UID_COMMAND = "id -u"
_CAPABILITY_COMMAND = "test -x /bin/bash && test -x /usr/bin/nohup"
_UPLOAD_SECONDS = 300.0
_EXECUTION_SECONDS = 1500.0  # Finite observation, not an installation-time guarantee.
_COMPONENT_PREFLIGHT_SECONDS = 120.0  # Separate from SSH authentication; each query remains capped at 25s.
_RESOURCE_ERRNOS = (errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.ENOBUFS)


def _owned_runner_bytes(binding, remote):
    """Pure original-child artifact DATA, not a launch or completion authority."""
    from pathlib import Path
    parent, filename = posixpath.split(remote) if type(remote) is str else ("", "")
    prefix = ".ibsw-" + binding["run_id"] + "-" + binding["node"]["hostname"] + "-" + binding["stage"] + "-"
    if (filename != "step.sh" or not remote.startswith("/") or posixpath.normpath(remote) != remote
            or not re.fullmatch(re.escape(prefix) + "[0-9a-f]{32}", posixpath.basename(parent))
            or binding["component"] not in {"os", "bios", "bios_auto", "cpld"}
            or not re.fullmatch(r"[0-9a-f]{64}", binding["script_sha256"])):
        raise ValueError("original private step/run/component binding required")
    values = (("IBSW_RUN_ID", binding["run_id"]), ("IBSW_NODE", binding["node"]["hostname"]),
        ("IBSW_COMPONENT", binding["component"]), ("IBSW_STAGE", binding["stage"]),
        ("IBSW_SCRIPT_SHA256", binding["script_sha256"]), ("IBSW_ORIGINAL_STEP", remote),
        ("IBSW_EXIT_RECORD", posixpath.join(parent, "owned-exit.record")))
    if any(type(value) is not str or any(char in value for char in ("\n", "\r", "\x00")) for _key, value in values):
        raise ValueError("bounded single-line original runner fields required")
    if _shared_script_layout(__file__) / "upgrade-owned-runner.sh" != _RUNNER:
        raise ValueError("fixed owned runner layout changed")
    body = _RUNNER.read_bytes()
    return ("#!/bin/bash\n" + "".join(key + "=" + shlex.quote(value) + "\n" for key, value in values)).encode() + body


def _owned_exit_data(binding, payload):
    """Strict supplied record DATA; no PID/installer/kernel/native admission."""
    if type(payload) is not bytes or len(payload) > 512:
        raise ValueError("missing/bounded original child record required")
    prefix = ("IBSW_OWNED_EXIT_V1\n" + binding["run_id"] + "\n" + binding["node"]["hostname"] + "\n" +
        binding["component"] + "\n" + binding["stage"] + "\n" + binding["script_sha256"] + "\n").encode()
    value = payload[len(prefix):] if payload.startswith(prefix) else b""
    if not re.fullmatch(rb"(?:0|[1-9][0-9]{0,2})\n", value) or int(value) > 255:
        raise ValueError("partial/foreign/noncanonical original child record")
    return {"state": "OWNED_SCRIPT_EXIT_REPORTED", "child_exit_code": int(value),
        "pending_state": "UNKNOWN", "component_state": "UNKNOWN", "activation_state": "UNKNOWN",
        "attestation_state": "DATA_ONLY_UNATTESTED", "observation_source": "SUPPLIED_RAW_DATA_NOT_KERNEL_ATTESTATION"}


def _preinstall_failure_phase(binding, exit_code, files):
    """Classify only a complete bound fixed-script failure before ANY install.

    Caller must additionally verify the unchanged original boot and stable owned
    files. A return value is negative evidence, never retry or success authority.
    Missing/malformed/post-install evidence deliberately remains unknown.
    """
    try:
        if type(exit_code) is not int or not 1<=exit_code<=255 or type(files) is not dict:
            return None
        if _owned_exit_data(binding,files['owned-exit.record'])['child_exit_code']!=exit_code:
            return None
        stdout=files['execution.stdout']
        if type(stdout) is not bytes or len(stdout)>512*1024:
            return None
        node=binding['node']
        id_tok=node.get('mac') or f"SN:{node['sn']}"
        header=json.dumps((binding['run_id'],node['hostname'],node['address'],id_tok,
            binding['component'],binding['target_version']),ensure_ascii=True,separators=(',',':')).encode('ascii')+b'\n'
        footer=f'IBSW_EXECUTION_RC={exit_code} IBSW_ACTIVATION_STATE=UNKNOWN\n'.encode('ascii')
        if (not stdout.startswith(header) or not stdout.endswith(footer)
                or stdout.count(b'IBSW_EXECUTION_RC=')!=1
                or b'IBSW_EXPECTED_EFFECT=' in stdout or b'IBSW_COMPONENT_STAGE=' in stdout):
            return None
        markers=re.findall(rb'(?m)^IBSW_STAGE=([^\n]*)$',stdout)
        if not markers or any(stage not in (b'PACKAGE_DOWNLOAD',b'WAIT_DOWNLOAD_RECORD') for stage in markers):
            return None
        return markers[-1].decode('ascii')
    except (ValueError,KeyError,TypeError,UnicodeError):
        return None


def _remote_metadata(item, uid, *, directory):
    if (not (stat.S_ISDIR(item.st_mode) if directory else stat.S_ISREG(item.st_mode))
            or item.st_uid != uid or stat.S_IMODE(item.st_mode) != (0o700 if directory else 0o600)):
        raise ValueError("unsupported/foreign remote private ownership")


def _launch_command(remote):
    directory = posixpath.dirname(remote)
    return ("/usr/bin/nohup /bin/bash " + shlex.quote(remote) + " >>" +
            shlex.quote(posixpath.join(directory, "execution.stdout")) + " 2>>" +
            shlex.quote(posixpath.join(directory, "execution.stderr")) +
            " </dev/null & printf 'IBSW_LAUNCH_REQUESTED\\n'")


def _owned_launch_command(remote):
    """Fixed new launch kind; old historical step command remains unchanged."""
    return _launch_command(posixpath.join(posixpath.dirname(remote), "runner.sh"))


def _upload_original_file(leaf, script, sftp, uid, deadline, remote):
    """Shared exclusive original-handle transfer, never an execution permission."""
    handle, original = None, None
    try:
        _verify_component_leaf(leaf); script.verify()
        handle = sftp.open(remote, "w+x")  # EXCL; one original read/write handle.
        sftp.chmod(remote, 0o600)
        _remote_metadata(handle.stat(), uid, directory=False)
        for offset in range(0, len(script.payload), 65536):
            _remaining(deadline); _verify_component_io(leaf); script.verify()
            handle.write(script.payload[offset:offset + 65536])
        handle.flush()
        handle.seek(0)
        received = bytearray()
        while len(received) <= len(script.payload):
            _remaining(deadline); _verify_component_io(leaf); script.verify()
            chunk = handle.read(min(65536, len(script.payload) + 1 - len(received)))
            if not chunk:
                break
            received.extend(chunk)
        _remote_metadata(handle.stat(), uid, directory=False)
        named = sftp.lstat(remote)
        _remote_metadata(named, uid, directory=False)
        if named.st_size != len(script.payload) or bytes(received) != script.payload:
            raise ValueError("original remote uploaded script readback mismatch; retain residue")
        script.verify(); leaf.verify()
    except BaseException as caught:
        original = caught
    finally:
        if handle is not None:
            try:
                handle.close()
            except BaseException as cleanup:
                if original is None or (isinstance(original, Exception) and not isinstance(cleanup, Exception)):
                    original = cleanup
    if original is not None:
        raise original


def _raw_record(command, observed):
    stdout, stderr, status, complete = observed
    return {"command": command, "stdout_base64": base64.b64encode(stdout).decode("ascii"),
            "stderr_base64": base64.b64encode(stderr).decode("ascii"), "returncode": status, "stream_complete": complete}


def _complete_query(leaf, transport, command, deadline):
    result = _read_channel(leaf, transport, command, deadline)
    if not result[3] or result[2] != 0 or result[1]:
        diagnostic=dict(getattr(leaf,'_last_query_diagnostic',{}) or {})
        diagnostic['command']=command
        code=(diagnostic.get('reason_code') if diagnostic.get('reason_code') in
              ('READONLY_QUERY_TIMEOUT','READONLY_QUERY_INCOMPLETE') else
              'READONLY_QUERY_INCOMPLETE' if not result[3] or result[2] is None else
              'READONLY_QUERY_NONZERO' if result[2]!=0 else 'READONLY_QUERY_STDERR')
        from ibsw_upgrade_contract import _ReadonlyQueryRecord
        record=_ReadonlyQueryRecord(tuple(shlex.split(command)),*result[:3])
        raise _NativeObservationHold(reason_code=code,records=(record,),
            capture_raw={'safe_diagnostic':diagnostic,'query_record':_raw_record(command,result)})
    return result


def _write_step_health_observation_locked(leaf, package_index, phase, observed, deadline, *, post_round_id=None):
    """Local raw DATA commit only, not native EOF/health or completion authority.

    Fixed factories supply their own same-live channel tuple. A direct caller
    can only obtain the existing untrusted LOCAL declaration; neither this
    helper nor its return value can admit execution or release pending.
    """
    try:
        _remaining(deadline); leaf.verify()
        if (type(observed) is not tuple or len(observed) != 4
                or type(observed[0]) is not bytes or type(observed[1]) is not bytes
                or len(observed[0]) + len(observed[1]) > 4 * 1024 * 1024
                or type(observed[2]) is not int or observed[2] != 0
                or observed[1] or observed[3] is not True):
            raise ValueError("incomplete fixed health raw observation; preserve UNKNOWN")
        record = record_readonly_query(("nv", "show", "system", "health"), *observed[:3])
        scope = leaf._original_selection[0]
        result = scope._write_step_health_data_locked(leaf, package_index, phase, record, post_round_id=post_round_id)
        _remaining(deadline); leaf.verify()
        return result
    except Exception:
        raise _NativeObservationHold(capture_raw={phase + "_health": observed}) from None


class _PackageSourceHold(SharedUpgradeHold):
    """Fixed local-source diagnosis; never arbitrary remote exception text."""
    def __init__(self, code, path):
        super().__init__(code)
        self.reason_code, self.package_path = code, str(path)


def _package_source_snapshot(root, package):
    from pathlib import Path
    import errno
    path=Path(package.path)
    try:
        path.relative_to(Path(root))
        current=Path(path.anchor)
        for part in path.parts[1:-1]:
            current /= part
            parent=current.lstat()
            if not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode):
                raise _PackageSourceHold('PACKAGE_SOURCE_UNAPPROVED_LINK',path)
        named=path.lstat()
        if not stat.S_ISREG(named.st_mode):
            raise _PackageSourceHold('PACKAGE_SOURCE_NOT_REGULAR',path)
        if named.st_size <= 0:
            raise _PackageSourceHold('PACKAGE_SOURCE_EMPTY',path)
        if not os.access(path,os.R_OK):
            raise _PackageSourceHold('PACKAGE_SOURCE_ACCESS_DENIED',path)
        return (str(path),named.st_dev,named.st_ino,named.st_size,named.st_mtime_ns,named.st_ctime_ns)
    except OSError as error:
        code=('PACKAGE_SOURCE_MISSING' if error.errno==errno.ENOENT else
              'PACKAGE_SOURCE_ACCESS_DENIED' if error.errno in (errno.EACCES,errno.EPERM) else
              'PACKAGE_SOURCE_INVALID_PATH' if error.errno in (errno.ELOOP,errno.ENOTDIR) else 'PACKAGE_SOURCE_IO_FAILED')
        raise _PackageSourceHold(code,path) from None


def _component_package_snapshot(policy, component, index):
    """Needed HTTP source availability only, not a checksum/authenticity proof."""
    if component == "os":
        packages = (policy.os[index],)
    elif component == "bios_auto":
        packages = ()
    elif component == "bios":
        if policy.bios_auto_update and index == 0:
            packages = ()
        else:
            packages = () if policy.bios is None else (policy.bios,)
    elif component == "cpld":
        packages = (policy.cpld_package,) if policy.family == "nvl" else (policy.cpld_burn, policy.cpld_refresh)
    else:
        raise ValueError("fixed supported component required")
    return tuple(_package_source_snapshot(policy.package_dir,package) for package in packages)


def _checked_package_snapshot(leaf, policy, component, index):
    expected=getattr(leaf.scope,'_os_source_baselines',{}).get(policy.os[index].path) if component=='os' else None
    try:
        actual=_component_package_snapshot(policy,component,index)
    except _PackageSourceHold as error:
        if expected is not None:
            raise _PackageSourceHold('PACKAGE_SOURCE_CHANGED',error.package_path) from error
        raise
    if expected is not None and actual!=(expected,):
        raise _PackageSourceHold('PACKAGE_SOURCE_CHANGED',policy.os[index].path)
    return actual


def _verify_component_leaf(leaf):
    from ibsw_upgrade_contract import SharedUpgradeHold
    try:
        leaf.verify()
    except Exception as error:
        raise SharedUpgradeHold("original shared component source changed") from error


def _raise_component_failure(leaf, failure):
    """Reclassify actual shared drift without losing the original NI priority."""
    try:
        _verify_component_leaf(leaf)
    except BaseException as verification:
        if isinstance(failure, Exception):
            raise verification
    raise failure


def _read_stable_component_file(leaf, sftp, path, uid, deadline, limit, *, nonempty):
    bounded=min(deadline,time.monotonic()+25.0)
    with _owned_phase((sftp.get_channel(),),bounded):
        return _read_stable_component_file_bounded(leaf,sftp,path,uid,bounded,limit,nonempty=nonempty)


def _read_stable_component_file_bounded(leaf, sftp, path, uid, deadline, limit, *, nonempty):
    """Two full same-handle reads, each with real EOF and named/held checks."""
    handle, failure, captures = None, None, [b"", b""]
    phase="COMPONENT_FILE_MISSING"
    diagnostic={"file":posixpath.basename(path),"operation":"lstat","check":"metadata"}
    try:
        _remaining(deadline); _verify_component_leaf(leaf)
        named = sftp.lstat(path)
        diagnostic.update(mode=oct(stat.S_IMODE(named.st_mode)),uid=named.st_uid,gid=named.st_gid,size=named.st_size)
        phase="COMPONENT_FILE_UNSAFE"
        _remote_metadata(named, uid, directory=False)
        phase="COMPONENT_FILE_CHANGED"
        if not (1 if nonempty else 0) <= named.st_size <= limit:
            diagnostic['check']='size_limit'
            raise ValueError("owned component file missing/over-limit")
        diagnostic.update(operation='open',check='handle_metadata')
        handle = sftp.open(path, "rb")
        opened = handle.stat()
        phase="COMPONENT_FILE_UNSAFE"
        _remote_metadata(opened, uid, directory=False)
        phase="COMPONENT_FILE_CHANGED"
        fields = lambda item: (item.st_mode, item.st_uid, item.st_gid, item.st_size, item.st_mtime)
        if fields(opened) != fields(named):
            diagnostic['check']='handle_name_mismatch'
            raise ValueError("owned component handle/name mismatch")
        for index in range(2):
            if index:
                handle.seek(0)
            payload, eof = bytearray(), False
            while len(payload) <= named.st_size:
                _remaining(deadline); _verify_component_io(leaf)
                diagnostic.update(operation='read',check='stable_eof')
                chunk = handle.read(min(65536, named.st_size + 1 - len(payload)))
                if not chunk:
                    eof = True
                    break
                payload.extend(chunk); captures[index] = bytes(payload)
            diagnostic.update(operation='stat',check='stable_size_metadata')
            if (not eof or len(payload) != named.st_size or fields(handle.stat()) != fields(opened)
                    or fields(sftp.lstat(path)) != fields(opened)):
                raise ValueError("owned component file changed/incomplete")
        if captures[0] != captures[1]:
            diagnostic['check']='stable_bytes'
            raise ValueError("owned component stable reread differs")
        _verify_component_leaf(leaf)
    except BaseException as error:
        failure = error
        if isinstance(error,_NativeObservationHold):
            phase=error.reason_code
        if isinstance(error,OSError) and error.errno is not None: diagnostic['errno']=error.errno
        if isinstance(error,(OSError,EOFError)):
            phase='COMPONENT_FILE_MISSING' if isinstance(error,FileNotFoundError) or getattr(error,'errno',None)==errno.ENOENT else 'COMPONENT_SFTP_FAILED'
    finally:
        if handle is not None:
            try:
                handle.close()
            except BaseException as cleanup:
                if (failure is None or (isinstance(failure, Exception) and not isinstance(cleanup, Exception))
                        or isinstance(cleanup,OSError) and cleanup.errno in _RESOURCE_ERRNOS):
                    failure = cleanup
                    phase='COMPONENT_SFTP_FAILED'
                    diagnostic.update(operation='close',check='handle_close')
                    if isinstance(cleanup,OSError) and cleanup.errno is not None: diagnostic['errno']=cleanup.errno
    if failure is not None:
        if not isinstance(failure, Exception):
            raise failure
        from ibsw_upgrade_contract import SharedUpgradeHold
        if isinstance(failure, SharedUpgradeHold):
            raise failure
        if isinstance(failure,OSError) and failure.errno in _RESOURCE_ERRNOS:
            raise failure
        raise _NativeObservationHold(reason_code=phase,capture_raw={"component_file":path,
            "stable_reads":tuple(captures),"safe_diagnostic":dict(diagnostic,code=phase)}) from None
    return captures[0]


def _verify_component_io(leaf):
    """Cheap original-handle identity per chunk; full content checks at edges."""
    try:
        getattr(leaf,'verify_io_identity',leaf.verify)()
    except SharedUpgradeHold:
        raise
    except Exception as error:
        if isinstance(error,OSError) and error.errno in _RESOURCE_ERRNOS: raise
        raise SharedUpgradeHold('original component source identity changed during IO') from error


def _read_component_log_prefix(leaf,sftp,path,uid,deadline,limit,header):
    """Read a bound immutable PREFIX of a mutable log; append is not tampering.

    Never interpret a truncated final line. Only same-prefix rereads with safe
    owner/type/mode are accepted. No full-log stability/success is claimed.
    """
    handle=None
    operation='lstat'; check='metadata'; diagnostic={'file':posixpath.basename(path)}
    try:
        _remaining(deadline); _verify_component_leaf(leaf)
        named=sftp.lstat(path)
        diagnostic.update(mode=oct(stat.S_IMODE(named.st_mode)),uid=named.st_uid,gid=named.st_gid,size=named.st_size)
        try: _remote_metadata(named,uid,directory=False)
        except ValueError:
            raise _NativeObservationHold(reason_code='COMPONENT_FILE_UNSAFE') from None
        size=min(named.st_size,limit)
        if size<0: raise _NativeObservationHold(reason_code='COMPONENT_FILE_UNSAFE')
        identity=lambda item:(item.st_mode,item.st_uid,item.st_gid)
        operation='open'; handle=sftp.open(path,'rb')
        def metadata(item):
            try: _remote_metadata(item,uid,directory=False)
            except ValueError:
                raise _NativeObservationHold(reason_code='COMPONENT_FILE_UNSAFE') from None
            if identity(item)!=identity(named) or item.st_size<size:
                raise _NativeObservationHold(reason_code='COMPONENT_FILE_CHANGED')
        metadata(handle.stat())
        reads=[]
        for index in range(2):
            if index: handle.seek(0)
            data=bytearray(); operation='read'; check='bound_prefix'
            while len(data)<size:
                _remaining(deadline); _verify_component_io(leaf)
                chunk=handle.read(min(65536,size-len(data)))
                if not chunk: raise _NativeObservationHold(reason_code='COMPONENT_FILE_CHANGED')
                data.extend(chunk)
            reads.append(bytes(data)); operation='stat'
            metadata(handle.stat()); metadata(sftp.lstat(path))
        if reads[0]!=reads[1]:
            check='prefix_bytes'
            raise _NativeObservationHold(reason_code='COMPONENT_FILE_CHANGED')
        if not reads[0].startswith(header):
            if header.startswith(reads[0]):
                _verify_component_leaf(leaf)
                return b''  # Incomplete original header, no facts yet.
            check='original_header'
            raise _NativeObservationHold(reason_code='COMPONENT_EXIT_BINDING_INVALID')
        _verify_component_leaf(leaf)
        return reads[0]
    except Exception as error:
        if isinstance(error,SharedUpgradeHold) or isinstance(error,OSError) and error.errno in _RESOURCE_ERRNOS: raise
        code=(error.reason_code if isinstance(error,_NativeObservationHold) else
              'COMPONENT_FILE_MISSING' if isinstance(error,FileNotFoundError) or getattr(error,'errno',None)==errno.ENOENT else
              'COMPONENT_SFTP_FAILED' if isinstance(error,(OSError,EOFError)) else 'COMPONENT_FILE_CHANGED')
        diagnostic.update(operation=operation,check=check,code=code)
        if isinstance(error,OSError) and error.errno is not None: diagnostic['errno']=error.errno
        raise _NativeObservationHold(reason_code=code,capture_raw={'safe_diagnostic':diagnostic}) from None
    finally:
        if handle is not None:
            import sys
            active=sys.exc_info()[0] is not None
            try: handle.close()
            except BaseException as error:
                if not isinstance(error,Exception): raise
                if isinstance(error,OSError) and error.errno in _RESOURCE_ERRNOS: raise
                # Do not replace an unsafe-file/binding failure with a retryable close error.
                if not active:
                    safe=dict(diagnostic,operation='close',check='handle_close',code='COMPONENT_SFTP_FAILED')
                    if isinstance(error,OSError) and error.errno is not None: safe['errno']=error.errno
                    raise _NativeObservationHold(reason_code='COMPONENT_SFTP_FAILED',capture_raw={'safe_diagnostic':safe}) from None


def _scp_download_packet(snippet):
    """Select all reserved public SCP records, never filter bad candidates."""
    if type(snippet) is not bytes or len(snippet) > 512 * 1024:
        raise ValueError('bounded original SCP log prefix required')
    content = measurement = None
    for line in snippet.splitlines(keepends=True):
        if not line.startswith(b'IBSW_SCP_'):
            continue
        if not line.endswith(b'\n'):
            return None  # Growing final candidate is never a complete fact.
        if b'\r' in line:
            raise ValueError('malformed reserved SCP log candidate')
        value = line[:-1]
        if value.startswith(b'IBSW_SCP_CONTENT_VERIFIED='):
            if (content is not None or re.fullmatch(
                    rb'IBSW_SCP_CONTENT_VERIFIED=1\|[0-9a-f]{64}\|[A-Za-z0-9_-]+\|[1-9][0-9]{0,18}\|[0-9a-f]{64}',
                    value) is None):
                raise ValueError('duplicate or malformed SCP content candidate')
            content = value
        elif value.startswith(b'IBSW_SCP_DOWNLOAD_RESULT='):
            if (measurement is not None or re.fullmatch(
                    rb'IBSW_SCP_DOWNLOAD_RESULT=1\|[0-9]{1,20}\|[0-9]{1,20}\|0\|0\|[1-9][0-9]{0,18}\|[0-9]{1,20}(?:\.[0-9]{1,9})?\|[0-9]{1,20}(?:\.[0-9]{1,9})?',
                    value) is None):
                raise ValueError('duplicate or malformed SCP measurement candidate')
            measurement = value
        else:
            raise ValueError('unknown or failed reserved SCP log candidate')
    if content is None or measurement is None:
        return None
    packet = content + b'\n' + measurement + b'\n'
    if len(packet) > 4096:
        raise ValueError('SCP download packet exceeded bound')
    return packet


