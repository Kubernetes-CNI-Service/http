"""Keep a node's configuration process and its result independent of SSH."""
import hashlib
import re
import shlex
import time
import uuid
from contextlib import suppress

from .air_verification import redact
from .web_identity import AccessError


def transport_failure(error):
    import paramiko
    return (isinstance(error, (EOFError, OSError, paramiko.SSHException))
            and not isinstance(error, (paramiko.AuthenticationException, paramiko.BadHostKeyException)))


def application_plan(expected, files, previous, mode):
    """Checkpoint units before dispatch. Preserve completed nodes across interruption."""
    old = {n['node']:n for n in previous.get('nodes', [])}
    units = previous.get('pending', {})
    keep, pending = [], {}
    for name, node in expected.items():
        path = ('hosts/' if node['role']=='host' else 'nv-set/') + name + '.sh'
        digest = hashlib.sha256(files[path].encode()).hexdigest()
        prior = old.get(name, {})
        unresolved = units.get(name) or (prior if prior.get('exit') is None and prior.get('unit') else {})
        if mode != 'all' and unresolved and unresolved.get('digest') != digest:
            raise AccessError(409, '中断节点的脚本已变化，请先检查原任务。')
        unchanged = prior.get('digest') == digest
        skip = ((mode == 'failed' and prior.get('passed')) or
                (mode == 'changed' and unchanged) or
                (mode == 'resume' and prior.get('passed') and unchanged))
        if skip:
            keep.append(prior)
            continue
        reuse = mode != 'all' and bool(unresolved)
        pending[name] = dict(digest=digest, resume=reuse,
            unit=unresolved['unit'] if reuse else f'spx-air-apply-{uuid.uuid4().hex}.service')
    return dict(nodes=keep, pending=pending, mode=mode, total=len(expected), reused=len(keep),
                complete=False, all_passed=False)


def apply_node(ssh, name, script, checkpoint=None, acknowledge=None):
    unit = checkpoint['unit'] if checkpoint else f'spx-air-apply-{uuid.uuid4().hex}.service'
    if not re.fullmatch(r'spx-air-apply-[0-9a-f]{32}\.service',unit):
        raise ValueError('Invalid AIR apply unit')
    client = None
    stage = 'upload'

    def disconnect():
        nonlocal client
        if client is not None:
            with suppress(Exception):
                client.close()
            client = None

    def connected():
        nonlocal client
        if client is None:
            client = ssh.connect(name)
        return client

    def retry_read_or_upload(operation, deadline):
        for attempt in range(6):
            try:
                return operation(connected())
            except Exception as error:
                if not transport_failure(error):
                    raise
                disconnect()
                remaining = deadline - time.monotonic()
                if remaining <= 0 or attempt == 5:
                    raise
                time.sleep(min(2 ** attempt, 5, remaining))

    def upload(node):
        directory = '/tmp/spx-air-apply-' + uuid.uuid4().hex
        path = directory + '/apply.sh'
        # The SSH user owns the upload, and PID 1 runs it as root without an SSH TTY.
        cleanup = """trap 'rm -f -- "$0"; rmdir -- "${0%/*}"' EXIT\n"""
        set_hostname = ssh.expected[name]['role'] == 'host' and not (checkpoint or {}).get('preserve_hostname')
        hostname = f'hostnamectl set-hostname {shlex.quote(name)} || exit $?\n' if set_hostname else ''
        with node.open_sftp() as sftp:
            sftp.get_channel().settimeout(20)
            sftp.mkdir(directory, mode=0o700)
            with sftp.open(path, 'w') as stream:
                stream.write(cleanup + hostname + script)
            sftp.chmod(path, 0o600)
        return path

    def output(result):
        return redact((result.get('stderr', '') + '\n' + result.get('stdout', '')).strip(), ssh.profile)[-8192:]

    try:
        show = ('systemctl show --no-pager -p LoadState -p ActiveState -p SubState '
                '-p Result -p ExecMainStatus '+unit)
        launch_error = ''
        existing = False
        if checkpoint and checkpoint['resume']:
            stage = 'reconcile'
            prior = retry_read_or_upload(lambda node: ssh.execute(node, show, timeout=12), time.monotonic()+90)
            existing = 'LoadState=not-found' not in prior['stdout'].splitlines()
        if not existing:
            path = retry_read_or_upload(upload, time.monotonic() + 90)
            stage = 'launch'
            # The NVUE wrapper resolves its client settings under the root home directory.
            launch = shlex.join(['sudo', '-n', 'systemd-run', '--quiet', '--no-block', '--unit='+unit,
                                 '--setenv=HOME=/root', '--setenv=USER=root',
                                 '--property=RemainAfterExit=yes', '--property=RuntimeMaxSec=360s',
                                 '--property=StandardOutput=journal', '--property=StandardError=journal',
                                 '/usr/bin/flock', '-w', '120', '/tmp/spx-air-apply.lock', '/bin/bash', path])
            try:
                started = ssh.execute(connected(), launch, timeout=20)
                if started['exit']:
                    launch_error = output(started) or f'systemd-run exited {started["exit"]}'
            except Exception as error:
                if not transport_failure(error):
                    raise
                launch_error = str(error) or type(error).__name__
                disconnect()
        # A lost launch response does not establish whether systemd accepted it.
        # Reconnect and read the same unit instead of running the script again.
        stage = 'result'
        visible_by = time.monotonic() + 12
        deadline = time.monotonic() + 380
        while time.monotonic() < deadline:
            result = retry_read_or_upload(lambda node: ssh.execute(node, show, timeout=12), deadline)
            state = dict(line.split('=', 1) for line in result['stdout'].splitlines() if '=' in line)
            if state.get('LoadState') == 'not-found':
                if time.monotonic() >= visible_by:
                    raise AccessError(502, launch_error or 'AIR apply unit was not found after submission.')
            elif result['exit'] or not state.get('ActiveState'):
                raise AccessError(502, output(result) or 'Failed to read AIR apply unit status.')
            elif state['ActiveState'] == 'failed' or (state['ActiveState'], state.get('SubState')) == ('active', 'exited'):
                exit_code = int(state['ExecMainStatus'])
                if (state['ActiveState'], state.get('Result'), exit_code) == ('active', 'success', 0):
                    success = dict(node=name, passed=True, exit=0)
                    if acknowledge:
                        stage = 'checkpoint'
                        acknowledge(success)
                    with suppress(Exception):
                        ssh.execute(connected(), 'sudo -n systemctl stop '+unit, timeout=8)
                    return success
                log = retry_read_or_upload(lambda node: ssh.execute(node,
                    'sudo -n journalctl --no-pager -o cat -n 80 -u '+unit, timeout=15), deadline)
                detail = 'systemd result: ' + state.get('Result', 'failed') + '\n' + output(log)
                return dict(node=name, passed=False, exit=exit_code, stage=stage,
                            unit=unit, error_detail=detail.rstrip()[-8192:])
            time.sleep(1)
        raise TimeoutError('Timed out waiting for the AIR apply unit.')
    except Exception as error:
        if stage == 'checkpoint':
            raise
        detail = redact(type(error).__name__ + ': ' + str(error), ssh.profile)
        return dict(node=name, passed=False, exit=None, stage=stage, unit=unit, error_detail=detail[-8192:])
    finally:
        disconnect()
