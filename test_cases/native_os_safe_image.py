"""NOTRUN finite native OS test image / execution IO safety, never authority."""
import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import tempfile

from test_cases.native_cpld_safe_image import (
    COPY_FILES as BASE_FILES, CORE_COPY_FILES as CORE_BASE_FILES, _read)
from test_cases.native_cpld_physical_io import new_owned_test_directory, owned_test_root
from test_cases.native_os_stub_sources import executable_sources

PROVIDER = 'tools/ibsw_upgrade_scp.py'
TEMPLATE = 'infiniband/bringup/xdr-upgrade/upgrade-component.sh'
RUNNER = 'infiniband/bringup/xdr-upgrade/upgrade-owned-runner.sh'
METADATA = 'native-os-safe-image.json'
EXTRA_FILES = tuple('test_cases/' + name for name in (
    'native_os_stub_sources.py', 'native_os_safe_image.py', 'native_os_dual_channel.py',
    'native_os_physical_bridge.py', 'native_os_test_isolation.py',
    'scp_native_os_manager_fixture.py', 'test_ibsw3_native_os_manager_workflow.py'))
CORE_COPY_FILES = CORE_BASE_FILES + EXTRA_FILES
COPY_FILES = BASE_FILES + EXTRA_FILES


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _sections(template):
    markers = [b'# IBSW_BODY_' + name + b'\n' for name in (b'OS', b'BIOS', b'CPLD')]
    if any(template.count(marker) != 1 for marker in markers):
        raise AssertionError('unique original component sections required')
    common, rest = template.split(markers[0], 1)
    os_body, rest = rest.split(markers[1], 1)
    bios_body, cpld_body = rest.split(markers[2], 1)
    return common, os_body, bios_body, cpld_body


def lower_fixed_images(provider, template, image, *, reverse=False):
    """Exactly SSH1/SCP1/OS2/CPLD4, whole byte inverse; BIOS untouched."""
    p = provider
    for label in ('SSH', 'SCP'):
        original = (label + " = '/usr/bin/" + label.lower() + "'").encode()
        private = (label + ' = ' + repr(str(image / 'tools/native-os-io' /
                                           ('private-' + label.lower())))).encode()
        old, new = (private, original) if reverse else (original, private)
        if p.count(old) != 1 or p.count(new) != 0:
            raise AssertionError('unique fixed source executable literal required')
        p = p.replace(old, new, 1)
    common, os_body, bios_body, cpld_body = _sections(template)
    token = ('\n' + shlex.quote(str(image / 'tools/native-os-io/private-nv')) + ' ').encode()
    old, new = (token, b'\nnv ') if reverse else (b'\nnv ', token)
    if (os_body.count(old) != 2 or cpld_body.count(old) != 4
            or new in os_body or new in cpld_body or token in common or token in bios_body):
        raise AssertionError('only exact OS2/CPLD4 NV sites may be lowered')
    result = (common + b'# IBSW_BODY_OS\n' + os_body.replace(old, new)
              + b'# IBSW_BODY_BIOS\n' + bios_body
              + b'# IBSW_BODY_CPLD\n' + cpld_body.replace(old, new))
    return p, result


def prepare_image(source):
    source = Path(source).resolve()
    original = {name: _read(source / name) for name in COPY_FILES}
    image = new_owned_test_directory('native-os-isolated-')
    private = image / 'tools/native-os-io'
    private.mkdir(parents=True, mode=0o700); private.parent.chmod(0o700)
    stub_hashes = {}
    for name, raw in executable_sources().items():
        path = private / name
        with path.open('xb') as stream: stream.write(raw)
        path.chmod(0o700); stub_hashes[name] = _sha(raw)
    p, t = lower_fixed_images(original[PROVIDER], original[TEMPLATE], image)
    restored_p, restored_t = lower_fixed_images(p, t, image, reverse=True)
    if (restored_p, restored_t) != (original[PROVIDER], original[TEMPLATE]):
        raise AssertionError('whole source IO inverse mismatch')
    original[PROVIDER], original[TEMPLATE] = p, t
    hashes = {}
    for name, raw in original.items():
        path = image / name; path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream: stream.write(raw)
        path.chmod(0o600); hashes[name] = _sha(raw)
    meta = dict(schema=1, image=str(image), hashes=hashes, stubs=stub_hashes,
                lowering=[1, 1, 2, 4])
    with (image / METADATA).open('x') as stream: json.dump(meta, stream, sort_keys=True)
    (image / METADATA).chmod(0o600)
    validate_image(image)
    return image


def select_image(source):
    source = Path(source).resolve()
    if os.path.lexists(source / METADATA):
        validate_image(source)
        return source
    # Existing other images/metadata are never repaired or reinterpreted.
    if any(os.path.lexists(source / name) for name in
           ('native-cpld-safe-image.json', 'native-cpld-io-lowering.json')):
        raise AssertionError('do not adopt another carrier image')
    return prepare_image(source)


def validate_image(image):
    image = Path(image)
    info = image.lstat()
    if (image.resolve() != image or image.parent != owned_test_root()
            or not image.name.startswith('native-os-isolated-')
            or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.geteuid()):
        raise AssertionError('exact new private native OS image required')
    meta = json.loads(_read(image / METADATA, mode=0o600))
    if (set(meta) != {'schema', 'image', 'hashes', 'stubs', 'lowering'}
            or meta['schema'] != 1 or meta['image'] != str(image)
            or set(meta['hashes']) != set(COPY_FILES) or meta['lowering'] != [1, 1, 2, 4]):
        raise AssertionError('fixed native OS metadata required')
    files = {}
    for name in COPY_FILES:
        path = image / name
        if path.resolve() != path:
            raise AssertionError('image source symlink refused')
        raw = _read(path, mode=0o600)
        if _sha(raw) != meta['hashes'][name]:
            raise AssertionError('fixed image source changed')
        files[name] = raw
    expected = executable_sources()
    if set(meta['stubs']) != set(expected):
        raise AssertionError('exact private executable roster required')
    for name, raw in expected.items():
        path = image / 'tools/native-os-io' / name
        if (path.resolve() != path or _read(path, mode=0o700) != raw
                or meta['stubs'][name] != _sha(raw)):
            raise AssertionError('independent literal executable mismatch')
    p, t = lower_fixed_images(files[PROVIDER], files[TEMPLATE], image, reverse=True)
    restored_p, restored_t = lower_fixed_images(p, t, image)
    if (restored_p, restored_t) != (files[PROVIDER], files[TEMPLATE]):
        raise AssertionError('whole source IO inverse mismatch')
    files[PROVIDER], files[TEMPLATE] = p, t
    return files


def _assignments(raw, names, banner):
    if not raw.startswith(banner):
        raise AssertionError('exact original generated source header required')
    lines = raw[len(banner):].decode('ascii').splitlines()
    if len(lines) != len(names):
        raise AssertionError('extra/missing shell assignments refused')
    result = {}
    for line, name in zip(lines, names):
        tokens = shlex.split(line)
        if len(tokens) != 1 or not tokens[0].startswith(name + '='):
            raise AssertionError('literal canonical shell assignment required')
        value = tokens[0][len(name) + 1:]
        if line != name + '=' + shlex.quote(value):
            raise AssertionError('noncanonical shell source refused')
        result[name] = value
    return result


def require_safe_command(image, words, root):
    """Test exec safety only; never replaces live production graph validation."""
    validate_image(image)
    lowered_provider = _read(image / PROVIDER)
    constants = {}
    for node in ast.parse(lowered_provider).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in ('_REMOTE_HELPER', '_STDIN_LAUNCHER'):
                    if target.id in constants or not isinstance(node.value, ast.Constant) or type(node.value.value) is not str:
                        raise AssertionError('unique fixed producer literal required')
                    constants[target.id] = node.value.value
    if set(constants) != {'_REMOTE_HELPER', '_STDIN_LAUNCHER'}:
        raise AssertionError('fixed producer literals missing')
    if words[:2] != ['/usr/bin/python3', '-c'] or len(words) not in (4, 6):
        raise AssertionError('only fixed probe or original stdin launcher')
    body = ("import os\nos.environ.pop('IBSW_SCP_AUTH',None)\n" + constants['_REMOTE_HELPER']
            if len(words) == 4 else constants['_STDIN_LAUNCHER'])
    expected = 'import base64;exec(base64.b64decode(' + repr(base64.b64encode(body.encode()).decode()) + '))'
    if words[2] != expected or len(words) == 4 and words[3] != 'probe':
        raise AssertionError('exact fixed expression required')
    if len(words) == 4:
        return 'probe'
    root = Path(root); switch = root / 'switch'
    remote = Path(words[3]); directory = remote.parent
    if (remote.name != 'step.sh' or directory.parent != switch or directory.resolve() != directory
            or not re.fullmatch(r'\.ibsw-[A-Za-z0-9][A-Za-z0-9_-]{0,95}-ew-spine0[12]\.example-os-0001-[0-9a-f]{32}', directory.name)):
        raise AssertionError('fixed actual OS remote request namespace required')
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
        raise AssertionError('actual private generated directory required')
    step = _read(remote, mode=0o600); runner = _read(directory / 'runner.sh', mode=0o600)
    if [_sha(runner), _sha(step)] != words[4:]:
        raise AssertionError('actual original uploaded bytes must match fixed command')
    # Use LOWERED reviewed template body, not the inverse's unlowered NV sites.
    common, os_body, _bios, _cpld = _sections(_read(image / TEMPLATE))
    step_body = common + os_body
    if not step.endswith(step_body):
        raise AssertionError('whole original generated OS body required')
    names = ('IBSW_RUN_ID', 'IBSW_COMPONENT', 'IBSW_METHOD', 'IBSW_PACKAGE_FILE',
        'IBSW_PACKAGE_URL', 'IBSW_SWITCH_DIR', 'IBSW_LOCAL_PACKAGE', 'IBSW_BINDING_JSON',
        'IBSW_EXPECTED_EFFECT', 'IBSW_SCP_HELPER_B64', 'IBSW_SCP_PACKAGE_PATH')
    values = _assignments(step[:-len(step_body)], names,
        b'#!/bin/bash\n# Generated IB NVOS component plan artifact; not execution permission.\n')
    package = 'nvos-amd64-25.03.1010.bin'
    binding = json.loads(values['IBSW_BINDING_JSON'])
    if (type(binding) is not list or len(binding) != 6 or binding[1] not in
            ('ew-spine01.example', 'ew-spine02.example')):
        raise AssertionError('fixed fixture node tuple required')
    number = int(binding[1][8:10])
    if (binding != [values['IBSW_RUN_ID'], binding[1], '192.0.2.' + str(number),
                    '02:00:00:00:00:0' + str(number), 'os', '25.03.1010']
            or values['IBSW_BINDING_JSON'] != json.dumps(binding, ensure_ascii=True, separators=(',', ':'))
            or values['IBSW_COMPONENT'] != 'os' or values['IBSW_METHOD'] != 'scp'
            or values['IBSW_PACKAGE_FILE'] != package or values['IBSW_PACKAGE_URL'] != ''
            or values['IBSW_SWITCH_DIR'] != str(switch)
            or values['IBSW_LOCAL_PACKAGE'] != str(switch / package)
            or values['IBSW_EXPECTED_EFFECT'] != 'REBOOT_EXPECTED'
            or values['IBSW_SCP_PACKAGE_PATH'] != str(root / 'packages/image' / package)
            or values['IBSW_SCP_HELPER_B64'] != base64.b64encode(
                ("import os\nos.environ.pop('IBSW_SCP_AUTH',None)\n" + constants['_REMOTE_HELPER']).encode()).decode()):
        raise AssertionError('fixed original OS generated header differs')
    run_id = values['IBSW_RUN_ID']
    prefix = '.ibsw-' + run_id + '-' + binding[1] + '-os-0001-'
    if not directory.name.startswith(prefix) or not re.fullmatch('[0-9a-f]{32}', directory.name[len(prefix):]):
        raise AssertionError('remote namespace differs from original header')
    runner_body = _read(image / RUNNER, mode=0o600)
    if not runner.endswith(runner_body):
        raise AssertionError('original owned runner whole body required')
    keys = ('IBSW_RUN_ID', 'IBSW_NODE', 'IBSW_COMPONENT', 'IBSW_STAGE',
            'IBSW_SCRIPT_SHA256', 'IBSW_ORIGINAL_STEP', 'IBSW_EXIT_RECORD')
    rv = _assignments(runner[:-len(runner_body)], keys, b'#!/bin/bash\n')
    if rv != dict(zip(keys, (run_id, binding[1], 'os', 'os-0001', _sha(step),
                            str(remote), str(directory / 'owned-exit.record')))):
        raise AssertionError('original owned runner header binding differs')
    for name in ('execution.stdout', 'execution.stderr'):
        if _read(directory / name, mode=0o600):
            raise AssertionError('fresh precreated original output required')
    return 'native-os-launcher'
