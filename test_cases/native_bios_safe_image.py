"""UNRUN test-only cold image preparation and mandatory executable IO gate.

No production import, discovery, grant, source search or child launch here.
Ordinary canonical isolation must prepare this fixed cohort before cold import.
"""
import ast
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import shlex
import stat
import tempfile

from test_cases.native_bios_physical_io import lower_fixed_io_images, _sections
from test_cases.native_cpld_physical_io import new_owned_test_directory, owned_test_root
from test_cases.native_bios_stub_sources import executable_sources

PROVIDER = 'tools/ibsw_upgrade_scp.py'
TEMPLATE = 'infiniband/bringup/xdr-upgrade/upgrade-component.sh'
CORE_COPY_FILES = (
    'tools/_package_common.py', 'tools/project_contract.py',
    'tools/ssh_key_preparation.py', 'tools/ib_bringup_runtime_guard.py',
    'tools/ibsw_upgrade_contract.py', 'tools/ibsw_upgrade_inputs.py',
    'tools/ibsw_upgrade_driver.py', 'tools/ibsw_upgrade_schedule.py',
    'tools/ibsw_upgrade_component.py', 'tools/ibsw_upgrade_observer.py',
    'tools/ibsw_upgrade_executor.py', 'tools/ibsw_upgrade_access.py',
    'tools/ibsw_upgrade_pipeline.py', PROVIDER,
    'infiniband/bringup/xdr-upgrade/upgrade.py',
    'infiniband/bringup/xdr-upgrade/upgrade.sh', TEMPLATE,
    'infiniband/bringup/xdr-upgrade/upgrade-owned-runner.sh',
    'infiniband/bringup/xdr-upgrade/requirements.txt',
    'test_cases/__init__.py', 'test_cases/module_loader.py',
    'test_cases/ibsw225_fixture_support/runtime_source_support.py',
    'test_cases/ibsw225_fixture_support/fixed_fixture_registry.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_upgrade_cli.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_known_hosts.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_manual_execution.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_nvos_observations.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_three_component_workflow.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_access_recovery.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_grouped_summary.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_runtime_budgets.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_os_alternatives.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_input_isolation.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_health_upgrade_gate.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_compact_summary.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_os_download_telemetry.py',
    'test_cases/ibsw225_fixture_support/_fixture_test_standalone_links.py',
    'test_cases/fixtures/nvos-25.02.8008-system-version.txt',
    'test_cases/fixtures/nvos-system-health.txt',
    'test_cases/fixtures/nvos-six-cpld-firmware.txt',
    'test_cases/scp_source_cli_fixture.py',
    'test_cases/test_ibsw3_scp_source_cli_prompt_binding.py',
    'test_cases/scp_native_cpld_bridge_fixture.py',
    'test_cases/scp_native_cpld_bridge_isolation.py',
    'test_cases/native_cpld_physical_io.py',
    'test_cases/native_cpld_stub_sources.py',
    'test_cases/native_cpld_safe_image.py',
    'test_cases/test_ibsw3_native_cpld_bridge.py',
    'test_cases/native_bios_physical_io.py',
    'test_cases/native_bios_safe_image.py',
    'test_cases/native_bios_stub_sources.py',
    'test_cases/native_bios_isolation.py',
    'test_cases/native_bios_flow.py',
    'test_cases/test_ibsw3_native_bios_bridge.py',
    'test_cases/native_os_safe_image.py',
    'test_cases/native_os_stub_sources.py',
)
COPY_FILES = CORE_COPY_FILES + ('tools/project_pointer.py',)
METADATA = 'native-bios-safe-image.json'
PREPARED_METADATA = 'native-bios-io-lowering.json'


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def _read(path, *, mode=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != os.geteuid() or before.st_size > 4 * 1024 * 1024
                or mode is not None and stat.S_IMODE(before.st_mode) != mode):
            raise AssertionError('unsafe fixed image file')
        pieces = []
        while True:
            piece = os.read(fd, 65536)
            if not piece:
                break
            pieces.append(piece)
        after = os.fstat(fd)
        named = os.stat(path, follow_symlinks=False)
        fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid,
                            s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if fields(before) != fields(after) or fields(after) != fields(named):
            raise AssertionError('fixed image source changed during read')
        return b''.join(pieces)
    finally:
        os.close(fd)


def _restore(provider, template, old_root):
    """Exact BIOS IO1/1/2 lowering inverse."""
    if type(provider) is not bytes or type(template) is not bytes:
        raise AssertionError('fixed original provider/template bytes required')
    if b"SSH = '/usr/bin/ssh'" in provider and b"SCP = '/usr/bin/scp'" in provider:
        return provider, template
    restored = provider
    for label in ('SSH', 'SCP'):
        old = (label + ' = ' + repr(str(old_root / 'tools/native-bios-io' /
                                       ('private-' + label.lower())))).encode()
        new = (label + " = '/usr/bin/" + label.lower() + "'").encode()
        if restored.count(old) != 1 or new in restored:
            raise AssertionError('exact BIOS source IO lowering required')
        restored = restored.replace(old, new, 1)
    common, os_body, bios_body, cpld_body = _sections(template)
    token = ('\n' + shlex.quote(str(old_root / 'tools/native-bios-io/private-nv')) + ' ').encode()
    if (bios_body.count(token) != 2 or b'\nnv ' in bios_body
            or token in common or token in os_body or token in cpld_body):
        raise AssertionError('only exact BIOS2 sites may be lowered')
    result = (common + b'# IBSW_BODY_OS\n' + os_body + b'# IBSW_BODY_BIOS\n' +
              bios_body.replace(token, b'\nnv ') + b'# IBSW_BODY_CPLD\n' + cpld_body)
    return restored, result


def prepare_image(source):
    """Copy only literal cohort, lower only 1+1+2 BIOS sites, no production imports."""
    source = Path(source).resolve()
    originals = {}
    for relative in COPY_FILES:
        path = source / relative
        if path.resolve() != path:
            raise AssertionError('fixed copy source symlink refused')
        originals[relative] = _read(path)
    image = new_owned_test_directory('native-bios-isolated-')
    print('IBSW_BIOS_PREPARED_IMAGE=' + str(image), flush=True)
    provider, template = originals[PROVIDER], originals[TEMPLATE]
    private = image / 'tools/native-bios-io'
    private.mkdir(parents=True, mode=0o700)
    private.parent.chmod(0o700)
    stub_hashes = {}
    for name, raw in executable_sources().items():
        target = private / name
        with target.open('xb') as stream:
            stream.write(raw)
        target.chmod(0o700)
        stub_hashes[name] = _sha(raw)
    lowered_p, lowered_t, inverse = lower_fixed_io_images(provider, template,
        private/'private-ssh', private/'private-scp', private/'private-nv')
    originals[PROVIDER], originals[TEMPLATE] = lowered_p, lowered_t
    hashes = {}
    for relative, raw in originals.items():
        target = image / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(raw)
        target.chmod(0o600)
        hashes[relative] = _sha(raw)
    metadata = dict(schema=1, image=str(image), hashes=hashes,
                    stubs=stub_hashes, io_lowering=inverse)
    with (image / METADATA).open('x') as stream:
        json.dump(metadata, stream, sort_keys=True)
    (image / METADATA).chmod(0o600)
    validate_image(image)
    return image


def select_image(source):
    """Existing evidence must validate; never silently repair/reprepare it."""
    source = Path(source).resolve()
    present = [name for name in (METADATA, PREPARED_METADATA)
               if os.path.lexists(source / name)]
    if present:
        if len(present) != 1:
            raise AssertionError('ambiguous prepared image metadata')
        validate_image(source)
        return source
    return prepare_image(source)


def validate_image(image):
    image = Path(image)
    if (image.resolve() != image or image.parent != owned_test_root()
            or stat.S_IMODE(image.stat().st_mode) != 0o700
            or image.stat().st_uid != os.geteuid()):
        raise AssertionError('exclusive test image identity required')
    if os.path.lexists(image / PREPARED_METADATA):
        raise AssertionError('legacy prepared images are not BIOS input')
    if not image.name.startswith('native-bios-isolated-'):
        raise AssertionError('new private image metadata required')
    metadata = json.loads(_read(image / METADATA, mode=0o600))
    if (set(metadata) != {'schema', 'image', 'hashes', 'stubs', 'io_lowering'}
            or metadata['schema'] != 1 or metadata['image'] != str(image)
            or set(metadata['hashes']) != set(COPY_FILES)):
        raise AssertionError('fixed complete image metadata required before execution')
    for relative in COPY_FILES:
        path = image / relative
        raw = _read(path, mode=0o600)
        if path.resolve() != path or _sha(raw) != metadata['hashes'][relative]:
            raise AssertionError('cold image source identity changed')
    stubs = executable_sources()
    if set(metadata['stubs']) != set(stubs):
        raise AssertionError('fixed executable stub roster required')
    for name, raw in stubs.items():
        path = image / 'tools/native-bios-io' / name
        if (path.resolve() != path or _read(path, mode=0o700) != raw
                or metadata['stubs'][name] != _sha(raw)):
            raise AssertionError('independent literal private executable mismatch')
    p, t = _read(image / PROVIDER), _read(image / TEMPLATE)
    original_p, original_t = _restore(p, t, image)
    private = image / 'tools/native-bios-io'
    expected_p, expected_t, inverse = lower_fixed_io_images(original_p, original_t,
        private/'private-ssh', private/'private-scp', private/'private-nv')
    # JSON represents tuples as lists; compare through its canonical DATA form.
    if (p != expected_p or t != expected_t
            or metadata['io_lowering'] != json.loads(json.dumps(inverse))):
        raise AssertionError('exact pre-import executable lowering required')
    return p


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
    original_runner = _read(image / 'infiniband/bringup/xdr-upgrade/upgrade-owned-runner.sh')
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
            or not re.fullmatch(r'\.ibsw-[A-Za-z0-9][A-Za-z0-9_-]{0,95}-ew-spine0[12]\.example-bios-[0-9a-f]{32}', directory.name)):
        raise AssertionError('fixed actual BIOS remote request namespace required')
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
        raise AssertionError('actual private generated directory required')
    step = _read(remote, mode=0o600); runner = _read(directory / 'runner.sh', mode=0o600)
    if [_sha(runner), _sha(step)] != words[4:]:
        raise AssertionError('actual original uploaded bytes must match fixed command')
    # Use LOWERED reviewed template body, not the inverse's unlowered NV sites.
    common, _os_body, bios_body, _cpld = _sections(_read(image / TEMPLATE))
    step_body = common + bios_body
    if not step.endswith(step_body):
        raise AssertionError('whole original generated BIOS body required')
    names = ('IBSW_RUN_ID', 'IBSW_COMPONENT', 'IBSW_METHOD', 'IBSW_PACKAGE_FILE',
        'IBSW_PACKAGE_URL', 'IBSW_SWITCH_DIR', 'IBSW_LOCAL_PACKAGE', 'IBSW_BINDING_JSON',
        'IBSW_EXPECTED_EFFECT', 'IBSW_SCP_HELPER_B64', 'IBSW_SCP_PACKAGE_PATH')
    values = _assignments(step[:-len(step_body)], names,
        b'#!/bin/bash\n# Generated IB NVOS component plan artifact; not execution permission.\n')
    package = '0ACQF.cab'
    binding = json.loads(values['IBSW_BINDING_JSON'])
    if (type(binding) is not list or len(binding) != 6 or binding[1] not in
            ('ew-spine01.example', 'ew-spine02.example')):
        raise AssertionError('fixed fixture node tuple required')
    number = int(binding[1][8:10])
    if (binding != [values['IBSW_RUN_ID'], binding[1], '192.0.2.' + str(number),
                    '02:00:00:00:00:0' + str(number), 'bios', '0ACQF_06.01.009']
            or values['IBSW_BINDING_JSON'] != json.dumps(binding, ensure_ascii=True, separators=(',', ':'))
            or values['IBSW_COMPONENT'] != 'bios' or values['IBSW_METHOD'] != 'scp'
            or values['IBSW_PACKAGE_FILE'] != package or values['IBSW_PACKAGE_URL'] != ''
            or values['IBSW_SWITCH_DIR'] != str(switch)
            or values['IBSW_LOCAL_PACKAGE'] != str(switch / package)
            or values['IBSW_EXPECTED_EFFECT'] != 'REBOOT_EXPECTED'
            or values['IBSW_SCP_PACKAGE_PATH'] != str(root / 'packages/firmware' / package)
            or values['IBSW_SCP_HELPER_B64'] != base64.b64encode(
                ("import os\nos.environ.pop('IBSW_SCP_AUTH',None)\n" + constants['_REMOTE_HELPER']).encode()).decode()):
        raise AssertionError('fixed original BIOS generated header differs')
    run_id = values['IBSW_RUN_ID']
    prefix = '.ibsw-' + run_id + '-' + binding[1] + '-bios-'
    if not directory.name.startswith(prefix) or not re.fullmatch('[0-9a-f]{32}', directory.name[len(prefix):]):
        raise AssertionError('remote namespace differs from original header')
    runner_body = original_runner
    if not runner.endswith(runner_body):
        raise AssertionError('original owned runner whole body required')
    keys = ('IBSW_RUN_ID', 'IBSW_NODE', 'IBSW_COMPONENT', 'IBSW_STAGE',
            'IBSW_SCRIPT_SHA256', 'IBSW_ORIGINAL_STEP', 'IBSW_EXIT_RECORD')
    rv = _assignments(runner[:-len(runner_body)], keys, b'#!/bin/bash\n')
    if rv != dict(zip(keys, (run_id, binding[1], 'bios', 'bios', _sha(step),
                            str(remote), str(directory / 'owned-exit.record')))):
        raise AssertionError('original owned runner header binding differs')
    for name in ('execution.stdout', 'execution.stderr'):
        if _read(directory / name, mode=0o600):
            raise AssertionError('fresh precreated original output required')
    return 'native-bios-launcher'
