"""UNRUN test-only cold image preparation and mandatory executable IO gate.

No production import, discovery, grant, source search or child launch here.
Ordinary canonical isolation must prepare this fixed cohort before cold import.
"""
import ast
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import stat
import tempfile

from test_cases.native_cpld_physical_io import lower_fixed_io_images, new_owned_test_directory, owned_test_root
from test_cases.native_cpld_stub_sources import executable_sources

ROOT = Path(__file__).resolve().parents[1]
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
)
COPY_FILES = CORE_COPY_FILES + ('tools/project_pointer.py',)
METADATA = 'native-cpld-safe-image.json'
PREPARED_METADATA = 'native-cpld-io-lowering.json'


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


_CURRENT_CPLD_PATHS = (
    'infiniband/bringup/xdr-upgrade/ibsw-check.sh',
    'infiniband/bringup/xdr-upgrade/upgrade-component.sh',
    'infiniband/bringup/xdr-upgrade/upgrade-owned-runner.sh',
    'infiniband/bringup/xdr-upgrade/upgrade.py',
    'infiniband/bringup/xdr-upgrade/upgrade.sh',
    'tools/device_identity.py',
    'tools/fleet_distribution.py',
    'tools/fleet_engine.py',
    'tools/fleet_fetch_helper.py',
    'tools/fleet_probe.py',
    'tools/fleet_ssh.py',
    'tools/hostname_ranges.py',
    'tools/ibsw_device.py',
    'tools/ibsw_upgrade_access.py',
    'tools/ibsw_upgrade_component.py',
    'tools/ibsw_upgrade_contract.py',
    'tools/ibsw_upgrade_executor.py',
    'tools/ibsw_upgrade_observer.py',
    'tools/ibsw_upgrade_schedule.py',
    'tools/project_contract.py',
    'tools/project_pointer.py',
    'tools/ssh_key_preparation.py',
)
_CURRENT_CPLD_SOURCES = tuple(
    (rel, len(b), _sha(b))
    for rel in _CURRENT_CPLD_PATHS
    for b in ((ROOT / rel).read_bytes(),)
)
_CURRENT_CPLD_METADATA = 'native-cpld-v2-source.json'
_CURRENT_CPLD_PREFIX = 'native-cpld-v2-source-'
_CURRENT_CPLD_DIR_ERROR = 'CPLD source directory identity refused'
_CURRENT_CPLD_FILE_ERROR = 'reviewed current CPLD source differs'
_CURRENT_CPLD_MEMBERS_ERROR = 'unexpected CPLD source image member'


def _current_cpld_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _current_cpld_file_identity(info):
    return (_current_cpld_identity(info), info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def _current_cpld_directory_at(name, parent, *, mode=None, system_ancestor=False):
    """Keep a named, non-symlink directory open for all descent beneath it."""
    uid = os.geteuid()
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        allowed_owners = (0, uid) if system_ancestor else (uid,)
        if (not stat.S_ISDIR(named.st_mode) or named.st_uid not in allowed_owners
                or named.st_mode & 0o022 or (mode is not None and stat.S_IMODE(named.st_mode) != mode)):
            raise AssertionError(_CURRENT_CPLD_DIR_ERROR)
        # Intermediate directories are only traversed, never enumerated.
        access = getattr(os, 'O_SEARCH', os.O_RDONLY) if system_ancestor else os.O_RDONLY
        fd = os.open(name, access | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    except OSError as error:
        raise AssertionError(_CURRENT_CPLD_DIR_ERROR) from error
    try:
        identity = _current_cpld_identity(named)
        if _current_cpld_identity(os.fstat(fd)) != identity:
            raise AssertionError(_CURRENT_CPLD_DIR_ERROR)
        yield fd
        try:
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except OSError as error:
            raise AssertionError(_CURRENT_CPLD_DIR_ERROR) from error
        if _current_cpld_identity(current) != identity or _current_cpld_identity(os.fstat(fd)) != identity:
            raise AssertionError(_CURRENT_CPLD_DIR_ERROR)
    finally:
        os.close(fd)


@contextmanager
def _current_cpld_absolute_dir(path, *, mode=None):
    if path.anchor != '/' or len(path.parts) < 2 or '..' in path.parts:
        raise AssertionError(_CURRENT_CPLD_DIR_ERROR)
    with ExitStack() as chain:
        fd = chain.enter_context(_current_cpld_directory_at('/', None, system_ancestor=True))
        for index, name in enumerate(path.parts[1:], start=1):
            final = index == len(path.parts) - 1
            fd = chain.enter_context(_current_cpld_directory_at(
                name, fd, mode=mode if final else None, system_ancestor=not final))
        yield fd


def _current_cpld_member_names():
    expected = {(): {_CURRENT_CPLD_METADATA}}
    for relative, _size, _pin in _CURRENT_CPLD_SOURCES:
        parts = tuple(relative.split('/'))
        for index, name in enumerate(parts):
            expected.setdefault(parts[:index], set()).add(name)
    return expected


@contextmanager
def _current_cpld_parents(root_fd, *, private=False, create=False):
    directories = {(): root_fd}
    with ExitStack() as chain:
        for path in sorted(_current_cpld_member_names(), key=lambda item: (len(item), item)):
            if not path:
                continue
            parent, name = directories[path[:-1]], path[-1]
            if create:
                os.mkdir(name, 0o700, dir_fd=parent)
            directories[path] = chain.enter_context(
                _current_cpld_directory_at(name, parent, mode=0o700 if private else None))
        yield directories


def _current_cpld_check_members(dirs):
    for path, names in _current_cpld_member_names().items():
        if set(os.listdir(dirs[path])) != names:
            raise AssertionError(_CURRENT_CPLD_MEMBERS_ERROR)


def _current_cpld_read_at(parent, name, *, limit, size=None, private=False,
                          failure=_CURRENT_CPLD_FILE_ERROR):
    def admissible(info):
        return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022 and info.st_size <= limit
                and (size is None or info.st_size == size)
                and (not private or stat.S_IMODE(info.st_mode) == 0o600))
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not admissible(named):
            raise AssertionError(f'{failure}: {name}')
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=parent)
        try:
            identity = _current_cpld_file_identity(named)
            if _current_cpld_file_identity(os.fstat(fd)) != identity:
                raise AssertionError(f'{failure}: {name}')
            pieces, remaining = [], limit + 1
            while remaining:
                piece = os.read(fd, min(remaining, 65536))
                if not piece:
                    break
                pieces.append(piece)
                remaining -= len(piece)
            raw = b''.join(pieces)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if (len(raw) != named.st_size or len(raw) > limit
                    or _current_cpld_file_identity(os.fstat(fd)) != identity
                    or _current_cpld_file_identity(named) != identity):
                raise AssertionError(f'{failure}: {name}')
            return raw
        finally:
            os.close(fd)
    except OSError as error:
        raise AssertionError(f'{failure}: {name}') from error


def _current_cpld_read_sources(dirs, *, private=False):
    files = {}
    for relative, size, pin in _CURRENT_CPLD_SOURCES:
        parts = tuple(relative.split('/'))
        raw = _current_cpld_read_at(dirs[parts[:-1]], parts[-1], limit=size, size=size, private=private)
        if _sha(raw) != pin:
            raise AssertionError(f'{_CURRENT_CPLD_FILE_ERROR}: {relative}')
        files[relative] = raw
    return files


def _current_cpld_write_at(parent, name, raw):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(name, flags, 0o600, dir_fd=parent)
    try:
        info = os.fstat(fd)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid() or info.st_nlink != 1
                or _current_cpld_file_identity(named) != _current_cpld_file_identity(info)):
            raise AssertionError('exclusive private CPLD source image file required')
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw)
    finally:
        os.close(fd)


def _current_cpld_unique_keys(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise AssertionError('duplicate CPLD source image metadata key')
        result[name] = value
    return result


def prepare_current_local_source_image(source):
    """Copy reviewed V2 data only from this checkout or a direct owned child."""
    source = Path(source)
    root = owned_test_root()
    checkout = Path(__file__).resolve().parents[1]
    from_checkout = source == checkout
    if (source.anchor != '/' or '..' in source.parts
            or (not from_checkout and source.parent != root)):
        raise AssertionError('CPLD source location refused')
    if any(root == path or path in root.parents for path in (source, checkout)):
        raise AssertionError(_CURRENT_CPLD_DIR_ERROR)
    with _current_cpld_absolute_dir(root, mode=0o700) as root_fd:
        # All data must pass before *any* image allocation; writing consumes
        # these exact checked bytes, never reopening by caller-supplied paths.
        source_scope = (_current_cpld_absolute_dir(checkout) if from_checkout
                        else _current_cpld_directory_at(source.name, root_fd))
        with source_scope as source_fd, _current_cpld_parents(source_fd) as dirs:
            files = _current_cpld_read_sources(dirs)
        name = _CURRENT_CPLD_PREFIX + secrets.token_hex(16)
        os.mkdir(name, 0o700, dir_fd=root_fd)
        image = root / name
        with _current_cpld_directory_at(name, root_fd, mode=0o700) as image_fd, \
                _current_cpld_parents(image_fd, private=True, create=True) as dirs:
            for relative, raw in files.items():
                parts = tuple(relative.split('/'))
                _current_cpld_write_at(dirs[parts[:-1]], parts[-1], raw)
            hashes = {relative: _sha(raw) for relative, raw in files.items()}
            metadata = dict(schema=1, image=str(image), hashes=hashes)
            record = json.dumps(metadata, sort_keys=True).encode('ascii') + b'\n'
            _current_cpld_write_at(image_fd, _CURRENT_CPLD_METADATA, record)
        validate_current_local_source_image(image)
        return image


def validate_current_local_source_image(image):
    """Read only; immutable source bytes are mandatory even if metadata agrees."""
    image = Path(image)
    root = owned_test_root()
    checkout = Path(__file__).resolve().parents[1]
    suffix = image.name[len(_CURRENT_CPLD_PREFIX):]
    if (image.parent != root or image == checkout or checkout in image.parents or image in checkout.parents
            or not image.name.startswith(_CURRENT_CPLD_PREFIX)
            or len(suffix) != 32 or any(c not in '0123456789abcdef' for c in suffix)):
        raise AssertionError(_CURRENT_CPLD_DIR_ERROR)
    with _current_cpld_absolute_dir(root, mode=0o700) as root_fd, \
            _current_cpld_directory_at(image.name, root_fd, mode=0o700) as image_fd, \
            _current_cpld_parents(image_fd, private=True) as dirs:
        _current_cpld_check_members(dirs)
        files = _current_cpld_read_sources(dirs, private=True)
        record = _current_cpld_read_at(image_fd, _CURRENT_CPLD_METADATA, limit=16384, private=True,
                                       failure='CPLD source image metadata identity refused')
        try:
            metadata = json.loads(record, object_pairs_hook=_current_cpld_unique_keys)
        except (ValueError, RecursionError) as error:
            raise AssertionError('CPLD source image metadata invalid') from error
        if (type(metadata) is not dict or set(metadata) != {'schema', 'image', 'hashes'}
                or type(metadata['schema']) is not int or metadata['schema'] != 1
                or metadata['image'] != str(image)
                or metadata['hashes'] != {relative: _sha(raw) for relative, raw in files.items()}):
            raise AssertionError('CPLD source image metadata differs')
        _current_cpld_check_members(dirs)


def _restore(provider, template, old_root):
    """Verify IO1/1/4 lowering inverse; keep actual unlowered template bytes."""
    if type(provider) is not bytes or type(template) is not bytes:
        raise AssertionError('fixed original provider/template bytes required')
    if b"SSH = '/usr/bin/ssh'" in provider and b"SCP = '/usr/bin/scp'" in provider:
        return provider, template
    restored = provider
    for label in ('SSH', 'SCP'):
        old = (label + ' = ' + repr(str(old_root / 'tools/native-cpld-io' /
                                       ('private-' + label.lower())))).encode()
        new = (label + " = '/usr/bin/" + label.lower() + "'").encode()
        if restored.count(old) != 1 or restored.count(new) != 0:
            raise AssertionError('not the exact approved provider IO lowering')
        restored = restored.replace(old, new, 1)
    marker = b'# IBSW_BODY_CPLD\n'
    if template.count(marker) != 1:
        raise AssertionError('fixed CPLD section missing')
    prefix, body = template.split(marker, 1)
    token = ('\n' + shlex.quote(str(old_root / 'tools/native-cpld-io/private-nv')) + ' ').encode()
    if body.count(token) != 4 or b'\nnv ' in body:
        raise AssertionError('not the exact approved template IO lowering')
    result = prefix + marker + body.replace(token, b'\nnv ')
    return restored, result


def prepare_image(source):
    """Copy only literal cohort, lower only 1+1+4 sites, no production imports."""
    source = Path(source).resolve()
    image = new_owned_test_directory('native-cpld-isolated-')
    originals = {}
    for relative in COPY_FILES:
        path = source / relative
        if path.resolve() != path:
            raise AssertionError('fixed copy source symlink refused')
        originals[relative] = _read(path)
    provider, template = originals[PROVIDER], originals[TEMPLATE]
    private = image / 'tools/native-cpld-io'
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


def _validate_prepared(image):
    """Old preparation record binds ONLY immutable IO inverse, not old fixture SHA."""
    if (not image.name.startswith('http-scp-native-cpld-bridge-')
            or os.path.lexists(image / METADATA)):
        raise AssertionError('unexpected legacy prepared image')
    meta = json.loads(_read(image / PREPARED_METADATA))
    if (set(meta) != {'fixture_sources', 'io_lowering', 'private_image', 'production_modules_imported'}
            or meta['private_image'] != str(image)
            or meta['production_modules_imported'] is not False):
        raise AssertionError('immutable original preparation record required')
    for relative in COPY_FILES:
        path = image / relative
        if path.resolve() != path:
            raise AssertionError('prepared fixed source symlink refused')
        _read(path)
    for name, raw in executable_sources().items():
        path = image / 'tools/native-cpld-io' / name
        if path.resolve() != path or _read(path, mode=0o700) != raw:
            raise AssertionError('prepared executable differs from independent literal stub')
    p, t = _read(image / PROVIDER), _read(image / TEMPLATE)
    original_p, original_t = _restore(p, t, image)
    private = image / 'tools/native-cpld-io'
    expected_p, expected_t, inverse = lower_fixed_io_images(original_p, original_t,
        private/'private-ssh', private/'private-scp', private/'private-nv')
    if (p != expected_p or t != expected_t
            or meta['io_lowering'] != json.loads(json.dumps(inverse))):
        raise AssertionError('prepared immutable source inverse no longer valid')
    return p


def validate_image(image):
    image = Path(image)
    if (image.resolve() != image or image.parent != owned_test_root()
            or stat.S_IMODE(image.stat().st_mode) != 0o700
            or image.stat().st_uid != os.geteuid()):
        raise AssertionError('exclusive test image identity required')
    if os.path.lexists(image / PREPARED_METADATA):
        return _validate_prepared(image)
    if not image.name.startswith('native-cpld-isolated-'):
        raise AssertionError('new private image metadata required')
    metadata = json.loads(_read(image / METADATA, mode=0o600))
    if (set(metadata) != {'schema', 'image', 'hashes', 'stubs', 'io_lowering'}
            or metadata['schema'] != 1 or metadata['image'] != str(image)
            or set(metadata['hashes']) != set(COPY_FILES)):
        raise AssertionError('fixed complete image metadata required before execution')
    for relative in COPY_FILES:
        path = image / relative
        if path.resolve() != path:
            raise AssertionError('cold image source identity changed')
        raw = _read(path, mode=0o600)
        if _sha(raw) != metadata['hashes'][relative]:
            raise AssertionError('cold image source identity changed')
    stubs = executable_sources()
    if set(metadata['stubs']) != set(stubs):
        raise AssertionError('fixed executable stub roster required')
    for name, raw in stubs.items():
        path = image / 'tools/native-cpld-io' / name
        if (path.resolve() != path or _read(path, mode=0o700) != raw
                or metadata['stubs'][name] != _sha(raw)):
            raise AssertionError('independent literal private executable mismatch')
    p, t = _read(image / PROVIDER), _read(image / TEMPLATE)
    original_p, original_t = _restore(p, t, image)
    private = image / 'tools/native-cpld-io'
    expected_p, expected_t, inverse = lower_fixed_io_images(original_p, original_t,
        private/'private-ssh', private/'private-scp', private/'private-nv')
    # JSON represents tuples as lists; compare through its canonical DATA form.
    if (p != expected_p or t != expected_t
            or metadata['io_lowering'] != json.loads(json.dumps(inverse))):
        raise AssertionError('exact pre-import executable lowering required')
    return p


def require_safe_command(image, words):
    """Before ANY actual channel Popen: no metadata or wrong literal => refuse."""
    provider = validate_image(image)
    constants = {}
    for node in ast.parse(provider).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in ('_REMOTE_HELPER', '_STDIN_LAUNCHER'):
                    if target.id in constants or not isinstance(node.value, ast.Constant) or type(node.value.value) is not str:
                        raise AssertionError('unique fixed producer literal required')
                    constants[target.id] = node.value.value
    if set(constants) != {'_REMOTE_HELPER', '_STDIN_LAUNCHER'}:
        raise AssertionError('complete fixed producer literals required')
    if words[:2] != ['/usr/bin/python3', '-c'] or len(words) not in (4, 6):
        raise AssertionError('fixed probe/launcher shape required')
    if len(words) == 4:
        if words[3] != 'probe':
            raise AssertionError('fixed probe role required')
        body = "import os\nos.environ.pop('IBSW_SCP_AUTH',None)\n" + constants['_REMOTE_HELPER']
    else:
        body = constants['_STDIN_LAUNCHER']
        if (not Path(words[3]).is_absolute() or Path(words[3]).name != 'step.sh'
                or any(len(s) != 64 or any(c not in '0123456789abcdef' for c in s) for s in words[4:])):
            raise AssertionError('fixed launch arguments required')
    expected = 'import base64;exec(base64.b64decode(' + repr(base64.b64encode(body.encode()).decode()) + '))'
    if words[2] != expected:
        raise AssertionError('only exact lowered fixed producer expressions may execute')
