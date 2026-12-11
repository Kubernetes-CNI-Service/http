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

PROVIDER = 'tools/ibsw_upgrade_scp.py'
TEMPLATE = 'infiniband/bringup/xdr-upgrade/upgrade-component.sh'
PROVIDER_PREIMAGE = '685cae25a02fae9cb447528c7a5e57abd3dc459f3247f9b5c5015662af7536d1'
TEMPLATE_PREIMAGE = 'a2bde38c42ff14cc73ed5c5cbd3859701e93a8193eb78ae67f2bd5575393b502'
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
_PROJECT_POINTER_CURRENT_SHA256 = 'aa2c3ad58d383327d32e61376de1cdb32dc7456fdc339650634c209f87ee9419'
METADATA = 'native-cpld-safe-image.json'
PREPARED_METADATA = 'native-cpld-io-lowering.json'


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def _verify_project_pointer_source(files):
    """Bind the reviewed current dependency, never trust its metadata self-hash alone."""
    raw = files.get('tools/project_pointer.py')
    if type(raw) is not bytes or _sha(raw) != _PROJECT_POINTER_CURRENT_SHA256:
        raise AssertionError('reviewed current project pointer source required')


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



# Keep this proposed source-data gate entirely separate from legacy SCP/native
# image preparation. Fixed public blobs are reviewed out of band, not inferred
# from the current tree or from self-describing image metadata:
# Source commit d884b6e6c12fba0d37dbb240f3b99da8c7126ccf.
# Its checked blobs are unchanged in commit e8d42170b7b9f9b15335ae059db63f80ea3585bc.
# Baseline path-tab-SHA record: 271b5b82eeae977e436f71f56eaaeabd1ee266da83182af486853b6b84aaecd0.
# L1 146c3af1 updates only upgrade.py and fleet_fetch_helper.py from their Git blobs.
# L1 037b73d7 subsequently updates upgrade.py and ibsw_device.py; historical pins are unchanged.
_CURRENT_CPLD_SOURCES = (
    ('infiniband/bringup/xdr-upgrade/ibsw-check.sh', 6443,
     'f8103d05bca27cff66f9d73e17917eb70610fc4fbb19557a3bbe40a192de29ab'),
    ('infiniband/bringup/xdr-upgrade/upgrade-component.sh', 9702,
     '53de009cb6031d2892b631475797c64238bff0599d8c062214b33107ee3cbc5f'),
    ('infiniband/bringup/xdr-upgrade/upgrade-owned-runner.sh', 594,
     'cb9cc7d68fda9e24972e6335e58e5c6fa196e8d685532d949b78e290e654e1e2'),
    ('infiniband/bringup/xdr-upgrade/upgrade.py', 76600,
     'eb4ff1d4c4b8a5fdc2c39e2e6511bee8ec092045026da07b659660575e8004f6'),
    ('infiniband/bringup/xdr-upgrade/upgrade.sh', 348,
     '0ddbbf01f920bb3f4d6dcd9406083c8ca407d8edba94aad49669b8bb36899e65'),
    ('tools/device_identity.py', 4096,
     '86f6d8e16806e05f436f3ac32806ead7dcc59ea6d61152720fe87bff81fbc19a'),
    ('tools/fleet_distribution.py', 14872,
     '56ccd08174ac10580f96c3ea826e408adc531afdd1cb175cfa6dc9f219ebb36e'),
    ('tools/fleet_engine.py', 88005,
     '8f6cfe6d1aabf05d5a605808ffffd8673d186d5e74f907a77837b0ea3786c50d'),
    ('tools/fleet_fetch_helper.py', 13321,
     '2c96863d2c3a718c9e95483a0d72b56676fa665165b031f96eddae856cfd4e71'),
    ('tools/fleet_probe.py', 10809,
     '78afe6f996f2b891b1288d645778325e96435b2289ba6a993637e4701a4329ae'),
    ('tools/fleet_ssh.py', 18723,
     '6ae66eb7619dea737eee15f80d6bc72cf825be750e46f039c000cc825bf8ec7b'),
    ('tools/hostname_ranges.py', 8873,
     'b10b578087871600f6da0af5731a7365172446604712236e90d9d0f0c73e021b'),
    ('tools/ibsw_device.py', 61327,
     'b478826d9307aa4873275385b0acecce6cca236cd63365fa74406f55391cee9d'),
    ('tools/ibsw_upgrade_access.py', 17034,
     'eebf445a0fc4eec927bac159f88df888e66854fe1955cf9060dba73cc4918795'),
    ('tools/ibsw_upgrade_component.py', 18005,
     'f82728f37538512873468f6d7e51a8718a0412c0aa47ec615f8dbad8c0ce8226'),
    ('tools/ibsw_upgrade_contract.py', 42871,
     'dee681fa58753b6692841614d21b1a142e5f6a43ea6f7493e76a72c7849ad1d5'),
    ('tools/ibsw_upgrade_executor.py', 24644,
     'c89c6c1c267e490ee507941c3a3480e314ef8564dfc054063af721399f9aa500'),
    ('tools/ibsw_upgrade_observer.py', 29684,
     '90a8cb1a59e39b27c3789b1ed7e66ea9cf17d8d1d6a8bf9c8e45ba076778b5a9'),
    ('tools/ibsw_upgrade_schedule.py', 21605,
     'ca386331fa80fcd7aea40549bc31f4671d6492752950465f89c0d0201a1205a7'),
    ('tools/project_contract.py', 156241,
     'e3225c8152b38855d59f4e15033ff3f16395565030b6075cab13221ceacf32a7'),
    ('tools/project_pointer.py', 10614,
     'aa2c3ad58d383327d32e61376de1cdb32dc7456fdc339650634c209f87ee9419'),
    ('tools/ssh_key_preparation.py', 25525,
     '16a383dfff78cfb9410db50d63ae4b25ad885021445ce8567c9a6d95f2a36352'),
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


_OS22_TEMPLATE_REGIONS = (
    (4813, 4813,
(
            b"        temporary=\"\"\n"
            b"        ;;\n"
            b"    scp)\n"
            b"        # No SCP OS installer until genuine SCP-only manager ACK is closed.\n"
            b"        [[ \"$IBSW_COMPONENT\" != os ]] || exit 64\n"
            b"        : \"${scp_source:?bound source path required}\"\n"
            b"        : \"${IBSW_SCP_HELPER_B64:?fixed stdin-only helper required}\"\n"
            b"        read_scp_context\n"
        ),
(
            b"        temporary=\"\"\n"
            b"        ;;\n"
            b"    scp)\n"
            b"        # SCP OS waits for its exact content-bound manager V2 ACK below.\n"
            b"        : \"${scp_source:?bound source path required}\"\n"
            b"        : \"${IBSW_SCP_HELPER_B64:?fixed stdin-only helper required}\"\n"
            b"        read_scp_context\n"
        )),
    (6537, 6485,
(
            b"        done\n"
            b"        [[ -n \"$content\" && -n \"$measurement\" && -s \"$temporary\" ]] || exit 66\n"
            b"        printf '%s\\n' \"$content\" \"$measurement\"\n"
            b"        mv -- \"$temporary\" \"$IBSW_LOCAL_PACKAGE\"\n"
            b"        temporary=\"\"\n"
            b"        ;;\n"
        ),
(
            b"        done\n"
            b"        [[ -n \"$content\" && -n \"$measurement\" && -s \"$temporary\" ]] || exit 66\n"
            b"        printf '%s\\n' \"$content\" \"$measurement\"\n"
            b"        if [[ \"$IBSW_COMPONENT\" == os ]]; then\n"
            b"            # Public content DATA alone cannot release installation. The real\n"
            b"            # manager must finish its original reliable record before V2 ACK.\n"
            b"            printf '%s\\n' 'IBSW_STAGE=WAIT_DOWNLOAD_RECORD'\n"
            b"            local content_digest\n"
            b"            content_digest=$(/usr/bin/python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.argv[1].encode(\"ascii\")).hexdigest())' \"$content\") || exit 66\n"
            b"            local ack_path=\"${BASH_SOURCE[0]%/*}/download-ack\"\n"
            b"            local expected=\"IBSW_SCP_DOWNLOAD_ACK_V2|$IBSW_RUN_ID|$content_digest|$measurement\" ack=\"\" waited=0\n"
            b"            while :; do\n"
            b"                if [[ -f \"$ack_path\" && ! -L \"$ack_path\" ]]; then\n"
            b"                    IFS= read -r ack < \"$ack_path\" || exit 66\n"
            b"                    [[ \"$ack\" == \"$expected\" ]] || exit 66\n"
            b"                    break\n"
            b"                fi\n"
            b"                (( waited < 300 )) || exit 75\n"
            b"                sleep 1\n"
            b"                waited=$((waited+1))\n"
            b"            done\n"
            b"        fi\n"
            b"        mv -- \"$temporary\" \"$IBSW_LOCAL_PACKAGE\"\n"
            b"        temporary=\"\"\n"
            b"        ;;\n"
        )),
    (6948, 7914,
(
            b"}\n"
            b"\n"
            b"# IBSW_BODY_OS\n"
            b"[[ \"$IBSW_METHOD\" != scp ]] || exit 64\n"
            b"prepare_package \"$IBSW_LOCAL_PACKAGE\" \"$IBSW_PACKAGE_URL\" \"${IBSW_SCP_PACKAGE_PATH:-}\"\n"
            b"# NVOS IB published FILE fetch, then default-reboot install. The latter can\n"
            b"# disconnect SSH before any final marker returns; do not resend it on timeout.\n"
        ),
(
            b"}\n"
            b"\n"
            b"# IBSW_BODY_OS\n"
            b"prepare_package \"$IBSW_LOCAL_PACKAGE\" \"$IBSW_PACKAGE_URL\" \"${IBSW_SCP_PACKAGE_PATH:-}\"\n"
            b"# NVOS IB published FILE fetch, then default-reboot install. The latter can\n"
            b"# disconnect SSH before any final marker returns; do not resend it on timeout.\n"
        )),
)


def _template_preimage(template):
    """Only verify old template SHA; never return old bytes for execution."""
    if type(template) is not bytes:
        raise AssertionError('fixed template bytes required')
    if _sha(template) == TEMPLATE_PREIMAGE:
        return template
    spans = []
    previous = 0
    for old_offset, new_offset, old, new in _OS22_TEMPLATE_REGIONS:
        if (template.count(new) != 1 or template.count(old) != 0
                or template.find(new) != new_offset or new_offset < previous):
            raise AssertionError('complete unique reviewed OS template layer required')
        spans.append((new_offset, old, new))
        previous = new_offset + len(new)
    original = template
    for offset, old, new in reversed(spans):
        original = original[:offset] + old + original[offset + len(new):]
    if (_sha(original) != TEMPLATE_PREIMAGE
            or any(original[offset:offset + len(old)] != old
                   for offset, _new_offset, old, _new in _OS22_TEMPLATE_REGIONS)):
        raise AssertionError('whole original template preimage inverse failed')
    return original


def _restore(provider, template, old_root):
    """Verify IO1/1/4 then OS3 inverse; keep actual unlowered template bytes."""
    if type(provider) is not bytes or type(template) is not bytes:
        raise AssertionError('fixed original provider/template bytes required')
    if _sha(provider) == PROVIDER_PREIMAGE:
        _template_preimage(template)  # Validation only, never execution source.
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
    if _sha(restored) != PROVIDER_PREIMAGE:
        raise AssertionError('full original provider byte inverse failed')
    _template_preimage(result)  # Check old whole SHA, retain actual common bytes.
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
    _verify_project_pointer_source(originals)
    if _sha(originals[PROVIDER]) != PROVIDER_PREIMAGE:
        raise AssertionError('new image requires exact unlowered reviewed provider')
    _template_preimage(originals[TEMPLATE])  # Validate, do not substitute old bytes.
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
    """Old preparation record binds ONLY immutable IO inverse, not old fixture SHA.

    The historical fixture_sources entries are intentionally NOT adopted as
    current. Current fixed files are read below, and cold imports/audits remain
    normal. Stub bytes come from this independent literal builder, not metadata.
    """
    if (not image.name.startswith('http-scp-native-cpld-bridge-')
            or os.path.lexists(image / METADATA)):
        raise AssertionError('unexpected legacy prepared image')
    meta = json.loads(_read(image / PREPARED_METADATA))
    if (set(meta) != {'fixture_sources', 'io_lowering', 'private_image', 'production_modules_imported'}
            or meta['private_image'] != str(image)
            or meta['production_modules_imported'] is not False):
        raise AssertionError('immutable original preparation record required')
    files = {}
    for relative in COPY_FILES:
        path = image / relative
        if path.resolve() != path:
            raise AssertionError('prepared fixed source symlink refused')
        files[relative] = _read(path)
    _verify_project_pointer_source(files)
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
    files = {}
    for relative in COPY_FILES:
        path = image / relative
        if path.resolve() != path:
            raise AssertionError('cold image source identity changed')
        raw = _read(path, mode=0o600)
        if _sha(raw) != metadata['hashes'][relative]:
            raise AssertionError('cold image source identity changed')
        files[relative] = raw
    _verify_project_pointer_source(files)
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
