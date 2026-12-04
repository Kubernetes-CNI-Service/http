"""UNRUN: one direct whole, four fixed cold-child IO safety negatives.

These are test-carrier safety checks, not native dispatch or device evidence.
No production provider, verifier, graph, request or manager is substituted.
"""
# Four V1 executable-carrier methods are archived in the B5 Git object
# cab5079, not registered here. The current V2 source-admission tests remain.
from contextlib import ExitStack, contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_cases as TEST_PACKAGE
from test_cases import native_cpld_safe_image as SAFE

CASES = ('missing-metadata', 'invalid-metadata', 'stub-drift', 'arbitrary-expression')
RETAINED_IMAGES = []
END = 'IBSW_SAFE_IMAGE_DIRECT_END='
CHILD = r'''
import importlib.util,json,sys
from pathlib import Path
image,source,case=sys.argv[1:]
sys.path.insert(0,image)
spec=importlib.util.spec_from_file_location('_native_cpld_safe_image_negative_source',source)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.exercise_negative(Path(image),case)
print(module.END+json.dumps(dict(case=case,image=image,popen_calls=0),sort_keys=True),flush=True)
'''


def exercise_negative(image, case):
    """Executed only in an owned cold interpreter whose canonical root=image."""
    from test_cases import native_cpld_physical_io as IO
    check = unittest.TestCase()
    check.assertIn(case, CASES)
    check.assertEqual(image, Path(TEST_PACKAGE.__file__).resolve().parents[1])
    check.assertEqual(image/'test_cases/native_cpld_physical_io.py', Path(IO.__file__).resolve())
    check.assertEqual(image/'test_cases/native_cpld_safe_image.py', Path(SAFE.__file__).resolve())
    # Prove that the freshly prepared lower/stub metadata is valid BEFORE fault.
    SAFE.validate_image(image)
    metadata = image / 'native-cpld-safe-image.json'
    original_metadata = metadata.read_bytes()
    original_inode = metadata.stat().st_ino
    bad_stub = image/'tools/native-cpld-io/private-scp'
    original_stub = bad_stub.read_bytes()
    command = '/usr/bin/python3 -c ' + shlex.quote('raise SystemExit(0)') + ' probe'

    if case == 'missing-metadata':
        metadata.unlink()  # Exclusively test-owned image; retained, not repaired.
    elif case == 'invalid-metadata':
        metadata.write_bytes(b'{invalid-json\n')
    elif case == 'stub-drift':
        # Same inode/size, executable still present: existence is not enough.
        changed_stub = b'!' + original_stub[1:]
        bad_stub.write_bytes(changed_stub)
        check.assertEqual(len(original_stub), bad_stub.stat().st_size)

    channel = IO.ActualFixedPythonChannel(image, image/'never-created-channel.json')
    with patch.object(IO.subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_ACTUAL_EXEC')) as attempted:
        if case == 'missing-metadata':
            with check.assertRaises(FileNotFoundError):
                channel.exec_command(command)
            check.assertFalse(metadata.exists())
        elif case == 'invalid-metadata':
            # select_image must NOT silently regenerate an invalid prepared tree.
            with patch.object(SAFE, 'prepare_image', wraps=SAFE.prepare_image) as repairs:
                with check.assertRaises(json.JSONDecodeError):
                    SAFE.select_image(image)
                repairs.assert_not_called()
            with check.assertRaises(json.JSONDecodeError):
                channel.exec_command(command)
            check.assertEqual(b'{invalid-json\n', metadata.read_bytes())
            check.assertEqual(original_inode, metadata.stat().st_ino)
        elif case == 'stub-drift':
            with check.assertRaisesRegex(AssertionError, '^independent literal private executable mismatch$'):
                channel.exec_command(command)
            check.assertEqual(changed_stub, bad_stub.read_bytes())
            check.assertEqual(original_metadata, metadata.read_bytes())
        else:
            with check.assertRaisesRegex(AssertionError, '^only exact lowered fixed producer expressions may execute$'):
                channel.exec_command(command)
            check.assertEqual(original_metadata, metadata.read_bytes())
            check.assertEqual(original_stub, bad_stub.read_bytes())
        attempted.assert_not_called()
    check.assertIsNone(channel.process)
    check.assertIsNone(channel.command)
    check.assertFalse((image/'never-created-channel.json').exists())


class ExplicitOwnedRootContractTests(unittest.TestCase):
    """Runner-owned roots, not image metadata or ambient tempfile defaults."""
    def setUp(self):
        self.outer = Path(os.environ['HTTP_TEST_OWNED_ROOT'])
        self.assertEqual(self.outer, self.outer.resolve())
        self.assertEqual(0o700, self.outer.stat().st_mode & 0o777)
        self.source = Path(__file__).resolve().parents[1]

    def root(self, prefix='owned root with spaces '):
        root = Path(tempfile.mkdtemp(prefix=prefix, dir=self.outer))
        root.chmod(0o700)
        return root

    def test_invalid_explicit_roots_refuse_before_creation_without_system_fallback(self):
        real = self.root()
        bad_mode = self.root('wrong-mode-')
        bad_mode.chmod(0o755)
        link = self.outer / ('root-link-' + real.name.replace(' ', '-'))
        link.symlink_to(real, target_is_directory=True)
        for value in (None, 'relative-root', str(bad_mode), str(link), str(real / '..' / real.name)):
            with self.subTest(value=value):
                environment = dict(os.environ)
                if value is None:
                    environment.pop('HTTP_TEST_OWNED_ROOT', None)
                else:
                    environment['HTTP_TEST_OWNED_ROOT'] = value
                with patch.dict(os.environ, environment, clear=True), \
                        patch.object(SAFE.tempfile, 'mkdtemp', side_effect=AssertionError('FORBIDDEN_CREATE')) as made, \
                        patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched:
                    with self.assertRaisesRegex((RuntimeError, AssertionError), 'owned.*root|root.*refused'):
                        SAFE.prepare_image(self.source)
                    made.assert_not_called()
                    launched.assert_not_called()

    def root_without_tempfile(self, original):
        root = Path(original(prefix='different-owned-root-', dir=self.outer))
        root.chmod(0o700)
        return root

    def test_synthetic_ancestor_view_is_only_the_declared_root_chain(self):
        from test_cases.native_cpld_physical_io import PhysicalSwitchSFTP
        root = self.root()
        flow = root / 'flow'
        flow.mkdir(mode=0o700)
        switch = flow / 'switch'
        switch.mkdir(mode=0o700)
        with patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(root)):
            sftp = PhysicalSwitchSFTP(switch, SimpleNamespace())
            for ancestor in (root, *root.parents):
                value = sftp.lstat(str(ancestor))
                self.assertEqual(0, value.st_uid)
                self.assertEqual(0o755, value.st_mode & 0o777)
            self.assertEqual(flow.lstat().st_ino, sftp.lstat(str(flow)).st_ino)
            self.assertEqual(switch.lstat().st_ino, sftp.lstat(str(switch)).st_ino)
            with self.assertRaises(AssertionError):
                sftp.lstat(str(root.parent / 'unapproved-sibling'))

    def test_cold_whitelists_explicitly_propagate_the_same_root(self):
        from test_cases import native_bios_isolation, native_os_test_isolation
        from test_cases import scp_native_cpld_bridge_isolation
        root = self.root()
        for isolated, gate_name in ((native_bios_isolation, 'native_bios_safe_image'),
                (native_os_test_isolation, 'native_os_safe_image'),
                (scp_native_cpld_bridge_isolation, 'native_cpld_safe_image')):
            selector = next(iter(isolated.ROSTER))
            def method(_case):
                raise AssertionError('PARENT_MUST_NOT_EXECUTE_WORKFLOW')
            method.__module__, method.__qualname__ = selector.rsplit('.', 1)
            def observe(_command, **kwargs):
                self.assertEqual(str(root), kwargs['env'].get('HTTP_TEST_OWNED_ROOT'))
                self.assertEqual(str(root), kwargs['env'].get('TMPDIR'))
                raise RuntimeError('OBSERVED_COLD_ENV')
            gate = __import__('test_cases.' + gate_name, fromlist=['select_image'])
            with self.subTest(module=isolated.__name__), patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(root)), \
                    patch.object(gate, 'select_image', return_value=root), \
                    patch.object(isolated.subprocess, 'Popen', side_effect=observe):
                with self.assertRaisesRegex(RuntimeError, '^OBSERVED_COLD_ENV$'):
                    isolated.isolated_whole(method)(self)

    def test_os_coordinator_env_retains_root_without_changing_runner_env_contract(self):
        from test_cases import native_os_dual_channel as channel
        root = self.root()
        flow = root / 'native-os-bridge-owned-test'
        flow.mkdir(mode=0o700)
        switch = flow / 'switch'
        switch.mkdir(mode=0o700)
        facts = {name: list(channel._facts(path.lstat())) for name, path in (('root', flow), ('switch', switch))}
        with patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(root)):
            self.assertEqual(str(root), channel._environment(flow).get('HTTP_TEST_OWNED_ROOT'))
            channel._root_check(flow, facts)
            other = self.root('wrong-root-')
            with patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(other)):
                with self.assertRaisesRegex(RuntimeError, 'root.*refused'):
                    channel._root_check(flow, facts)

    def test_simfleet_real_bash_uses_explicit_owned_tmp(self):
        from test_cases.ibsw_switch_sim import LocalSession
        root = self.root()
        switch = SimpleNamespace(tick=lambda: False, take_fault=lambda _command: None,
            sysroot=root, bin=root, state=root, login_password='PUBLIC-SYNTHETIC-ONLY',
            home=root, hostname='synthetic-switch')
        fleet = SimpleNamespace(http_root=root, contexts=[], commands=[])
        command = '/usr/bin/python3 -c ' + shlex.quote(
            'import tempfile; print(tempfile.gettempdir())')
        with patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(root)):
            result = LocalSession(switch, fleet, 'public-model').run(command)
        self.assertEqual(0, result.rc)
        self.assertEqual(str(root), result.stdout.decode().strip())

    def test_runtime_venv_cold_fixture_keeps_owned_tmp(self):
        from test_cases import test_upgrade_operator_reexec_workflow as workflow
        root = self.root()
        def observe(command, **kwargs):
            self.assertEqual([workflow.sys.executable, '-B', '-c', workflow.ROOT_LAUNCHER], command[:4])
            self.assertEqual(method.root, kwargs.get('cwd'))
            self.assertIn(root, method.root.parents)
            self.assertEqual(str(root), kwargs['env'].get('TMPDIR'))
            raise RuntimeError('OBSERVED_VENV_ENV')
        method = workflow.UpgradeReexecWorkflowTests(
            'test_v2_cold_venv_retains_owned_tmp_before_guard')
        with patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(root)), \
                patch.object(workflow.subprocess, 'run', side_effect=observe) as launch:
            try:
                method.setUp()
                with self.assertRaisesRegex(RuntimeError, '^OBSERVED_VENV_ENV$'):
                    method.test_v2_cold_venv_retains_owned_tmp_before_guard()
                launch.assert_called_once()
            finally:
                method.doCleanups()

    def test_standalone_v2_check_carrier_keeps_explicit_tmp_before_bash(self):
        from test_cases import test_ibsw_device_scripts as scripts
        root = self.root()
        case = scripts.CheckScriptTest()
        case.bin, case.sysroot = root, root
        def observe(_command, **kwargs):
            self.assertEqual(str(root), kwargs['env'].get('TMPDIR'))
            raise RuntimeError('OBSERVED_STANDALONE_CHECK_ENV')
        with patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(root)), \
                patch.object(scripts.subprocess, 'run', side_effect=observe):
            with self.assertRaisesRegex(RuntimeError, '^OBSERVED_STANDALONE_CHECK_ENV$'):
                case.run_check('precheck')

    def test_wrong_uid_root_refuses_before_any_creation(self):
        from test_cases import native_cpld_physical_io as io
        wrong_uid = os.geteuid() + 1
        with patch.object(io.os, 'geteuid', return_value=wrong_uid), \
                patch.object(tempfile, 'mkdtemp', side_effect=AssertionError('FORBIDDEN_CREATE')) as made, \
                patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched:
            with self.assertRaisesRegex(AssertionError, 'owned.*root.*refused'):
                SAFE.prepare_image(self.source)
            made.assert_not_called()
            launched.assert_not_called()

class CurrentV2CpldSourceAdmissionTests(unittest.TestCase):
    """A6/D9-3 first slice: source-only CPLD admission, not an executable image.

    The probe covers current local rendering and runner provenance. It does
    not route the legacy SCP selector or attest a full V2 entry workflow.
    """

    # Independently specified from upgrade.sh:10, upgrade.py:644-650,
    # ibsw_device.py:28-48,472-478,501-524 and the imported render/runner
    # dependencies. This roster excludes entry-runner operations after render,
    # package fetching, and sources dynamically needed by other workflows.
    SCRIPTS = 'infiniband/bringup/xdr-upgrade/'
    CURRENT = frozenset((
        SCRIPTS + 'upgrade.py',
        SCRIPTS + 'upgrade.sh',
        SCRIPTS + 'ibsw-check.sh',
        SCRIPTS + 'upgrade-component.sh',
        SCRIPTS + 'upgrade-owned-runner.sh',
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
    ))
    METADATA = 'native-cpld-v2-source.json'
    SOURCE = Path(__file__).resolve().parents[1]

    def _current_admission(self):
        # Guideline: never fall back to the old provider constructor or
        # validator. A not-yet-wired gate fails with the intended contract RED.
        prepare = getattr(SAFE, 'prepare_current_local_source_image', None)
        validate = getattr(SAFE, 'validate_current_local_source_image', None)
        self.assertTrue(callable(prepare) and callable(validate),
                        'current V2 CPLD source-only admission is required')
        return prepare, validate

    def _read_private_regular(self, path):
        self.assertEqual(path, path.resolve())
        info = path.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual((0o600, os.geteuid(), 1),
                         (stat.S_IMODE(info.st_mode), info.st_uid, info.st_nlink))
        return path.read_bytes()

    @staticmethod
    def _file_identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    @contextmanager
    def _trusted_directory_at(self, name, parent_fd=None):
        # This is test-owned custody, not the candidate's image validator.
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        self.assertTrue(stat.S_ISDIR(named.st_mode))
        self.assertEqual((0o700, os.geteuid()), (stat.S_IMODE(named.st_mode), named.st_uid))
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=parent_fd)
        try:
            self.assertEqual(self._file_identity(named), self._file_identity(os.fstat(fd)))
            yield fd
        finally:
            os.close(fd)

    def _explicit_owned_root(self):
        root = Path(os.environ['HTTP_TEST_OWNED_ROOT'])
        self.assertTrue(root.is_absolute())
        self.assertEqual(root, root.resolve(strict=True))
        return root

    @contextmanager
    def _trusted_owned_child(self, path, parents=(), *, forbidden=()):
        root = self._explicit_owned_root()
        self.assertIsInstance(path, Path)
        self.assertEqual(root, path.parent)
        self.assertEqual(path, path.resolve(strict=True))
        for source in (self.SOURCE, *forbidden):
            self.assertNotIn(path, (source, *source.parents),
                             'cannot mutate a checkout/source or its ancestor')
            self.assertNotIn(source, path.parents,
                             'cannot mutate a descendant of a checkout/source')
        with ExitStack() as chain:
            parent_fd = chain.enter_context(self._trusted_directory_at(root))
            for part in (path.name, *parents):
                self.assertTrue(part and part not in ('.', '..') and '/' not in part)
                parent_fd = chain.enter_context(self._trusted_directory_at(part, parent_fd))
            yield parent_fd

    @contextmanager
    def _trusted_private_file(self, parent_fd, name, *, update=False, create=False):
        self.assertTrue(name and name not in ('.', '..') and '/' not in name)
        def private(info):
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual((0o600, os.geteuid(), 1),
                             (stat.S_IMODE(info.st_mode), info.st_uid, info.st_nlink))
            self.assertLessEqual(info.st_size, 4 * 1024 * 1024)
        if not create:
            before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            private(before)
        flags = (os.O_RDWR if update or create else os.O_RDONLY) | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if create:
            flags |= os.O_CREAT | os.O_EXCL
        fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
        try:
            opened = os.fstat(fd)
            private(opened)
            named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            self.assertEqual(self._file_identity(opened), self._file_identity(named))
            if not create:
                self.assertEqual(self._file_identity(opened), self._file_identity(before))
            with os.fdopen(fd, 'r+b' if update or create else 'rb', closefd=False) as stream:
                yield stream
        finally:
            os.close(fd)

    def _validate_owned_control(self, prepare, validate, source):
        with self._trusted_directory_at(self._explicit_owned_root()) as root_fd:
            previous = set(os.listdir(root_fd))
        image = prepare(source)
        with self._trusted_owned_child(image, forbidden=(source,)) as image_fd:
            self.assertNotIn(image.name, previous, 'mutation requires a newly owned image')
            before = self._file_identity(os.fstat(image_fd))
            validate(image)
            self.assertEqual(before, self._file_identity(os.fstat(image_fd)))
        return image

    @staticmethod
    def _replace_test_bytes(stream, raw):
        stream.seek(0)
        stream.write(raw)
        stream.truncate()
        stream.flush()

    def test_current_local_source_image_contains_only_the_current_exact_cohort(self):
        from test_cases.native_cpld_physical_io import owned_test_root

        prepare, validate = self._current_admission()
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched:
            image = prepare(self.SOURCE)
            validate(image)
            launched.assert_not_called()
        self.assertEqual(owned_test_root(), image.parent)
        self.assertEqual(image, image.resolve())
        info = image.lstat()
        self.assertTrue(stat.S_ISDIR(info.st_mode))
        self.assertEqual((0o700, os.geteuid()), (stat.S_IMODE(info.st_mode), info.st_uid))
        metadata = json.loads(self._read_private_regular(image / self.METADATA))
        self.assertEqual({'schema', 'image', 'hashes'}, set(metadata))
        self.assertEqual(1, metadata['schema'])
        self.assertEqual(str(image), metadata['image'])
        self.assertEqual(self.CURRENT, set(metadata['hashes']))
        parents = {p.as_posix() for relative in self.CURRENT
                   for p in Path(relative).parents if p != Path('.')}
        self.assertEqual(self.CURRENT | {self.METADATA} | parents,
                         {p.relative_to(image).as_posix() for p in image.rglob('*')})
        for relative in sorted(self.CURRENT):
            with self.subTest(source=relative):
                path = image / relative
                original = (self.SOURCE / relative).read_bytes()
                self.assertEqual(original, self._read_private_regular(path))
                self.assertEqual(hashlib.sha256(original).hexdigest(), metadata['hashes'][relative])

    def test_current_v2_cold_source_image_requires_explicit_root_before_lookup(self):
        """Source-only admission; not the retired cold carrier or a workflow."""
        import socket
        from test_cases.native_cpld_physical_io import owned_test_root

        prepare, validate = self._current_admission()
        root = owned_test_root()
        with ExitStack() as setup:
            denied = [setup.enter_context(patch.object(
                subject, name, side_effect=RuntimeError('FORBIDDEN_COLD_FIXTURE_SETUP:' + name),
            )) for subject, name in (
                (subprocess, 'Popen'), (socket, 'socket'), (socket, 'create_connection'),
                (os, 'execve'), (os, 'execv'), (os, 'system'), (os, 'posix_spawn'),
                (SAFE, 'prepare_image'), (SAFE, 'select_image'),
                (SAFE, 'validate_image'), (SAFE, 'require_safe_command'),
            )]
            image = self._validate_owned_control(prepare, validate, self.SOURCE)
            for spy in denied:
                spy.assert_not_called()
        program = r'''
from contextlib import ExitStack
import builtins
import io
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from unittest.mock import patch

mode, checkout, image, root = sys.argv[1:]
checkout, image, root = map(Path, (checkout, image, root))
# Import only test support from the current checkout, never any image member.
sys.path.insert(0, str(checkout))
from test_cases import native_cpld_safe_image as safe
if Path(safe.__file__).resolve(strict=True) != checkout / 'test_cases/native_cpld_safe_image.py':
    raise AssertionError('cold CPLD source validator is not checkout-bound')
if image.parent != root or os.environ.get('TMPDIR') != str(root):
    raise AssertionError('cold CPLD witness inputs differ')
if mode == 'admitted':
    if os.environ.get('HTTP_TEST_OWNED_ROOT') != str(root):
        raise AssertionError('positive control lacks the explicit root')
elif mode == 'no-root':
    if 'HTTP_TEST_OWNED_ROOT' in os.environ:
        raise AssertionError('negative control unexpectedly inherited the root')
else:
    raise AssertionError('unexpected cold CPLD fixture mode')

never = (
    (os, 'mkdir'), (os, 'makedirs'), (tempfile, 'mkdtemp'),
    (os, 'execve'), (os, 'execv'), (os, 'system'), (os, 'posix_spawn'),
    (subprocess, 'Popen'), (socket, 'socket'), (socket, 'create_connection'),
    (safe, '_current_cpld_write_at'), (safe, 'prepare_image'),
    (safe, 'select_image'), (safe, 'validate_image'), (safe, 'require_safe_command'),
)
if mode == 'no-root':
    never += (
        (builtins, 'open'), (io, 'open'), (os, 'open'), (os, 'stat'), (os, 'lstat'),
        (os, 'fstat'), (os, 'listdir'), (os, 'scandir'), (os, 'read'), (os, 'readlink'),
        (safe, '_current_cpld_absolute_dir'), (safe, '_current_cpld_parents'),
        (safe, '_current_cpld_read_at'),
    )
with ExitStack() as stack:
    spies = [stack.enter_context(patch.object(
        subject, name, side_effect=RuntimeError('FORBIDDEN_COLD_CPLD_SIDE_EFFECT:' + name),
    )) for subject, name in never]
    if mode == 'admitted':
        safe.validate_current_local_source_image(image)
        result = 'admitted validate'
    else:
        refused = []
        for name, operation, argument in (
            ('prepare', safe.prepare_current_local_source_image, checkout),
            ('validate', safe.validate_current_local_source_image, image),
        ):
            try:
                operation(argument)
            except AssertionError as error:
                if str(error) != 'explicit owned test root refused':
                    raise
                refused.append(name)
            else:
                raise AssertionError('CPLD source gate accepted a missing explicit root: ' + name)
        result = 'refused ' + ','.join(refused)
    for spy in spies:
        spy.assert_not_called()
print('CPLD_V2_COLD_ROOT_END ' + result)
'''
        environment = dict(PATH='/usr/bin:/bin', LC_ALL='C', TMPDIR=str(root),
                           PYTHONDONTWRITEBYTECODE='1')
        for mode, marker in (
            ('admitted', b'CPLD_V2_COLD_ROOT_END admitted validate\n'),
            ('no-root', b'CPLD_V2_COLD_ROOT_END refused prepare,validate\n'),
        ):
            with self.subTest(mode=mode):
                child_env = dict(environment)
                if mode == 'admitted':
                    child_env['HTTP_TEST_OWNED_ROOT'] = str(root)
                outcome = subprocess.run(
                    [sys.executable, '-I', '-S', '-B', '-c', program,
                     mode, str(self.SOURCE), str(image), str(root)],
                    cwd=root, env=child_env, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False,
                )
                self.assertEqual(0, outcome.returncode, outcome.stderr.decode('utf-8', 'replace'))
                self.assertEqual(b'', outcome.stderr)
                self.assertEqual(marker, outcome.stdout)

    def test_current_local_same_size_source_drift_rejected_even_with_matching_metadata(self):
        prepare, validate = self._current_admission()
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched:
            image = self._validate_owned_control(prepare, validate, self.SOURCE)
            relative = 'tools/ibsw_device.py'
            path, metadata_path = image / relative, image / self.METADATA
            with self._trusted_owned_child(image) as image_fd, \
                    self._trusted_directory_at('tools', image_fd) as tools_fd, \
                    self._trusted_private_file(tools_fd, path.name, update=True) as target, \
                    self._trusted_private_file(image_fd, metadata_path.name, update=True) as record:
                raw = target.read()
                before = os.fstat(target.fileno())
                changed = bytes((raw[0] ^ 1,)) + raw[1:]
                metadata = json.loads(record.read())
                metadata['hashes'][relative] = hashlib.sha256(changed).hexdigest()
                forged = json.dumps(metadata, sort_keys=True).encode()
                self._replace_test_bytes(target, changed)
                self._replace_test_bytes(record, forged)
                after = os.fstat(target.fileno())
                self.assertEqual((before.st_ino, before.st_size), (after.st_ino, after.st_size))
            with patch.object(SAFE, 'prepare_current_local_source_image', wraps=prepare) as repair:
                with self.assertRaisesRegex(AssertionError, 'reviewed current CPLD source'):
                    validate(image)
                repair.assert_not_called()
            self.assertEqual(changed, path.read_bytes())
            self.assertEqual(forged, metadata_path.read_bytes())
            launched.assert_not_called()

    def _copy_current_into_owned_source(self):
        """Copy only the public source vector, never configs or a prebuilt image."""
        from test_cases.native_cpld_physical_io import new_owned_test_directory

        staging = new_owned_test_directory('native-cpld-v2-assay-source-')
        parents = {p for relative in self.CURRENT
                   for p in Path(relative).parents if p != Path('.')}
        for parent in sorted(parents, key=lambda p: (len(p.parts), p.as_posix())):
            with self._trusted_owned_child(staging, parent.parts[:-1]) as parent_fd:
                os.mkdir(parent.name, mode=0o700, dir_fd=parent_fd)
        for relative in sorted(self.CURRENT):
            target = Path(relative)
            with self._trusted_owned_child(staging, target.parts[:-1]) as parent_fd, \
                    self._trusted_private_file(parent_fd, target.name, create=True) as stream:
                stream.write((self.SOURCE / relative).read_bytes())
        return staging

    def _require_refusal_before_image_creation(self, prepare, source, reason):
        from test_cases.native_cpld_physical_io import owned_test_root

        before = set(owned_test_root().iterdir())
        with patch.object(tempfile, 'mkdtemp', side_effect=AssertionError('FORBIDDEN_IMAGE_CREATION')) as made, \
                patch.object(os, 'mkdir', side_effect=AssertionError('FORBIDDEN_IMAGE_MKDIR')) as mkdir:
            with self.assertRaisesRegex(AssertionError, reason):
                prepare(source)
            made.assert_not_called()
            mkdir.assert_not_called()
        self.assertEqual(before, set(owned_test_root().iterdir()))

    def test_current_local_preparation_rejects_already_altered_source_before_copy(self):
        prepare, validate = self._current_admission()
        source = self._copy_current_into_owned_source()
        path = source / 'tools/ibsw_device.py'
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched:
            self._validate_owned_control(prepare, validate, source)
            with self._trusted_owned_child(source, ('tools',)) as tools_fd, \
                    self._trusted_private_file(tools_fd, path.name, update=True) as target:
                raw = target.read()
                before = os.fstat(target.fileno())
                changed = bytes((raw[0] ^ 1,)) + raw[1:]
                self._replace_test_bytes(target, changed)
                after = os.fstat(target.fileno())
                self.assertEqual((before.st_ino, before.st_size), (after.st_ino, after.st_size))
            self._require_refusal_before_image_creation(prepare, source, 'reviewed current CPLD source')
            self.assertEqual(changed, self._read_private_regular(path))
            launched.assert_not_called()

    def test_current_ready_producers_each_refuse_same_size_source_drift_before_copy(self):
        # Source admission only: the READY adapter and timer behavior have
        # separate workflows; no producer bytes are imported or executed here.
        import re

        prepare, validate = self._current_admission()
        paths = (self.SCRIPTS + 'upgrade.py', 'tools/fleet_engine.py', 'tools/fleet_probe.py')
        with ExitStack() as isolation:
            traps = [isolation.enter_context(patch(name, side_effect=AssertionError('FORBIDDEN: ' + name)))
                     for name in ('subprocess.Popen', 'os.system', 'os.execve',
                                  'socket.socket', 'socket.create_connection')]
            for path in paths:
                with self.subTest(source=path):
                    relative = Path(path)
                    source = self._copy_current_into_owned_source()
                    image = self._validate_owned_control(prepare, validate, source)
                    original = (self.SOURCE / relative).read_bytes()
                    self.assertEqual(original, self._read_private_regular(image / relative))
                    with self._trusted_owned_child(source, relative.parts[:-1], forbidden=(image,)) as directory, \
                            self._trusted_private_file(directory, relative.name, update=True) as target:
                        self.assertEqual(original, target.read())
                        before = os.fstat(target.fileno())
                        changed = bytes((original[0] ^ 1,)) + original[1:]
                        self._replace_test_bytes(target, changed)
                        after = os.fstat(target.fileno())
                        self.assertEqual((before.st_dev, before.st_ino, before.st_size),
                                         (after.st_dev, after.st_ino, after.st_size))
                    with patch.object(SAFE, '_current_cpld_write_at',
                                      side_effect=AssertionError('FORBIDDEN_IMAGE_WRITE')) as write:
                        self._require_refusal_before_image_creation(
                            prepare, source, rf'^reviewed current CPLD source differs: {re.escape(path)}$')
                        write.assert_not_called()
                    self.assertEqual(changed, self._read_private_regular(source / relative))
                    self.assertEqual(original, self._read_private_regular(image / relative))
            for trap in traps:
                trap.assert_not_called()

    def test_current_local_project_pointer_refuses_each_preallocation_source_change(self):
        prepare, validate = self._current_admission()
        relative = Path('tools/project_pointer.py')
        leaf = relative.name
        reference = (self.SOURCE / relative).read_bytes()
        peer = self._copy_current_into_owned_source()
        peer_target = peer / relative

        def directory_identity(fd):
            info = os.fstat(fd)
            return info.st_dev, info.st_ino

        with patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched, \
                patch('os.system', side_effect=AssertionError('FORBIDDEN_SYSTEM')) as shell, \
                patch('os.execve', side_effect=AssertionError('FORBIDDEN_EXECVE')) as execve, \
                patch('socket.socket', side_effect=AssertionError('FORBIDDEN_SOCKET')) as socket, \
                patch('socket.create_connection', side_effect=AssertionError('FORBIDDEN_CONNECTION')) as connect:
            with self._trusted_owned_child(peer) as peer_fd, \
                    self._trusted_directory_at('tools', peer_fd) as peer_tools_fd, \
                    self._trusted_private_file(peer_tools_fd, leaf) as peer_file:
                self.assertEqual(reference, peer_file.read())
                peer_ids = {directory_identity(peer_fd), directory_identity(peer_tools_fd)}

            for label in ('same-size-drift', 'absent', 'nonregular-symlink'):
                with self.subTest(change=label):
                    source = self._copy_current_into_owned_source()
                    image = self._validate_owned_control(prepare, validate, source)
                    self.assertEqual(reference, self._read_private_regular(image / relative))
                    with self._trusted_owned_child(source, ('tools',), forbidden=(peer,)) as tools_fd:
                        with self._trusted_private_file(tools_fd, leaf, update=True) as target:
                            raw = target.read()
                            self.assertEqual(reference, raw)
                            before = os.fstat(target.fileno())
                            if label == 'same-size-drift':
                                changed = bytes((raw[0] ^ 1,)) + raw[1:]
                                self._replace_test_bytes(target, changed)
                                after = os.fstat(target.fileno())
                                self.assertEqual((before.st_ino, before.st_size), (after.st_ino, after.st_size))
                            else:
                                os.unlink(leaf, dir_fd=tools_fd)
                        if label == 'nonregular-symlink':
                            os.symlink(peer_target, leaf, dir_fd=tools_fd)
                            self.assertTrue(stat.S_ISLNK(os.stat(leaf, dir_fd=tools_fd, follow_symlinks=False).st_mode))
                            self.assertEqual(str(peer_target), os.readlink(leaf, dir_fd=tools_fd))
                        elif label == 'absent':
                            with self.assertRaises(FileNotFoundError):
                                os.stat(leaf, dir_fd=tools_fd, follow_symlinks=False)

                        real_stat, real_open, real_readlink = os.stat, os.open, os.readlink
                        stats, opens = [], []

                        def pointer_member(name, dir_fd):
                            if dir_fd is not None:
                                self.assertNotIn(directory_identity(dir_fd), peer_ids, 'must not inspect the peer')
                            if isinstance(name, int):
                                return False
                            parts = Path(os.fsdecode(name)).parts
                            self.assertNotIn(peer.name, parts, 'must not inspect the peer by name')
                            if parts[-1:] != (leaf,):
                                return False
                            self.assertEqual((leaf,), parts)
                            self.assertIsNotNone(dir_fd)
                            self.assertEqual(directory_identity(tools_fd), directory_identity(dir_fd))
                            return True

                        def watch_stat(name, *, dir_fd=None, follow_symlinks=True):
                            if pointer_member(name, dir_fd):
                                self.assertFalse(follow_symlinks, 'wrong-type pointer must not dereference')
                                stats.append(name)
                            return real_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

                        def watch_open(name, flags, mode=0o777, *, dir_fd=None):
                            if pointer_member(name, dir_fd):
                                self.assertEqual('same-size-drift', label, 'absent and wrong-type leaves are not opened')
                                self.assertTrue(flags & os.O_NOFOLLOW)
                                self.assertEqual(os.O_RDONLY, flags & os.O_ACCMODE)
                                opens.append(name)
                            return real_open(name, flags, mode, dir_fd=dir_fd)

                        def watch_readlink(name, *, dir_fd=None):
                            self.assertFalse(pointer_member(name, dir_fd), 'must not resolve a pointer target')
                            return real_readlink(name, dir_fd=dir_fd)

                        with patch.object(os, 'stat', side_effect=watch_stat), \
                                patch.object(os, 'open', side_effect=watch_open), \
                                patch.object(os, 'readlink', side_effect=watch_readlink):
                            path_in_error = 'tools/' if label == 'same-size-drift' else ''
                            self._require_refusal_before_image_creation(
                                prepare, source, rf'^reviewed current CPLD source differs: {path_in_error}project_pointer\.py$')
                        self.assertIn(leaf, stats)
                        self.assertEqual([leaf] if label == 'same-size-drift' else [], opens)
                        if label == 'same-size-drift':
                            with self._trusted_private_file(tools_fd, leaf) as target:
                                self.assertEqual(changed, target.read())
                        elif label == 'absent':
                            with self.assertRaises(FileNotFoundError):
                                os.stat(leaf, dir_fd=tools_fd, follow_symlinks=False)
                        else:
                            self.assertEqual(str(peer_target), os.readlink(leaf, dir_fd=tools_fd))
            launched.assert_not_called()
            shell.assert_not_called()
            execve.assert_not_called()
            socket.assert_not_called()
            connect.assert_not_called()

    def test_current_local_preparation_refuses_nested_source_symlink_to_owned_peer(self):
        prepare, validate = self._current_admission()
        source = self._copy_current_into_owned_source()
        peer = self._copy_current_into_owned_source()
        directory = Path(self.SCRIPTS)
        original = source / directory
        other = peer / directory
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched:
            self._validate_owned_control(prepare, validate, source)
            self._validate_owned_control(prepare, validate, peer)
            with self._trusted_owned_child(source, directory.parts[:-1]) as parent_fd, \
                    self._trusted_directory_at(directory.name, parent_fd) as original_fd, \
                    self._trusted_owned_child(peer, directory.parts) as other_fd, \
                    self._trusted_owned_child(peer) as peer_fd:
                parked = 'retained-original-directory'
                with self.assertRaises(FileNotFoundError):
                    os.stat(parked, dir_fd=peer_fd, follow_symlinks=False)
                self.assertNotEqual(self._file_identity(os.fstat(original_fd)),
                                    self._file_identity(os.fstat(other_fd)))
                os.rename(directory.name, parked, src_dir_fd=parent_fd, dst_dir_fd=peer_fd)
                os.symlink(other, directory.name, dir_fd=parent_fd)
            self.assertTrue(original.is_symlink())
            self.assertEqual(other, original.resolve())
            # The peer was independently admitted with exact, equal bytes; only
            # the path identity has changed, not the content behind the alias.
            self._require_refusal_before_image_creation(prepare, source, 'CPLD source directory identity')
            self.assertTrue(original.is_symlink())
            self.assertEqual(other, original.resolve())
            launched.assert_not_called()

    def test_current_local_preparation_refuses_byte_identical_peer_outside_owned_root(self):
        from test_cases.native_cpld_physical_io import new_owned_test_directory

        prepare, validate = self._current_admission()
        peer = self._copy_current_into_owned_source()
        narrowed = new_owned_test_directory('native-cpld-v2-assay-scope-')
        self.assertEqual(peer.parent, narrowed.parent)
        self.assertNotIn(narrowed, (peer, *peer.parents))
        blocked_names = {peer.name, *(Path(rel).name for rel in self.CURRENT)}
        real_open = os.open

        def inspect_open(path, *args, **kwargs):
            if Path(os.fsdecode(path)).name in blocked_names:
                raise AssertionError('FORBIDDEN_OUT_OF_SCOPE_SOURCE_OPEN')
            return real_open(path, *args, **kwargs)

        with patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched:
            # Same peer and same immutable bytes are admissible as a direct
            # child of the original owned root. Only its scoped location changes.
            self._validate_owned_control(prepare, validate, peer)
            with patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(narrowed)), \
                    patch.object(os, 'open', side_effect=inspect_open) as opened:
                self._require_refusal_before_image_creation(prepare, peer, 'CPLD source location refused')
            self.assertFalse({Path(os.fsdecode(call.args[0])).name for call in opened.call_args_list}
                             & blocked_names)
            launched.assert_not_called()

    def test_current_local_validation_rejects_unlisted_hidden_image_member(self):
        prepare, validate = self._current_admission()
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('FORBIDDEN_POPEN')) as launched:
            image = self._validate_owned_control(prepare, validate, self.SOURCE)
            metadata = image / self.METADATA
            extra = image / 'tools/.unlisted'
            with self._trusted_owned_child(image) as image_fd, \
                    self._trusted_directory_at('tools', image_fd) as tools_fd, \
                    self._trusted_private_file(image_fd, metadata.name) as record:
                prior = record.read()
                with self._trusted_private_file(tools_fd, extra.name, create=True) as stream:
                    stream.write(b'public inert extra test member\n')
            # Do not register the extra in metadata: checking metadata keys
            # without inspecting the actual directory entries cannot pass.
            with self.assertRaisesRegex(AssertionError, 'unexpected CPLD source image member'):
                validate(image)
            self.assertEqual(b'public inert extra test member\n', self._read_private_regular(extra))
            self.assertEqual(prior, self._read_private_regular(metadata))
            launched.assert_not_called()

    @contextmanager
    def _current_v2_assay_traps(self, *, read_only=False):
        """Source-data fixtures have no legacy or external execution authority."""
        import builtins
        import io
        import socket

        forbidden = [
            (subprocess, 'Popen'), (os, 'execve'), (os, 'execv'), (os, 'posix_spawn'), (os, 'system'),
            (socket, 'socket'), (socket, 'create_connection'), (SAFE, 'prepare_image'),
            (SAFE, 'select_image'), (SAFE, 'validate_image'), (SAFE, 'require_safe_command'),
        ]
        write_attempts = []
        with ExitStack() as stack:
            if read_only:
                forbidden.extend((os, name) for name in (
                    'mkdir', 'makedirs', 'unlink', 'remove', 'rename', 'replace', 'rmdir',
                    'chmod', 'fchmod', 'write', 'truncate', 'ftruncate',
                ))
                forbidden.extend((
                    (tempfile, 'mkdtemp'), (SAFE, 'prepare_current_local_source_image'),
                    (SAFE, '_current_cpld_write_at'),
                ))
                real_open = os.open
                write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

                def immutable_open(path, flags, *args, **kwargs):
                    if flags & write_flags:
                        write_attempts.append('open')
                        raise RuntimeError('FORBIDDEN_CURRENT_V2_WRITE_OPEN')
                    return real_open(path, flags, *args, **kwargs)

                stack.enter_context(patch.object(os, 'open', side_effect=immutable_open))
                for subject in (builtins, io):
                    def immutable_stream(path, mode='r', *args, original=subject.open, **kwargs):
                        if any(flag in mode for flag in 'wax+'):
                            write_attempts.append('stream')
                            raise RuntimeError('FORBIDDEN_CURRENT_V2_WRITE_STREAM')
                        return original(path, mode, *args, **kwargs)
                    stack.enter_context(patch.object(subject, 'open', side_effect=immutable_stream))
            spies = [stack.enter_context(patch.object(
                subject, name, side_effect=RuntimeError('FORBIDDEN_CURRENT_V2_SIDE_EFFECT:' + name),
            )) for subject, name in forbidden]
            yield
            for spy in spies:
                spy.assert_not_called()
            self.assertEqual([], write_attempts)

    def test_current_local_source_image_accepts_spaced_and_long_roots_but_not_a_valid_other_root(self):
        from test_cases.native_cpld_physical_io import new_owned_test_directory, owned_test_root

        prepare, validate = self._current_admission()
        spaced = new_owned_test_directory('current CPLD root with spaces ')
        long = new_owned_test_directory('current-cpld-long-' + 'x' * 112 + '-')
        self.assertIn(' ', spaced.name)
        self.assertGreater(len(long.name), 110)
        images = {}
        with self._current_v2_assay_traps():
            for root in (spaced, long):
                with self.subTest(root_length=len(root.name)), \
                        patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(root), TMPDIR=str(root)):
                    self.assertEqual(root, owned_test_root())
                    self.assertEqual((0o700, os.geteuid()),
                                     (stat.S_IMODE(root.lstat().st_mode), root.lstat().st_uid))
                    images[root] = self._validate_owned_control(prepare, validate, self.SOURCE)
                    self.assertEqual(root, images[root].parent)
        self.assertEqual({spaced, long}, set(images))

        for root, other in ((spaced, long), (long, spaced)):
            with self.subTest(image_root_length=len(root.name)), \
                    patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(other), TMPDIR=str(other)):
                self.assertEqual(other, owned_test_root(), 'the wrong root itself must be genuinely valid')
                image = images[root]
                attempted = []
                with self._current_v2_assay_traps(read_only=True), ExitStack() as lookups:
                    for name in ('open', 'stat', 'lstat', 'readlink', 'listdir', 'scandir'):
                        def before_image(path, *args, original=getattr(os, name), operation=name, **kwargs):
                            if not isinstance(path, int) and image.name in Path(os.fsdecode(path)).parts:
                                attempted.append(operation)
                                raise RuntimeError('FORBIDDEN_WRONG_ROOT_IMAGE_LOOKUP')
                            return original(path, *args, **kwargs)
                        lookups.enter_context(patch.object(os, name, side_effect=before_image))
                    opened = lookups.enter_context(patch.object(
                        SAFE, '_current_cpld_absolute_dir',
                        side_effect=RuntimeError('FORBIDDEN_WRONG_ROOT_IMAGE_SCOPE'),
                    ))
                    with self.assertRaisesRegex(AssertionError, r'\ACPLD source directory identity refused\Z'):
                        validate(image)
                    opened.assert_not_called()
                    self.assertEqual([], attempted)
            with patch.dict(os.environ, HTTP_TEST_OWNED_ROOT=str(root), TMPDIR=str(root)), \
                    self._current_v2_assay_traps(read_only=True):
                validate(image)

    def test_current_local_validation_rejects_missing_and_duplicate_metadata_without_repair(self):
        prepare, validate = self._current_admission()
        for fault, reason in (
            ('missing', r'\Aunexpected CPLD source image member\Z'),
            ('duplicate', r'\Aduplicate CPLD source image metadata key\Z'),
        ):
            with self.subTest(metadata=fault):
                with self._current_v2_assay_traps():
                    image = self._validate_owned_control(prepare, validate, self.SOURCE)
                with self._trusted_owned_child(image) as image_fd, \
                        self._trusted_private_file(image_fd, self.METADATA, update=(fault == 'duplicate')) as record:
                    before = record.read()
                    if fault == 'missing':
                        os.unlink(self.METADATA, dir_fd=image_fd)
                    else:
                        self.assertEqual(b'{', before[:1])
                        bad = b'{"schema":1,' + before[1:]
                        self.assertEqual(json.loads(before), json.loads(bad),
                                         'only duplicate-key strictness distinguishes the metadata')
                        self._replace_test_bytes(record, bad)

                with self._current_v2_assay_traps(read_only=True):
                    with self.assertRaisesRegex(AssertionError, reason):
                        validate(image)
                with self._trusted_owned_child(image) as image_fd:
                    if fault == 'missing':
                        with self.assertRaises(FileNotFoundError):
                            os.stat(self.METADATA, dir_fd=image_fd, follow_symlinks=False)
                    else:
                        with self._trusted_private_file(image_fd, self.METADATA) as record:
                            self.assertEqual(bad, record.read(), 'rejected metadata must not be repaired')
