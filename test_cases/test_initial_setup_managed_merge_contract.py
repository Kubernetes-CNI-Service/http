"""Managed initial-setup contract after the TEST->DEV merge (2026-10-25).

Expected values come from the agreed merge contract, not from the implementation:
  * I18: with a present project global, the new IB password must match the global's
    target hash; a managed run whose global has no target hash fails closed and
    writes nothing to the device.
  * Q1/Q2: a managed run whose own-session completion proof fails is not
    summarized as completed; since v3.1.3 (table 6-1 rows 2 and 11) that is the v15
    summary, and a failed target exits 2 (INCOMPLETE) instead of DEV's 1.
  * Q3: managed method authority and --auto are refused together at entry, before
    the auto watch can be armed or any output exists.
  * D-2/H22: only the exact argv ["--_verify-password"] reaches the private password
    worker; it never enters the runtime guard or the operational entry.
  * Q4: a managed run's only neutral-service source is <tool root>/infra-neutral.conf; a
    missing or symlinked file is refused before any report, cache, snapshot or method
    era exists, even when the project's infra/ holds a valid copy (no fallback).
The strict-path cases use the REQ10B PUBLIC device adapter and the reviewed
external KAT (FIXTURE HOLD when absent), as TEST d876330 does.
"""
from __future__ import annotations

import ast
from contextlib import ExitStack, contextmanager, redirect_stderr
import errno
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_cases.module_loader import load_script
from test_cases import test_req10b_services_keys_workflow as req10b

ROOT = Path(__file__).resolve().parents[1]
INITIAL = ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
AUTHORITY = ROOT / "ztp/tools/config_sync_authority.py"
MANAGED_CSV = (
    "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,config_method\n"
    "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,02:00:00:00:00:01,,,,initial-setup\n"
    "EXAMPLE-JUMP01,eth_jump,192.0.2.10,,,,,,,\n"
)
CONFIGURED_STATE = (
    "nv set interface eth0 ipv4 address 203.0.113.2/24\n"
    "nv set interface eth0-1 ipv4 gateway 203.0.113.1\n"
    "nv set system hostname EXAMPLE-IB01\n"
    "nv set system dns server 203.0.113.53\n"
    "nv set system ntp server ntp.ubuntu.com iburst enabled\n"
    "nv set system ntp server ntp.ubuntu.com state enabled\n"
    "nv set system ntp server time.ib.example.test iburst enabled\n"
    "nv set system ntp server time.ib.example.test state enabled\n"
    "nv set system date-time timezone Asia/Taipei\n"
)
READ_ONLY = (req10b.STRICT_READ, req10b.STRICT_DIFF)
_INITIAL_PROMPT = "Initial IB password [admin; Enter or 5 seconds without a complete line uses admin]: "
_INITIAL_FIXTURE_HOLD = "FIXTURE HOLD: Q2 initial prompt needs one bound owned pipe"
_Q2_GLOBAL = ("infiniband", "bringup", "xdr-initial-setup", "01-global.yaml")
_Q2_CUSTODY_HOLD = "FIXTURE HOLD: Q2 material needs exact owned fixture custody"


class _Q2Source:
    """Case-local verified source; release one initial role and two target replies."""
    __slots__ = ("_answer", "setting", "_other_hash", "initial_taken", "targets_taken")

    def __init__(self, material):
        if (type(material) is not dict or set(material) != {"PASSWORD", "SHA512", "YESCRYPT"}
                or any(type(value) is not str or not value.isascii() for value in material.values())
                or not 8 <= len(material["PASSWORD"]) <= 128
                or not all(32 <= ord(char) <= 126 for char in material["PASSWORD"])
                or re.fullmatch(r"\$6\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}",
                                material["SHA512"]) is None
                or re.fullmatch(r"\$y\$j[789]T\$[./A-Za-z0-9]{1,86}\$[./A-Za-z0-9]{43}",
                                material["YESCRYPT"]) is None):
            raise RuntimeError(_Q2_CUSTODY_HOLD)
        self._answer = bytearray(material["PASSWORD"], "ascii")
        self.setting, self._other_hash = material["YESCRYPT"], material["SHA512"]
        self.initial_taken, self.targets_taken = False, 0

    def clear(self):
        self._answer[:] = bytes(len(self._answer))
        self.setting = self._other_hash = ""

    def for_initial_pipe(self):
        if self.initial_taken or not any(self._answer):
            raise RuntimeError(_Q2_CUSTODY_HOLD)
        self.initial_taken = True
        return self._answer.decode("ascii")

    def __getitem__(self, key):
        # Keep the existing REQ10B prompt witness, but release only its two
        # target values and never offer a bypass via any other field.
        if key != "PASSWORD" or not self.initial_taken or self.targets_taken >= 2 or not any(self._answer):
            raise RuntimeError(_Q2_CUSTODY_HOLD)
        self.targets_taken += 1
        value = self._answer.decode("ascii")
        if self.targets_taken == 2:
            self._answer[:] = bytes(len(self._answer))
        return value

    def may_publish(self, raw, *, allow_setting=False):
        return (type(raw) is bytes and 0 < len(raw) <= 16384 and any(self._answer)
                and self._answer not in raw and self._other_hash.encode("ascii") not in raw
                and (allow_setting or self.setting.encode("ascii") not in raw))


@contextmanager
def _required_q2_source(app):
    from test_cases.initial_setup_public_workflow_vector import public_workflow_vector

    # A fresh public vector for this file-backed case; no module-global cache.
    material, source = public_workflow_vector(), None
    qualified = False
    try:
        source = _Q2Source(material)
        try:
            qualified = app.verify_password_hash(material["PASSWORD"], source.setting) is True
        except app.SetupError:
            qualified = False
        if not qualified:
            raise RuntimeError("FIXTURE HOLD: native backend rejected the public workflow vector")
    finally:
        material.clear()
        if source is not None and not qualified:
            source.clear()
    try:
        yield source
    finally:
        source.clear()


@contextmanager
def _q2_strict_first_global(root, source):
    from test_cases.native_cpld_physical_io import owned_test_root

    owned = owned_test_root()
    if (root.parent != owned or not root.name.startswith("managed-q2-")
            or root.resolve(strict=True) != root):
        raise RuntimeError(_Q2_CUSTODY_HOLD)
    expected = root.joinpath(*_Q2_GLOBAL)
    rendered = req10b.strict_global_text({"YESCRYPT": source.setting})
    content = rendered.encode("ascii")
    encoded_setting = source.setting.encode("ascii")
    value_bytes = b" " + json.dumps(source.setting, ensure_ascii=True).encode("ascii")

    def exact_setting_line(line):
        if not line.endswith(b"\n"):
            return False
        field, separator, value = line[:-1].partition(b":")
        key = field.lstrip(b" ")
        return (len(field) - len(key) == 12 and key == b"password"
                and separator == b":" and value == value_bytes)

    if (not source.may_publish(content, allow_setting=True)
            or sum(map(exact_setting_line, content.splitlines(keepends=True))) != 1
            or content.count(encoded_setting) != 1):
        raise RuntimeError(_Q2_CUSTODY_HOLD)
    native_write = Path.write_text
    written = False

    def directory_id(info):
        # APFS directory link counts can change when a new leaf is born.
        return info.st_dev, info.st_ino, info.st_mode, info.st_uid

    def file_id(info):
        return (*directory_id(info), info.st_nlink)

    def parents_still_bound(nodes):
        return all(directory_id(os.fstat(fd)) == before
                   and directory_id(os.stat(name, dir_fd=parent, follow_symlinks=False)) == before
                   for parent, name, fd, before in nodes)

    def scoped_write(path, text, *args, **kwargs):
        nonlocal written
        if not path.is_relative_to(root) or ".." in path.parts or type(text) is not str:
            raise RuntimeError(_Q2_CUSTODY_HOLD)
        if path != expected:
            if not source.may_publish(text.encode("utf-8")):
                raise RuntimeError(_Q2_CUSTODY_HOLD)
            return native_write(path, text, *args, **kwargs)
        if written or args or kwargs != {"encoding": "utf-8"} or text != rendered:
            raise RuntimeError(_Q2_CUSTODY_HOLD)
        try:
            with ExitStack() as held:
                nodes = []
                parent = None
                for name in (owned, root.name, *_Q2_GLOBAL[:-1]):
                    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=parent)
                    held.callback(os.close, fd)
                    info = os.fstat(fd)
                    mode = stat.S_IMODE(info.st_mode)
                    prior = directory_id(info)
                    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                            or (mode != 0o700 if len(nodes) < 2 else bool(mode & 0o022))
                            or directory_id(os.stat(name, dir_fd=parent, follow_symlinks=False)) != prior):
                        raise RuntimeError(_Q2_CUSTODY_HOLD)
                    nodes.append((parent, name, fd, prior))
                    parent = fd
                folder, leaf = nodes[-1][2], _Q2_GLOBAL[-1]
                fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=folder)
                held.callback(os.close, fd)
                info = os.fstat(fd)
                prior = file_id(info)
                try:
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size
                            or file_id(os.stat(leaf, dir_fd=folder, follow_symlinks=False)) != prior
                            or not parents_still_bound(nodes)):
                        raise RuntimeError(_Q2_CUSTODY_HOLD)
                    start = 0
                    while start < len(content):
                        size = os.write(fd, content[start:])
                        if type(size) is not int or not 0 < size <= len(content) - start:
                            raise RuntimeError(_Q2_CUSTODY_HOLD)
                        start += size
                    after = os.fstat(fd)
                    if (file_id(after) != prior or after.st_size != len(content)
                            or file_id(os.stat(leaf, dir_fd=folder, follow_symlinks=False)) != prior
                            or not parents_still_bound(nodes)):
                        raise RuntimeError(_Q2_CUSTODY_HOLD)
                    written = True
                finally:
                    if not written:
                        try:
                            check = os.stat(leaf, dir_fd=folder, follow_symlinks=False)
                            if (check.st_dev, check.st_ino) == (info.st_dev, info.st_ino):
                                os.unlink(leaf, dir_fd=folder)
                        except OSError:
                            pass  # This entire case is an owned TemporaryDirectory.
        except OSError:
            raise RuntimeError(_Q2_CUSTODY_HOLD) from None
        return len(text)

    with mock.patch.object(Path, "write_text", new=scoped_write):
        yield rendered
    if not written:
        raise RuntimeError(_Q2_CUSTODY_HOLD)


@contextmanager
def _managed_initial_from_owned_pipe(app, initial_source):
    """Replace only Q2's modeled hidden keystrokes, not its interactive policy."""
    from test_cases.test_initial_setup_cable_check import _Facade
    from test_cases.test_initial_setup_target_credentials_workflow import _OwnedTTY
    from tools import credentials_fd

    if Path(credentials_fd.__file__).resolve(strict=True) != ROOT / "tools/credentials_fd.py":
        raise RuntimeError(_INITIAL_FIXTURE_HOLD)
    if type(initial_source) is _Q2Source:
        initial = initial_source.for_initial_pipe()
    elif (type(initial_source) is str and initial_source.startswith("PUBLIC-")
          and 8 <= len(initial_source) <= 128 and all(32 <= ord(char) <= 126 for char in initial_source)):
        initial = initial_source
    else:
        raise RuntimeError(_INITIAL_FIXTURE_HOLD)
    key = "nvos_initial_password"
    payload = {key: initial}
    initial_fingerprint = hashlib.sha256(initial.encode("ascii")).digest()
    del initial, initial_source
    result = []

    class InitialEnvironment:
        def __contains__(self, name):
            if name != "HTTP_ZTP_ROOT_PARENT":
                raise RuntimeError(_INITIAL_FIXTURE_HOLD)
            return False  # modeled direct operator; do not consult the host environment

        def get(self, name, default):
            if name != "NVOS_INITIAL_PASSWORD" or default != "":
                raise RuntimeError(_INITIAL_FIXTURE_HOLD)
            result.append(("get", name))
            return default  # never read or inject a real ambient value

    with req10b.credentials_fd(payload) as pipe_argv:
        payload.clear()
        fd = int(pipe_argv[-1])  # fixture-local only; not appended to the SUT argv
        before = os.fstat(fd)
        if (not stat.S_ISFIFO(before.st_mode) or before.st_nlink != 0
                or fd <= 2 or os.get_inheritable(fd)):
            raise RuntimeError(_INITIAL_FIXTURE_HOLD)
        consumed = False

        def hidden_input(prompt, seconds):
            nonlocal consumed
            if prompt != _INITIAL_PROMPT or seconds != 5 or consumed:
                raise RuntimeError(_INITIAL_FIXTURE_HOLD)
            after = os.fstat(fd)
            if ((before.st_dev, before.st_ino, before.st_mode, before.st_nlink)
                    != (after.st_dev, after.st_ino, after.st_mode, after.st_nlink)):
                raise RuntimeError(_INITIAL_FIXTURE_HOLD)
            consumed = True
            try:
                values = credentials_fd.read_credentials(fd, required=(key,), optional=())
            except credentials_fd.CredentialsError:
                raise RuntimeError(_INITIAL_FIXTURE_HOLD) from None
            try:
                os.fstat(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise RuntimeError(_INITIAL_FIXTURE_HOLD) from None
            else:
                raise RuntimeError(_INITIAL_FIXTURE_HOLD)
            if (type(values) is not dict or set(values) != {key} or not values[key].isascii()
                    or not hmac.compare_digest(hashlib.sha256(values[key].encode("ascii")).digest(),
                                               initial_fingerprint)):
                raise RuntimeError(_INITIAL_FIXTURE_HOLD)
            result.append(("consume", "anonymous"))
            return values[key]

        with mock.patch.object(app, "os", new=_Facade(app.os, environ=InitialEnvironment())), \
                mock.patch.object(app.sys, "stdin", new=_OwnedTTY()), \
                mock.patch.object(app, "_hidden_password_timeout", new=hidden_input):
            yield result


class ManagedInitialMergeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.initial = load_script("managed_merge_contract_initial", INITIAL)
        cls.authority = load_script("managed_merge_contract_authority", AUTHORITY)

    def helper(self):
        helper = req10b.Req10BServicesKeysWorkflowTests()
        helper.initial = self.initial
        return helper

    def managed_project(self, directory: str, *, strict: bool, public_global_text=None):
        helper = self.helper()
        if public_global_text is None:
            values = helper.strict_fixture(directory) if strict else helper.fixture(directory)
        else:
            self.assertIs(strict, True, "public override must preserve strict project authority")
            values = helper.fixture(directory, global_text=public_global_text)
        root, tool, global_path, ib_csv, p2p, _, cache, _, _ = values
        root = root.resolve()
        ib_csv = ib_csv.resolve()
        ib_csv.write_text(MANAGED_CSV, encoding="utf-8")
        master_csv = (
            "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,config_method\n"
            "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,02:00:00:00:00:01,,,,initial-setup\n"
            "EXAMPLE-JUMP01,eth_jump,192.0.2.10,,,,,,,\n"
        )
        (root / "02-devices_config.csv").write_text(master_csv, encoding="utf-8")
        (root / "infiniband/02-devices_config.csv").write_text(master_csv, encoding="utf-8")
        private = root / ".ssh/id_ed25519"
        private.parent.mkdir(mode=0o700)
        private.write_text("fixture identity; never a real key")
        private.chmod(0o600)
        return helper, root, tool.resolve(), global_path, ib_csv, p2p.resolve(), cache.parent.resolve() / cache.name

    def device_io(self, stack, calls, *, observe=None, initial="fixture"):
        import base64

        key_payload = base64.b64encode((req10b.public_key(17, "laptop")
                                       + req10b.public_key(18, "management")).encode("ascii")).decode("ascii")
        links = (
            "7: swp7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
            "8: swp8: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
        )
        fdb = (
            "02:00:00:00:00:01 dev swp7 master bridge dynamic\n"
            "02:00:00:00:00:02 dev swp8 master bridge dynamic\n"
        )
        vlans = "port vlan-id\nswp7 1 PVID Egress Untagged\nswp8 1 PVID Egress Untagged\n"
        if initial is not None:
            stack.enter_context(mock.patch.dict(os.environ, {"NVOS_INITIAL_PASSWORD": initial}))
        for name, value in (("local_ethernet_keys", set()),
                            ("prompt_ethernet_passwords", {"example-jump01": "fixture"}),
                            ("collect_ethernet_interfaces", ("EXAMPLE-JUMP01", "table")),
                            ("collect_ethernet_network_tables", (links, fdb, vlans)),
                            ("save_ethernet_snapshot", Path("/nonexistent/snapshot")),
                            ("interface_status_line", "swp7 up"), ("interface_oper_status", "up"),
                            ("interface_vrf", "default"),
                            # v15 checks IPv4 on every --apply (owner Q-035 (a)); that SSH check
                            # is a transport outside the PUBLIC model.
                            ("verify_ipv4_login", None)):
            stack.enter_context(mock.patch.object(self.initial, name, return_value=value))

        def device(*args, **kwargs):
            command = tuple(args[7])
            calls.append((command, kwargs.get("_phase_operation")))
            if command == ("sh", "-c", self.initial._KEY_INSTALL_SCRIPT, "--", key_payload):
                return self.initial.SessionResult("IBSW_PUBLIC_KEYS_UPDATED\n", 0)
            if command == ("ip", "addr", "show", "eth0"):
                return self.initial.SessionResult(
                    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
                    "    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff\n", 0)
            if command == req10b.STRICT_DIFF:
                return self.initial.SessionResult("", 0)
            if command == req10b.STRICT_READ:
                return self.initial.SessionResult(CONFIGURED_STATE, 0)
            if command == ("hostname",):
                # U4 (v3.1.6 D1d, guide 8.11 step 2): the closed Linux-hostname read; a healthy
                # device answers its applied NVUE hostname.
                return self.initial.SessionResult("EXAMPLE-IB01\n", 0)
            raise AssertionError(f"unexpected managed device command: {command!r}")

        stack.enter_context(mock.patch.object(self.initial, "run_on_ib", side_effect=device))
        stack.enter_context(mock.patch.object(self.initial, "verify_management_key_possession"))
        if observe is not None:
            stack.enter_context(mock.patch.object(
                self.initial, "observe_managed_initial_configuration", side_effect=observe))

    def test_i18_managed_global_without_target_hash_fails_closed_without_device_writes(self):
        with tempfile.TemporaryDirectory(prefix="managed-i18-") as directory:
            helper, root, tool, global_path, ib_csv, p2p, cache = self.managed_project(directory, strict=False)
            cycle = self.authority.ManagedInitialMethodCycle(root, self.initial)
            calls, phases, authority_attempts = [], [], []
            real_policy_init = self.initial.ProjectPasswordPolicy.__init__

            def phase(*args, **kwargs):
                phases.append(kwargs.get("_phase_operation"))
                raise AssertionError("no IB phase may run without the project's target hash")

            def policy_init(policy, path, user, *args, **kwargs):
                # I18 witness: the project password authority is consulted and refuses.
                try:
                    real_policy_init(policy, path, user, *args, **kwargs)
                except BaseException as error:
                    authority_attempts.append((Path(os.path.abspath(path)).resolve(), user, error))
                    raise
                authority_attempts.append((Path(os.path.abspath(path)).resolve(), user, None))

            with ExitStack() as stack:
                self.device_io(stack, calls)
                stack.enter_context(mock.patch.object(self.initial, "_execute_ib_phase", side_effect=phase))
                stack.enter_context(mock.patch.object(
                    self.initial, "interactive_run", side_effect=AssertionError("no device transport")))
                stack.enter_context(mock.patch.object(self.initial.ProjectPasswordPolicy, "__init__", new=policy_init))
                failure = None
                try:
                    result = helper.run_initial(tool, ib_csv, p2p, cache, "--apply", "--yes",
                                                "--execution-mode", "management", method_cycle=cycle)
                except self.initial.SetupError as error:
                    result, failure = "SetupError", error
                finally:
                    cycle.close()
            self.assertNotEqual(0, result, "a global without the target hash must fail closed")
            # Positive cause (I18): the project-stage password authority over the fixture
            # global was consulted exactly once and refused; nothing else stopped the run.
            self.assertEqual(1, len(authority_attempts), "project password authority must be consulted once")
            attempted_path, attempted_user, refusal = authority_attempts[0]
            self.assertEqual((Path(global_path).resolve(), "admin"), (attempted_path, attempted_user))
            self.assertIsInstance(refusal, self.initial.SetupError, "the authority itself must refuse")
            self.assertIsNotNone(failure, "the refusal must stop the run as a SetupError")
            self.assertIn("project", str(failure), "the stop must be the project-stage failure")
            self.assertEqual([], [entry for entry in calls if entry[0] not in READ_ONLY or entry[1] is not None],
                             "no device write and no password phase may happen")
            self.assertEqual([], [operation for operation in phases if operation != "auth-probe-readonly"])
            storage = root / "99-output-ztp/configuration-methods"
            self.assertIsNone(self.authority.read_method_receipt(storage, "EXAMPLE-IB01"))
            current = self.authority.read_method_current(storage, "EXAMPLE-IB01")
            self.assertTrue(current is None or current["state"] != "success")

    def test_q2_failed_completion_is_not_completed_and_keeps_dev_exit_code(self):
        from test_cases.native_cpld_physical_io import owned_test_root

        with tempfile.TemporaryDirectory(prefix="managed-q2-", dir=owned_test_root()) as directory, \
                _required_q2_source(self.initial) as source:
            with _q2_strict_first_global(Path(directory), source) as strict_global:
                helper, root, tool, global_path, ib_csv, p2p, cache = self.managed_project(
                    directory, strict=True, public_global_text=strict_global)
            del strict_global
            cycle = self.authority.ManagedInitialMethodCycle(root, self.initial)
            calls, observed = [], []

            def unverified(target, user, key, timeout, services, keys):
                observed.append(target.ib.hostname)
                return {"schema_version": 1, "hostname": target.ib.hostname, "batch_identity_verified": True,
                        "config_verified": False, "interface": "eth0", "transport_ip": "", "mac_plain": "",
                        "live_state_sha256": "", "input_sha256": "", "observation_sha256": "",
                        "reason": "initial-current-configuration-not-verified"}

            with ExitStack() as stack:
                # The modeled device already uses the project target, which the initial
                # credential names (v15: with --apply the current IB password must equal the
                # project global, P3c map 4.5 P1 :356; owner Q-035 (a)).
                self.device_io(stack, calls, observe=unverified, initial=None)
                initial = stack.enter_context(_managed_initial_from_owned_pipe(self.initial, source))
                witness = stack.enter_context(req10b.strict_management_boundary(
                    self, self.initial, kat=source))
                try:
                    result = helper.run_initial(tool, ib_csv, p2p, cache, "--apply", "--yes",
                                                "--execution-mode", "management", method_cycle=cycle)
                finally:
                    cycle.close()
            self.assertEqual([("get", "NVOS_INITIAL_PASSWORD"), ("consume", "anonymous")], initial)
            self.assertEqual(2, source.targets_taken)
            req10b.assert_strict_management_path(self, witness, global_path=global_path,
                                                 devices=("EXAMPLE-IB01",))
            self.assertEqual(["EXAMPLE-IB01"], observed, "completion proof must be requested once")
            # Table 6-1 row 11 (guide :754): a failed target is INCOMPLETE, exit 2 (v15
            # CURRENT-CONTRACT.md「只有脚本/公共流程异常才称 FAILED，正常完成但仍有前提阻塞用
            # INCOMPLETE」).
            self.assertEqual(2, result, "a failed managed target exits 2 (INCOMPLETE)")
            report = (cache.parent / "report.log").read_text(encoding="utf-8")
            self.assertIn("managed current initial-setup configuration was not verified", report)
            # Table 6-1 row 2 (guide :745): the v15 summary and the run's summary.json replace
            # the DEV per-target table; no target is counted as set up and verified.
            summary_path = re.search(r"(?m)^Structured results: (.+)$", report)
            self.assertIsNotNone(summary_path, "the run writes its summary.json")
            summary = json.loads(Path(summary_path.group(1)).read_text(encoding="utf-8"))
            self.assertEqual(0, summary["summary"]["setup_and_direct_ssh_verified"])
            self.assertNotIn("EXAMPLE-IB01 via EXAMPLE-JUMP01: COMPLETED", report)
            storage = root / "99-output-ztp/configuration-methods"
            self.assertIsNone(self.authority.read_method_receipt(storage, "EXAMPLE-IB01"))
            self.assertEqual("failed", self.authority.read_method_current(storage, "EXAMPLE-IB01")["state"])

    def test_q2_public_first_hash_write_and_role_source_are_case_scoped(self):
        from test_cases.native_cpld_physical_io import owned_test_root

        dummy = {"PASSWORD": "sentinel",
                 "SHA512": "$" + "6$PublicQ2$" + "C" * 86,
                 "YESCRYPT": "$" + "y$j9T$PublicQ2$" + "D" * 43}
        source = _Q2Source(dummy)
        self.addCleanup(source.clear)
        owned = owned_test_root()
        with tempfile.TemporaryDirectory(prefix="managed-q2-public-custody-", dir=owned) as directory:
            first, real_write = [], os.write

            def observe(fd, raw):
                state = os.fstat(fd)
                first.append((stat.S_IMODE(state.st_mode), state.st_uid, state.st_nlink, state.st_size))
                return real_write(fd, raw)

            with _q2_strict_first_global(Path(directory), source) as strict_global, \
                    mock.patch.object(os, "write", side_effect=observe):
                _, _, _, global_path, *_ = self.managed_project(directory, strict=True, public_global_text=strict_global)
            self.assertTrue(first and first[0] == (0o600, os.geteuid(), 1, 0))
            self.assertTrue(global_path.read_bytes() == req10b.strict_global_text(dummy).encode("ascii"))
            self.assertTrue(dummy["PASSWORD"].encode("ascii") not in global_path.read_bytes())
            self.assertTrue(dummy["SHA512"].encode("ascii") not in global_path.read_bytes())

            # Refuse a pre-existing name without changing that name or its target.
            global_path.unlink()
            decoy = Path(directory) / "PUBLIC-decoy"
            decoy.write_bytes(b"PUBLIC unchanged")
            global_path.symlink_to(decoy)
            with self.assertRaisesRegex(RuntimeError, _Q2_CUSTODY_HOLD), \
                    _q2_strict_first_global(Path(directory), source) as strict_global:
                global_path.write_text(strict_global, encoding="utf-8")
            self.assertTrue(global_path.is_symlink())
            self.assertEqual(b"PUBLIC unchanged", decoy.read_bytes())

            with self.assertRaisesRegex(RuntimeError, _Q2_CUSTODY_HOLD):
                source["PASSWORD"]  # no target replies before the case's initial pipe
            with _managed_initial_from_owned_pipe(self.initial, source):
                self.assertTrue(source["PASSWORD"] == dummy["PASSWORD"])
                self.assertTrue(source["PASSWORD"] == dummy["PASSWORD"])
                self.assertTrue(self.initial.resolve_initial_ib_password("NVOS_INITIAL_PASSWORD")
                                == dummy["PASSWORD"])
                with self.assertRaisesRegex(RuntimeError, _Q2_CUSTODY_HOLD):
                    source["PASSWORD"]
                with self.assertRaisesRegex(RuntimeError, _INITIAL_FIXTURE_HOLD):
                    self.initial.resolve_initial_ib_password("NVOS_INITIAL_PASSWORD")

    def test_q2_public_owned_pipe_keeps_interactive_authority_and_incomplete(self):
        """The hidden input source changes; not the managed entry or completion contract."""
        from test_cases.native_cpld_physical_io import owned_test_root

        public_initial = "PUBLIC-" + "Q2-Bounded-27!"
        # Independently generated SHA-512-crypt pair for this one public dummy.
        public_setting = "$" + "6$PublicQ2$" + (
            "L/rLCj2L8OTJ45BWmMoJSoSOCYc0uWeln6PzwtlIUlg1mtgc0A0Ip5I2Dz"
            "9aenrmaJCh4MrBL.B5tZcNaXoXJ0"
        )
        public_global = req10b.strict_global_text({"YESCRYPT": public_setting})
        with tempfile.TemporaryDirectory(prefix="managed-q2-public-", dir=owned_test_root()) as directory:
            helper, root, tool, global_path, ib_csv, p2p, cache = self.managed_project(
                directory, strict=True, public_global_text=public_global)
            cycle = self.authority.ManagedInitialMethodCycle(root, self.initial)
            calls, observed = [], []

            def unverified(target, user, key, timeout, services, keys):
                observed.append(target.ib.hostname)
                return {"schema_version": 1, "hostname": target.ib.hostname, "batch_identity_verified": True,
                        "config_verified": False, "interface": "eth0", "transport_ip": "", "mac_plain": "",
                        "live_state_sha256": "", "input_sha256": "", "observation_sha256": "",
                        "reason": "initial-current-configuration-not-verified"}

            with ExitStack() as stack:
                stack.callback(cycle.close)
                self.device_io(stack, calls, observe=unverified, initial=None)
                stack.enter_context(mock.patch.dict(os.environ, {
                    "NVOS_INITIAL_PASSWORD": "PUBLIC ambient route decoy 93!",
                }))
                proof = stack.enter_context(_managed_initial_from_owned_pipe(self.initial, public_initial))
                # An inexact prompt cannot consume the pipe or fall back to an
                # ambient value; the ensuing real resolver still receives it once.
                with self.assertRaisesRegex(RuntimeError, _INITIAL_FIXTURE_HOLD):
                    self.initial._hidden_password_timeout("not the initial prompt", 5)
                witness = stack.enter_context(req10b.strict_management_boundary(
                    self, self.initial, kat={"PASSWORD": public_initial, "YESCRYPT": public_setting}))
                result = helper.run_initial(tool, ib_csv, p2p, cache, "--apply", "--yes",
                                            "--execution-mode", "management", method_cycle=cycle)
                with self.assertRaisesRegex(RuntimeError, _INITIAL_FIXTURE_HOLD):
                    self.initial._hidden_password_timeout(_INITIAL_PROMPT, 5)
                self.assertEqual([("get", "NVOS_INITIAL_PASSWORD"), ("consume", "anonymous")], proof)

            # Same independent interactive authority, device witness and normal
            # INCOMPLETE verdict as the unchanged original KAT-backed Q2.
            req10b.assert_strict_management_path(self, witness, global_path=global_path,
                                                 devices=("EXAMPLE-IB01",), interactive=True)
            self.assertEqual(["EXAMPLE-IB01"], observed, "completion proof must be requested once")
            self.assertEqual(2, result, "a failed managed target exits 2 (INCOMPLETE)")
            report = (cache.parent / "report.log").read_text(encoding="utf-8")
            self.assertIn("managed current initial-setup configuration was not verified", report)
            summary_path = re.search(r"(?m)^Structured results: (.+)$", report)
            self.assertIsNotNone(summary_path, "the run writes its summary.json")
            summary_file = Path(summary_path.group(1)).resolve(strict=True)
            self.assertTrue(summary_file.is_relative_to(root), "summary must stay in this owned fixture")
            summary_text = summary_file.read_text(encoding="utf-8")
            summary = json.loads(summary_text)
            self.assertEqual(0, summary["summary"]["setup_and_direct_ssh_verified"])
            self.assertNotIn("EXAMPLE-IB01 via EXAMPLE-JUMP01: COMPLETED", report)
            self.assertTrue(public_initial not in report and public_initial not in summary_text,
                            "initial prompt data must not reach report or summary")
            storage = root / "99-output-ztp/configuration-methods"
            self.assertIsNone(self.authority.read_method_receipt(storage, "EXAMPLE-IB01"))
            self.assertEqual("failed", self.authority.read_method_current(storage, "EXAMPLE-IB01")["state"])

    def test_q4_managed_tool_root_without_regular_neutral_is_refused_before_outputs(self):
        for case in ("missing", "symlink"):
            for entry in ("main", "managed-cli"):
                with self.subTest(case=case, entry=entry), tempfile.TemporaryDirectory(prefix="managed-q4-") as directory:
                    helper, root, tool, _, ib_csv, p2p, cache = self.managed_project(directory, strict=False)
                    project_copy = root / "infra/infra-neutral.conf"
                    self.assertTrue(project_copy.is_file(), "a valid project-level copy must be present")
                    neutral = tool / "infra-neutral.conf"
                    neutral.unlink()
                    if case == "symlink":
                        neutral.symlink_to(os.path.relpath(project_copy, tool))
                        self.assertEqual(project_copy.read_bytes(), neutral.read_bytes())
                    cycle = self.authority.ManagedInitialMethodCycle(root, self.initial)
                    calls, stderr = [], io.StringIO()
                    with ExitStack() as stack:
                        from tools import ib_bringup_runtime_guard as runtime_guard

                        guard_path = root / "private-runtime.lock"
                        self.assertFalse(os.path.lexists(guard_path))
                        stack.enter_context(mock.patch.object(runtime_guard, "_RUNTIME_GUARD_PATH", guard_path))
                        self.device_io(stack, calls)
                        stack.enter_context(redirect_stderr(stderr))
                        if entry == "main":
                            with self.assertRaises(self.authority.AuthorityError):
                                helper.run_initial(tool, ib_csv, p2p, cache, "--apply", "--yes",
                                                   "--execution-mode", "management", method_cycle=cycle)
                        else:
                            result = helper.run_initial(tool, ib_csv, p2p, cache, "--apply", "--yes",
                                                        "--execution-mode", "management", method_cycle=cycle,
                                                        managed_entry=self.authority.managed_initial_main)
                            self.assertEqual(2, result)
                            self.assertIn("managed initial-setup rejected: AuthorityError", stderr.getvalue())
                        cycle.close()
                        if entry == "managed-cli":
                            self.assertTrue(guard_path.is_file())
                            guard_info = guard_path.stat()
                            self.assertEqual(root, guard_path.parent)
                            self.assertEqual(os.getuid(), guard_info.st_uid)
                            self.assertEqual(1, guard_info.st_nlink)
                            with runtime_guard._runtime_instance_guard() as descriptor:
                                held = os.fstat(descriptor)
                                self.assertEqual((guard_info.st_dev, guard_info.st_ino),
                                                 (held.st_dev, held.st_ino))
                            self.assertEqual((guard_info.st_dev, guard_info.st_ino),
                                             (guard_path.stat().st_dev, guard_path.stat().st_ino))
                        else:
                            self.assertFalse(os.path.lexists(guard_path))
                    for output in (cache.parent / "report.log", cache, cache.with_name(cache.name + ".sha256"),
                                   cache.parent / "snapshots", root / "99-output-ztp"):
                        self.assertFalse(os.path.lexists(output), f"{output.name} must not exist")
                    self.assertFalse(cache.parent.exists(), "no output directory may be created")
                    self.assertEqual([], calls)
                    self.assertTrue(project_copy.is_file(), "the project copy is never consumed or changed")

    def main_block(self):
        tree = ast.parse(INITIAL.read_text(encoding="utf-8"))
        blocks = [node for node in tree.body if isinstance(node, ast.If)
                  and isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Name)
                  and node.test.left.id == "__name__"]
        self.assertEqual(1, len(blocks))
        return blocks[0]

    def test_h22_only_exact_verify_argv_reaches_worker_without_guard(self):
        block = self.main_block()
        code = compile(ast.Module(body=block.body, type_ignores=[]), str(INITIAL), "exec")
        cases = {
            ("--_verify-password",): ["worker"],
            (): ["guarded"],
            ("--_verify-password", "--apply"): ["guarded"],
            ("--apply", "--_verify-password"): ["guarded"],
            ("--_verify-password", ""): ["guarded"],
            ("--_verify-password", "--_verify-password"): ["guarded"],
            ("--_verify-password=",): ["guarded"],
        }
        for argv, expected in cases.items():
            with self.subTest(argv=argv):
                calls = []
                namespace = {
                    "sys": SimpleNamespace(argv=[str(INITIAL), *argv]),
                    "_password_hash_worker": lambda: calls.append("worker") or 0,
                    "_guarded_main": lambda: calls.append("guarded") or 0,
                    "_runtime_instance_guard": lambda: calls.append("guard"),
                    "main": lambda **kwargs: calls.append("main"),
                }
                with self.assertRaises(SystemExit):
                    exec(code, namespace)
                self.assertEqual(expected, calls)
        # The worker branch names nothing but the worker: no guard, entry, input or report.
        worker_branch = block.body[0]
        names = {node.id for node in ast.walk(worker_branch) if isinstance(node, ast.Name)}
        self.assertEqual({"sys", "SystemExit", "_password_hash_worker"}, names)

    def test_h22_real_worker_dispatch_and_extra_argument_refusal(self):
        with tempfile.TemporaryDirectory(prefix="managed-verify-argv-") as directory:
            work = Path(directory)
            env = {"PATH": os.defpath, "LC_ALL": "C", "LANG": "C"}
            worker = subprocess.run([sys.executable, "-I", "-S", "-B", str(INITIAL), "--_verify-password"],
                                    input=b"", capture_output=True, timeout=60, cwd=work, env=env, check=False)
            self.assertEqual((2, b'{"status":"error"}\n', b""), (worker.returncode, worker.stdout, worker.stderr),
                             "exact argv runs only the private worker protocol")
            refused = subprocess.run([sys.executable, "-I", "-S", "-B", str(INITIAL), "--_verify-password", "--apply"],
                                     input=b"", capture_output=True, timeout=60, cwd=work, env=env, check=False)
            self.assertEqual(2, refused.returncode)
            self.assertNotIn(b'"status"', refused.stdout)
            self.assertIn(b"usage:", refused.stderr)
            self.assertEqual([], list(work.iterdir()), "neither path may create reports or inputs")


if __name__ == "__main__":
    unittest.main()
