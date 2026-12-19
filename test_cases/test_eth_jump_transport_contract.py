#!/usr/bin/env python3
"""Direct contracts for ``eth_jump`` admission and closed jump transport."""

from __future__ import annotations

import ast
from contextlib import contextmanager
import importlib.util
from importlib.machinery import SourceFileLoader
from pathlib import Path
import re
import shlex
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
INITIAL_SETUP = (
    ROOT / "infiniband/bringup/xdr-initial-setup/initial-setup.py"
)


@contextmanager
def _management_public_project():
    """Only the disposable policy input. Original KAT material never reaches the writer."""
    from test_cases.initial_setup_public_workflow_vector import public_workflow_vector
    from test_cases.test_initial_setup_target_password_policy import project_global

    role = public_workflow_vector()
    with tempfile.TemporaryDirectory(prefix="closed-management-") as folder:
        path = Path(folder) / "01-global.yaml"
        path.write_text(project_global(role["YESCRYPT"]), encoding="utf-8")
        path.chmod(0o600)
        yield role, path


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        spec = importlib.util.spec_from_loader(name, SourceFileLoader(name, str(path)))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    old = sys.modules.get(name)
    sys.path.insert(0, str(path.parent))
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
        if old is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = old
    return module


def _ssh_argv_literal_callers(tree):
    """Conservative List/Tuple census, with one exact stage-label AST exception."""
    stage_source = '''stages = record.get("stage_status", {})
state = " ".join(f"{label}={stages.get(key, '-')}" for key, label in
    (("day0", "base"), ("services", "svc"), ("public_keys", "keys"), ("direct_ssh", "ssh")))'''
    expected = [ast.dump(node, include_attributes=False) for node in ast.parse(stage_source).body]
    matches = []
    for outer in tree.body:
        if not isinstance(outer, ast.FunctionDef) or outer.name != "run_prepared_tasks":
            continue
        for inner in outer.body:
            if not isinstance(inner, ast.FunctionDef) or inner.name != "finish":
                continue
            for first, second in zip(inner.body, inner.body[1:]):
                if [ast.dump(node, include_attributes=False) for node in (first, second)] == expected:
                    generator = second.value.args[0]
                    matches.append(id(generator.generators[0].iter.elts[-1]))
    metadata = set(matches) if len(matches) == 1 else set()
    return {
        function.name
        for function in ast.walk(tree)
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
        for node in ast.walk(function)
        if isinstance(node, (ast.List, ast.Tuple)) and id(node) not in metadata
        and any(isinstance(element, ast.Constant) and element.value == "ssh" for element in node.elts)
    }


class SshArgvCensusTests(unittest.TestCase):
    def test_every_ssh_argv_builder_is_in_the_closed_set(self):
        # r508 WP6:921, independent WP1/WP3 before-coding predictions and WP5
        # O14-PREDICTION-WP-5.md; readonly audit against fixed09efa, not new WP5.
        # WP1 master control/start and WP3 standalone probe are the three additions
        # to initial50ad. WP5 removal reuses outer_ssh_command, not a raw builder.
        # Old nested-inclusive O14 traversal counts both enclosing management
        # functions and bare attempt_once. Stage labels are not SSH argv.
        # Approved r757:717 adds the D1b direct argv builder, not its callers.
        expected = {
            "outer_ssh_command", "jump_master_control_argv", "_start_jump_master",
            "nested_ssh_command", "_probe_ipv4_read_once", "verify_ipv4_login",
            "probe_ethernet_key", "verify_management_direct_ssh",
            "verify_management_key_possession", "attempt_once",
            "observe_managed_initial_configuration",
            "direct_ssh_command",
        }
        tree = ast.parse(INITIAL_SETUP.read_text(encoding="utf-8"))
        self.assertEqual(expected, _ssh_argv_literal_callers(tree))

    def test_census_catches_nonleading_tuple_and_nested_builders(self):
        source = '''
def direct():
    return ["ssh", "public"]
def nonleading():
    return ["ip", "vrf", "exec", "public", "ssh", "public"]
def tuple_direct():
    return ("ssh", "public")
def tuple_nonleading():
    return ("ip", "vrf", "exec", "public", "ssh", "public")
def enclosing():
    def inner():
        return ["ssh", "public"]
def other_literals():
    return ["ssh-keygen", "the word ssh in text"]
'''
        self.assertEqual({"direct", "nonleading", "tuple_direct", "tuple_nonleading", "enclosing", "inner"},
                         _ssh_argv_literal_callers(ast.parse(source)))

    def test_only_exact_stage_generator_node_is_metadata(self):
        source = '''
def run_prepared_tasks():
    def finish():
        stages = record.get("stage_status", {})
        state = " ".join(f"{label}={stages.get(key, '-')}" for key, label in
            (("day0", "base"), ("services", "svc"), ("public_keys", "keys"), ("direct_ssh", "ssh")))
        return state
'''
        self.assertEqual(set(), _ssh_argv_literal_callers(ast.parse(source)))
        variants = (
            source.replace('return state', 'argv = ("direct_ssh", "ssh")\n        return state'),
            source.replace('return state', 'argv = ["ssh", "public"]\n        return state'),
            source.replace('("day0", "base")', '("day0", "changed")'),
            source.replace('for key, label in', 'for key, other in'),
            source.replace('stages.get(key,', 'stages.get(label,'),
            source.replace('("direct_ssh", "ssh")))', '("direct_ssh", "ssh")) if key)'),
            source.replace('record.get("stage_status", {})', 'record.get("other", {})'),
        )
        for index, variant in enumerate(variants):
            with self.subTest(index=index):
                self.assertEqual({"run_prepared_tasks", "finish"},
                                 _ssh_argv_literal_callers(ast.parse(variant)))
        self.assertEqual({"elsewhere"}, _ssh_argv_literal_callers(ast.parse(
            'def elsewhere():\n    return ("direct_ssh", "ssh")\n')))
        nested = "def other():\n" + "\n".join("    " + line for line in source.splitlines())
        self.assertEqual({"other", "run_prepared_tasks", "finish"},
                         _ssh_argv_literal_callers(ast.parse(nested)))
        stage_block = source[source.index('        stages ='):source.index('        return state')]
        duplicate = source.replace('        return state', stage_block + '        return state')
        self.assertEqual({"run_prepared_tasks", "finish"},
                         _ssh_argv_literal_callers(ast.parse(duplicate)))


class EthJumpTransportContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = load_module("eth_jump_transport_contract", INITIAL_SETUP)

    def ethernet(self):
        return self.module.Device(
            "EXAMPLE-JUMP01", "eth_jump", "192.0.2.10", "192.0.2.10",
            "", "", "", "",
        )

    def framed_probe_answer(self, outer):
        """Fixed PUBLIC fresh identity replies; only the original two framed reads."""
        def answer(*_args, **_kwargs):
            script = outer.call_args.args[2][-1]
            frame = shlex.split(script)
            self.assertEqual(["sh", "-c"], frame[:2])
            self.assertEqual(3, len(frame))
            markers = re.findall(r"__HTTP_IB_BEGIN_([a-f0-9]{32})__", frame[2])
            self.assertEqual(1, len(markers))
            marker = markers[0]
            prefix = 'printf "\\n__HTTP_IB_BEGIN_' + marker + '__\\n"; '
            suffix = ('; task_rc=$?; printf "\\n__HTTP_IB_END_' + marker
                      + '__=%s\\n" "$task_rc"; exit "$task_rc"')
            self.assertTrue(frame[2].startswith(prefix) and frame[2].endswith(suffix))
            body = frame[2][len(prefix):-len(suffix)]
            replies = {
                "ip addr show eth0": ("2: eth0: <UP> mtu 1500 state UP\n"
                    "    link/ether 02:00:00:00:00:17 brd ff:ff:ff:ff:ff:ff\n"
                    "    inet 203.0.113.2/24 scope global eth0\n"),
                "ip route": "default via 203.0.113.1 dev eth0\n",
            }
            self.assertIn(body, replies)
            return self.module.SessionResult(
                "\n__HTTP_IB_BEGIN_" + marker + "__\n" + replies[body]
                + "__HTTP_IB_END_" + marker + "__=0\n", 0)
        return answer

    def test_f02_nvl_declared_initial_setup_is_not_silently_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            devices_path = Path(directory) / "devices.csv"
            devices_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,,,,,initial-setup\n"
                "EXAMPLE-OOB01,eth,192.0.2.11,,,,,,,ztp\n"
                "EXAMPLE-NVL01,nvl,203.0.113.3,24,203.0.113.1,,,,,initial-setup\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                self.module.SetupError,
                r"devices\.csv:4:.*EXAMPLE-NVL01.*initial-setup.*NVL",
            ):
                self.module.load_devices(devices_path)

    def test_f02_ib_ztp_declaration_cannot_run_initial_setup_executor(self):
        with tempfile.TemporaryDirectory() as directory:
            devices_path = Path(directory) / "devices.csv"
            devices_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,,,,,ztp\n"
                "EXAMPLE-OOB01,eth,192.0.2.11,,,,,,,ztp\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                self.module.SetupError,
                r"devices\.csv:2:.*EXAMPLE-IB01.*ztp.*initial-setup",
            ):
                self.module.load_devices(devices_path)

    def test_f02_explicit_empty_method_cannot_enter_initial_setup_executor(self):
        with tempfile.TemporaryDirectory() as directory:
            devices_path = Path(directory) / "devices.csv"
            devices_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,,,,,\n"
                "EXAMPLE-OOB01,eth,192.0.2.11,,,,,,,ztp\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                self.module.SetupError,
                r"devices\.csv:2:.*EXAMPLE-IB01.*config_method.*empty",
            ):
                self.module.load_devices(devices_path)

    def test_f02_duplicate_method_columns_cannot_select_first_executor_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            devices_path = Path(directory) / "devices.csv"
            devices_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,config_method,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,,,,,initial-setup,ztp\n"
                "EXAMPLE-OOB01,eth,192.0.2.11,,,,,,,ztp,deploy_infra\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                self.module.SetupError, r"config_method.*duplicate",
            ):
                self.module.load_devices(devices_path)

    def test_f02_transit_and_nvl_methods_cannot_claim_other_executors(self):
        for device_type, method in (
            ("eth", "deploy_infra"),
            ("eth_jump", "ztp"),
            ("nvl", "deploy_infra"),
        ):
            with self.subTest(device_type=device_type, method=method):
                with tempfile.TemporaryDirectory() as directory:
                    devices_path = Path(directory) / "devices.csv"
                    devices_path.write_text(
                        "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,"
                        "eth1_ip,netmask,eth1_gw,config_method\n"
                        "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,,,,,initial-setup\n"
                        f"EXAMPLE-OTHER01,{device_type},192.0.2.11,,,,,,,{method}\n",
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(
                        self.module.SetupError,
                        rf"devices\.csv:3:.*EXAMPLE-OTHER01.*{method}.*incompatible",
                    ):
                        self.module.load_devices(devices_path)

    def test_f02_ethernet_initial_setup_claim_cannot_be_transit_only(self):
        with tempfile.TemporaryDirectory() as directory:
            devices_path = Path(directory) / "devices.csv"
            devices_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw,config_method\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,,,,,initial-setup\n"
                "EXAMPLE-OOB01,eth,192.0.2.11,,,,,,,initial-setup\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                self.module.SetupError,
                r"devices\.csv:3:.*EXAMPLE-OOB01.*initial-setup.*transit",
            ):
                self.module.load_devices(devices_path)

    def test_eth_jump_is_admitted_as_transit_and_resolves_p2p(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            devices_path = root / "devices.csv"
            devices_path.write_text(
                "hostname,type,eth0_ip,netmask,eth0_gw,eth0_mac,"
                "eth1_ip,netmask,eth1_gw\n"
                "EXAMPLE-IB01,ib,203.0.113.2,24,203.0.113.1,,,,\n"
                "EXAMPLE-JUMP01,eth_jump,192.0.2.10,,,,,,\n"
                "EXAMPLE-OOB01,eth,192.0.2.11,,,,,,\n",
                encoding="utf-8",
            )
            ib_devices, transit_devices = self.module.load_devices(devices_path)

            self.assertIn(
                "example-jump01", transit_devices,
                "type=eth_jump must be admitted as an initial-setup transit device",
            )
            self.assertNotIn(
                "example-jump01", ib_devices,
                "type=eth_jump is transit-only and must never become an IB target",
            )
            targets = self.module.build_targets(
                [self.module.Link("EXAMPLE-IB01", "eth0", "EXAMPLE-JUMP01", "7")],
                ib_devices,
                transit_devices,
            )
            self.assertEqual("EXAMPLE-JUMP01", targets[0].ethernet.hostname)

    def test_local_transport_wraps_typed_argv_in_the_fixed_path_carrier(self):
        # T14 (guide :2300; owner Q-032 default; P3c map :341): a local run uses the same fixed
        # PATH exec carrier as the remote one (v15 reference outer_ssh_command :1960-1970,
        # _SAFE_PATH :271).  This reverses the former "never sh -c" intent (listed for the
        # owner); tokens still cross as one shlex-joined exec, as the remote test
        # test_allowed_read_command_is_joined_once_at_remote_boundary pins.
        command = ["nv", "config", "show"]
        argv = self.module.outer_ssh_command(
            self.ethernet(), "admin", command, 10, local=True,
        )
        self.assertEqual(
            ["sh", "-c",
             "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; exec nv config show"],
            argv,
            "local jump transport uses the remote fixed-PATH exec carrier (T14)",
        )
        self.assertEqual(["nv", "config", "show"], command, "the typed argv is not mutated")

    def test_typed_argv_independently_enforces_the_complete_shape_contract(self):
        original = ["custom-command", "argument with spaces"]
        copied = self.module.typed_argv(original, label="test command")
        self.assertEqual(original, copied)
        self.assertIsNot(
            original, copied,
            "typed_argv must return a defensive list copy",
        )

        invalid = (
            [],
            (),
            ("custom-command",),
            "custom-command",
            b"custom-command",
            {"custom-command": True},
            ["custom-command", ""],
            ["custom-command", 1],
            ["custom-command", True],
            ["custom-command", b"argument"],
            ["custom-command", "nul\x00carrier"],
            ["custom-command", "lf\ncarrier"],
            ["custom-command", "cr\rcarrier"],
            ["custom-command", "tab\tcarrier"],
            ["custom-command", "escape\x1bcarrier"],
            ["custom-command", "delete\x7fcarrier"],
            ["custom-command", "c1-next-line\x85carrier"],
        )
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(
                self.module.SetupError,
            ):
                self.module.typed_argv(value, label="test command")

    def test_allowed_read_command_is_joined_once_at_remote_boundary(self):
        command = ["nv", "config", "show"]
        completed = self.module.SessionResult("snapshot", 0)
        with mock.patch.object(
            self.module, "interactive_run", return_value=completed,
        ) as runner:
            output = self.module.run_on_ethernet(
                self.ethernet(), "admin", "secret", command, 10,
            )

        self.assertEqual("snapshot", output)
        dispatched = runner.call_args.args[0]
        self.assertEqual(
            "sh -c 'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; exec nv config show'",
            dispatched[-1],
            "typed argv must cross the remote OOB PATH wrapper as one quoted exec boundary",
        )

    def test_write_capable_nv_prefix_is_rejected_before_dispatch(self):
        command = ["nv", "config", "apply"]
        with mock.patch.object(self.module, "interactive_run") as runner:
            with self.assertRaises(
                self.module.SetupError,
                msg="closed jump transport must reject nv config writes",
            ):
                self.module.run_on_ethernet(
                    self.ethernet(), "admin", "secret", command, 10,
                )
        runner.assert_not_called()

    def test_scalar_injection_copy_and_wrong_identity_are_blocked_pre_dispatch(self):
        blocked = (
            "nv show interface; nv set system hostname owned",
            ["scp", "sw-info.sh", "admin@192.0.2.10:/tmp/sw-info.sh"],
            ["nv", "config", "show;", "nv", "config", "apply"],
        )
        with mock.patch.object(self.module, "interactive_run") as runner:
            for command in blocked:
                with self.subTest(command=command), self.assertRaises(
                    self.module.SetupError,
                ):
                    self.module.run_on_ethernet(
                        self.ethernet(), "admin", "secret", command, 10,
                    )

            wrong_identity = self.module.Device(
                "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
                "203.0.113.1", "", "", "",
            )
            with self.assertRaisesRegex(
                self.module.SetupError, "not a supported Ethernet transit device",
            ):
                self.module.run_on_ethernet(
                    wrong_identity, "admin", "secret", ["hostname"], 10,
                )
        runner.assert_not_called()

    def test_desired_nvos_vectors_are_closed_and_independently_enforced(self):
        device = self.module.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "", "203.0.114.2/24", "203.0.114.1",
        )
        commands = self.module.desired_commands(device)
        self.assertTrue(commands)
        for command in commands:
            self.assertEqual(command, self.module.ib_command_argv(command))
        for blocked in (
            ["scp", "sw-info.sh", "/tmp/sw-info.sh"],
            ["sh", "-c", "nv config show"],
            ["nv", "config", "replace"],
            ["nv", "config", "show;", "nv", "config", "apply"],
        ):
            with self.subTest(blocked=blocked), self.assertRaises(
                self.module.SetupError,
            ):
                self.module.ib_command_argv(blocked)

    def test_public_key_shell_boundary_rejects_mutated_program_and_payload(self):
        installer = self.module._KEY_INSTALL_SCRIPT
        for blocked in (
            ["sh", "-c", installer + "; true", "--", "YWJj"],
            ["sh", "-c", installer, "--", "YWJj;true"],
            ["sh", "-c", installer, "--", "YWJj\ntrue"],
            ["sh", "-c", installer, "-c", "YWJj"],
        ):
            with self.subTest(blocked=blocked), self.assertRaises(
                self.module.SetupError,
            ):
                self.module.ib_command_argv(blocked)

    def test_ethernet_collectors_dispatch_typed_argv(self):
        observed: list[object] = []

        def collector_output(_ethernet, _user, _password, command, _timeout, **_kwargs):
            observed.append(command)
            if not isinstance(command, (list, tuple)):
                return (
                    "__XDR_HOSTNAME__\nEXAMPLE-JUMP01\n"
                    "__XDR_NV_INTERFACES__\ninterface-data\n"
                )
            return {
                ("hostname",): "EXAMPLE-JUMP01\n",
                ("nv", "show", "interface"): "interface-data\n",
                ("ip", "-d", "link", "show"): "link-data\n",
                ("bridge", "fdb", "show"): "fdb-data\n",
                ("bridge", "vlan", "show"): "port vlan-id\nswp7 100 PVID Egress Untagged\n",
                ("ifquery", "vlan100"): "vrf blue\n",
            }[tuple(command)]

        with mock.patch.object(
            self.module, "run_on_ethernet", side_effect=collector_output,
        ):
            self.module.collect_ethernet_interfaces(
                self.ethernet(), "admin", "secret", 10,
            )
            self.module.collect_ethernet_network_tables(
                self.ethernet(), "admin", "secret", 10,
            )
            self.module.interface_vrf(
                self.ethernet(), "admin", "secret", "vlan100", 10,
            )
        self.assertTrue(observed)
        for remote_argv in observed:
            self.assertIsInstance(
                remote_argv,
                (list, tuple),
                "each collector dispatch must pass typed argv to run_on_ethernet",
            )
            self.assertTrue(all(type(item) is str for item in remote_argv))
        # O18 uses port membership, not an ND cache, for the Ethernet collector.
        self.assertEqual([
            ("hostname",), ("nv", "show", "interface"), ("ip", "-d", "link", "show"),
            ("bridge", "fdb", "show"), ("bridge", "vlan", "show"), ("ifquery", "vlan100"),
        ], [tuple(argv) for argv in observed])

    def test_interface_vrf_defaults_only_for_semantic_no_output(self):
        with mock.patch.object(
            self.module, "interactive_run",
            return_value=self.module.SessionResult("", 1),
        ):
            self.assertEqual(
                "default",
                self.module.interface_vrf(
                    self.ethernet(), "admin", "secret", "vlan100", 10,
                    local=True,
                ),
                "ifquery exit 1 with empty output is semantic stanza absence",
            )

        failures = (
            self.module.SessionResult("Permission denied", 255),
            self.module.SessionResult("ifquery failed", 1),
        )
        for failure in failures:
            with self.subTest(result=failure), mock.patch.object(
                self.module, "interactive_run", return_value=failure,
            ), self.assertRaisesRegex(self.module.SetupError, "Ethernet SSH failed"):
                self.module.interface_vrf(
                    self.ethernet(), "admin", "secret", "vlan100", 10,
                    local=True,
                )

        timeout = self.module.SetupError("command timed out after 10s")
        with mock.patch.object(
            self.module, "interactive_run", side_effect=timeout,
        ), self.assertRaisesRegex(self.module.SetupError, re.escape(str(timeout))):
            self.module.interface_vrf(
                self.ethernet(), "admin", "secret", "vlan100", 10,
                local=True,
            )

        with mock.patch.object(self.module, "interactive_run") as runner, \
                self.assertRaisesRegex(self.module.SetupError, "allowlist"):
            self.module.interface_vrf(
                self.ethernet(), "admin", "secret", "vlan100/evil", 10,
                local=True,
            )
        runner.assert_not_called()

    def test_exit_one_empty_is_downgraded_only_for_ifquery(self):
        empty_exit_one = self.module.SessionResult("", 1)
        with mock.patch.object(
            self.module, "interactive_run", return_value=empty_exit_one,
        ):
            self.assertEqual(
                "",
                self.module.run_on_ethernet(
                    self.ethernet(), "admin", "secret",
                    ["ifquery", "vlan100"], 10, local=True,
                ),
                "only ifquery exit 1 with empty output denotes stanza absence",
            )

        other_allowlisted_commands = (
            ["hostname"],
            ["nv", "show", "interface"],
            ["nv", "config", "show"],
            ["ip", "-d", "link", "show"],
            ["bridge", "fdb", "show"],
            ["ip", "neighbor"],
        )
        for command in other_allowlisted_commands:
            with self.subTest(command=command), mock.patch.object(
                self.module, "interactive_run", return_value=empty_exit_one,
            ), self.assertRaisesRegex(
                self.module.SetupError, "Ethernet SSH failed",
            ):
                self.module.run_on_ethernet(
                    self.ethernet(), "admin", "secret", command, 10,
                    local=True,
                )

    def test_nested_jump_dispatch_preserves_typed_argv(self):
        ib = self.module.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "", "", "",
        )
        target = self.module.Target(ib, self.ethernet(), "swp7", "eth0")
        neighbor = self.module.Neighbor("fe80::1", "swp7", "02:11:22:33:44:55")
        command = ["nv", "config", "show"]
        with mock.patch.object(
            self.module, "outer_ssh_command", return_value=["sentinel"],
        ) as outer:
            try:
                self.module.nested_ssh_command(
                    target, neighbor, "admin", "admin", 10, command,
                )
            except TypeError as exc:
                self.fail(
                    "nested_ssh_command must accept typed IB argv without scalar "
                    f"coercion: {exc}"
                )
        remote_argv = outer.call_args.args[2]
        self.assertIsInstance(
            remote_argv,
            (list, tuple),
            "nested jump command must remain typed until outer SSH serialization",
        )

    def test_nested_jump_dispatch_binds_target_and_transit_identities(self):
        valid_ib = self.module.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "", "", "",
        )
        valid_nvl = self.module.Device(
            "EXAMPLE-NVL01", "nvl", "203.0.113.3", "203.0.113.3/24",
            "203.0.113.1", "", "", "",
        )
        wrong_target = self.module.Device(
            "EXAMPLE-ETH01", "eth", "203.0.113.4", "203.0.113.4/24",
            "203.0.113.1", "", "", "",
        )
        wrong_transit = self.module.Device(
            "EXAMPLE-SERVER01", "server", "192.0.2.20", "192.0.2.20",
            "", "", "", "",
        )
        neighbor = self.module.Neighbor("fe80::1", "swp7", "02:11:22:33:44:55")
        with mock.patch.object(self.module, "outer_ssh_command") as outer:
            for target in (
                self.module.Target(wrong_target, self.ethernet(), "swp7", "eth0"),
                self.module.Target(valid_ib, wrong_transit, "swp7", "eth0"),
                self.module.Target(valid_nvl, wrong_transit, "swp7", "eth0"),
            ):
                with self.subTest(target=target), self.assertRaises(
                    self.module.SetupError,
                ):
                    self.module.nested_ssh_command(
                        target, neighbor, "admin", "admin", 10,
                        ["nv", "config", "show"],
                    )
        outer.assert_not_called()

    def test_ipv4_verification_dispatches_typed_argv(self):
        ib = self.module.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "02:00:00:00:00:17", "", "",
        )
        target = self.module.Target(ib, self.ethernet(), "swp7", "eth0")
        # Class-4 fixture (table 6-1 row 9, guide :752): the v15 probe waits 10 s before each
        # attempt and its output is framed; the fake device answers inside the frame.  The IB
        # credential is passed explicitly (06 D1a-I); it is the value the call used before.
        with mock.patch.object(
            self.module, "outer_ssh_command", return_value=["sentinel"],
        ) as outer, mock.patch.object(
            self.module, "interactive_run", side_effect=self.framed_probe_answer(outer),
        ), mock.patch.object(self.module.time, "sleep", return_value=None):
            self.module.verify_ipv4_login(
                target, "default", "admin", "secret", "admin", 10, ib_password="secret",
            )
        self.assertEqual(2, outer.call_count)
        for call in outer.call_args_list:
            self.assertIsInstance(
                call.args[2], (list, tuple),
                "verify_ipv4_login must pass typed argv to outer_ssh_command",
            )

    def test_ipv4_verification_password_probe_runs_only_framed_true(self):
        valid_ib = self.module.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "02:00:00:00:00:17", "", "",
        )
        valid_target = self.module.Target(valid_ib, self.ethernet(), "swp7", "eth0")
        # Class-4 fixture as above (framed answer, no 10 s waits, explicit IB credential).
        with mock.patch.object(
            self.module, "outer_ssh_command", return_value=["sentinel"],
        ) as outer, mock.patch.object(
            self.module, "interactive_run", side_effect=self.framed_probe_answer(outer),
        ), mock.patch.object(self.module.time, "sleep", return_value=None):
            self.module.verify_ipv4_login(
                valid_target, "default", "admin", "secret", "admin", 10, ib_password="secret",
            )
        # Historical method ID is retained. Approved fresh identity replaces only true;
        # the original password-only/-tt/options and complete management frame remain exact.
        self.assertEqual(2, outer.call_count)
        expected_prefix = ["ip", "vrf", "exec", "default", "ssh", "-tt",
             "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
             "-o", "LogLevel=ERROR", "-o", "ControlMaster=no", "-o", "ControlPath=none",
             "-o", "NumberOfPasswordPrompts=1", "-o", "PubkeyAuthentication=no",
             "-o", "PreferredAuthentications=password,keyboard-interactive",
             "admin@203.0.113.2"]
        for call, command in zip(outer.call_args_list, ("ip addr show eth0", "ip route")):
            nested = call.args[2]
            self.assertEqual(expected_prefix, nested[:-1])
            marker = re.search(r"__HTTP_IB_BEGIN_([a-f0-9]{32})__", nested[-1]).group(1)
            self.assertEqual(
                ["sh", "-c", 'printf "\\n__HTTP_IB_BEGIN_' + marker + '__\\n"; '
                 + command + '; task_rc=$?; printf "\\n__HTTP_IB_END_' + marker
                 + '__=%s\\n" "$task_rc"; exit "$task_rc"'], shlex.split(nested[-1]),
            )
            self.assertIs(True, call.kwargs.get("tty"))

    def test_non_strict_stages_never_log_in_to_ib_with_the_ethernet_password(self):
        # 06 D1a-I (pre-review b-9); v3.1.3 guide 1.3 row 8 (the DEV legacy flow that changed IB
        # to the Ethernet password is not carried over): a non-strict Services, public-key or
        # IPv4 call that names no selected IB credential reaches no IB transport.
        ib = self.module.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "", "", "",
        )
        target = self.module.Target(ib, self.ethernet(), "swp7", "eth0")
        neighbor = self.module.Neighbor("fe80::1", "swp7", "02:00:00:00:00:17")
        services = {"dns": ["203.0.113.53"], "ntp": ["ntp.ubuntu.com"], "timezone": "Asia/Taipei"}
        applied = ("nv set system dns server 203.0.113.53\n"
                   "nv set system ntp server ntp.ubuntu.com\n"
                   "nv set system date-time timezone Asia/Taipei\n")
        calls = (
            ("services", lambda: self.module.run_service_stage(
                target, neighbor, "cumulus", "ETH-ONLY", "admin", 10, services, "",
                local=False, apply=True, authorized=True)),
            ("keys", lambda: self.module.run_key_stage(
                target, neighbor, "cumulus", "ETH-ONLY", "admin", 10,
                [{"name": "laptop.pub", "line": "-", "fingerprint": "-"}],
                local=False, apply=True, authorized=True)),
            ("ipv4", lambda: self.module.verify_ipv4_login(
                target, "default", "cumulus", "ETH-ONLY", "admin", 10)),
        )
        for label, invoke in calls:
            with self.subTest(stage=label), mock.patch.object(
                self.module, "_stage_ib_command",
                return_value=self.module.SessionResult(applied, 0),
            ) as stage_command, mock.patch.object(
                self.module, "key_install_command", return_value=["true"],
            ), mock.patch.object(
                self.module, "interactive_run",
                return_value=self.module.SessionResult("", 0),
            ) as transport, mock.patch.object(self.module.time, "sleep", return_value=None):
                with self.assertRaises(self.module.SetupError):
                    invoke()
                # 06 WP6-a6: the refusal is the missing selected IB credential itself, not an
                # earlier, unrelated SetupError.
                with self.assertRaisesRegex(self.module.SetupError, "needs the selected IB credential"):
                    invoke()
                stage_command.assert_not_called()
                transport.assert_not_called()

    def test_ipv4_verification_binds_target_and_transit_identities(self):
        valid_ib = self.module.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "", "", "",
        )
        valid_nvl = self.module.Device(
            "EXAMPLE-NVL01", "nvl", "203.0.113.3", "203.0.113.3/24",
            "203.0.113.1", "", "", "",
        )
        completed = self.module.SessionResult("", 0)
        wrong_target = self.module.Device(
            "EXAMPLE-ETH01", "eth", "203.0.113.4", "203.0.113.4/24",
            "203.0.113.1", "", "", "",
        )
        wrong_transit = self.module.Device(
            "EXAMPLE-SERVER01", "server", "192.0.2.20", "192.0.2.20",
            "", "", "", "",
        )
        for target in (
            self.module.Target(wrong_target, self.ethernet(), "swp7", "eth0"),
            self.module.Target(valid_ib, wrong_transit, "swp7", "eth0"),
            self.module.Target(valid_nvl, wrong_transit, "swp7", "eth0"),
        ):
            with self.subTest(target=target), mock.patch.object(
                self.module, "outer_ssh_command",
            ) as outer, mock.patch.object(
                self.module, "interactive_run", return_value=completed,
            ) as runner, self.assertRaises(self.module.SetupError):
                self.module.verify_ipv4_login(
                    target, "default", "admin", "secret", "admin", 10, ib_password="secret",
                )
            outer.assert_not_called()
            runner.assert_not_called()

    def test_neighbor_boundary_rejects_semantic_carriers_before_credentials(self):
        ib = self.module.Device(
            "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
            "203.0.113.1", "", "", "",
        )
        target = self.module.Target(ib, self.ethernet(), "swp7", "eth0")
        invalid_neighbors = (
            self.module.Neighbor(
                "fe80::1", "swp7\nssh attacker", "02:11:22:33:44:55", "default",
            ),
            self.module.Neighbor(
                "fe80::1", "swp7", "02:11:22:33:44:55", "blue\nssh attacker",
            ),
            self.module.Neighbor(
                "2001:db8::1", "swp7", "02:11:22:33:44:55", "default",
            ),
            self.module.Neighbor(
                "192.0.2.99", "swp7", "02:11:22:33:44:55", "default",
            ),
        )
        for neighbor in invalid_neighbors:
            with self.subTest(neighbor=neighbor), mock.patch.object(
                self.module, "NestedResponder",
            ) as responder, mock.patch.object(
                self.module, "interactive_run",
            ) as runner, self.assertRaises(self.module.SetupError):
                self.module.run_on_ib(
                    target, neighbor, "admin", "ethernet-secret", "admin",
                    "ib-secret", 10, ["nv", "config", "show"], local=True,
                )
            responder.assert_not_called()
            runner.assert_not_called()

    def test_closed_jump_dispatch_caller_sets_are_complete(self):
        tree = ast.parse(INITIAL_SETUP.read_text(encoding="utf-8"))
        callers: dict[str, set[str]] = {
            "outer_ssh_command": set(),
            "interactive_run": set(),
            "ib_command_argv": set(),
        }
        for function in (
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            for call in (node for node in ast.walk(function) if isinstance(node, ast.Call)):
                if isinstance(call.func, ast.Name) and call.func.id in callers:
                    callers[call.func.id].add(function.name)

        # v3.1.3 WP-13 (guide :1256-1259; O14 default :267: update to the predicted sets, never
        # widen to any caller): the three sets are the prediction written before the merged file
        # was read (v313 predicted-sets.md, sha256
        # f2685a7ab4cb825374a4f1319785e3e492a923d34b81e7b33555a4a8f6b0e5e8, sections 1a-1c, one
        # source row per member; P3c map section 9 item 7 predicts the same sets), and equal the
        # merged sets at bf1ae87f01bf5df8270f7b8536d0883e01979a0e.  Changes from v3.1.2:
        # install_oob_management_key retired with --auto (O3; map :74); v15's final management
        # direct check verify_management_direct_ssh (map :235) calls ib_command_argv itself and
        # interactive_run through its nested attempt_once.
        # The paragraph above records v3.1.3 history. Current v3.1.4 literals
        # use the independently reviewed BEFORE-coding WP1/WP3/WP5 predictions:
        # 08a22a65a5aa9473ba3df4cbf0b00ef6819e99e1e43bb9d11174809834e9f547,
        # 49839c3df2870b5944a83464ea3b35bf0df865303543de5cb83ad2439b8fba26,
        # 662975924efadba8fe4b45cc14296f7591539999aef3f5ac195202fdb0d956e2.
        # r508 WP1 master adds _start_jump_master; WP3 moves the outer/probe
        # calls to _probe_ipv4_login; WP5 unique closed remove adds only that
        # function to outer/interactive. The ib set and second O14 pin stay exact.
        # v3.1.5 r757:1064: update only the independently reviewed direct callers.
        # Outer and the separate private-phase contract stay unchanged.
        self.assertEqual(
            {"nested_ssh_command", "run_on_ethernet", "_probe_ipv4_read_once",
             "remove_jump_known_hosts_entries"},
            callers["outer_ssh_command"],
        )
        self.assertEqual(
            {"_execute_ib_phase", "attempt_once", "run_on_ethernet", "run_on_ib",
             "_probe_ipv4_read_once", "verify_management_direct_ssh", "_start_jump_master",
             "remove_jump_known_hosts_entries", "_execute_ib_direct_phase",
             "_run_direct_key_read", "_run_on_ib_direct"},
            callers["interactive_run"],
        )
        self.assertEqual(
            {
                "_run_authorized_ib_command_core", "_service_profile", "_validate_cache_profile",
                "desired_service_commands", "key_install_command", "nested_ssh_command",
                "verify_ipv4_login", "verify_management_direct_ssh",
                "direct_ssh_command", "readonly_key_command", "_ib_write_category",
            },
            callers["ib_command_argv"],
            "every NVOS dispatch boundary must reuse the closed typed enforcer",
        )


    def test_approved_private_phase_dispatch_reuses_closed_builder(self):
        import contextlib
        import inspect
        import io
        from functools import wraps

        app = self.module
        required = {
            "target", "neighbor", "eth_user", "ethernet_password", "ib_user",
            "ib_default_password", "timeout", "ib_command", "_phase_operation",
        }
        if (not callable(getattr(app, "_execute_ib_phase", None))
                or not required <= set(inspect.signature(app.run_on_ib).parameters)):
            raise RuntimeError("NOT_READY: approved private phase dispatch ABI absent")

        read = ["nv", "config", "show", "-o", "commands"]
        current = "PUBLIC-IB-Current-79!"
        oob = "PUBLIC-Outer-Only-81!"
        real_nested = app.nested_ssh_command
        real_enforcer = app.ib_command_argv
        real_outer = app.outer_ssh_command
        real_interactive = app.interactive_run

        # Fixed incoming names are an independent reviewed contract, not an
        # expected set constructed from the observed implementation.
        tree = ast.parse(INITIAL_SETUP.read_text(encoding="utf-8"))
        incoming = {
            function.name
            for function in ast.walk(tree)
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
            for call in ast.walk(function)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and call.func.id == "_execute_ib_phase"
        }
        self.assertEqual({"run_on_ib", "_authenticate_ib_read"}, incoming)

        for case in ("admitted-read", "general-apply-is-not-private-read"):
            with self.subTest(case=case):
                ib = app.Device(
                    "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
                    "203.0.113.1", "", "", "",
                )
                target = app.Target(ib, self.ethernet(), "swp7", "eth0")
                neighbor = app.Neighbor(
                    "fe80::1", "swp7", "02:11:22:33:44:55", "default",
                )
                command = read if case == "admitted-read" else ["nv", "config", "apply", "-y"]
                self.assertEqual(command, real_enforcer(command),
                                 "PUBLIC vector is generally allowed, not private authority")
                sentinel = RuntimeError("PUBLIC final PTY boundary stop")
                seen = {"events": [], "bindings": [], "enforcer": [], "outer": None}
                error = None
                out, err = io.StringIO(), io.StringIO()

                @wraps(real_enforcer)
                def enforce(argv):
                    result = real_enforcer(argv)
                    seen["events"].append("enforcer-return")
                    seen["enforcer"].append(type(result) is list and result == read)
                    return result

                @wraps(real_outer)
                def outer(*args, **kwargs):
                    bound = inspect.signature(real_outer).bind(*args, **kwargs)
                    bound.apply_defaults()
                    values = bound.arguments
                    seen["events"].append("outer-entry")
                    remote = values["remote_argv"]
                    seen["bindings"].append(
                        values["ethernet"] is target.ethernet
                        and values["user"] == "admin" and values["local"] is False
                        and values["tty"] is True and type(remote) is list
                        and len(remote) == 3 and remote[:2] == ["sh", "-c"]
                    )
                    result = real_outer(*args, **kwargs)
                    seen["outer"] = result
                    seen["events"].append("outer-return")
                    return result

                @wraps(real_nested)
                def nested(*args, **kwargs):
                    bound = inspect.signature(real_nested).bind(*args, **kwargs)
                    bound.apply_defaults()
                    values = bound.arguments
                    phase = values["_phase"]
                    seen["events"].append("nested-entry")
                    seen["bindings"].append(
                        values["target"] is target and values["neighbor"] is neighbor
                        and values["ib_command"] == read
                        and values["local"] is False and values["password_only"] is True
                        and type(phase) is app._IBPhase
                        and type(values["marker"]) is str
                        and re.fullmatch(r"[0-9a-f]{32}", values["marker"]) is not None
                        and values["marker"] == phase.nonce
                        and phase.operation == "auth-probe-readonly"
                        and phase.endpoint == "admin@fe80::1"
                        and phase.outer_endpoint == "admin@192.0.2.10"
                    )
                    result = real_nested(*args, **kwargs)
                    seen["bindings"].append(result is seen["outer"])
                    seen["events"].append("nested-return")
                    return result

                @wraps(real_interactive)
                def stop(*args, **kwargs):
                    bound = inspect.signature(real_interactive).bind(*args, **kwargs)
                    responder = bound.arguments["responder"]
                    seen["events"].append("interactive-entry")
                    seen["bindings"].append(
                        bound.arguments["command"] is seen["outer"]
                        and type(responder) is app.NestedResponder
                        and type(responder._phase) is app._IBPhase
                        and responder.ib_default_password == current
                        and responder.ethernet_password == oob
                    )
                    raise sentinel

                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                        mock.patch.object(app, "nested_ssh_command", new=nested), \
                        mock.patch.object(app, "ib_command_argv", new=enforce), \
                        mock.patch.object(app, "outer_ssh_command", new=outer), \
                        mock.patch.object(app, "interactive_run", new=stop), \
                        mock.patch.object(app.ProjectPasswordPolicy, "password",
                                          side_effect=AssertionError("PUBLIC no target fetch")) as fetch, \
                        mock.patch.object(app, "verify_password_hash",
                                          side_effect=AssertionError("PUBLIC no native verification")) as native, \
                        mock.patch.object(app.getpass, "getpass",
                                          side_effect=AssertionError("PUBLIC no prompt")) as prompt:
                    try:
                        app.run_on_ib(
                            target, neighbor, "admin", oob, "admin", current, 10,
                            command, _phase_operation="auth-probe-readonly",
                        )
                    except BaseException as caught:
                        error = caught

                self.assertTrue(
                    all(value not in out.getvalue() + err.getvalue() for value in (current, oob)),
                    "dispatch diagnostics exposed credential data; details suppressed",
                )
                self.assertTrue(fetch.call_count == native.call_count == prompt.call_count == 0,
                                "private read routing must not acquire target authority")
                if case == "admitted-read":
                    self.assertTrue(error is sentinel,
                                    "real private builder did not reach the sole external PTY stop")
                    self.assertEqual(
                        ["nested-entry", "enforcer-return", "outer-entry",
                         "outer-return", "nested-return", "interactive-entry"],
                        seen["events"],
                    )
                    self.assertTrue(bool(seen["bindings"]) and all(seen["bindings"]),
                                    "private nonce/endpoint/typed/credential binding was not preserved")
                    self.assertEqual([True], seen["enforcer"])
                else:
                    self.assertTrue(type(error) is app.SetupError,
                                    "generally allowed write must be denied by private operation")
                    self.assertEqual([], seen["events"],
                                     "private mismatch must stop before builder or PTY dispatch")

    def test_approved_management_dispatch_enforces_typed_argv_before_authority(self):
        import contextlib
        import hmac
        import inspect
        import io
        from functools import wraps
        from types import SimpleNamespace
        from test_cases.test_initial_setup_identity_and_backup import EXPECTED_BACKUP_SCRIPT
        from test_cases.test_initial_setup_target_password_policy import (
            required_external_kat, project_global,
        )

        app = self.module
        required = {
            "target", "neighbor", "eth_user", "ethernet_password", "ib_user",
            "current_password", "timeout", "ib_command", "_password_policy",
        }
        if (not callable(getattr(app, "_run_authorized_ib_command", None))
                or not required <= set(inspect.signature(app._run_authorized_ib_command).parameters)):
            raise RuntimeError("NOT_READY: approved ordinary management dispatch ABI absent")

        def capture(operation):
            out, err = io.StringIO(), io.StringIO()
            result = error = None
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    result = operation()
                except BaseException as caught:
                    error = caught
            return result, error, out.getvalue() + err.getvalue()

        kat, kat_error, _kat_output = capture(required_external_kat)
        if kat_error is not None or type(kat) is not dict:
            raise RuntimeError("FIXTURE HOLD: required external KAT unavailable") from None
        private = (
            kat["PASSWORD"], kat["SHA512"], kat["YESCRYPT"],
            "PUBLIC-IB-Current-79!", "PUBLIC-Outer-Only-81!",
        )
        self.assertTrue(all(value not in _kat_output for value in private),
                        "KAT diagnostics exposed credential data; details suppressed")
        # Actual original positive and wrong pairs qualify the external backend;
        # no schema-only MODEL is accepted as native prerequisite.
        for algorithm in ("SHA512", "YESCRYPT"):
            good = capture(lambda: app.verify_password_hash(kat["PASSWORD"], kat[algorithm]))
            bad = capture(lambda: app.verify_password_hash("PUBLIC-Wrong-Target-81!", kat[algorithm]))
            self.assertTrue(
                all(value not in good[2] + bad[2] for value in private),
                "native prerequisite diagnostics exposed data; details suppressed",
            )
            if not (good[1] is None and good[0] is True
                    and bad[1] is None and bad[0] is False):
                raise RuntimeError("FIXTURE HOLD: genuine native KAT prerequisite unavailable") from None

        tree = ast.parse(INITIAL_SETUP.read_text(encoding="utf-8"))

        def incoming(callee):
            return {
                function.name
                for function in ast.walk(tree)
                if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
                for call in ast.walk(function)
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                and call.func.id == callee
            }

        # v3.1.3 WP-13 (guide :1256-1259, O14): the predicted callers (v313 predicted-sets.md,
        # sha256 f2685a7ab4cb825374a4f1319785e3e492a923d34b81e7b33555a4a8f6b0e5e8, section 2) are
        # execute_ib_task and the three stage functions; main's strict auto (D32c) retired with
        # --auto (O3) and its strict manual branch (D32d) became execute_ib_task (map :284).
        # They reach the authorized helper through _stage_ib_command, the one switch point added
        # by D1a2 (06 D1a2-08; D1a2 report 1.2; map D32d :284 and section 9 item 1): strict
        # tasks go to _run_authorized_ib_command, any other task to run_on_ib.  Both levels stay
        # closed. D1b adds inspect's endpoint re-read; D6's early ZTP read stays
        # inside the already-counted execute_ib_task. D7 shares the direct
        # IPv4 read with its fence, replacing the old nested read plus its
        # enclosing caller with one top-level reader. D7 adds four bounded
        # replace consumers (restore/ZTP, synchronous, deferred, and cleanup).
        # v3.1.6 D1c (U3, guide 8.10 step 4) adds one consumer: the owned-pending detach that the
        # three write stages share, routed like their other writes.  v3.1.6 D1d (U4, guide 8.11
        # step 4) adds the Linux hostname read/set step, routed the same way.
        self.assertEqual({"_stage_ib_command"}, incoming("_run_authorized_ib_command"))
        self.assertEqual(
            {"execute_ib_task", "run_initial_stage", "run_key_stage", "run_service_stage",
             "inspect_ib_device", "_read_direct_ipv4_command",
             "_restore_replace_services_and_verify_ztp", "run_replace_stage",
             "_run_replace_deferred_stage", "_try_cleanup_deferred_apply_failure",
             "_detach_owned_pending", "_settle_linux_hostname", "_read_linux_hostname"},
            incoming("_stage_ib_command"),
        )
        real_enforcer = app.ib_command_argv
        real_ib = app.run_on_ib
        real_nested = app.nested_ssh_command
        real_outer = app.outer_ssh_command
        real_interactive = app.interactive_run
        real_native = app.verify_password_hash
        real_password = app.ProjectPasswordPolicy.password
        real_permit = app.obtain_write_permit
        current, oob = "PUBLIC-IB-Current-79!", "PUBLIC-Outer-Only-81!"
        mac, stamp = "02:11:22:33:44:55", "20261117-040000"
        setter = ["nv", "set", "system", "hostname", "EXAMPLE-IB01"]
        backup = ["sh", "-c", EXPECTED_BACKUP_SCRIPT, "--", stamp]
        receipt_path = f"/home/PUBLIC/current_{stamp}.yaml"
        blocked = ["nv", "config", "replace"]

        def command_role(argv):
            self.assertTrue(type(argv) is list and (argv == setter or argv == backup),
                            "only the independently expected setter or backup vector may be served")
            return "setter" if argv == setter else "backup"

        for case in ("admitted-setter", "invalid-replace"):
            with self.subTest(case=case), _management_public_project() as (public_role, global_path):
                original_global = global_path.read_bytes()
                public_values = tuple(public_role[key] for key in ("PASSWORD", "SHA512", "YESCRYPT"))
                self.assertTrue(not set(public_values).intersection(private),
                                "public project unexpectedly shares an original qualification value")
                self.assertTrue(original_global == project_global(public_role["YESCRYPT"]).encode("utf-8"),
                                "public project does not match the independently supplied credential")
                ib = app.Device(
                    "EXAMPLE-IB01", "ib", "203.0.113.2", "203.0.113.2/24",
                    "203.0.113.1", mac, "", "",
                )
                target = app.Target(ib, self.ethernet(), "swp7", "eth0")
                neighbor = app.Neighbor("fe80::1", "swp7", mac, "default")
                command = setter if case == "admitted-setter" else blocked
                sentinel = RuntimeError("PUBLIC final ordinary PTY boundary stop")
                seen = {"events": [], "native": [], "bindings": [], "enforcer": 0,
                        "fetch": 0, "carriers": {}, "markers": {}, "nested_role": None,
                        "permits": [], "dispatch": []}
                state = coordinator = None

                @wraps(real_enforcer)
                def enforce(argv):
                    seen["enforcer"] += 1
                    seen["events"].append("enforcer-entry")
                    result = real_enforcer(argv)
                    role = command_role(result)
                    seen["events"].append(role + "-enforcer-return")
                    return result

                @wraps(real_native)
                def native(password, setting):
                    answer = real_native(password, setting)
                    seen["native"].append(
                        hmac.compare_digest(password, public_role["PASSWORD"])
                        and hmac.compare_digest(setting, public_role["YESCRYPT"])
                        and answer is True
                    )
                    seen["events"].append("native-return")
                    return answer

                @wraps(real_password)
                def fetch(policy):
                    seen["fetch"] += 1
                    return real_password(policy)

                def permit(category):
                    seen["permits"].append(category)
                    return real_permit(category)

                @wraps(real_ib)
                def ordinary(*args, **kwargs):
                    bound = inspect.signature(real_ib).bind(*args, **kwargs)
                    bound.apply_defaults()
                    values = bound.arguments
                    role = command_role(values["ib_command"])
                    seen["events"].append(role + "-ordinary-entry")
                    seen["bindings"].append(
                        values["target"] is target and values["neighbor"] is neighbor
                        and values["ethernet_password"] == oob
                        and values["ib_default_password"] == current
                        and values["allow_password_change"] is False
                        and values["password_only"] is (role == "backup")
                        and values["_phase_operation"] is None
                    )
                    return real_ib(*args, **kwargs)

                @wraps(real_nested)
                def nested(*args, **kwargs):
                    bound = inspect.signature(real_nested).bind(*args, **kwargs)
                    bound.apply_defaults()
                    values = bound.arguments
                    role = command_role(values["ib_command"])
                    seen["events"].append(role + "-nested-entry")
                    seen["bindings"].append(
                        values["target"] is target and values["neighbor"] is neighbor
                        and values["_phase"] is None and values["local"] is False
                        and values["password_only"] is (role == "backup")
                    )
                    self.assertIsNone(seen["nested_role"])
                    seen["nested_role"] = role
                    try:
                        return real_nested(*args, **kwargs)
                    finally:
                        seen["nested_role"] = None

                @wraps(real_outer)
                def outer(*args, **kwargs):
                    bound = inspect.signature(real_outer).bind(*args, **kwargs)
                    bound.apply_defaults()
                    values = bound.arguments
                    role = seen["nested_role"]
                    self.assertIn(role, ("setter", "backup"))
                    self.assertNotIn(role, seen["carriers"])
                    seen["events"].append(role + "-outer-entry")
                    seen["bindings"].append(
                        values["ethernet"] is target.ethernet
                        and values["user"] == "admin" and values["local"] is False
                        and values["tty"] is True and type(values["remote_argv"]) is list
                    )
                    remote = values["remote_argv"]
                    self.assertTrue(remote[-2] == f"admin@{neighbor.ipv6}",
                                    "the modeled inner endpoint must stay bound to the selected neighbor")
                    frame = shlex.split(remote[-1])
                    self.assertTrue(len(frame) == 3 and frame[:2] == ["sh", "-c"],
                                    "the original carrier must contain one framed command")
                    markers = re.findall(r"__HTTP_IB_BEGIN_([a-f0-9]{32})__", frame[2])
                    self.assertEqual(1, len(markers))
                    marker = markers[0]
                    prefix = 'printf "\\n__HTTP_IB_BEGIN_' + marker + '__\\n"; '
                    suffix = ('; task_rc=$?; printf "\\n__HTTP_IB_END_' + marker
                              + '__=%s\\n" "$task_rc"; exit "$task_rc"')
                    self.assertTrue(frame[2].startswith(prefix) and frame[2].endswith(suffix),
                                    "the frame must retain its exact start and completion status")
                    self.assertEqual(role, command_role(shlex.split(frame[2][len(prefix):-len(suffix)])))
                    result = real_outer(*args, **kwargs)
                    seen["carriers"][role] = result
                    seen["markers"][role] = marker
                    seen["events"].append(role + "-outer-return")
                    return result

                @wraps(real_interactive)
                def stop(*args, **kwargs):
                    bound = inspect.signature(real_interactive).bind(*args, **kwargs)
                    responder = bound.arguments["responder"]
                    roles = [role for role, carrier in seen["carriers"].items()
                             if bound.arguments["command"] is carrier]
                    self.assertEqual(1, len(roles), "dispatch uses the exact previously constructed carrier")
                    role = roles[0]
                    seen["dispatch"].append(role)
                    seen["events"].append(role + "-interactive-entry")
                    seen["bindings"].append(
                        type(responder) is app.NestedResponder
                        and responder._phase is None
                        and responder.ib_default_password == current
                        and responder.ethernet_password == oob
                        and responder.allow_password_change is False
                    )
                    if role == "backup":
                        self.assertEqual(["backup"], seen["dispatch"])
                        self.assertEqual(["config_backup"], seen["permits"])
                        self.assertEqual("RUNNING", state.backup_state)
                        marker = seen["markers"]["backup"]
                        return app.SessionResult(
                            f"\n__HTTP_IB_BEGIN_{marker}__\npath={receipt_path}\nbytes=137\n"
                            f"__HTTP_IB_END_{marker}__=0\n", 0)
                    self.assertEqual(["backup", "setter"], seen["dispatch"])
                    self.assertEqual(["config_backup", "nvue"], seen["permits"])
                    self.assertEqual("VERIFIED", state.backup_state)
                    self.assertEqual({"path": receipt_path, "bytes": 137}, state.backup_receipt)
                    raise sentinel

                with contextlib.ExitStack() as fixture, \
                        mock.patch.object(app, "ib_command_argv", new=enforce), \
                        mock.patch.object(app, "verify_password_hash", new=native), \
                        mock.patch.object(app.ProjectPasswordPolicy, "password", new=fetch), \
                        mock.patch.object(app, "obtain_write_permit", new=permit), \
                        mock.patch.object(app, "run_on_ib", new=ordinary), \
                        mock.patch.object(app, "nested_ssh_command", new=nested), \
                        mock.patch.object(app, "outer_ssh_command", new=outer), \
                        mock.patch.object(app, "interactive_run", new=stop), \
                        mock.patch.object(app.getpass, "getpass",
                                          side_effect=AssertionError("PUBLIC no prompt")) as prompt:
                    born = capture(lambda: app.ProjectPasswordPolicy(
                        global_path, "admin", target_password=public_role["PASSWORD"], interactive=False,
                    ))
                    self.assertTrue(
                        born[1] is None and type(born[0]) is app.ProjectPasswordPolicy,
                        "genuine policy constructor failed on qualified input; details suppressed",
                    )
                    policy = born[0]
                    if case == "admitted-setter":
                        # O5: use independent PUBLIC link-local readback and the actual identity parser.
                        fixture.enter_context(mock.patch.dict(sys.modules))
                        for name in list(sys.modules):
                            if name == "tools" or name.startswith("tools."):
                                del sys.modules[name]
                        fixture.enter_context(mock.patch.object(sys, "path", [str(ROOT), *sys.path]))
                        fixture.enter_context(mock.patch.object(app, "_TOOLS_ROOT", None))
                        addr = ("2: eth0: <UP> mtu 1500 state UP\n"
                                "    link/ether 02:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff\n")
                        identity = app._check_ib_identity(target, addr, "", via_ipv4=False)
                        self.assertIs(True, identity["ok"])
                        task = app.PreparedIBTask(target, neighbor, oob, False)
                        state = app._IBConfigWriteState(task, "admin", "admin", stamp, True,
                            endpoint=neighbor, current_password=current, identity_verified=identity["ok"])
                        self.assertEqual("NEW", state.backup_state)
                        coordinator = app.RuntimeCoordinator(SimpleNamespace(apply=True, yes=True),
                            policy, current, [task], app.RuntimeInputAuthority([global_path]))
                        coordinator.current_target = target
                        fixture.enter_context(mock.patch.object(app, "_TASK_IB_CONFIG", state))
                        fixture.enter_context(mock.patch.object(app, "_ACTIVE_COORDINATOR", coordinator))
                        fixture.enter_context(mock.patch.object(app, "_JUMP_SESSIONS", None))
                    result = capture(lambda: app._run_authorized_ib_command(
                        target, neighbor, "admin", oob, "admin", current, 10,
                        command, _password_policy=policy,
                    ))

                self.assertTrue(
                    all(value not in born[2] + result[2] for value in (*private, *public_values)),
                    "management diagnostics exposed credential data; details suppressed",
                )
                self.assertTrue(prompt.call_count == 0,
                                "explicit management context unexpectedly prompted")
                self.assertTrue(global_path.read_bytes() == original_global,
                                "dispatch observation changed its project authority input")
                if case == "admitted-setter":
                    self.assertTrue(result[1] is sentinel,
                                    "real authorized builder did not reach final PTY stop")
                    self.assertTrue(bool(seen["bindings"]) and all(seen["bindings"]),
                                    "ordinary typed or selected CURRENT/OOB roles changed")
                    self.assertTrue(bool(seen["native"]) and all(seen["native"])
                                    and seen["fetch"] > 0,
                                    "actual project IB target/native verification was not reached")
                    self.assertEqual(["backup", "setter"], seen["dispatch"])
                    self.assertEqual(["config_backup", "nvue"], seen["permits"])
                    self.assertTrue(coordinator.writes_attempted, "the actual coordinator issued permits")
                    self.assertEqual(1, coordinator.metrics.get("config_backup_attempts"))
                    self.assertEqual(1, coordinator.metrics.get("nvue_write_commands"))
                    events = seen["events"]
                    ordered = ("setter-enforcer-return", "native-return", "setter-ordinary-entry",
                               "setter-outer-return", "backup-interactive-entry", "setter-interactive-entry")
                    self.assertTrue(all(event in events for event in ordered))
                    positions = [events.index(event) for event in ordered]
                    self.assertEqual(sorted(positions), positions,
                                     "typed admission, project authority and backup precede setter dispatch")
                else:
                    self.assertTrue(
                        type(result[1]) is app.SetupError
                        and result[1].args == ("management IB operation failed; device state is UNKNOWN",)
                        and result[1].__cause__ is None and result[1].__context__ is None,
                        "invalid typed command must give the fixed safe management HOLD",
                    )
                    self.assertEqual(["enforcer-entry"], seen["events"])
                    self.assertTrue(seen["enforcer"] == 1 and seen["fetch"] == 0
                                    and seen["native"] == [],
                                    "invalid replace must fail at real enforcer before target or native")
                    self.assertEqual([], seen["permits"])
                    self.assertEqual([], seen["dispatch"])
                    self.assertEqual({}, seen["carriers"])

if __name__ == "__main__":
    unittest.main()
