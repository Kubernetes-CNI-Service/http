"""IB upgrade v2 entry (upgrade.py; owner 2026-10-23).

--help needs no guard or inputs; --upgrade needs --yes; the link line and the OOB groups
are printed before any password is asked; --plan prechecks simulated switches without
writing them; --upgrade -y upgrades them through the same entry; invalid inventory rows
are reported as SKIPPED; the run's evidence goes to xdr-upgrade-logs (v3.1.9 A6) and never holds
the password.

Mistyped password (field 2026-10-24, v1 parity): when a password is asked, one read-only
password-only login on the first selected switch that answers TCP/22 checks it before the
engine fans out; a refusal asks again, up to three attempts, and the third refusal exits
with "nothing was changed". Switches that do not answer are skipped for this check; when
none answers the run continues and the precheck reports them.

Several HTTP addresses (owner 2026-10-24): common.mgmt.http.address may be one address or a
list; each switch downloads from the configured address on the ztp-server interface that
`ip route get <switch>` leaves by, and a switch whose network has none fails closed in
precheck without any write. The `ip` commands run against a fake routing table.

Argument errors (I-001, v3.1.9 A5): an argparse error keeps argparse's reason, names the
option and adds the correct form taken from the parser's own usage (an unknown option gets
the closest real option); --upgrade without --yes and --plan with --upgrade name both
options and the form to write. Exit code 2, returned like every other input error, with no
"read-only inspection" prefix, no connection and no write.

Refresh-only (R-023/U1, v3.1.9 A2b): --refresh-host-key HOST names one switch of this run's
selection whose host key changed; it cannot be combined with --upgrade, --pin-unknown-host-keys,
--push or --plan, and an unmatched, out-of-selection or empty name is exit 2 before anything
connects. The run logs in with the management key only (no password, no fallback), checks the
hostname and eth0 MAC, then replaces only that address in the operator's own known_hosts (D3
editor), reloads the pins and logs in again with them; any mismatch writes nothing, and the
record says operator-forced-unverified. Nothing is upgraded in that run.
"""
import contextlib
import importlib.util
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "infiniband/bringup/xdr-upgrade/upgrade.py"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "test_cases"))

import fleet_probe as probe  # noqa: E402
import fleet_ssh as ssh  # noqa: E402
import ibsw_device as ib  # noqa: E402
from ibsw_switch_sim import LocalSwitch, SimFleet  # noqa: E402
from test_ibsw_device import SENTINEL, TYPO  # noqa: E402

FAST = probe.Timings(upgrading_ping=0.05, reboot_wait=0.1, ladder_ping=0.05, ladder_retry=0.05, ssh_check=0.3,
                     dwell=8.0, ladder_budget=4.0, deadline=15.0, post_ready_settle=0.05)
class FakeIp:
    """This host's `ip` for the entry: a route per switch (device, src) and the addresses on each device."""

    def __init__(self):
        self.routes, self.on, self.calls = {}, {}, []

    def run(self, argv):
        self.calls.append(list(argv))
        if argv[:3] == ["ip", "route", "get"]:
            if argv[3] not in self.routes:
                raise OSError("ip route get exited 2")
            device, src = self.routes[argv[3]]
            return f"{argv[3]} dev {device} src {src} uid 0\n    cache\n"
        if argv[:4] == ["ip", "-o", "addr", "show"]:
            devices = [argv[5]] if argv[4:5] == ["dev"] else list(self.on)
            return "".join(f"2: {device}    inet {address}/24 scope global {device}\n"
                           for device in devices for address in self.on.get(device, ()))
        raise OSError("unexpected command " + " ".join(argv))


HEADER = ("hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,bgp_asn,"
          "bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl")


def load_entry():
    spec = importlib.util.spec_from_file_location("ibsw_upgrade2_entry_under_test", ENTRY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class EntryTest(unittest.TestCase):
    def test_help_and_argument_checks(self):
        done = subprocess.run([sys.executable, "-B", str(ENTRY), "--help"], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        for option in ("--plan", "--upgrade", "--server-link", "--method", "--p2p", "--in-flight", "--relay-fanout"):
            self.assertIn(option, done.stdout)
        entry = load_entry()
        out = io.StringIO()
        self.assertEqual(entry.run(["--upgrade"], out=out), 2)
        self.assertIn("--upgrade needs --yes", out.getvalue())
        out = io.StringIO()
        self.assertEqual(entry.run(["--method", "scp"], out=out), 2)
        self.assertIn("--method scp needs", out.getvalue())

    def test_worker_defaults_and_help(self):
        """Q-136 sets all four concurrency defaults for new deployments."""
        entry = load_entry()
        args = entry.parser().parse_args([])
        self.assertEqual((args.check_workers, args.upgrade_workers, args.in_flight, args.probe_workers), (32, 48, 64, 32))
        help_text = " ".join(entry.parser().format_help().split())
        for flag, maximum, default in (("check-workers",64,32),("upgrade-workers",64,48),
                                       ("in-flight",128,64),("probe-workers",64,32)):
            self.assertRegex(help_text, rf"--{flag} [A-Z_]+ [^()]+?\(1-{maximum}; default: {default}\)")
        self.assertIn("--check-workers CHECK_WORKERS parallel prechecks and post-upgrade "
                      "verifications (1-64; default: 32)", help_text)
        out = io.StringIO()
        self.assertEqual(entry.run(["--check-workers", "65"], out=out), 2)
        self.assertIn("--check-workers must be 1..64", out.getvalue())

    def test_worker_range_and_legacy_arguments(self):
        entry = load_entry()
        parser = entry.parser()
        for flag, maximum in (("in-flight",128),("check-workers",64),("upgrade-workers",64),("probe-workers",64)):
            with self.subTest(flag=flag):
                for value in (1,maximum):
                    self.assertEqual([], entry._validate(parser.parse_args(["--"+flag,str(value)])))
                for invalid in (0,maximum+1):
                    out = io.StringIO()
                    self.assertEqual(2, entry.run(["--"+flag,str(invalid)], out=out))
                    self.assertIn(f"--{flag} must be 1..{maximum}",out.getvalue())
        self.assertEqual([], entry._validate(parser.parse_args(
            ["--in-flight","32","--check-workers","16","--upgrade-workers","8","--probe-workers","16"])))

    # ------------------------------------------------------------ I-001 (v3.1.9 A5; 指导 WP-1)
    # 问题文档 I-001 期望结果: 「提示应该直接说明是参数错误，并给出正确写法，例如「升级需要 --upgrade --yes」
    # 「没有 --ignore-canary，请用 --skip-canary」」; 「「invalid arguments」应该指出是哪个参数不认识」.
    @staticmethod
    def bad_arguments(argv, **kwargs):
        """run(argv) on an argument error: (the return value, or ("SystemExit", code) when run raised, the text
        written to `out`, the text that went to sys.stderr instead)."""
        out, stray = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(stray):
            try:
                result = load_entry().run(argv, out=out, **kwargs)
            except SystemExit as error:
                result = ("SystemExit", error.code)
        return result, out.getvalue(), stray.getvalue()

    def test_unknown_option_names_the_option_and_usage(self):
        result, text, stray = self.bad_arguments(["--upgrade", "--yes", "--ignore-canary"])
        self.assertIn("ERROR: unrecognized arguments: --ignore-canary\n", text)          # argparse's reason kept
        self.assertIn("correct form: --skip-canary (upgrade.py has no --ignore-canary)\n", text)   # I-001 example
        self.assertIn(load_entry().parser().format_usage(), text, "the usage line of the real parser")
        self.assertEqual(result, 2, "exit code 2, returned like every other input error")
        self.assertEqual(stray, "", "everything goes to the run's output")
        self.assertNotIn("inspection", text)
        self.assertNotIn("HOLD", text)

    def test_argparse_errors_keep_the_reason_and_add_the_form_of_that_option(self):
        """指导 WP-1 4.1: argparse's own reason (unknown option, missing value, choices) plus a correct-form line
        taken from parser()'s usage; no new option is invented."""
        cases = (
            (["--method", "ftp"], "argument --method: invalid choice: 'ftp' (choose from 'http', 'scp')",
             "--method {http,scp}"),
            (["--method="], "argument --method: invalid choice: '' (choose from 'http', 'scp')",
             "--method {http,scp}"),                                                      # empty value
            (["--project"], "argument --project: expected one argument", "--project PROJECT"),
            (["--project", "--upgrade"], "argument --project: expected one argument", "--project PROJECT"),
            (["--in-flight", "many"], "argument --in-flight: invalid int value: 'many'", "--in-flight IN_FLIGHT"),
            (["--server-link", "3G"], "argument --server-link: invalid choice: '3G' (choose from '1G', '2G', "
             "'10G', '20G', '25G', '40G', '50G', '100G', '200G', '400G')",
             "--server-link {1G,2G,10G,20G,25G,40G,50G,100G,200G,400G}"),
            (["--yes=1"], "argument -y/--yes: ignored explicit argument '1'", "-y"),        # two option strings
            (["--inventory-checked=1"], "argument --inventory-checked: ignored explicit argument '1'",
             "--inventory-checked"),                                                       # not in the usage
            (["--devise", "sw01"], "unrecognized arguments: --devise sw01",
             "--devices (upgrade.py has no --devise)"),
            (["--ignore-canary", "--ignore-canary"], "unrecognized arguments: --ignore-canary --ignore-canary",
             "--skip-canary (upgrade.py has no --ignore-canary)"),                         # said once
            (["--ignore-canary", "--devise"], "unrecognized arguments: --ignore-canary --devise",
             "--skip-canary (upgrade.py has no --ignore-canary), --devices (upgrade.py has no --devise)"),
            (["--device=sw01"], "unrecognized arguments: --device=sw01", "--devices (upgrade.py has no --device)"),
            (["upgrade"], "unrecognized arguments: upgrade", "--upgrade (upgrade.py has no upgrade)"),
            (["devices=sw01"], "unrecognized arguments: devices=sw01",
             "--devices (upgrade.py has no devices)"),                     # name=value without -: the name is looked up
            (["--upgrade", "--apply", "--yes", "--ignore-canary"],          # the I-001 command against v2
             "unrecognized arguments: --apply --ignore-canary", "--skip-canary (upgrade.py has no --ignore-canary)"),
            (["--apply"], "unrecognized arguments: --apply",
             "only the options in the usage line below (upgrade.py --help explains each)"),  # no close option
            (["--frobnicate"], "unrecognized arguments: --frobnicate",
             "only the options in the usage line below (upgrade.py --help explains each)"),
            (["sw01"], "unrecognized arguments: sw01",
             "only the options in the usage line below (upgrade.py --help explains each)"),
        )
        usage = load_entry().parser().format_usage()
        for argv, reason, form in cases:
            with self.subTest(argv=argv):
                result, text, stray = self.bad_arguments(argv)
                self.assertEqual(text, f"ERROR: {reason}\ncorrect form: {form}\n{usage}")
                self.assertEqual(result, 2)
                self.assertEqual(stray, "")

    def test_unknown_option_hints_a_real_option_other_than_the_word_itself(self):
        """Review 319-A5 M1 (I-001 期望结果「指出是哪个参数不认识」「给出正确写法」): the closest real option is looked for
        among every option the parser has, long forms included (--yes, not only -y), never a hidden one, and never the
        word itself, so a real option is not reported as missing."""
        fallback = "only the options in the usage line below (upgrade.py --help explains each)"
        cases = (
            (["--yse"], "unrecognized arguments: --yse", "--yes (upgrade.py has no --yse)"),   # I-001: --upgrade --yes
            (["--yess"], "unrecognized arguments: --yess", "--yes (upgrade.py has no --yess)"),
            (["--devices sw01"], "unrecognized arguments: --devices sw01", fallback),       # option and value in one word
            (["--", "--upgrade"], "unrecognized arguments: -- --upgrade", fallback),        # a real option after --
            (["--ignore-canary"], "unrecognized arguments: --ignore-canary",
             "--skip-canary (upgrade.py has no --ignore-canary)"),                          # the I-001 example, unchanged
            (["--apply"], "unrecognized arguments: --apply", fallback),                     # still no close option
        )
        usage = load_entry().parser().format_usage()
        for argv, reason, form in cases:
            with self.subTest(argv=argv):
                result, text, stray = self.bad_arguments(argv)
                self.assertEqual(text, f"ERROR: {reason}\ncorrect form: {form}\n{usage}")
                self.assertEqual((result, stray), (2, ""))
        for word in ("--devices", "--upgrade"):                   # a real option is never reported as missing
            for argv in (["--devices sw01"], ["--", "--upgrade"]):
                with self.subTest(argv=argv, word=word):
                    self.assertNotIn(f"has no {word})", self.bad_arguments(argv)[1])
        result, text, _stray = self.bad_arguments(["--inventory-chekced"])        # a hidden option is never hinted
        self.assertTrue(text.startswith("ERROR: unrecognized arguments: --inventory-chekced\ncorrect form: "), text)
        self.assertNotIn("--inventory-checked", text.splitlines()[1])
        self.assertEqual(result, 2)

    def test_upgrade_without_yes_names_both_flags(self):
        result, text, _stray = self.bad_arguments(["--upgrade"])
        self.assertEqual(text, "ERROR: --upgrade needs --yes; correct form: --upgrade --yes\n")   # I-001 example
        self.assertEqual(result, 2)

    def test_plan_and_upgrade_conflict_says_choose_one(self):
        result, text, _stray = self.bad_arguments(["--plan", "--upgrade", "--yes"])
        self.assertEqual(text, "ERROR: choose --plan or --upgrade, not both; correct form: --plan (precheck only) "
                               "or --upgrade --yes (upgrade)\n")
        self.assertEqual(result, 2)

    def test_the_other_combination_errors_name_the_options_and_the_form(self):
        """指导 WP-1 4.2: every combination error in _validate names its options and the form to write."""
        cases = (
            (["--identity", "id_mgmt"], "--identity and --management-public-key go together; correct form: "
             "--identity IDENTITY --management-public-key MANAGEMENT_PUBLIC_KEY, or neither"),
            (["--management-public-key", "id_mgmt.pub"], "--identity and --management-public-key go together; "
             "correct form: --identity IDENTITY --management-public-key MANAGEMENT_PUBLIC_KEY, or neither"),
            (["--method", "scp", "--mgmt-server", "192.0.2.10"], "--method scp needs --mgmt-server, --mgmt-user and "
             "--scp-known-hosts; correct form: --method scp --mgmt-server MGMT_SERVER --mgmt-user MGMT_USER "
             "--scp-known-hosts SCP_KNOWN_HOSTS"),
        )
        for argv, line in cases:
            with self.subTest(argv=argv):
                result, text, _stray = self.bad_arguments(argv)
                self.assertEqual(text, f"ERROR: {line}\n")
                self.assertEqual(result, 2)
        result, text, _stray = self.bad_arguments(["--plan", "--upgrade"])          # every problem, in order
        self.assertEqual(text, "ERROR: --upgrade needs --yes; correct form: --upgrade --yes\n"
                               "ERROR: choose --plan or --upgrade, not both; correct form: --plan (precheck only) "
                               "or --upgrade --yes (upgrade)\n")

    def test_the_real_entry_reports_an_unknown_option_on_stderr(self):
        """main() parses before the identity step (I-006); the same lines reach the operator's stderr, exit 2."""
        done = subprocess.run([sys.executable, "-B", str(ENTRY), "--upgrade", "--yes", "--ignore-canary"],
                              capture_output=True, text=True, timeout=60)
        self.assertIn("ERROR: unrecognized arguments: --ignore-canary\n", done.stderr)
        self.assertIn("correct form: --skip-canary (upgrade.py has no --ignore-canary)\n", done.stderr)
        self.assertIn("usage: upgrade.py", done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        self.assertEqual((done.returncode, done.stdout), (2, ""))

    def test_bad_input_opens_no_connection_and_writes_nothing(self):
        """指导 WP-1 4.3: exit code 2, no device connection, no state written (negative control: already so)."""
        made, asked = [], []

        def counting(**kwargs):
            made.append(kwargs)
            return self.ops_factory(**kwargs)
        known_hosts = self.known_hosts.read_bytes()
        project = sorted(path.name for path in self.project.iterdir())
        for extra in (["--ignore-canary"], ["--upgrade"], ["--plan", "--upgrade", "-y"], ["--method", "ftp"],
                      ["--project"], ["--identity", str(self.private)]):
            argv = [item for item in self.common if extra != ["--identity", str(self.private)]
                    or item not in ("--management-public-key", str(self.public))] + extra
            with self.subTest(extra=extra[:1]):
                result, text, _stray = self.bad_arguments(argv, password_reader=lambda prompt: asked.append(prompt),
                                                          ops_factory=counting, link_run=self.ip.run)
                self.assertIn(result, (2, ("SystemExit", 2)), text)
                self.assertEqual((made, asked, self.ip.calls), ([], [], []), "nothing connects or asks")
                self.assertEqual((self.fleet.commands, self.fleet.password_logins, self.fleet.presented_to),
                                 ([], [], []))
                self.assertEqual(sorted(path.name for path in self.project.iterdir()), project, "no run directory")
                self.assertFalse((self.project / "99-output-ib_nvl").exists())
                self.assertEqual(self.known_hosts.read_bytes(), known_hosts)

    def test_the_same_runtime_guard_as_upgrade_py_and_initial_setup(self):
        entry = load_entry()
        import ib_bringup_runtime_guard as guard
        calls = []

        class Busy:
            def __enter__(self):
                calls.append("enter")
                raise guard._InstanceGuardError("ALREADY_RUNNING", "another upgrade is running")

            def __exit__(self, *_exc):
                return False
        original, argv = guard._runtime_instance_guard, sys.argv
        guard._runtime_instance_guard, sys.argv = Busy, ["upgrade.py", "--project", "/nonexistent"]
        try:
            self.assertEqual(entry.main(), 75, "busy guard: nothing starts")
        finally:
            guard._runtime_instance_guard, sys.argv = original, argv
        self.assertEqual(calls, ["enter"])
        self.assertEqual(Path(guard.__file__).resolve(), ROOT / "tools/ib_bringup_runtime_guard.py")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.project = base / "project"
        self.project.mkdir()
        http = base / "http"
        (http / "image").mkdir(parents=True)
        for version in ("25.02.6077", "25.02.7002", "25.02.8008"):
            (http / "image" / f"nvos-amd64-{version}.bin").write_bytes(f"image {version}\n".encode() * 64)
        (self.project / "01-global.yaml").write_text(f"""schema_version: 2
common:
  mgmt:
    http:
      status: enabled
      address: 192.0.2.10
      port: 8088
      http_root: {http}
switches:
- ib:
    version: '25.02.8008'
    upgrade:
      package_dir: {http}
      packages:
        os:
          sub_dir: image
          files:
          - file: nvos-amd64-25.02.6077.bin
          - file: nvos-amd64-25.02.7002.bin
          - file: nvos-amd64-25.02.8008.bin
""")
        self.key = ssh._sdk().ECDSAKey.generate()
        keydir = base / "keys"
        keydir.mkdir(mode=0o700)
        self.private, self.public = keydir / "id_mgmt", keydir / "id_mgmt.pub"
        self.key.write_private_key_file(str(self.private))
        self.private.chmod(0o600)
        self.public.write_text(f"{self.key.get_name()} {self.key.get_base64()} mgmt\n")
        rows, self.switches, pins = [HEADER], [], ""
        for index, (name, version) in enumerate((("sw01", "25.02.7002"), ("sw02", "25.02.7002"),
                                                 ("sw03", "25.02.8008")), 1):
            address, mac = f"192.0.2.{40 + index}", f"02:00:00:00:00:{40 + index:02x}"
            rows.append(",".join([name, "ib", "nvos", address, "24", "192.0.2.1", mac] + ["na"] * 12))
            switch = LocalSwitch(base / "switches", name, address, mac, version, password=SENTINEL)
            self.switches.append(switch)
            host_key = ssh._sdk().ECDSAKey.generate()
            pins += f"{address} {host_key.get_name()} {host_key.get_base64()}\n"
        rows.append(",".join(["sw09", "ib", "nvos", "192.0.2.49", "24", "192.0.2.1", "na"] + ["na"] * 12))
        (self.project / "02-devices_config.csv").write_text("\n".join(rows) + "\n")
        (base / "p2p.csv").write_text("a-node,a-port,z-node,z-port\nsw01,eth0,oob-leaf01,swp1\n"
                                      "sw02,eth0,oob-leaf01,swp2\nsw03,eth0,oob-leaf02,swp1\n")
        self.known_hosts = base / "known_hosts"
        self.known_hosts.write_text(pins)
        self.fleet = SimFleet(self.switches, http, self.key.get_base64())
        self.ip = FakeIp()                                       # one network: eth0 carries the HTTP address
        self.ip.on["eth0"] = ["192.0.2.10"]
        for switch in self.switches:
            self.ip.routes[switch.address] = ("eth0", "192.0.2.10")
        self.common = ["--project", str(self.project), "--p2p", str(base / "p2p.csv"), "--os",
                       "--identity", str(self.private), "--management-public-key", str(self.public),
                       "--known-hosts", str(self.known_hosts), "--server-link", "1G", "--progress-seconds", "1"]

    def entry(self, argv, **kwargs):
        return load_entry().run(argv, link_run=self.ip.run, **kwargs)

    def ops_factory(self, **kwargs):
        return ib.LiveOps(**kwargs, connector=self.fleet.connector_for(kwargs["credentials"]),
                          ping_run=self.fleet.ping_run, tcp_probe=self.fleet.tcp, dir_for=self.fleet.dir_for)

    @staticmethod
    def reader(*answers):
        """password_reader typing `answers` in turn (the last one repeats); records every prompt."""
        asked = []

        def read(prompt):
            asked.append(prompt)
            return answers[min(len(asked), len(answers)) - 1]
        return read, asked

    def untouched(self, before):
        for switch in self.switches:
            self.assertEqual((switch.home / ".ssh/authorized_keys").read_bytes(), before[switch.hostname])
            self.assertEqual([path.name for path in switch.home.iterdir() if path.name.startswith(".ibsw-")], [])
            self.assertIn((switch.state / "version").read_text(), ("25.02.7002", "25.02.8008"))

    def run_dir(self):
        logs = self.project / "99-output-ib_nvl/bringup/xdr-upgrade-logs"
        runs = []
        for path in logs.iterdir():
            if path.name == "canary-routes.jsonl":
                self.assertTrue(path.is_file(), "the declared optional route record must be a file")
            else:
                self.assertTrue(path.is_dir(), "unexpected object in the evidence root")
                runs.append(path)
        self.assertEqual(1, len(runs), "evidence root must contain exactly one run directory")
        [run] = runs
        self.assertTrue((run / "plan.json").is_file(), "the run directory must contain plan.json")
        return run

    def test_fd_plan_real_main_key_refusal_then_one_password_with_normal_summary(self):
        self._fd_plan_one_switch(accept=True)

    def test_fd_plan_real_main_rejected_password_returns_two_without_second_prompt(self):
        self._fd_plan_one_switch(accept=False)

    def test_single_fd_target_defaults_to_read_only_plan(self):
        self._fd_plan_one_switch(accept=True, implicit_plan=True)

    def test_single_fd_plan_uses_the_active_project(self):
        self._fd_plan_one_switch(accept=True, active_project=True)

    def test_fd_scp_plan_does_not_require_or_use_a_server_password(self):
        self._fd_plan_one_switch(accept=True, scp=True)

    def test_fd_default_selection_plans_both_devices_and_only_uses_password_after_key_refusal(self):
        self._fd_two_switches("default-plan")

    def test_fd_explicit_two_switch_upgrade_reaches_both_targets_and_preserves_other_versions(self):
        self._fd_two_switches("selected-upgrade")

    def test_fd_first_refusal_stops_not_yet_started_selected_switch(self):
        self._fd_two_switches("refused")

    def test_fd_confirmed_push_upgrade_uses_original_transport_and_only_selected_devices(self):
        self._fd_two_switches("selected-upgrade", push=True)

    def test_fd_confirmed_push_rejected_password_does_not_send_or_change_targets(self):
        self._fd_two_switches("refused", push=True)

    def _fd_two_switches(self, scenario, *, push=False):
        import json
        import os
        import secrets
        import threading
        from unittest import mock
        from tools import credentials_fd
        import ib_bringup_runtime_guard as guard

        first, second, other = self.switches
        secret = secrets.token_hex(24)
        first.login_password = secrets.token_hex(24) if scenario == "refused" else secret
        second.login_password = secret
        untouched_version = (other.state / "version").read_text()
        if push:
            def device_files(switch):
                return {p.relative_to(switch.home): p.read_bytes() for p in switch.home.rglob("*") if p.is_file()}
            original_files = [device_files(switch) for switch in self.switches]
        if scenario == "default-plan":
            inventory = self.project / "02-devices_config.csv"
            rows = inventory.read_text().splitlines()
            inventory.write_text("\n".join([rows[0], *(r for r in rows[1:] if r.split(",")[0] in ("sw01", "sw02"))]) + "\n")
            with (first.home / ".ssh/authorized_keys").open("a") as keys:
                keys.write(self.public.read_text())
        selectors = [] if scenario == "default-plan" else ["--devices", "sw01,sw02", "--upgrade", "--yes"]
        if push:
            selectors.append("--push")
        if scenario == "refused":
            selectors += ["--check-workers", "1"]  # distinguish queued from already-running work
        entry = load_entry()
        reader, writer = os.pipe()
        original = os.fstat(reader)
        os.set_inheritable(reader, True)
        def same_pipe():
            try:
                return os.path.samestat(os.fstat(reader), original)
            except OSError:
                return False
        self.addCleanup(lambda: os.close(reader) if same_pipe() else None)
        with os.fdopen(writer, "wb") as stream:
            stream.write(json.dumps({"switch_password": secret}).encode())
        attempts, reads = [], []
        connect0, read0, run0 = self.fleet.connector, credentials_fd.read_credentials, entry.run
        def connect(device, method, **kwargs):
            self.assertFalse(same_pipe(), "no fleet worker may inherit custody of the input pipe")
            attempts.append((device.hostname, method))
            return connect0(device, method, **kwargs)
        def read(fd, **kwargs):
            reads.append((fd == reader, os.get_inheritable(fd), threading.current_thread() is threading.main_thread()))
            return read0(fd, **kwargs)
        out, data = io.StringIO(), io.StringIO()
        def run():
            return run0(sys.argv[1:], out=out, stdout=data, ops_factory=self.ops_factory, link_run=self.ip.run,
                        timings=FAST, password_reader=lambda _: self.fail("FD batch prompted"))
        argv = [str(ENTRY), *self.common, *selectors, "--json", "--credentials-fd", str(reader)]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(entry, "run", side_effect=run), \
                mock.patch.object(guard, "_RUNTIME_GUARD_PATH", Path(self.tmp.name) / "guard"), \
                mock.patch.object(self.fleet, "connector", side_effect=connect), \
                mock.patch.object(credentials_fd, "read_credentials", side_effect=read), contextlib.redirect_stderr(out):
            rc = entry.main()
        self.assertEqual({"default-plan": 3, "selected-upgrade": 0, "refused": 2}[scenario], rc)
        self.assertEqual(reads, [(True, False, True)])
        self.assertFalse(same_pipe())
        report = json.loads(data.getvalue())
        rows = {r["hostname"]: (r["category"], r["reason"]) for r in report["devices"]}
        self.assertEqual(set(rows), {"sw01", "sw02"})
        self.assertEqual((other.state / "version").read_text(), untouched_version)
        if scenario == "refused":
            self.assertEqual(attempts, [("sw01", "key"), ("sw01", "password")])
            self.assertEqual(rows, {"sw01": ("FAILED", "PASSWORD_REJECTED"), "sw02": ("SKIPPED", "PASSWORD_REJECTED_HOLD")})
        elif scenario == "default-plan":
            self.assertEqual(self.fleet.password_logins, [("sw02", True)])
            self.assertEqual(set(rows.values()), {("NOT_EXECUTED", "PLAN_ONLY")})
        else:
            self.assertEqual(set(self.fleet.password_logins), {("sw01", True), ("sw02", True)})
            self.assertEqual({category for category, reason in rows.values()}, {"UPGRADED"})
        version = "25.02.8008" if scenario == "selected-upgrade" else "25.02.7002"
        self.assertEqual([(s.state / "version").read_text() for s in (first, second)], [version, version])
        if push:
            self.assertEqual("push", self.plan_json()["method"])
            self.assertEqual(device_files(other), original_files[2], "unselected switch received nothing")
            if scenario == "refused":
                self.assertEqual({"server": 0, "switches": 0}, report["push"])
                self.assertEqual([device_files(first), device_files(second)], original_files[:2])
                self.assertFalse(self.fleet.contexts, "no fetch/forward command after password refusal")
            else:
                self.assertGreaterEqual(report["push"]["server"], 1, "at least one actual local server push")
                for name in ("sw01", "sw02"):
                    logins = [method for host, method in attempts if host == name]
                    self.assertEqual(["key", "password"], logins[:2])
        self.assertFalse(secret in out.getvalue() + data.getvalue())
        for path in self.run_dir().rglob("*"):
            if path.is_file():
                self.assertFalse(secret.encode() in path.read_bytes(), "credential appeared in batch evidence")

    def _scp_pull_arguments(self):
        server_pins = Path(self.tmp.name) / "scp-known-hosts"
        key = self.fleet.host_key("package-server")
        server_pins.write_text("192.0.2.10 " + key.get_name() + " " + key.get_base64() + "\n")
        return ["--method", "scp", "--mgmt-server", "192.0.2.10", "--mgmt-user", "package-user",
                "--scp-known-hosts", str(server_pins)]

    def test_fd_push_plan_records_push_without_upload_or_device_write(self):
        self._fd_plan_one_switch(accept=True, push=True)

    def test_fd_push_plan_rejected_switch_password_stops_without_retry(self):
        self._fd_plan_one_switch(accept=False, push=True)

    def _fd_plan_one_switch(self, *, accept, implicit_plan=False, active_project=False, scp=False, push=False):
        import json, os, secrets, stat
        from unittest import mock
        import ib_bringup_runtime_guard as guard

        self.assertFalse(sys.stdin.isatty(), "run in the same non-interactive mode as bringup")
        entry = load_entry()
        secret = secrets.token_hex(24)
        self.switches[0].login_password = secret if accept else secrets.token_hex(24)
        keyfile = self.switches[0].home / ".ssh/authorized_keys"
        initial = keyfile.read_bytes()
        if push:
            def simulated_state():
                return [{p.relative_to(s.home):p.read_bytes() for p in s.home.rglob("*") if p.is_file()}
                        for s in self.switches], [(s.state/"version").read_bytes() for s in self.switches]
            device_before=simulated_state()
        trace = []
        original_connect = self.fleet.connector
        def connect(device, method, **kwargs):
            trace.append((device.hostname, method))
            return original_connect(device, method, **kwargs)

        original_run = entry.run
        out, data = io.StringIO(), io.StringIO()
        def original_with_public_transport(**kwargs):
            return original_run(sys.argv[1:], out=out, stdout=data, ops_factory=self.ops_factory,
                                link_run=self.ip.run, password_reader=lambda _: self.fail("FD prompted"), **kwargs)
        fd, write = os.pipe()
        pipe = os.fstat(fd)
        with os.fdopen(write, "wb") as stream:
            stream.write(json.dumps({"switch_password":secret}).encode())
        common = list(self.common)
        repo = entry.REPOSITORY
        if active_project:
            repo = Path(self.tmp.name) / "private-repo"
            day0 = repo / "DAY0-Prepare"
            day0.mkdir(parents=True)
            self.project = self.project.rename(day0 / "active-example")
            (day0 / "activate-project").symlink_to("active-example")
            self.assertEqual(common[0], "--project")
            common = common[2:]
        argv=[str(ENTRY), *common, *(self._scp_pull_arguments() if scp else []), *([] if implicit_plan else ["--plan"]),
              *(["--push"] if push else []),"--devices", "sw01", "--json", "--credentials-fd", str(fd)]
        try:
            with mock.patch.object(entry, "REPOSITORY", repo), mock.patch.object(sys,"argv",argv), \
                    mock.patch.object(entry,"run",side_effect=original_with_public_transport), \
                    mock.patch.object(self.fleet,"connector",side_effect=connect), \
                    mock.patch.object(guard,"_RUNTIME_GUARD_PATH",Path(self.tmp.name)/"guard"), \
                    contextlib.redirect_stderr(out):
                rc=entry.main()
            self.assertEqual(3 if accept else 2,rc,"normal PLAN_ONLY or the original credential rejection")
            self.assertEqual([("sw01","key"),("sw01","password")],trace[:2])
            self.assertEqual([("sw01",accept)],self.fleet.password_logins)
            report=json.loads(data.getvalue())
            if scp or push:
                self.assertFalse(self.fleet.contexts, "a plan must not transfer packages")
            if push:
                self.assertEqual(self.plan_json()["method"],"push")
                self.assertEqual(simulated_state(),device_before, "a push plan must not mutate any simulated switch")
            self.assertEqual([("sw01","NOT_EXECUTED" if accept else "FAILED","PLAN_ONLY" if accept else "PASSWORD_REJECTED")],
                             [(r["hostname"],r["category"],r["reason"]) for r in report["devices"]])
            self.assertEqual(initial,keyfile.read_bytes())
            self.assertFalse(secret in out.getvalue()+data.getvalue(), "secret appeared in output")
            for artifact in self.project.rglob("*.json"):
                self.assertFalse(secret.encode() in artifact.read_bytes(), "credential appeared in evidence")
            try:
                after=os.fstat(fd)
            except OSError:
                pass
            else:
                self.assertFalse(stat.S_ISFIFO(after.st_mode) and os.path.samestat(after,pipe))
        finally:
            try:
                if os.path.samestat(os.fstat(fd),pipe):os.close(fd)
            except OSError:
                pass

    def test_plan_reads_only_and_reports_every_switch(self):
        for switch in self.switches:
            keys = switch.home / ".ssh/authorized_keys"
            keys.write_text(keys.read_text() + f"{self.key.get_name()} {self.key.get_base64()} mgmt\n")
        before = {switch.hostname: (switch.home / ".ssh/authorized_keys").read_bytes() for switch in self.switches}
        out = io.StringIO()
        asked = []
        code = self.entry(self.common, out=out, password_reader=lambda prompt: asked.append(prompt) or SENTINEL,
                                ops_factory=self.ops_factory)
        text = out.getvalue()
        self.assertEqual(code, 3, text)
        self.assertEqual(asked, [], "--plan asks no password unless --password")
        self.assertIn("[LINK] egress=- speed=1G source=override → relay", text)
        self.assertIn("[GROUPS] oob-leaf01 2 · oob-leaf02 1", text)
        self.assertIn("[PREFLIGHT PROGRESS]", text)
        self.assertRegex(text, r"NOT_EXECUTED \(2\)[^\n]*\n  sw01  PLAN_ONLY\n  sw02  PLAN_ONLY")
        self.assertRegex(text, r"AT_TARGET \(1\)[^\n]*\n  sw03")
        self.assertRegex(text, r"SKIPPED \(1\)[^\n]*\n  sw09  ETH0_MAC_MISSING")
        for switch in self.switches:
            self.assertEqual((switch.home / ".ssh/authorized_keys").read_bytes(), before[switch.hostname])
            self.assertEqual([path.name for path in switch.home.iterdir() if path.name.startswith(".ibsw-")], [])
        self.assertTrue((self.run_dir() / "plan.json").is_file())

    def test_fd_upgrade_yes_http_single_simulated_switch_reaches_target(self):
        self._single_fd_upgrade("http")

    def test_fd_scp_switch_login_and_server_pull_use_distinct_answers(self):
        self._single_fd_upgrade("scp")

    def test_fd_scp_refused_server_answer_returns_two_without_a_second_prompt(self):
        self._single_fd_upgrade("scp", reject=True)

    def test_fd_scp_correct_login_but_source_read_denied_is_incomplete(self):
        self._single_fd_upgrade("scp", source_denied=True)

    def test_prompted_scp_source_read_denied_still_exits_three(self):
        self._single_fd_upgrade("scp", source_denied=True, prompted=True)

    def test_prompted_scp_login_refusal_still_exits_three(self):
        self._single_fd_upgrade("scp", reject=True, prompted=True)

    def test_direct_scp_does_not_use_or_expose_either_jump_password(self):
        # Direct login only, not evidence that the upgrader traverses a jump.
        self._single_fd_upgrade("scp", extra_hops=True)

    def _single_fd_upgrade(self, method, *, reject=False, source_denied=False, prompted=False, extra_hops=False):
        import json, os, secrets
        import hashlib
        from unittest import mock
        import ib_bringup_runtime_guard as guard
        from tools import credentials_fd

        self.assertFalse(sys.stdin.isatty(), "the bringup caller has no TTY")
        target, *others = self.switches
        self.assertEqual((target.hostname, (target.state / "version").read_text()), ("sw01", "25.02.7002"))
        other_versions = [(s.state / "version").read_bytes() for s in others]
        secret = secrets.token_hex(24)
        pull = secrets.token_hex(24)
        hops = {name: secrets.token_hex(24) for name in ("jump-a", "jump-b")} if extra_hops else {}
        canaries = (secret, pull, *hops.values())
        self.assertEqual(len(canaries), len(set(canaries)))
        target.login_password = secret
        transport = ["--method", "http"]
        if method == "scp":
            expected = secrets.token_hex(24) if reject else pull
            target.scp_reply_sha256 = hashlib.sha256(expected.encode()).hexdigest()
            if source_denied:
                (target.state / "deny-source-read").touch()
            transport = self._scp_pull_arguments()
        entry = load_entry()
        original_run, original_connect = entry.run, self.fleet.connector
        out, data, trace = io.StringIO(), io.StringIO(), []

        def run_simulated():
            return original_run(sys.argv[1:], out=out, stdout=data, link_run=self.ip.run,
                                ops_factory=self.ops_factory, timings=FAST,
                                password_reader=answer)

        def answer(prompt):
            if not prompted:
                self.fail("FD upgrade prompted")
            return {
                "Switch password: ": secret,
                "Password for the ztp-server scp account: ": pull,
            }[prompt]

        def connect(device, method, **kwargs):
            trace.append((device.hostname, method))
            return original_connect(device, method, **kwargs)

        fd, write = os.pipe()
        pipe = os.fstat(fd)
        try:
            with os.fdopen(write, "wb") as stream:
                payload = {"switch_password": secret}
                if method == "scp":
                    payload["scp_password"] = pull
                if extra_hops:
                    payload["jump_passwords"] = hops
                stream.write(json.dumps(payload).encode())
            argv = [str(ENTRY), *self.common, "--upgrade", "--yes", *transport, "--devices", "sw01",
                    "--json", "--credentials-fd", str(fd)]
            if prompted:
                del argv[-2:]
            original_process = subprocess.run
            child_exposures = []
            def observe_process(command, *args, **kwargs):
                words = [command] if isinstance(command, (str, bytes)) else command
                environment = kwargs.get("env")
                fields = [*words, *(os.environ if environment is None else environment).values()]
                child_exposures.append(any(value in os.fsdecode(field) for field in fields
                                           for value in canaries))
                return original_process(command, *args, **kwargs)
            with mock.patch.object(sys, "argv", argv), mock.patch.object(entry, "run", side_effect=run_simulated), \
                    mock.patch.object(self.fleet, "connector", side_effect=connect), \
                    mock.patch.object(subprocess, "run", side_effect=observe_process), \
                    mock.patch.object(credentials_fd, "read_credentials", wraps=credentials_fd.read_credentials) as fd_read, \
                    mock.patch.object(guard, "_RUNTIME_GUARD_PATH", Path(self.tmp.name) / "guard"), \
                    contextlib.redirect_stderr(out):
                rc = run_simulated() if prompted else entry.main()
            self.assertTrue(child_exposures and not any(child_exposures),
                            "switch or SCP credential was present in a child argument or environment")
            expected_exit = 3 if source_denied or (prompted and reject) else (2 if reject else 0)
            self.assertEqual(rc, expected_exit, "only an FD authentication refusal is an input error")
            if not prompted:
                self.assertEqual(trace[:2], [("sw01", "key"), ("sw01", "password")])
            self.assertEqual({host for host, _method in trace}, {"sw01"})
            if method == "http":
                fd_read.assert_called_once_with(fd, required=("switch_password",), optional=("jump_passwords", "scp_password"))
            else:
                self.assertEqual(fd_read.call_count, 0 if prompted else 1)
                pulls = [c for c in self.fleet.contexts if c.get("method") == "scp"]
                self.assertTrue(pulls and all(c.get("password") == pull and c["user"] == "package-user"
                                               and c["host"] == "192.0.2.10" for c in pulls),
                                "the SCP server must receive only its own answer")
                if reject or source_denied:
                    self.assertEqual(len(pulls), 1)
                if extra_hops:
                    self.assertFalse(any(v in json.dumps(c) for c in self.fleet.contexts for v in hops.values()),
                                     "jump password forwarded to direct receiver")
            # The fallback and later recovery-access checks reuse the one FD credential.
            # SimFleet authenticates each connection against the switch's generated secret.
            self.assertEqual(self.fleet.password_logins[0], ("sw01", True))
            self.assertEqual(set(self.fleet.password_logins), {("sw01", True)})
            rows = json.loads(data.getvalue())["devices"]
            self.assertEqual([(d["hostname"], d["category"]) for d in rows],
                             [("sw01", "FAILED" if reject or source_denied else "UPGRADED")])
            if reject:
                self.assertEqual(rows[0]["reason"], "DISTRIBUTION_SOURCE_AUTH_FAILED")
            if source_denied:
                self.assertEqual(rows[0]["reason"], "DISTRIBUTION_SOURCE_READ_DENIED")
            self.assertEqual((target.state / "version").read_text(), "25.02.7002" if reject or source_denied else "25.02.8008")
            self.assertEqual(other_versions, [(s.state / "version").read_bytes() for s in others])
            self.assertFalse(any(value in out.getvalue() + data.getvalue() for value in canaries), "credential appeared in output")
            for path in self.run_dir().parent.rglob("*"):
                if path.is_file():
                    self.assertFalse(any(value.encode() in path.read_bytes() for value in canaries), "credential appeared in run evidence")
        finally:
            try:
                still_owned = os.path.samestat(os.fstat(fd), pipe)
            except OSError:
                still_owned = False
            if still_owned:
                os.close(fd)

    def test_upgrade_through_the_entry(self):
        out = io.StringIO()
        code = self.entry(self.common + ["--upgrade", "-y"], out=out, password_reader=lambda prompt: SENTINEL,
                                ops_factory=self.ops_factory, timings=FAST)
        text = out.getvalue()
        self.assertRegex(text, r"UPGRADED \(2\)[^\n]*\n  sw01\n  sw02", text)
        self.assertEqual(code, 3, "sw09's inventory row is invalid, so the run is incomplete")
        for switch in self.switches:
            self.assertEqual((switch.state / "version").read_text(), "25.02.8008")
        for path in self.run_dir().parent.rglob("*"):
            if path.is_file():
                self.assertNotIn(SENTINEL.encode(), path.read_bytes(), path)

    def test_the_summary_lists_an_at_target_switch_whose_key_was_rejected(self):
        """O3 2026-10-24: sw03 needs nothing, so no access bootstrap adds the key; the summary says so and how."""
        sw03_keys = (self.switches[2].home / ".ssh/authorized_keys").read_bytes()
        out = io.StringIO()
        code = self.entry(self.common + ["--upgrade", "-y"], out=out, password_reader=lambda prompt: SENTINEL,
                                ops_factory=self.ops_factory, timings=FAST)
        text = out.getvalue()
        self.assertEqual(code, 3, text)
        section = text.split("MANAGEMENT KEY REJECTED", 1)[1]
        self.assertIn("key was not changed", section)
        self.assertIn(f"sw03  ssh-copy-id -i {self.public} admin@192.0.2.43", section)
        self.assertEqual((self.switches[2].home / ".ssh/authorized_keys").read_bytes(), sw03_keys, "report only")
        self.assertFalse(self.switches[2].key_allowed(self.key.get_base64()))

    def test_plan_without_a_password_says_the_password_was_not_tried(self):
        out = io.StringIO()
        code = self.entry(self.common, out=out, password_reader=lambda prompt: SENTINEL,
                                ops_factory=self.ops_factory)
        text = out.getvalue()
        self.assertEqual(code, 3, text)
        section = text.split("MANAGEMENT KEY REJECTED", 1)[1]
        self.assertIn("password was not tried", section)
        for name in ("sw01", "sw02", "sw03"):
            self.assertIn(f"  {name}", section)

    # ------------------------------------------------------------ G3/G4 (v3.1.9 A6P; 问题文件 §40.1; 指导 WP-3 :246)
    def test_plan_json_prints_the_run_report_on_stdout_and_the_summary_stays_on_stderr(self):
        """问题文件 §40.1 G3「`--plan`/汇总缺每台每组件 current→target、组件结果、canary 状态；无 `--json`」; 指导 :246
        「G3 每台每组件四列与 `--json`」, :247「`--json` 结构」: --json prints the run report (run-report.json) on stdout and
        nothing else there; the summary still goes to `out`; the exit code is the same as without it."""
        import json
        for switch in self.switches:
            keys = switch.home / ".ssh/authorized_keys"
            keys.write_text(keys.read_text() + f"{self.key.get_name()} {self.key.get_base64()} mgmt\n")
        out, stdout = io.StringIO(), io.StringIO()
        code = self.entry(self.common + ["--json"], out=out, stdout=stdout, password_reader=lambda prompt: SENTINEL,
                          ops_factory=self.ops_factory)
        text = out.getvalue()
        self.assertNotIn("unrecognized arguments", text, "--json is an option of upgrade.py")
        self.assertEqual(code, 3, text)
        self.assertRegex(text, r"NOT_EXECUTED \(2\)[^\n]*\n  sw01  PLAN_ONLY\n  sw02  PLAN_ONLY", "summary unchanged")
        self.assertTrue(stdout.getvalue().strip(), "the report goes to stdout")
        report = json.loads(stdout.getvalue())
        self.assertEqual(report, json.loads((self.run_dir() / "run-report.json").read_text()))
        rows = {row["hostname"]: row for row in report["devices"]}
        for name, result in (("sw01", "NOT_EXECUTED"), ("sw02", "NOT_EXECUTED"), ("sw03", "AT_TARGET")):
            [component] = rows[name]["components"]
            self.assertEqual((component["component"], component["result"], component["canary"]), ("os", result, None))
            self.assertIn("25.02.8008", str(component["target"]))
        self.assertIn("25.02.7002", str(rows["sw01"]["components"][0]["current"]))
        self.assertEqual(report["health"]["counts"], dict(PASS=3, FAIL=0, UNAVAILABLE=0, NOT_CHECKED=1),
                         "sw09's inventory row is never checked")
        self.assertIn("HEALTH (precheck): PASS=3 NOT_CHECKED=1\n", text)

    def test_plan_json_leaves_nothing_but_the_report_on_the_real_stdout(self):
        """319-A6P independent review B1 (brief 319-A6「在途包」, 交界补做): 指导 :246-247 「--json 结构」 and the A6P
        README 「--json 另把 run-report.json 的全文打印到标准输出（汇总仍在标准错误）」 hold for the process stdout itself:
        with no stdout= seam the run writes through sys.stdout, captured here with contextlib.redirect_stdout; it must
        parse as one JSON document equal to run-report.json, with nothing else before or after it."""
        import contextlib
        import json
        for switch in self.switches:
            keys = switch.home / ".ssh/authorized_keys"
            keys.write_text(keys.read_text() + f"{self.key.get_name()} {self.key.get_base64()} mgmt\n")
        out, real = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(real):
            code = self.entry(self.common + ["--json"], out=out, password_reader=lambda prompt: SENTINEL,
                              ops_factory=self.ops_factory)
        self.assertEqual(code, 3, out.getvalue())
        text = real.getvalue()
        self.assertEqual(json.loads(text), json.loads((self.run_dir() / "run-report.json").read_text()))
        self.assertEqual(text.strip()[0] + text.strip()[-1], "{}", "nothing but the JSON document on stdout")
        self.assertEqual(text, text.strip() + "\n")

    def test_json_is_refused_with_refresh_host_key(self):
        """A6P decision (待决点): refresh-only writes no run report, so --json with --refresh-host-key is exit 2 before
        anything connects, like --plan with it (D9-1 (a))."""
        out = io.StringIO()
        self.assertEqual(load_entry().run(["--refresh-host-key", "sw03", "--json"], out=out), 2)
        self.assertIn("--refresh-host-key and --json cannot be used together", out.getvalue())

    def test_interactive_upgrade_already_at_target_with_management_key_needs_no_password(self):
        """L1 §2.1: all selected keys work. No update is needed, so the G6 pre-write check is not due."""
        import json
        switch = self.switches[2]
        self.assertEqual(switch.hostname, "sw03")
        self.assertEqual((switch.state / "version").read_text(), "25.02.8008")
        keys = switch.home / ".ssh/authorized_keys"
        with keys.open("a") as handle:
            handle.write(self.public.read_text())
        before = keys.read_bytes()
        out = io.StringIO()
        read, asked = self.reader(SENTINEL)
        rc = self.entry(self.common + ["--devices", "sw03", "--upgrade", "-y"], out=out,
                        password_reader=read, ops_factory=self.ops_factory, timings=FAST)
        self.assertEqual(asked, [], "a selected, keyed, at-target device never needs the switch password")
        self.assertEqual(self.fleet.password_logins, [])
        self.assertEqual(rc, 0, out.getvalue())
        report = json.loads((self.run_dir() / "run-report.json").read_text())
        self.assertEqual([(row["hostname"], row["category"]) for row in report["devices"]], [("sw03", "AT_TARGET")])
        self.assertEqual(keys.read_bytes(), before)
        self.assertFalse(any(path.name.startswith(".ibsw-") for path in switch.home.iterdir()))
        self.assertEqual((switch.state / "version").read_text(), "25.02.8008")

    def test_interactive_two_keyed_at_target_switches_each_run_one_full_precheck(self):
        """Both switches are already current: one full precheck each, no dispatch-time recheck is due."""
        import json
        a, _, b = self.switches
        self.assertEqual((a.hostname, b.hostname), ("sw01", "sw03"))
        (a.state / "version").write_text("25.02.8008\n")
        for switch in (a, b):
            with (switch.home / ".ssh/authorized_keys").open("a") as keys:
                keys.write(self.public.read_text())
        out = io.StringIO()
        read, asked = self.reader(SENTINEL)
        rc = self.entry(self.common + ["--devices", "sw01,sw03", "--upgrade", "-y"], out=out,
                        password_reader=read, ops_factory=self.ops_factory, timings=FAST)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertEqual(asked, [])
        self.assertEqual(self.fleet.password_logins, [])
        report = json.loads((self.run_dir() / "run-report.json").read_text())
        self.assertCountEqual([(d["hostname"], d["category"]) for d in report["devices"]],
                              [("sw01", "AT_TARGET"), ("sw03", "AT_TARGET")])
        # SimFleet records the executed command, not a call to a Python implementation helper.
        # Count only the full fact query; do not restrict lightweight login or actual dispatch verification.
        checks = [(host, auth) for host, auth, command in self.fleet.commands
                  if command.startswith("/bin/bash -s -- precheck ")]
        self.assertCountEqual(checks, [("sw01", "key"), ("sw03", "key")])

    # ------------------------------------------------------------ mistyped password (field 2026-10-24)
    def test_interactive_mixed_key_fleet_shares_one_answer_only_after_key_refusal(self):
        self._interactive_http_credential_timing(writer_key=False)

    def test_interactive_keyed_fleet_needing_an_update_still_checks_recovery_password(self):
        self._interactive_http_credential_timing(writer_key=True)

    def _interactive_http_credential_timing(self, *, writer_key):
        import json
        from unittest import mock

        writer, untouched, current = self.switches
        self.assertEqual([s.hostname for s in self.switches], ["sw01", "sw02", "sw03"])
        for switch in ([current, writer] if writer_key else [current]):
            with (switch.home / ".ssh/authorized_keys").open("a") as handle:
                handle.write(self.public.read_text())
        current_keys = (current.home / ".ssh/authorized_keys").read_bytes()
        history, observed, at_prompt = [], [], []
        connect = self.fleet.connector
        original_facts_from = ib.facts_from

        def traced(device, method, **kwargs):
            try:
                result = connect(device, method, **kwargs)
            except ssh.SshError as exc:
                history.append((device.hostname, method, exc.code))
                raise
            history.append((device.hostname, method, "accepted"))
            return result

        def observe_facts(items, device):
            facts = original_facts_from(items, device)
            observed.append((device.hostname, facts.os_version))
            return facts

        def read(prompt):
            at_prompt.append((prompt, tuple(history), tuple(observed)))
            return SENTINEL

        out = io.StringIO()
        with mock.patch.object(self.fleet, "connector", side_effect=traced), \
                mock.patch.object(ib, "facts_from", new=observe_facts):
            rc = self.entry(self.common + ["--devices", "sw01,sw03", "--upgrade", "-y"], out=out,
                            password_reader=read, ops_factory=self.ops_factory, timings=FAST)
        self.assertEqual([prompt for prompt, _, _ in at_prompt], ["Switch password: "])
        _, earlier_logins, earlier_facts = at_prompt[0]
        self.assertIn(("sw01", "key", "accepted" if writer_key else "AUTH_REJECTED"), earlier_logins)
        self.assertFalse(any(method == "password" for _, method, _ in earlier_logins))
        if writer_key:
            self.assertIn(("sw01", "25.02.7002"), earlier_facts,
                          "the original precheck parsed the selected writer's actual OS before the recovery prompt")
        self.assertEqual(rc, 0, out.getvalue())
        report = json.loads((self.run_dir() / "run-report.json").read_text())
        self.assertEqual({r["hostname"]: r["category"] for r in report["devices"]},
                         {"sw01": "UPGRADED", "sw03": "AT_TARGET"})
        self.assertIn(("sw01", True), self.fleet.password_logins)
        self.assertEqual((writer.state / "version").read_text(), "25.02.8008")
        self.assertEqual((untouched.state / "version").read_text(), "25.02.7002")
        self.assertEqual((current.home / ".ssh/authorized_keys").read_bytes(), current_keys)

    def test_a_refused_password_is_asked_again_before_the_fan_out(self):
        read, asked = self.reader(TYPO, SENTINEL)
        out = io.StringIO()
        code = self.entry(self.common + ["--upgrade", "-y"], out=out, password_reader=read,
                                ops_factory=self.ops_factory, timings=FAST)
        text = out.getvalue()
        self.assertEqual(asked, ["Switch password: "] * 2, text)
        self.assertIn("Attempt 2/3", text)
        self.assertEqual(self.fleet.password_logins[0], ("sw01", False), "checked on the first selected switch")
        self.assertEqual([login for login in self.fleet.password_logins if not login[1]], [("sw01", False)],
                         "the mistyped password was tried once, on one switch")
        self.assertRegex(text, r"UPGRADED \(2\)[^\n]*\n  sw01\n  sw02", text)
        self.assertEqual(code, 3, "sw09's inventory row is invalid, so the run is incomplete")
        for path in self.run_dir().parent.rglob("*"):
            if path.is_file():
                self.assertNotIn(SENTINEL.encode(), path.read_bytes(), path)
                self.assertNotIn(TYPO.encode(), path.read_bytes(), path)

    def test_parallel_key_refusals_retry_on_first_selected_switch_needing_password(self):
        """A faster later device does not receive the typo; an earlier keyed, current device needs no password."""
        from threading import Event

        a, b, keyed = self.switches
        self.assertEqual((a.hostname, b.hostname, keyed.hostname), ("sw01", "sw02", "sw03"))
        for switch in (a, b):
            (switch.state / "version").write_text("25.02.8008")
        with (keyed.home / ".ssh/authorized_keys").open("a") as keys:
            keys.write(self.public.read_text())
        before = {s.hostname: (s.home / ".ssh/authorized_keys").read_bytes() for s in self.switches}
        inventory = self.project / "02-devices_config.csv"
        header, *rows = inventory.read_text().splitlines()
        inventory.write_text("\n".join([header, *sorted(rows, key=lambda row: not row.startswith("sw03,"))]) + "\n")

        b_refused, arrived = Event(), []
        original = self.fleet.connector
        def connect(device, method, **kwargs):
            if method == "key" and device.hostname == "sw01":
                # A bound for a broken fixture, not a product latency assertion. No dependence on the prompt.
                self.assertTrue(b_refused.wait(30), "the later worker never reached its key-only result")
            try:
                return original(device, method, **kwargs)
            except ssh.SshError as error:
                if method == "key" and error.code == "AUTH_REJECTED" and device.hostname in ("sw01", "sw02"):
                    arrived.append(device.hostname)
                    if device.hostname == "sw02":
                        b_refused.set()
                raise
        self.fleet.connector = connect
        read, asked = self.reader(TYPO, SENTINEL)
        out = io.StringIO()
        rc = self.entry(self.common + ["--upgrade", "-y", "--devices", "sw03,sw01,sw02"], out=out,
                        password_reader=read, ops_factory=self.ops_factory, timings=FAST)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertLess(arrived.index("sw02"), arrived.index("sw01"))
        self.assertEqual(asked, ["Switch password: "] * 2)
        self.assertEqual(self.fleet.password_logins[:2], [("sw01", False), ("sw01", True)])
        self.assertEqual([host for host, ok in self.fleet.password_logins if not ok], ["sw01"])
        self.assertNotIn("sw03", [host for host, _ in self.fleet.password_logins])
        self.untouched(before)

    def test_the_third_refusal_exits_without_touching_a_switch(self):
        before = {switch.hostname: (switch.home / ".ssh/authorized_keys").read_bytes() for switch in self.switches}
        read, asked = self.reader(TYPO)
        out = io.StringIO()
        code = self.entry(self.common + ["--upgrade", "-y"], out=out, password_reader=read,
                                ops_factory=self.ops_factory, timings=FAST)
        text = out.getvalue()
        self.assertEqual(asked, ["Switch password: "] * 3, text)
        self.assertEqual(self.fleet.password_logins, [("sw01", False)] * 3, "three attempts, one switch, nothing else")
        self.assertEqual(self.fleet.commands, [], "no command ran on any switch")
        self.assertIn("nothing was changed", text)
        self.assertNotEqual(code, 0)
        self.assertEqual(code, 2)
        self.untouched(before)

    def test_switches_not_answering_are_skipped_for_the_password_check(self):
        first = self.switches[0].address
        read, asked = self.reader(TYPO, SENTINEL)
        out = io.StringIO()

        def factory(**kwargs):
            ops = self.ops_factory(**kwargs)
            ops.tcp_probe = lambda address: address != first and self.fleet.tcp(address)
            return ops
        code = self.entry(self.common + ["--plan", "--password"], out=out, password_reader=read,
                                ops_factory=factory)
        text = out.getvalue()
        self.assertEqual(asked, ["Switch password: "] * 2, text)
        self.assertEqual(self.fleet.password_logins[:2], [("sw02", False), ("sw02", True)],
                         "sw01 does not answer TCP/22, so sw02 is the first one checked")
        self.assertTrue(all(accepted for _host, accepted in self.fleet.password_logins[2:]))
        self.assertEqual(code, 3, text)

    def test_when_no_switch_answers_the_run_continues_and_reports_them(self):
        before = {switch.hostname: (switch.home / ".ssh/authorized_keys").read_bytes() for switch in self.switches}
        read, asked = self.reader(TYPO)
        out = io.StringIO()

        def factory(**kwargs):
            ops = self.ops_factory(**kwargs)
            ops.tcp_probe = lambda address: False

            def unreachable(device, method):
                raise ssh.SshError("CONNECT_FAILED")
            ops.connector = unreachable
            return ops
        code = self.entry(self.common + ["--plan", "--password"], out=out, password_reader=read,
                                ops_factory=factory)
        text = out.getvalue()
        self.assertEqual(asked, ["Switch password: "], "nothing answered, so nothing refused the password")
        self.assertEqual(self.fleet.password_logins, [])
        for name in ("sw01", "sw02", "sw03"):
            self.assertRegex(text, rf"SKIPPED \(4\)[^\n]*\n(?:  [^\n]*\n)*  {name}  UNREACHABLE_CONNECT_FAILED")
        self.assertEqual(code, 3, text)
        self.untouched(before)


    # ------------------------------------------------------------ --push (owner 11-20 第7条; 指导 8.25.5)
    def plan_json(self):
        import json
        return json.loads((self.run_dir() / "plan.json").read_text())

    def test_push_needs_no_scp_arguments_and_records_push(self):
        out = io.StringIO()
        code = self.entry(self.common + ["--push"], out=out, password_reader=lambda prompt: SENTINEL,
                          ops_factory=self.ops_factory)
        text = out.getvalue()
        self.assertEqual(code, 3, text)
        self.assertNotIn("--method scp needs", text)
        self.assertNotIn("--method ignored", text)
        self.assertEqual(self.plan_json()["method"], "push")

    def test_push_with_method_says_the_method_is_ignored_after_the_link_line(self):
        out = io.StringIO()
        code = self.entry(self.common + ["--push", "--method", "scp"], out=out, password_reader=lambda prompt: SENTINEL,
                          ops_factory=self.ops_factory)
        text = out.getvalue()
        self.assertEqual(code, 3, text)
        lines = text.splitlines()
        link = next(index for index, line in enumerate(lines) if line.startswith("[LINK]"))
        self.assertEqual(lines[link + 1], "--method ignored with --push", text)
        self.assertEqual(self.plan_json()["method"], "push")

    def test_without_push_the_plan_is_unchanged(self):
        out = io.StringIO()
        self.entry(self.common, out=out, password_reader=lambda prompt: SENTINEL, ops_factory=self.ops_factory)
        self.assertEqual(self.plan_json()["method"], "http")
        self.assertNotIn("[PUSH]", out.getvalue())
        self.assertIn("how packages reach the switches", load_entry().parser().format_help())

    # ------------------------------------------------------------ --pin-unknown-host-keys (v3.1.6 U7; 问题文件 §36.3)
    HINT = ("switch(es) HOST_KEY_UNKNOWN: --pin-unknown-host-keys pins them after the hostname and eth0 MAC "
            "check")

    def own_known_hosts(self, *, unpinned=("sw03",), extra=""):
        """known_hosts in an owned HOME pinning the simulated switches' run-time host keys except `unpinned`."""
        home = Path(self.tmp.name) / "home"
        (home / ".ssh").mkdir(parents=True, exist_ok=True)
        path = home / ".ssh" / "known_hosts"
        lines = "".join(f"{switch.address} {self.fleet.host_key(switch.hostname).get_name()} "
                        f"{self.fleet.host_key(switch.hostname).get_base64()}\n"
                        for switch in self.switches if switch.hostname not in unpinned)
        path.write_text(lines + extra)
        self.common[self.common.index("--known-hosts") + 1] = str(path)
        self.home = home
        return path

    def pinned_ops(self, **kwargs):
        return ib.LiveOps(**kwargs, connector=self.fleet.pinned_connector(kwargs["credentials"], kwargs["pins"]),
                          ping_run=self.fleet.ping_run, tcp_probe=self.fleet.tcp, dir_for=self.fleet.dir_for)

    def test_interactive_pinning_uses_one_presented_session_and_only_prompts_after_key_rejection(self):
        switch = self.switches[2]  # sw03 already runs the target OS
        keys = switch.home / ".ssh/authorized_keys"
        original = keys.read_bytes()
        for has_key in (True, False):
            with self.subTest(has_management_key=has_key):
                keys.write_bytes(original + (self.public.read_bytes() if has_key else b""))
                known = self.own_known_hosts(unpinned=("sw03",))
                self.fleet.presented_to.clear()
                reader, prompts = self.reader(SENTINEL)
                out = io.StringIO()
                rc = self.entry(self.common + ["--devices", "sw03", "--upgrade", "-y", "--pin-unknown-host-keys"],
                                out=out, password_reader=reader, ops_factory=self.pinned_ops, timings=FAST,
                                home=self.home, presented_connector=self.fleet.presented)
                self.assertEqual(rc, 0, out.getvalue())
                self.assertEqual(ssh.HostPins.load(known).fingerprints(switch.address),
                                 {ssh.fingerprint(self.fleet.host_key("sw03").asbytes())})
                self.assertEqual(prompts, [] if has_key else ["Switch password: "])
                self.assertEqual(self.fleet.presented_to, ["sw03"])

    def run_pin(self, *extra):
        out = io.StringIO()
        try:
            code = self.entry(self.common + list(extra), out=out, password_reader=lambda prompt: SENTINEL,
                              ops_factory=self.pinned_ops, timings=FAST, home=getattr(self, "home", None),
                              presented_connector=self.fleet.presented)
        except (SystemExit, TypeError) as error:
            self.fail(f"upgrade.py has no --pin-unknown-host-keys entry seam: {error!r}")
        return code, out.getvalue()

    def test_an_unknown_switch_with_its_inventory_identity_is_pinned_then_checked(self):
        path = self.own_known_hosts()
        before = path.read_bytes()
        code, text = self.run_pin("--upgrade", "-y", "--pin-unknown-host-keys", "--devices", "sw03")
        fingerprint = ssh.fingerprint(self.fleet.host_key("sw03").asbytes())
        self.assertIn(f"[HOSTKEY] pinned sw03 192.0.2.43 {fingerprint} basis=hostname+MAC", text)
        self.assertEqual(ssh.HostPins.load(path).fingerprints("192.0.2.43"), {fingerprint}, "read back")
        self.assertTrue(path.read_bytes().startswith(before))
        self.assertEqual(len(path.read_bytes().splitlines()), len(before.splitlines()) + 1)
        self.assertRegex(text, r"AT_TARGET \(1\)[^\n]*\n  sw03\n", "then checked like any pinned switch")
        self.assertNotIn("[KNOWN_HOSTS]", text, "the run starts from the registered file")
        self.assertTrue(list((self.home / ".ssh").glob("known_hosts.pin-*")), "backup before the write")

    def test_an_identity_mismatch_writes_nothing_and_lists_the_fingerprint(self):
        path = self.own_known_hosts()
        before = path.read_bytes()
        (self.switches[2].sysroot / "sys/class/net/eth0/address").write_text("02:00:00:00:00:99\n")
        code, text = self.run_pin("--upgrade", "-y", "--pin-unknown-host-keys", "--devices", "sw03")
        fingerprint = ssh.fingerprint(self.fleet.host_key("sw03").asbytes())
        self.assertEqual(path.read_bytes(), before, "nothing written")
        self.assertIn(f"[HOSTKEY] not pinned sw03 192.0.2.43 {fingerprint} DEVICE_IDENTITY_MISMATCH", text)
        self.assertRegex(text, r"REVIEW_REQUIRED \(1\)[^\n]*\n  sw03  DEVICE_IDENTITY_MISMATCH\n")
        self.assertEqual(code, 3, text)

    def test_plan_lists_what_it_would_pin_and_never_connects_pinned_or_mac_less_rows(self):
        keys = self.switches[2].home / ".ssh/authorized_keys"      # --plan asks no password: the key logs in
        keys.write_text(keys.read_text() + f"{self.key.get_name()} {self.key.get_base64()} mgmt\n")
        path = self.own_known_hosts()
        before = path.read_bytes()
        code, text = self.run_pin("--pin-unknown-host-keys")
        fingerprint = ssh.fingerprint(self.fleet.host_key("sw03").asbytes())
        self.assertIn(f"[HOSTKEY] would pin sw03 192.0.2.43 {fingerprint} basis=hostname+MAC", text)
        self.assertEqual(path.read_bytes(), before, "--plan writes nothing")
        self.assertEqual(self.fleet.presented_to, ["sw03"],
                         "pinned switches are not touched; sw09 has no eth0_mac, so it is SKIPPED, not a candidate")
        self.assertRegex(text, r"SKIPPED \(1\)[^\n]*\n  sw09  ETH0_MAC_MISSING")
        self.assertEqual(code, 3, text)

    def test_a_marker_line_is_never_touched(self):
        key = self.fleet.host_key("sw03")
        path = self.own_known_hosts(extra=f"@revoked 192.0.2.43 {key.get_name()} {key.get_base64()}\n")
        before = path.read_bytes()
        code, text = self.run_pin("--pin-unknown-host-keys", "--devices", "sw03")
        self.assertEqual(self.fleet.presented_to, [], "a @revoked entry is not an unknown key")
        self.assertEqual(path.read_bytes(), before)
        self.assertNotIn("[HOSTKEY]", text)
        self.assertRegex(text, r"REVIEW_REQUIRED \(1\)[^\n]*\n  sw03  HOST_KEY_MISMATCH\n")

    def test_without_the_option_only_one_hint_line_is_added(self):
        path = self.own_known_hosts()
        before = path.read_bytes()
        code, text = self.run_pin()
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.fleet.presented_to, [])
        self.assertNotIn("[HOSTKEY]", text)
        self.assertEqual(text.count(self.HINT), 1, text)
        self.assertIn("1 " + self.HINT, text)
        self.assertRegex(text, r"REVIEW_REQUIRED \(1\)[^\n]*\n  sw03  HOST_KEY_UNKNOWN\n")
        self.assertEqual(code, 3, text)

    def test_another_known_hosts_file_is_a_usage_error_before_any_connection(self):
        self.own_known_hosts()
        self.common[self.common.index("--known-hosts") + 1] = str(self.known_hosts)   # not <home>/.ssh/known_hosts
        code, text = self.run_pin("--upgrade", "-y", "--pin-unknown-host-keys")
        self.assertEqual(code, 2, text)
        self.assertIn("--pin-unknown-host-keys", text)
        self.assertEqual((self.fleet.presented_to, self.fleet.commands, self.fleet.password_logins), ([], [], []))

    # ------------------------------------------------------------ --refresh-host-key (v3.1.9 A2b; R-023/U1; 指导 WP-2)
    # 需求文档 R-023 确认合同: 仅 v2 的显式 refresh-only，只处理已选范围且点名匹配的设备；只删这个 IP 的记录；不能与
    # --upgrade 同用；本次仅公钥登录，无口令询问/认证回退/升级写入，仍核主机名与 MAC，失败即拒绝；后续升级必须另一次
    # 正常运行；不带参数仍原严格拒绝且不改 known_hosts。实现约束: 复用 D3 (tools/login_path.py)，显式强制记录
    # operator-forced-unverified，核实提示、旧/新指纹、目标 IP、确切 known_hosts 路径和身份期望/实际写进报告；编辑器只
    # 操作调用者自己的 HOME/.ssh/known_hosts；HostPins 删除磁盘行后必须重新读入，不能用旧 pins 声称刷新成功。
    # 指导 WP-2: 与 --upgrade、--pin-unknown-host-keys 互斥（计划已定），与 --push/--plan 互斥（D9-1 (a)）；身份按 M4
    # 短名比较（D9-2 (a)，同 U7）。
    def changed_key_home(self, *, sw03_names=None, bracket_old=False):
        """known_hosts in an owned HOME: sw01, sw02 pinned to the keys they present, sw03 to an older key than the
        one it presents now (its host key changed), between unrelated lines that must keep their bytes.
        `sw03_names` replaces the host field of sw03's line; `bracket_old` adds the old key once more as a
        hand-written `[192.0.2.43]:22` line."""
        home = Path(self.tmp.name) / "home"
        (home / ".ssh").mkdir(parents=True, exist_ok=True)
        path = home / ".ssh" / "known_hosts"
        old, other = ssh._sdk().ECDSAKey.generate(), ssh._sdk().ECDSAKey.generate()
        lines = ["# operator note, kept as it is", f"198.51.100.7 {other.get_name()} {other.get_base64()}"]
        for switch in self.switches:
            key = old if switch.hostname == "sw03" else self.fleet.host_key(switch.hostname)
            names = sw03_names if switch.hostname == "sw03" and sw03_names else switch.address
            lines.append(f"{names} {key.get_name()} {key.get_base64()}")
        if bracket_old:
            lines.append(f"[192.0.2.43]:22 {old.get_name()} {old.get_base64()}")
        lines.append(f"203.0.113.9 {other.get_name()} {other.get_base64()}")
        path.write_text("\n".join(lines) + "\n")
        self.common[self.common.index("--known-hosts") + 1] = str(path)
        self.home = home
        self.old_fingerprint = ssh.fingerprint(old.asbytes())
        self.new_fingerprint = ssh.fingerprint(self.fleet.host_key("sw03").asbytes())
        return path

    def management_key_on(self, *names):
        for switch in self.switches:
            if switch.hostname in names:
                keys = switch.home / ".ssh/authorized_keys"
                keys.write_text(keys.read_text() + f"{self.key.get_name()} {self.key.get_base64()} mgmt\n")

    def recording_ops(self, **kwargs):
        """pinned_ops() that records every login: (hostname, method, fingerprints the run's pins hold for it)."""
        ops = self.pinned_ops(**kwargs)
        inner = ops.connector

        def connect(device, method):
            self.logins.append((device.hostname, method, frozenset(kwargs["pins"].fingerprints(device.address))))
            return inner(device, method)
        ops.connector = connect
        return ops

    def run_refresh(self, *extra):
        """(exit code, output, password prompts) of one run with the U7/A2b seams (owned home, presented key)."""
        out, asked, self.logins = io.StringIO(), [], []
        code = self.entry(self.common + list(extra), out=out,
                          password_reader=lambda prompt: asked.append(prompt) or SENTINEL,
                          ops_factory=self.recording_ops, timings=FAST, home=getattr(self, "home", None),
                          presented_connector=self.fleet.presented)
        return code, out.getvalue(), asked

    def nothing_happened(self, text, before, asked):
        self.assertNotIn("unrecognized arguments", text, "--refresh-host-key is an option of upgrade.py")
        self.assertEqual((self.fleet.presented_to, self.fleet.commands, self.fleet.password_logins, self.logins, asked),
                         ([], [], [], [], []), "nothing connects or asks before the arguments are right")
        self.assertEqual(self.known_hosts_path.read_bytes(), before, "known_hosts keeps its bytes")
        self.assertFalse((self.project / "99-output-ib_nvl").exists(), "no run directory")

    def refresh_record(self):
        import json
        return json.loads((self.run_dir() / "host-key-refresh.json").read_text())

    def test_refresh_host_key_names_one_selected_switch_or_exits_2(self):
        """R-023「只处理已选范围且点名匹配的设备」「由权威清单解析该设备IB IP」(单 IB IP): out of --devices, unmatched,
        two switches."""
        self.known_hosts_path = self.changed_key_home()
        self.management_key_on("sw01", "sw02", "sw03")
        before = self.known_hosts_path.read_bytes()
        for extra, message in ((["--devices", "sw01", "--refresh-host-key", "sw03"],
                                "ERROR: --refresh-host-key: no device matches sw03"),
                               (["--refresh-host-key", "sw07"], "ERROR: --refresh-host-key: no device matches sw07"),
                               (["--refresh-host-key", "sw0[1-2]"], "ERROR: --refresh-host-key names 2 switches")):
            with self.subTest(extra=extra):
                code, text, asked = self.run_refresh(*extra)
                self.assertIn(message, text)
                self.assertIn("correct form: --refresh-host-key HOST", text)
                self.assertEqual(code, 2, text)
                self.nothing_happened(text, before, asked)

    def test_refresh_host_key_cannot_be_combined_with_upgrade_pin_push_or_plan(self):
        """R-023「不能与--upgrade同用」「无口令询问」; 计划 A2b「与upgrade互斥」; 指导 WP-2 4.1 + D9-1 (a)."""
        self.known_hosts_path = self.changed_key_home()
        self.management_key_on("sw03")
        before = self.known_hosts_path.read_bytes()
        for extra, other in ((["--upgrade", "-y"], "--upgrade"), (["--pin-unknown-host-keys"], "--pin-unknown-host-keys"),
                             (["--push"], "--push"), (["--plan"], "--plan"), (["--password"], "--password")):
            with self.subTest(other=other):
                code, text, asked = self.run_refresh("--refresh-host-key", "sw03", *extra)
                self.assertIn(f"ERROR: --refresh-host-key and {other} cannot be used together; correct form: "
                              "--refresh-host-key HOST", text)
                self.assertEqual(code, 2, text)
                self.nothing_happened(text, before, asked)

    def test_refresh_host_key_without_a_name_is_refused_and_changes_nothing(self):
        """R-023「不带参数仍原严格拒绝且不改known_hosts」; 指导 WP-2 4.4「无参数时严格拒绝，exit 2、不改文件」."""
        self.known_hosts_path = self.changed_key_home()
        self.management_key_on("sw03")
        before = self.known_hosts_path.read_bytes()
        for extra, message in ((["--refresh-host-key"], "ERROR: argument --refresh-host-key: expected one argument"),
                               (["--refresh-host-key", ""], "ERROR: --refresh-host-key: empty item")):
            with self.subTest(extra=extra):
                code, text, asked = self.run_refresh(*extra)
                self.assertIn(message, text)
                self.assertEqual(code, 2, text)
                self.nothing_happened(text, before, asked)

    def test_without_refresh_host_key_a_changed_key_stays_refused(self):
        """R-023「不带参数仍原严格拒绝且不改known_hosts」: the strict refusal of a changed key is unchanged."""
        path = self.changed_key_home()
        self.management_key_on("sw01", "sw02", "sw03")
        before = path.read_bytes()
        code, text, asked = self.run_refresh("--devices", "sw03")
        self.assertRegex(text, r"REVIEW_REQUIRED \(1\)[^\n]*\n  sw03  HOST_KEY_MISMATCH\n")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.fleet.presented_to, [], "no presented-key connection without the option")
        self.assertNotIn("[HOSTKEY]", text)
        self.assertEqual(code, 3, text)

    def test_refresh_replaces_only_that_address_and_upgrades_nothing(self):
        """R-023「只删这个IP的记录」「无…升级写入」「operator-forced-unverified」「核实提示、旧/新指纹、目标IP、确切
        known_hosts路径和身份期望/实际分别写既有报告」「后续升级必须另一次正常运行」; 计划「单IP其余行保持」."""
        path = self.changed_key_home()
        self.management_key_on("sw03")
        before = path.read_bytes().splitlines()
        code, text, asked = self.run_refresh("--refresh-host-key", "sw03")
        self.assertNotIn("unrecognized arguments", text)
        after = path.read_bytes().splitlines()
        self.assertEqual([line for line in after if not line.startswith(b"192.0.2.43 ")],
                         [line for line in before if not line.startswith(b"192.0.2.43 ")],
                         "every other line keeps its bytes and its order")
        self.assertEqual(ssh.HostPins.load(path).fingerprints("192.0.2.43"), {self.new_fingerprint},
                         "only the presented key is pinned for that address now")
        self.assertIn(f"[HOSTKEY] refreshed sw03 192.0.2.43 {self.old_fingerprint} -> {self.new_fingerprint} "
                      f"known_hosts={path.resolve()} verification=operator-forced-unverified basis=hostname+MAC", text)
        self.assertIn("independent trusted channel", text, "the verification hint")
        self.assertIn("run upgrade.py again without --refresh-host-key", text, "the upgrade is another, normal run")
        self.assertEqual(code, 0, text)
        self.assertEqual(asked, [], "no password is asked")
        self.assertEqual(self.fleet.password_logins, [])
        self.assertEqual(self.fleet.presented_to, ["sw03"])
        self.assertTrue(self.fleet.commands and all(
            host == "sw03" and command.startswith("hostname; cat ") for host, _method, command in self.fleet.commands),
            "only identity reads, only on sw03: nothing is upgraded")
        for switch in self.switches:
            self.assertEqual([item.name for item in switch.home.iterdir() if item.name.startswith(".ibsw-")], [])
        record = self.refresh_record()
        self.assertEqual({key: record[key] for key in ("hostname", "address", "known_hosts", "old_fingerprints",
                                                       "new_fingerprint", "verification", "result")},
                         dict(hostname="sw03", address="192.0.2.43", known_hosts=str(path.resolve()),
                              old_fingerprints=[self.old_fingerprint], new_fingerprint=self.new_fingerprint,
                              verification="operator-forced-unverified", result="REFRESHED"))
        self.assertEqual(record["identity"], dict(expected=dict(hostname="sw03", eth0_mac="02:00:00:00:00:2b"),
                                                  observed=dict(hostname="sw03", eth0_mac="02:00:00:00:00:2b")))
        self.assertIn("independent trusted channel", record["hint"])

    def test_the_check_after_the_refresh_logs_in_with_the_reloaded_pins(self):
        """R-023「HostPins在内存持快照，删除磁盘行不是更新会话pins；刷新重试必须绑定新读入的同一确切文件与目标，不能
        继续用旧pins后声称刷新成功」; 指导 WP-2 4.3「重载 HostPins→再核身份」."""
        self.changed_key_home()
        self.management_key_on("sw03")
        code, text, _asked = self.run_refresh("--refresh-host-key", "sw03")
        self.assertEqual(self.logins, [("sw03", "key", frozenset({self.new_fingerprint}))],
                         "one key login after the refresh, through pins read again from the edited file")
        self.assertEqual(len(self.fleet.commands), 2, "the identity is read on the presented session and again")
        self.assertEqual(code, 0, text)

    def test_a_failed_check_through_the_reloaded_pins_is_never_reported_as_refreshed(self):
        """R-023「不能继续用旧pins后声称刷新成功」; 指导 WP-2「operator-forced-unverified 不写成功」: the second login
        (through the pins read again) fails after the edit, so the run says the refresh is not verified, exit != 0."""
        path = self.changed_key_home()
        self.management_key_on("sw03")

        def unreachable(device, method):
            raise ssh.SshError("CONNECT_FAILED")

        def failing(**kwargs):
            ops = self.recording_ops(**kwargs)
            ops.connector = unreachable
            return ops
        out, self.logins = io.StringIO(), []
        code = self.entry(self.common + ["--refresh-host-key", "sw03"], out=out, password_reader=lambda prompt: SENTINEL,
                          ops_factory=failing, timings=FAST, home=self.home, presented_connector=self.fleet.presented)
        text = out.getvalue()
        self.assertIn(f"[HOSTKEY] refresh not verified sw03 192.0.2.43 {self.new_fingerprint} CONNECT_CONNECT_FAILED",
                      text)
        self.assertNotIn("[HOSTKEY] refreshed", text)
        self.assertNotIn(self.REFRESH_DONE, text)
        self.assertIn("the presented key was appended", text)
        record = self.refresh_record()
        self.assertEqual((record["result"], record["removed"], record["appended"]), ("NOT_VERIFIED", True, True))
        self.assertEqual(ssh.HostPins.load(path).fingerprints("192.0.2.43"), {self.new_fingerprint},
                         "the file was edited before the check; the report says so instead of claiming success")
        self.assertNotEqual(code, 0, text)

    REFRESH_DONE = "run upgrade.py again without --refresh-host-key"

    def test_a_line_shared_with_host_names_is_refused_before_anything_connects(self):
        """R-023「只删这个IP的记录，不改主机名记录」: `ssh-keygen -R <IP>` removes a whole `name,IP` line (independent
        review 319-A2b M1), so such a line is exit 2 before any connection, with the way out (split the line)."""
        for names in ("sw03,192.0.2.43", "192.0.2.43,sw03", "sw03,[192.0.2.43]:22"):   # the last: 319-A2b review R-S2
            with self.subTest(names=names):
                self.known_hosts_path = self.changed_key_home(sw03_names=names)
                self.management_key_on("sw03")
                before = self.known_hosts_path.read_bytes()
                code, text, asked = self.run_refresh("--refresh-host-key", "sw03")
                self.assertIn(f"ERROR: --refresh-host-key: sw03 192.0.2.43 shares a known_hosts line with other names "
                              f"({names})", text)
                self.assertIn("split it so 192.0.2.43 has a line of its own", text)
                self.assertEqual(code, 2, text)
                self.nothing_happened(text, before, asked)

    def test_an_old_key_left_under_another_spelling_is_never_reported_as_refreshed(self):
        """R-023「不能继续用旧pins后声称刷新成功」: a hand-written `[IP]:22` line is not removed by `ssh-keygen -R IP`
        (independent review S2); the pins read again must hold only the presented key, else no login through them
        and no success claim."""
        path = self.changed_key_home(bracket_old=True)
        self.management_key_on("sw03")
        code, text, _asked = self.run_refresh("--refresh-host-key", "sw03")
        self.assertIn(f"[HOSTKEY] refresh not verified sw03 192.0.2.43 {self.new_fingerprint} KNOWN_HOSTS_EDIT_FAILED",
                      text)
        self.assertNotIn("[HOSTKEY] refreshed", text)
        record = self.refresh_record()
        self.assertEqual((record["result"], record["detail"]),
                         ("NOT_VERIFIED", "another key is still pinned for this address after the reload"))
        self.assertEqual(self.logins, [], "no login through pins that still hold the old key")
        self.assertIn(self.old_fingerprint, ssh.HostPins.load(path).fingerprints("192.0.2.43"))
        self.assertNotEqual(code, 0, text)

    def test_a_failed_append_after_the_removal_reports_the_edited_file(self):
        """R-023「失败即拒绝」with the real file state (independent review S1): D3 has removed the old lines, the append
        fails; the run says the file was edited and the presented key was not appended, and keeps its record."""
        import errno
        from unittest import mock
        load_entry()
        import login_path
        for error in (OSError(errno.ENOSPC, "No space left on device"), ValueError("invalid host key")):
            with self.subTest(error=type(error).__name__):
                path = self.changed_key_home()
                self.management_key_on("sw03")
                try:
                    with mock.patch.object(login_path.LocalKnownHostsEditor, "append", side_effect=error):
                        code, text, _asked = self.run_refresh("--refresh-host-key", "sw03")
                    self.assertIn(f"[HOSTKEY] refresh not verified sw03 192.0.2.43 {self.new_fingerprint} ", text)
                    self.assertIn("the presented key was NOT appended", text)
                    self.assertNotIn("known_hosts unchanged", text)
                    record = self.refresh_record()
                    self.assertEqual((record["result"], record["removed"], record["appended"]),
                                     ("NOT_VERIFIED", True, False))
                    self.assertEqual(ssh.HostPins.load(path).fingerprints("192.0.2.43"), set(), "old lines removed")
                    self.assertNotEqual(code, 0, text)
                finally:
                    shutil.rmtree(self.project / "99-output-ib_nvl", ignore_errors=True)
                    self.fleet.presented_to.clear()
                    self.fleet.commands.clear()

    def test_a_lone_bracketed_line_is_refused_before_anything_connects(self):
        """319-A2b independent review R-S1 (brief 319-A6P「在途包」): only a hand-written `[IP]:22` line pins the address
        (no plain line). `ssh-keygen -R <IP>` would not remove it (review S2), so the refresh could never leave only the
        new key: exit 2 before any connection, known_hosts keeps its bytes (R-023「失败即拒绝」「只删这个IP的记录」)."""
        self.known_hosts_path = self.changed_key_home(sw03_names="[192.0.2.43]:22")
        self.management_key_on("sw03")
        before = self.known_hosts_path.read_bytes()
        code, text, asked = self.run_refresh("--refresh-host-key", "sw03")
        self.assertIn("ERROR: --refresh-host-key: sw03 192.0.2.43 ", text)
        self.assertIn("[192.0.2.43]:22", text)
        self.assertIn("nothing was changed", text)
        self.assertEqual(code, 2, text)
        self.nothing_happened(text, before, asked)

    def test_an_os_error_while_logging_in_is_not_named_a_known_hosts_error(self):
        """319-A2b independent review R-S3 (brief 319-A6P「在途包」): an OSError raised while logging in (fleet_ssh passes
        EMFILE/ENFILE/ENOMEM/ENOBUFS through) happens before known_hosts is touched, so its reason must not be
        KNOWN_HOSTS_OS_ERROR; it is a connection reason (CONNECT_...), nothing is edited and the exit code is 3."""
        import errno
        path = self.changed_key_home()
        self.management_key_on("sw03")
        before = path.read_bytes()

        def presented(device, credentials):
            raise OSError(errno.EMFILE, "Too many open files")
        out, self.logins = io.StringIO(), []
        code = self.entry(self.common + ["--refresh-host-key", "sw03"], out=out,
                          password_reader=lambda prompt: SENTINEL, ops_factory=self.recording_ops, timings=FAST,
                          home=self.home, presented_connector=presented)
        text = out.getvalue()
        record = self.refresh_record()
        self.assertNotEqual(record["reason"], "KNOWN_HOSTS_OS_ERROR", "the login failed, not a known_hosts edit")
        self.assertTrue(str(record["reason"]).startswith("CONNECT_"), record)
        self.assertEqual((record["result"], record["removed"], record["appended"]), ("NOT_REFRESHED", False, False))
        self.assertIn("known_hosts unchanged", text)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(code, 3, text)

    def test_an_os_error_while_logging_in_again_is_a_connection_reason(self):
        """319-A6P independent review B2 (brief 319-A6「在途包」, 交界补做): after the append the run logs in again
        through the reloaded pins; an OSError there (EMFILE) is a login failure: CONNECT_OS_ERROR, the file already
        edited (NOT_VERIFIED, removed and appended), exit 3."""
        import errno
        self.changed_key_home()
        self.management_key_on("sw03")

        def failing_ops(**kwargs):
            ops = self.recording_ops(**kwargs)

            def connect(device, method):
                raise OSError(errno.EMFILE, "Too many open files")
            ops.connector = connect
            return ops
        out, self.logins = io.StringIO(), []
        code = self.entry(self.common + ["--refresh-host-key", "sw03"], out=out,
                          password_reader=lambda prompt: SENTINEL, ops_factory=failing_ops, timings=FAST,
                          home=self.home, presented_connector=self.fleet.presented)
        record = self.refresh_record()
        self.assertEqual(record["reason"], "CONNECT_OS_ERROR", record)
        self.assertEqual((record["result"], record["removed"], record["appended"]), ("NOT_VERIFIED", True, True))
        self.assertEqual(code, 3, out.getvalue())

    def test_an_os_error_reading_known_hosts_back_is_a_known_hosts_reason(self):
        """319-A6P independent review B2: once the second login has checked the identity, D3 reads known_hosts back
        (tools/login_path.py refresh_target_host_key); an OSError in that read is a known_hosts error, so
        KNOWN_HOSTS_OS_ERROR (R-S3: 「只有读写 known_hosts 时的错误才记 KNOWN_HOSTS_OS_ERROR」), not CONNECT_OS_ERROR."""
        import errno
        from unittest import mock
        load_entry()
        import login_path
        self.changed_key_home()
        self.management_key_on("sw03")
        original_append = login_path.LocalKnownHostsEditor.append
        original_fingerprints = login_path.LocalKnownHostsEditor.fingerprints
        appended = []

        def append(editor, *args, **kwargs):
            result = original_append(editor, *args, **kwargs)
            appended.append(True)
            return result

        def fingerprints(editor, address):
            if appended:
                raise OSError(errno.EIO, "Input/output error")
            return original_fingerprints(editor, address)
        with mock.patch.object(login_path.LocalKnownHostsEditor, "append", append), \
                mock.patch.object(login_path.LocalKnownHostsEditor, "fingerprints", fingerprints):
            code, text, _asked = self.run_refresh("--refresh-host-key", "sw03")
        record = self.refresh_record()
        self.assertEqual([login[:2] for login in self.logins], [("sw03", "key")], "the second login happened")
        self.assertEqual(record["reason"], "KNOWN_HOSTS_OS_ERROR", record)
        self.assertEqual((record["result"], record["removed"], record["appended"]), ("NOT_VERIFIED", True, True))
        self.assertNotEqual(code, 0, text)

    def test_a_key_login_failure_never_falls_back_to_a_password(self):
        """R-023「本次仅公钥登录，无口令询问/认证回退」「失败即拒绝」: sw03 does not accept the management key."""
        path = self.changed_key_home()
        before = path.read_bytes()
        code, text, asked = self.run_refresh("--refresh-host-key", "sw03")
        self.assertIn("[HOSTKEY] not refreshed sw03 192.0.2.43 - CONNECT_AUTH_REJECTED", text)
        self.assertEqual((asked, self.fleet.password_logins), ([], []), "no password asked, none tried")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.refresh_record()["result"], "NOT_REFRESHED")
        self.assertNotEqual(code, 0, text)

    def test_the_real_presented_key_login_is_asked_for_the_key_only(self):
        """R-023「本次仅公钥登录，无口令询问/认证回退」 through the entry's own connector (no presented_connector seam):
        fleet_ssh.connect_presented is called with method "key", never "any" (key, then password)."""
        import types
        from unittest import mock
        self.changed_key_home()
        self.management_key_on("sw03")
        calls = []

        def presented(address, credentials, *, method="any", sock_factory=None):
            calls.append((address, method, credentials.password))
            switch = self.fleet.by_address[address]
            return self.fleet.presented(types.SimpleNamespace(hostname=switch.hostname, address=address), credentials)
        out, self.logins = io.StringIO(), []
        with mock.patch.object(ssh, "connect_presented", presented):
            code = self.entry(self.common + ["--refresh-host-key", "sw03"], out=out,
                              password_reader=lambda prompt: self.fail("no password is asked"),
                              ops_factory=self.recording_ops, timings=FAST, home=self.home)
        self.assertEqual(calls, [("192.0.2.43", "key", None)], out.getvalue())
        self.assertEqual(code, 0, out.getvalue())

    def test_a_hostname_or_mac_mismatch_appends_nothing_and_reports_both_sides(self):
        """R-023「仍核完整主机名与MAC，失败即拒绝」「身份期望/实际…写既有报告」; 指导 WP-2「hostname 不符与 MAC 不符各一条
        （不追加）」「任一不符不改 known_hosts、operator-forced-unverified 不写成功」."""
        sw03 = self.switches[2]
        for side in ("hostname", "mac"):
            with self.subTest(side=side):
                path = self.changed_key_home()
                self.management_key_on("sw03")
                hostname = (sw03.bin / "hostname").read_text()
                address = (sw03.sysroot / "sys/class/net/eth0/address").read_text()
                if side == "hostname":
                    (sw03.bin / "hostname").write_text("#!" + sys.executable + "\nprint('sw93')\n")
                else:
                    (sw03.sysroot / "sys/class/net/eth0/address").write_text("02:00:00:00:00:99\n")
                before = path.read_bytes()
                try:
                    code, text, _asked = self.run_refresh("--refresh-host-key", "sw03")
                    self.assertEqual(path.read_bytes(), before, "nothing removed, nothing appended")
                    self.assertIn(f"[HOSTKEY] not refreshed sw03 192.0.2.43 {self.new_fingerprint} "
                                  "DEVICE_IDENTITY_MISMATCH", text)
                    self.assertNotIn("[HOSTKEY] refreshed", text)
                    record = self.refresh_record()
                    self.assertEqual((record["result"], record["reason"]), ("NOT_REFRESHED", "DEVICE_IDENTITY_MISMATCH"))
                    observed = dict(hostname="sw93", eth0_mac="02:00:00:00:00:2b") if side == "hostname" else \
                        dict(hostname="sw03", eth0_mac="02:00:00:00:00:99")
                    self.assertEqual(record["identity"], dict(expected=dict(hostname="sw03", eth0_mac="02:00:00:00:00:2b"),
                                                              observed=observed))
                    self.assertNotEqual(code, 0, text)
                finally:
                    (sw03.bin / "hostname").write_text(hostname)
                    (sw03.sysroot / "sys/class/net/eth0/address").write_text(address)
                    shutil.rmtree(self.project / "99-output-ib_nvl", ignore_errors=True)
                    self.fleet.presented_to.clear()
                    self.fleet.commands.clear()

    def test_refresh_needs_a_plain_entry_for_that_address(self):
        """R-023 covers a changed key (需求 R-020 首次登记:「密钥变化仍归 v3.1.9 R-023/U1」); a never-pinned address
        is --pin-unknown-host-keys' case and an @ marker line is refused as before (「不支持的refresh路径按原安全边界
        拒绝」): both exit 2 before anything connects."""
        key = self.fleet.host_key("sw03")
        for case, extra, message in (
                ("unknown", "", "--refresh-host-key: sw03 192.0.2.43 has no known_hosts entry"),
                ("marker", f"@revoked 192.0.2.43 {key.get_name()} {key.get_base64()}\n",
                 "--refresh-host-key: sw03 192.0.2.43 has an @ marker line")):
            with self.subTest(case=case):
                self.known_hosts_path = self.own_known_hosts(unpinned=("sw03",), extra=extra)
                self.management_key_on("sw03")
                before = self.known_hosts_path.read_bytes()
                code, text, asked = self.run_refresh("--refresh-host-key", "sw03")
                self.assertIn(message, text)
                self.assertEqual(code, 2, text)
                self.nothing_happened(text, before, asked)

    def test_another_known_hosts_file_is_only_read_never_edited_by_refresh(self):
        """R-023「LocalKnownHostsEditor只可操作调用者自己的HOME/.ssh/known_hosts；现有自定义--known-hosts读取能力不删，
        但不因此放宽编辑器对任意路径的写权限」; 计划「原编辑器路径权限」: another file and a link are exit 2."""
        own = self.changed_key_home()
        self.management_key_on("sw03")
        link = Path(self.tmp.name) / "link-home"
        (link / ".ssh").mkdir(parents=True)
        (link / ".ssh" / "known_hosts").symlink_to(own)
        own_bytes = own.read_bytes()
        for case, value, home in (("another file", self.known_hosts, self.home),
                                  ("a link", link / ".ssh" / "known_hosts", link)):
            with self.subTest(case=case):
                self.known_hosts_path = Path(value)
                before = self.known_hosts_path.read_bytes()
                self.common[self.common.index("--known-hosts") + 1] = str(value)
                self.home = home
                code, text, asked = self.run_refresh("--refresh-host-key", "sw03")
                self.assertIn("ERROR: --refresh-host-key needs --known-hosts to be your own ~/.ssh/known_hosts", text)
                self.assertEqual(code, 2, text)
                self.nothing_happened(text, before, asked)
                self.assertEqual(own.read_bytes(), own_bytes, "the operator's own file is not edited either")

    # ------------------------------------------------------------ several HTTP addresses (owner 2026-10-24)
    def second_network(self, address, *, device, server_address, configured):
        """sw04 at `address`, reached through `device` whose address is `server_address`; the project lists
        `configured` as common.mgmt.http.address."""
        base = Path(self.tmp.name)
        sw04 = LocalSwitch(base / "switches", "sw04", address, "02:00:00:00:00:44", "25.02.7002", password=SENTINEL)
        self.switches.append(sw04)
        self.fleet = SimFleet(self.switches, base / "http", self.key.get_base64())
        csv = self.project / "02-devices_config.csv"
        csv.write_text(csv.read_text() + ",".join(["sw04", "ib", "nvos", address, "24", "198.51.100.1",
                                                   "02:00:00:00:00:44"] + ["na"] * 12) + "\n")
        host_key = ssh._sdk().ECDSAKey.generate()
        self.known_hosts.write_text(self.known_hosts.read_text() + f"{address} {host_key.get_name()} {host_key.get_base64()}\n")
        p2p = base / "p2p.csv"
        p2p.write_text(p2p.read_text() + "sw04,eth0,oob-leaf03,swp1\n")
        globals_file = self.project / "01-global.yaml"
        text = globals_file.read_text()
        self.assertEqual(text.count("address: 192.0.2.10"), 1)
        globals_file.write_text(text.replace("address: 192.0.2.10", "address: " + configured))
        self.ip.on[device] = [server_address]
        self.ip.routes[address] = (device, server_address)
        return sw04

    def downloads(self):
        """{hostname: [url, ...]} of the HTTP pulls the switches made."""
        found = {}
        for context in self.fleet.contexts:
            if context.get("method") == "http":
                found.setdefault(Path(context["dest_dir"]).parents[1].name, []).append(context["url"])
        return found

    def test_each_switch_downloads_from_the_http_address_on_its_own_network(self):
        self.second_network("198.51.100.44", device="eth1", server_address="198.51.100.10",
                            configured="[192.0.2.10, 198.51.100.10]")
        out = io.StringIO()
        code = self.entry(self.common + ["--upgrade", "-y"], out=out, password_reader=lambda prompt: SENTINEL,
                          ops_factory=self.ops_factory, timings=FAST)
        text = out.getvalue()
        self.assertRegex(text, r"UPGRADED \(3\)[^\n]*\n  sw01\n  sw02\n  sw04", text)
        self.assertEqual(code, 3, text)
        downloads = self.downloads()
        self.assertTrue(downloads.get("sw04"), downloads)
        self.assertTrue(all(url.startswith("http://198.51.100.10:8088/") for url in downloads["sw04"]), downloads)
        for name, urls in downloads.items():
            if name != "sw04":
                self.assertTrue(all(url.startswith("http://192.0.2.10:8088/") for url in urls), downloads)
        self.assertIn(["ip", "route", "get", "198.51.100.44"], self.ip.calls, "its own route, no source address")
        self.assertFalse([argv for argv in self.ip.calls if "from" in argv])

    def test_a_switch_on_a_network_without_an_http_address_fails_closed(self):
        sw04 = self.second_network("203.0.113.44", device="eth2", server_address="203.0.113.10",
                                   configured="[192.0.2.10, 198.51.100.10]")
        keys = (sw04.home / ".ssh/authorized_keys").read_bytes()
        out = io.StringIO()
        code = self.entry(self.common + ["--upgrade", "-y"], out=out, password_reader=lambda prompt: SENTINEL,
                          ops_factory=self.ops_factory, timings=FAST)
        text = out.getvalue()
        self.assertRegex(text, r"FAILED \(1\)[^\n]*\n  sw04  HTTP_SERVICE_ADDRESS_NONE[^\n]*eth2", text)
        self.assertRegex(text, r"UPGRADED \(2\)[^\n]*\n  sw01\n  sw02", text)
        self.assertEqual(code, 3, text)
        self.assertNotIn("sw04", self.downloads(), "never pointed at another network's address")
        self.assertEqual((sw04.home / ".ssh/authorized_keys").read_bytes(), keys, "nothing written")
        self.assertEqual([path.name for path in sw04.home.iterdir() if path.name.startswith(".ibsw-")], [])
        self.assertEqual((sw04.state / "version").read_text(), "25.02.7002")


class EntryEvidenceFixtureCompatibilityTests(unittest.TestCase):
    """Exercise the old fixture helper on owned synthetic evidence, no SimFleet."""
    def holder(self, folder):
        owner = EntryTest("test_upgrade_through_the_entry")
        owner.project = Path(folder) / "project"
        logs = owner.project / "99-output-ib_nvl/bringup/xdr-upgrade-logs"
        logs.mkdir(parents=True)
        return owner, logs

    def test_run_directory_allows_only_the_declared_optional_route_record(self):
        for with_record in (False, True):
            with self.subTest(with_record=with_record), tempfile.TemporaryDirectory(prefix="v2-evidence-layout-") as folder:
                owner, logs = self.holder(folder)
                run = logs / "PUBLIC-run"
                run.mkdir()
                (run / "plan.json").write_text("{}\n")
                if with_record:
                    (logs / "canary-routes.jsonl").write_text(
                        "ib,os,25.02.7002,25.02.8008,PUBLIC-a,PUBLIC-b,sw01,PUBLIC-run,PUBLIC-time\n")
                error = None
                actual = None
                try:
                    actual = owner.run_dir()
                except (AssertionError, ValueError) as exc:
                    error = type(exc).__name__
                self.assertIsNone(error, "one declared sibling record must not invalidate a singleton run")
                self.assertEqual(run, actual)

    def test_run_directory_rejects_unknown_objects_missing_plan_or_second_run(self):
        for fault in ("unknown-file", "second-directory", "missing-plan", "record-is-directory", "only-file"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(prefix="v2-evidence-reject-") as folder:
                owner, logs = self.holder(folder)
                if fault != "only-file":
                    run = logs / "PUBLIC-run"
                    run.mkdir()
                    if fault != "missing-plan":
                        (run / "plan.json").write_text("{}\n")
                if fault in ("unknown-file", "only-file"):
                    (logs / "PUBLIC-unknown").write_text("PUBLIC\n")
                elif fault == "second-directory":
                    (logs / "PUBLIC-second-run").mkdir()
                elif fault == "record-is-directory":
                    (logs / "canary-routes.jsonl").mkdir()
                rejected = False
                try:
                    owner.run_dir()
                except (AssertionError, ValueError):
                    rejected = True
                self.assertTrue(rejected, "the helper must not silently filter unknown evidence objects")


if __name__ == "__main__":
    unittest.main()
