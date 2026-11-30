"""IB upgrade v2 entry (upgrade2.py; owner 2026-10-23).

--help needs no guard or inputs; --upgrade needs --yes; the link line and the OOB groups
are printed before any password is asked; --plan prechecks simulated switches without
writing them; --upgrade -y upgrades them through the same entry; invalid inventory rows
are reported as SKIPPED; the run's evidence goes to xdr-upgrade-v2-logs and never holds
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
"""
import contextlib
import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "infiniband/bringup/xdr-upgrade/upgrade2.py"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "test_cases"))

import fleet_probe as probe  # noqa: E402
import fleet_ssh as ssh  # noqa: E402
import ibsw_v2_device as ib  # noqa: E402
from ibsw_v2_switch_sim import LocalSwitch, SimFleet  # noqa: E402
from test_ibsw_v2_device import SENTINEL, TYPO  # noqa: E402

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

    def test_check_workers_default_to_sixteen_and_upgrade_limits_stay(self):
        """O2 2026-10-24: 16 parallel prechecks/verifications (read-only SSH); upgrade workers 8, in-flight 32."""
        entry = load_entry()
        args = entry.parser().parse_args([])
        self.assertEqual((args.check_workers, args.upgrade_workers, args.in_flight), (16, 8, 32))
        self.assertRegex(" ".join(entry.parser().format_help().split()),
                         r"--check-workers CHECK_WORKERS parallel prechecks and post-upgrade verifications "
                         r"\(default: 16\)")
        out = io.StringIO()
        self.assertEqual(entry.run(["--check-workers", "33"], out=out), 2)
        self.assertIn("--check-workers must be 1..32", out.getvalue())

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
        self.assertIn("correct form: --skip-canary (upgrade2.py has no --ignore-canary)\n", text)   # I-001 example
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
             "--devices (upgrade2.py has no --devise)"),
            (["--ignore-canary", "--ignore-canary"], "unrecognized arguments: --ignore-canary --ignore-canary",
             "--skip-canary (upgrade2.py has no --ignore-canary)"),                         # said once
            (["--ignore-canary", "--devise"], "unrecognized arguments: --ignore-canary --devise",
             "--skip-canary (upgrade2.py has no --ignore-canary), --devices (upgrade2.py has no --devise)"),
            (["--device=sw01"], "unrecognized arguments: --device=sw01", "--devices (upgrade2.py has no --device)"),
            (["upgrade"], "unrecognized arguments: upgrade", "--upgrade (upgrade2.py has no upgrade)"),
            (["devices=sw01"], "unrecognized arguments: devices=sw01",
             "--devices (upgrade2.py has no devices)"),                     # name=value without -: the name is looked up
            (["--upgrade", "--apply", "--yes", "--ignore-canary"],          # the I-001 command against v2
             "unrecognized arguments: --apply --ignore-canary", "--skip-canary (upgrade2.py has no --ignore-canary)"),
            (["--apply"], "unrecognized arguments: --apply",
             "only the options in the usage line below (upgrade2.py --help explains each)"),  # no close option
            (["--frobnicate"], "unrecognized arguments: --frobnicate",
             "only the options in the usage line below (upgrade2.py --help explains each)"),
            (["sw01"], "unrecognized arguments: sw01",
             "only the options in the usage line below (upgrade2.py --help explains each)"),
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
        fallback = "only the options in the usage line below (upgrade2.py --help explains each)"
        cases = (
            (["--yse"], "unrecognized arguments: --yse", "--yes (upgrade2.py has no --yse)"),   # I-001: --upgrade --yes
            (["--yess"], "unrecognized arguments: --yess", "--yes (upgrade2.py has no --yess)"),
            (["--devices sw01"], "unrecognized arguments: --devices sw01", fallback),       # option and value in one word
            (["--", "--upgrade"], "unrecognized arguments: -- --upgrade", fallback),        # a real option after --
            (["--ignore-canary"], "unrecognized arguments: --ignore-canary",
             "--skip-canary (upgrade2.py has no --ignore-canary)"),                          # the I-001 example, unchanged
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
        self.assertIn("correct form: --skip-canary (upgrade2.py has no --ignore-canary)\n", done.stderr)
        self.assertIn("usage: upgrade2.py", done.stderr)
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
        guard._runtime_instance_guard, sys.argv = Busy, ["upgrade2.py", "--project", "/nonexistent"]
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
        logs = self.project / "99-output-ib_nvl/bringup/xdr-upgrade-v2-logs"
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

    # ------------------------------------------------------------ mistyped password (field 2026-10-24)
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

    def run_pin(self, *extra):
        out = io.StringIO()
        try:
            code = self.entry(self.common + list(extra), out=out, password_reader=lambda prompt: SENTINEL,
                              ops_factory=self.pinned_ops, timings=FAST, home=getattr(self, "home", None),
                              presented_connector=self.fleet.presented)
        except (SystemExit, TypeError) as error:
            self.fail(f"upgrade2.py has no --pin-unknown-host-keys entry seam: {error!r}")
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
        logs = owner.project / "99-output-ib_nvl/bringup/xdr-upgrade-v2-logs"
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
