"""IB INIT never contacts a target here: real profile, argv and synthetic NVUE text."""
import tempfile
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace

from test_cases.test_initial_setup_ntp_membership import app
from tools import ntp_servers as shared
from infra import ubuntu24_host


class InitNtpProfile(unittest.TestCase):
    services = {"ntp": [{"Time.Example.": {"state": "disabled"}}, "::1"],
                "dns": ["192.0.2.53"], "timezone": "Etc/UTC"}
    base = "nv set system dns server 192.0.2.53\nnv set system date-time timezone Etc/UTC\n"
    pre = ["nv", "set", "system", "ntp", "server"]
    device = app.Device("ib1", "ib", "192.0.2.1", "192.0.2.1/24", "192.0.2.254", "", "", "")

    def test_public_yaml_and_legacy_cache(self):
        yaml = ("common:\n  switch:\n    system:\n      ntp:\n        server:\n"
                "          - '::1': {}\n          - Time.Example.:\n              state: disabled\n"
                "switches:\n  - ib: {}\n")
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp)
            (tool / "01-global.yaml").write_text(yaml)
            (tool / "infra-neutral.conf").write_text("DNS=192.0.2.53\nNTP=fallback.example\nTIMEZONE=Etc/UTC\n")
            profile = app._service_profile(tool)
        cached = app._cache_profile_snapshot(profile, [])
        app._validate_cache_profile(cached)
        profile["ntp"].clear()
        self.assertEqual([r[5:] for r in app.desired_service_commands(cached["services"], self.base)],
                         [["::1", "iburst", "enabled"], ["::1", "state", "enabled"],
                          ["Time.Example.", "iburst", "enabled"], ["Time.Example.", "state", "disabled"]])
        legacy = dict(self.services, ntp=["old.example"])
        app._validate_cache_profile({"services": legacy, "public_keys": []})
        self.assertEqual([r[5:] for r in app.desired_service_commands(legacy, self.base)],
                         [["old.example", "iburst", "enabled"], ["old.example", "state", "enabled"]])

    def test_only_empty_flow_mapping(self):
        self.assertEqual(app._global_yaml_subset("servers:\n  - host: {}")["servers"], [{"host": {}}])
        with self.assertRaises(app.SetupError):
            app._global_yaml_subset("servers:\n  - host: {state: disabled}")

    def test_same_document_parses_in_strict_project_reader(self):
        # INIT reads a project global twice: both readers must accept the site dialect.
        source = ("server:\n  - 'ntp.example.': {}\n  - \"2001:db8::1\":\n"
                  "      iburst: disabled\n  - '::'\n")
        expected = {"server": [{"ntp.example.": {}}, {"2001:db8::1": {"iburst": "disabled"}}, "::"]}
        for strict in (False, True):
            self.assertEqual(app._global_yaml_subset(source, _password_policy=strict), expected)
            with self.assertRaises(app.SetupError):
                app._global_yaml_subset("server:\n  - host: {iburst: enabled}", _password_policy=strict)
        with self.assertRaises(app.SetupError):
            app._global_yaml_subset("password: !!str PUBLIC", _password_policy=True)

    def test_original_space_before_mapping_separator_remains_accepted(self):
        for strict in (False, True):
            self.assertEqual(app._global_yaml_subset("switches:\n  - ib  :\n      family: public",
                                                   _password_policy=strict),
                             {"switches": [{"ib": {"family": "public"}}]})
            with self.assertRaises(app.SetupError):
                app._global_yaml_subset("switches:\n  - bad key  : public", _password_policy=strict)

    def test_module_parity_and_duplicate_identity(self):
        entries = self.services["ntp"] + ["0:0:0:0:0:0:0:1"]
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            got = app.desired_service_commands(dict(self.services, ntp=entries), self.base)
        self.assertTrue(any("[2]" in str(w.message) and "[1]" in str(w.message) for w in seen))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            want = shared.parse_ntp_servers(entries)
        self.assertEqual(got, shared.nvos_server_commands(want))
        notes = []
        self.assertEqual(ubuntu24_host._standalone_ntp_hosts(entries, notes), shared.server_hosts(want))
        self.assertEqual(len(notes), 1)

    def test_bad_profile_rejected_by_all_three(self):
        for entries in ([{}], [{"bad": {"iburst": True}}], [{"bad": {"other": "enabled"}}],
                        ["a", {"A.": {"state": "disabled"}}], ["::1%en0"], ["::gg"]):
            with self.subTest(entries=entries):
                with self.assertRaises(ValueError):
                    shared.parse_ntp_servers(entries)
                with self.assertRaises(ubuntu24_host.HostConfigError):
                    ubuntu24_host._standalone_ntp_hosts(entries, [])
                with self.assertRaises(app.SetupError):
                    app.desired_service_commands(dict(self.services, ntp=entries), self.base)

    def test_missing_option_only(self):
        current = (self.base + "nv set system ntp server TIME.EXAMPLE iburst enabled\n"
                   "nv set system ntp server Time.Example. state enabled\n"
                   "nv set system ntp server 0:0:0:0:0:0:0:1 state enabled\n"
                   "nv set system ntp server ::1 association-type pool\n")
        self.assertEqual(app.desired_service_commands(self.services, current),
                         [self.pre + ["Time.Example.", "state", "disabled"],
                          self.pre + ["::1", "iburst", "enabled"]])
        fixed = current.replace("Time.Example. state enabled", "Time.Example. state disabled")
        fixed += "nv set system ntp server ::1 iburst enabled\n"
        self.assertEqual(app.desired_service_commands(self.services, fixed), [])
        with self.assertRaises(app.SetupError):
            app.desired_service_commands(self.services, fixed + "nv set system ntp server 'unterminated")

    def test_allowlist_only_eight_tokens_with_closed_values(self):
        legacy = self.pre + ["::1"]
        self.assertEqual(app.ib_command_argv(legacy), legacy)
        for host in ("::gg", "::1%en0"):
            for tail in ([], ["iburst", "enabled"]):
                with self.subTest(host=host, tail=tail), self.assertRaises(app.SetupError):
                    app.ib_command_argv(self.pre + [host] + tail)
        for key in ("iburst", "state"):
            for val in ("enabled", "disabled"):
                cmd = self.pre + ["::1", key, val]
                self.assertEqual(app.ib_command_argv(cmd), cmd)
        for suffix in (["other", "enabled"], ["iburst", "on"], ["state", "enabled", "more"]):
            with self.assertRaises(app.SetupError):
                app.ib_command_argv(self.pre + ["clock.example"] + suffix)

    def test_pending_profile_only(self):
        qualify = lambda tail: app._validate_owned_pending(
            self.device, "nv set system ntp server " + tail, services=self.services)
        for tail in ("::1", "::1 iburst enabled", "::1 state enabled", "Time.Example. state disabled"):
            self.assertEqual(qualify(tail), 1)
        for tail in ("elsewhere iburst enabled", "::1 iburst on", "::1 state disabled"):
            with self.assertRaises(app.PendingChangesRefused):
                qualify(tail)

    def test_planned_changes_name_host_option_and_value(self):
        state = SimpleNamespace(hostname="ib1", eth0_addresses=(), eth1_addresses=(),
                                eth0_gateways=(), eth1_gateways=())
        facts = app._configuration_result_facts(self.device, state, self.services, self.base)
        self.assertEqual([r["value"] for r in facts["planned_changes"] if r["item"] == "ntp"],
                         ["Time.Example. iburst enabled", "Time.Example. state disabled",
                          "::1 iburst enabled", "::1 state enabled"])
