"""Public agreement between the shared parser, deployment CLI reader and standalone host."""
from pathlib import Path
import tempfile
import unittest
import warnings

import yaml

from test_cases.module_loader import load_script
from tools.ntp_servers import parse_ntp_servers, server_hosts

ROOT = Path(__file__).resolve().parents[1]
HOST = load_script("ntpb_standalone_host", ROOT / "infra/ubuntu24_host.py")
DEPLOY = load_script("ntpb_deploy_infra", ROOT / "infra/deploy_infra.py")


class InfraNtpReadersTests(unittest.TestCase):
    @staticmethod
    def read(system):
        doc = {"common": {"switch": {"system": system}}}
        with tempfile.TemporaryDirectory() as directory:
            global_file = Path(directory) / "public-site.yaml"
            global_file.write_text(yaml.safe_dump(doc), encoding="utf-8")
            return DEPLOY.load_common(global_file)

    def test_project_first_spelling_and_warn_for_identical_settings(self):
        entries = [{" Clock.EXAMPLE.test. ": {"state": "disabled"}},
                   {"clock.example.test": {"state": "disabled", "iburst": "enabled"}},
                   {"::1": None}, {"0:0:0:0:0:0:0:1": {}}]
        system = {"ntp": {"server": entries}}
        with warnings.catch_warnings(record=True) as shared_warnings:
            warnings.simplefilter("always")
            expect = server_hosts(parse_ntp_servers(entries))
        self.assertEqual(expect, ["Clock.EXAMPLE.test.", "::1"])
        host = HOST.infra_settings({"common": {"switch": {"system": system}}})
        self.assertEqual(host[3], [])
        self.assertEqual(host[1], expect)
        self.assertEqual([w for w in host[4] if "duplicate" in w], [str(w.message) for w in shared_warnings])
        with warnings.catch_warnings(record=True) as deploy_warnings:
            warnings.simplefilter("always")
            self.assertEqual(self.read(system)[1], expect)
        self.assertEqual([str(w.message) for w in deploy_warnings], [str(w.message) for w in shared_warnings])

    def test_deployer_parses_accepted_mapping_without_forwarding_switch_options(self):
        self.assertEqual(self.read({"ntp": {"server": ["192.0.2.123", {"clock.example.test": {"iburst": "disabled"}}]}})[1],
                         ["192.0.2.123", "clock.example.test"])

    def test_both_readers_reject_same_invalid_options_and_report_locations(self):
        for entries in ([{}], [{"a": {}, "b": {}}], [{"a": {"iburst": True}}], [{"a": {"novel": "enabled"}}],
                        [{"a": {"state": "disabled"}}, "A."], ["time example.test"]):
            with self.subTest(entries=entries):
                with self.assertRaises(ValueError) as shared:
                    parse_ntp_servers(entries)
                system = {"ntp": {"server": entries}}
                host = HOST.infra_settings({"common": {"switch": {"system": system}}})
                self.assertIn(str(shared.exception), host[3])
                with self.assertRaises(DEPLOY.DeployError) as deployed:
                    self.read(system)
                self.assertIn(str(shared.exception), str(deployed.exception))
