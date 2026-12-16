"""Public site inputs for the NTPB minimal configuration publisher."""
import copy
from pathlib import Path
import unittest

from test_cases.module_loader import load_script


PUBLISHER = load_script("ntpb_minimal", Path(__file__).resolve().parents[1] /
                        "ztp/config/cumulus/d-hostname2mac.py")


class MinimalSiteTests(unittest.TestCase):
    def test_neutral_servers_inherit_defaults_and_site_vrf_without_an_explicit_server_list(self):
        root = Path(__file__).resolve().parents[1] / "ztp/config"
        for family, neutral in (("eth", "cumulus/default.yaml"), ("eth", "cumulus/default_5.16.5.yaml"),
                                ("ib", "nvos/default.yaml"), ("nvl", "nvos/default.yaml")):
            template = PUBLISHER._strict_yaml_load((root / neutral).read_text())
            base = template[0]["set"]["system"]
            for vrf_override, expected_vrf in ((None, "mgmt"), ("", "mgmt"), ("site", "site")):
                with self.subTest(family=family, neutral=neutral, vrf=vrf_override):
                    site = {} if vrf_override is None else {
                        "dns": {"vrf": vrf_override}, "ntp": {"vrf": vrf_override}}
                    original = copy.deepcopy((template, site))
                    result = PUBLISHER._default_document_with_global(template, site, section=family)[0]["set"]["system"]
                    self.assertEqual(result["ntp"]["server"], {"ntp.ubuntu.com": {"iburst": "enabled", "state": "enabled"}})
                    wanted_vrf = expected_vrf if family == "eth" else vrf_override
                    if wanted_vrf is None:
                        self.assertNotIn("vrf", result["ntp"])
                    else:
                        self.assertEqual(result["ntp"]["vrf"], wanted_vrf)
                    self.assertEqual(set(result["dns"]["server"]), set(base["dns"]["server"]))
                    self.assertTrue(result["dns"]["server"])
                    self.assertTrue(all(options == ({"vrf": wanted_vrf} if wanted_vrf else {})
                                        for options in result["dns"]["server"].values()))
                    self.assertNotIn("vrf", result["dns"])
                    if "security" in base:
                        self.assertEqual(result["security"], base["security"])
                    self.assertEqual((template, site), original)
        # A family with no DNS or NTP at all does not acquire an invented configuration section.
        empty = [{"set": {"system": {}}}]
        self.assertEqual(PUBLISHER._default_document_with_global(empty, {}), empty)

    def test_forbidden_set_key_is_named_even_if_system_is_missing(self):
        with self.assertRaisesRegex(ValueError, r"set\.interface"):
            PUBLISHER._default_document_with_global([{"set": {"interface": {}}}], {}, section="nvl")

    def test_all_families_project_site_servers_and_vrf_without_mutating_inputs(self):
        for family in ("eth", "ib", "nvl"):
            for vrf_props, expected_vrf in [({}, "mgmt"), ({"vrf": ""}, "mgmt"), ({"vrf": "site"}, "site")]:
                with self.subTest(family=family, vrf=expected_vrf):
                    base = [{"set": {"system": {"ntp": {"state": "enabled"}}}}]
                    site = {"dns": dict(vrf_props, server=["192.0.2.53"]),
                            "ntp": dict(vrf_props, server=["clock.example.test",
                                {"192.0.2.123": {"state": "disabled"}}])}
                    before = copy.deepcopy((base, site))
                    result = PUBLISHER._default_document_with_global(base, site, section=family)
                    wanted_vrf = expected_vrf if family == "eth" else vrf_props.get("vrf")
                    ntp_vrf = {"vrf": wanted_vrf} if family == "eth" else vrf_props
                    self.assertEqual(result, [{"set": {"system": {
                        "dns": {"server": {"192.0.2.53": {"vrf": wanted_vrf} if wanted_vrf else {}}},
                        "ntp": {**ntp_vrf, "state": "enabled", "server": {
                            "clock.example.test": {"iburst": "enabled", "state": "enabled"},
                            "192.0.2.123": {"iburst": "enabled", "state": "disabled"}}}}}}])
                    self.assertEqual(before, (base, site))

    def test_invalid_site_option_is_refused_instead_of_becoming_a_server_name(self):
        with self.assertRaisesRegex(ValueError, r"server\[0\]"):
            PUBLISHER._normalize_default_system({}, {"ntp": {"server": [
                {"clock.example.test": {"state": True}}]}})

    def test_minimal_output_rejects_out_of_scope_paths_but_preserves_nvos_fields(self):
        for base, site, family, expected_path in (
                ([{"set": {"system": {}}}], {"security": {}}, "eth", "set.system.security"),
                ([{"set": {"system": {}, "interface": {}}}], {}, "ib", "set.interface"),
                ([{"set": {"system": {}}}, {"unset": {}}], {}, "eth", "unset"),
                ([{"set": {"system": {}}}], {"unknown": {}}, "nvl", "set.system.unknown")):
            with self.subTest(path=expected_path):
                with self.assertRaises(ValueError) as refused:
                    PUBLISHER._default_document_with_global(base, site, section=family)
                self.assertIn(expected_path, str(refused.exception))
                if site:
                    self.assertIn("01-global.yaml", str(refused.exception))
                    self.assertIn("移除", str(refused.exception))
                    self.assertIn("重新 load", str(refused.exception))
        extra = {"security": {"password-hardening": {"state": "enabled"}}, "ztp": {}}
        for family in ("ib", "nvl"):
            self.assertEqual(PUBLISHER._default_document_with_global([{"set": {"system": {}}}],
                             extra, section=family), [{"set": {"system": extra}}])
