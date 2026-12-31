"""NTPB O-A5: real NVOS family selection, device outputs, and the publisher minimum."""
import contextlib
import copy
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml
from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
GEN = load_script("ntpb_nvos_full", ROOT / "ztp/config/nvos/template/90-c2-generate_configs.py")
PUB = load_script("ntpb_nvos_defaults", ROOT / "ztp/config/nvos/d-hostname2mac.py")


class DnsAddressOptionsTests(unittest.TestCase):
    def _check_vrf_precedence(self, dns_override, expected):
        for family in ("ib", "nvl"):
            with self.subTest(family=family):
                # Opaque fixture option checks preservation; it is not a device capability claim.
                base = {"dns": {"server": {"192.0.2.53": {"vrf": "site", "fixture-option": "keep"}}}}
                system = PUB._normalize_default_system(base, {"dns": dns_override}, section=family)
                self.assertEqual(system["dns"], expected)

    def test_explicit_empty_clears_only_the_inherited_address_vrf(self):
        self._check_vrf_precedence(
            {"vrf": ""},
            {"server": {"192.0.2.53": {"fixture-option": "keep"}}},
        )

    def test_absent_top_level_vrf_preserves_the_address_vrf_and_its_other_options(self):
        self._check_vrf_precedence(
            {},
            {"server": {"192.0.2.53": {"vrf": "site", "fixture-option": "keep"}}},
        )


class FamilyFullTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.service = root / "config/nvos"
        td = self.service / "template"
        project = root / "project"
        td.mkdir(parents=True)
        project.mkdir()
        self.site = project / "01-global.yaml"
        self.csv = project / "02-devices_config.csv"
        (td / self.site.name).symlink_to(self.site)
        (td / self.csv.name).symlink_to(self.csv)
        self.neutral = self.service / "default.yaml"
        self.neutral.write_text(yaml.safe_dump([{"set": {"system": {
            "security": {"password-hardening": {"state": "disabled"}},
            "ztp": {"config-save": "enabled"},
        }}}]))
        self.by_family = {"ib": "192.0.2.123", "nvl": "198.51.100.123"}
        doc = {"schema_version": 1,
               "common": {"switch": {"system": {"config": {"auto-save": {"state": "enabled"}}}}},
               "switches": [{f: {"system": {"ntp": {"server": [h]}}}} for f, h in self.by_family.items()]}
        self.site.write_text(yaml.safe_dump(doc))
        self.csv.write_text("hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac\n"
                            "ib01,ib,,192.0.2.11,24,192.0.2.1,,,,,\n"
                            "nvl01,nvl,,198.51.100.12,24,198.51.100.1,,203.0.113.12,24,203.0.113.1,\n")
        self.out = root / "out"
        patches = mock.patch.multiple(GEN, SCRIPT_DIR=str(td), _GLOBAL_FILE=str(td / self.site.name),
                                      _CSV_FILE=str(td / self.csv.name), OUTPUT_IB_DIR=str(self.out / "ib"),
                                      OUTPUT_NVL_DIR=str(self.out / "nvl"))
        patches.start()
        self.addCleanup(patches.stop)

    def test_explicit_mini_equivalent_to_legacy_na_and_empty(self):
        original = self.csv.read_text()
        outputs = []
        for template in ("mini", "NA", ""):
            self.csv.write_text(original.replace(",ib,,", f",ib,{template},").replace(",nvl,,", f",nvl,{template},"))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(2, GEN._generate_all_ib())
            files = [(self.out / family / (family + "01.yaml")).read_bytes() for family in ("ib", "nvl")]
            for family, data in zip(("ib", "nvl"), files):
                block = yaml.safe_load(data)[0]["set"]
                self.assertEqual(family + "01", block["system"]["hostname"])
                self.assertIn(self.by_family[family], block["system"]["ntp"]["server"])
                self.assertEqual(family == "nvl", "eth1" in block["interface"])
                self.assertIn("acl-default-loopback-ipv6", block["interface"]["lo"]["acl"])
                self.assertNotIn("router", block)
            outputs.append(files)
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], outputs[2])

    def test_both_device_files_match_their_own_published_minimum_and_keep_interfaces(self):
        neutral, global_bytes = self.neutral.read_bytes(), self.site.read_bytes()
        self.assertTrue(Path(GEN._GLOBAL_FILE).samefile(self.service / "template/01-global.yaml"))
        self.assertTrue(Path(GEN._GLOBAL_FILE).samefile(self.site))
        published = PUB._rendered_nvos_release_defaults(str(self.service), {"ib", "nvl"})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(GEN._generate_all_ib(), 2)
        for family, hostname, eth0 in (("ib", "ib01", "192.0.2.11"), ("nvl", "nvl01", "198.51.100.12")):
            with self.subTest(family=family):
                device = yaml.safe_load((self.out / family / (hostname + ".yaml")).read_bytes())[0]["set"]
                minimum = yaml.safe_load(published[family]["bytes"])[0]["set"]["system"]
                self.assertNotIn("hostname", minimum)
                self.assertEqual(device["system"], dict(minimum, hostname=hostname))
                self.assertEqual(device["system"]["security"]["password-hardening"], {"state": "disabled"})
                self.assertEqual(device["system"]["ztp"], {"config-save": "enabled"})
                self.assertEqual(device["system"]["ntp"]["server"], {
                    self.by_family[family]: {"iburst": "enabled", "state": "enabled"}})
                self.assertEqual(set(device["interface"]), {"eth0", "lo"} | ({"eth1"} if family == "nvl" else set()))
                self.assertEqual(device["interface"]["eth0"]["ipv4"]["address"], {eth0 + "/24": {}})
                if family == "nvl":
                    self.assertEqual(device["interface"]["eth1"]["ipv4"]["gateway"], {"203.0.113.1": {}})
        self.assertEqual((neutral, global_bytes), (self.neutral.read_bytes(), self.site.read_bytes()))

    def test_scoped_nvl_does_not_use_ib_and_each_device_owns_its_nested_system(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(GEN._generate_all_ib(switch_scope="nvl"), 1)
        self.assertFalse((self.out / "ib").exists())
        block = yaml.safe_load((self.out / "nvl/nvl01.yaml").read_bytes())[0]["set"]["system"]
        self.assertEqual(block["ntp"]["server"], {
            "198.51.100.123": {"iburst": "enabled", "state": "enabled"}})
        cfg = GEN.load_global("nvl")
        original = copy.deepcopy(cfg)
        first = GEN._build_system_ib("first", cfg)
        first["security"]["password-hardening"]["state"] = "changed-in-memory"
        second = GEN._build_system_ib("second", cfg)
        self.assertEqual(second["security"]["password-hardening"], {"state": "disabled"})
        self.assertEqual(second["hostname"], "second")
        self.assertEqual(cfg, original)

    def test_two_members_of_one_batch_do_not_share_mutable_minimum_or_hostname(self):
        with self.csv.open("a") as stream:
            stream.write("ib02,ib,,192.0.2.12,24,192.0.2.1,,,,,\n")
        produced = {}
        real_write = GEN._write_yaml_ib

        def remember(doc, path):
            real_write(doc, path)
            produced[Path(path).stem] = doc[0]["set"]["system"]

        with mock.patch.object(GEN, "_write_yaml_ib", side_effect=remember), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(GEN._generate_all_ib(switch_scope="ib"), 2)
        self.assertEqual({name: sys["hostname"] for name, sys in produced.items()}, {"ib01": "ib01", "ib02": "ib02"})
        self.assertFalse((self.out / "nvl").exists())
        first, second = produced["ib01"], produced["ib02"]
        first["security"]["password-hardening"]["state"] = "changed-in-memory"
        self.assertEqual(second["security"]["password-hardening"]["state"], "disabled")
        on_disk = yaml.safe_load((self.out / "ib/ib01.yaml").read_bytes())[0]["set"]["system"]
        self.assertEqual(on_disk["security"]["password-hardening"]["state"], "disabled")

    def test_missing_vrfs_do_not_gain_cumulus_mgmt_in_nvos_default_or_device(self):
        # The pre-NTPB NVOS device builder kept DNS hosts as empty mappings
        # and emitted no NTP VRF when the project and neutral did not name one.
        site = yaml.safe_load(self.site.read_bytes())
        site["common"]["switch"]["system"]["dns"] = {"server": ["192.0.2.53"]}
        self.site.write_text(yaml.safe_dump(site))
        published = PUB._rendered_nvos_release_defaults(str(self.service), {"ib", "nvl"})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(GEN._generate_all_ib(), 2)
        for family in ("ib", "nvl"):
            for source, packet in (("device", (self.out/family/(family+"01.yaml")).read_bytes()),
                                   ("minimum", published[family]["bytes"])):
                with self.subTest(family=family, source=source):
                    system = yaml.safe_load(packet)[0]["set"]["system"]
                    self.assertEqual(system["dns"], {"server": {"192.0.2.53": {}}})
                    self.assertEqual(system["ntp"], {"server": {self.by_family[family]: {
                        "iburst": "enabled", "state": "enabled"}}})

    def _assert_explicit_dns_vrf(self, vrf, expected_dns):
        # Q-164: use public project input and compare both outputs independently.
        site = yaml.safe_load(self.site.read_bytes())
        site["common"]["switch"]["system"]["dns"] = {"server": ["192.0.2.53"], "vrf": vrf}
        self.site.write_text(yaml.safe_dump(site))
        published = PUB._rendered_nvos_release_defaults(str(self.service), {"ib", "nvl"})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(GEN._generate_all_ib(), 2)
        for family in ("ib", "nvl"):
            device = (self.out / family / (family + "01.yaml")).read_bytes()
            for source, packet in (("device", device), ("minimum", published[family]["bytes"])):
                with self.subTest(family=family, source=source, vrf=vrf):
                    system = yaml.safe_load(packet)[0]["set"]["system"]
                    self.assertEqual(system["dns"], expected_dns)

    def test_named_dns_vrf_is_on_each_server_not_the_system_dns_mapping(self):
        self._assert_explicit_dns_vrf("site", {"server": {"192.0.2.53": {"vrf": "site"}}})

    def test_explicit_empty_dns_vrf_omits_the_key_without_a_default(self):
        self._assert_explicit_dns_vrf("", {"server": {"192.0.2.53": {}}})
