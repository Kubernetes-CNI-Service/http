"""Public, stripped template: test the actual render/generate paths independently of role conversion."""
import base64
import contextlib
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import yaml
from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
GEN = load_script("ntpb_eth_entry_generator", ROOT/"ztp/config/cumulus/template/90-c2-generate_configs.py")
SOURCE = b"# keep source, spacing, and final line exactly\n- set: {system: {hostname: source}}\n"


class EthRenderEntryTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enter(self._tmp()))
        service=self.work/"cumulus"; td=service/"template"; templates=td/"03-templates-j2";templates.mkdir(parents=True)
        self.template=templates/"public.yaml.j2";self.template.write_text("- set:\n    system:\n      hostname: {{ d.hostname }}\n")
        self.neutral=service/"default.yaml";self.versioned=service/"default_5.16.5.yaml"
        for target,marker in ((self.neutral,"fallback"),(self.versioned,"versioned")):
            target.write_text(yaml.safe_dump([{"set":{"system":{"config":{"public-neutral-marker":marker}}}}]))
        self.site=td/"01-global.yaml";self.site.write_text(yaml.safe_dump({"version":"5.16.5","system":{"ntp":{"server":["site.example.test"]}}}))
        self.intermediate=td/"91-devices.yaml";self.output=td/"output"
        self.enter(mock.patch.multiple(GEN,SCRIPT_DIR=str(td),TEMPLATES_DIR=str(templates),_GLOBAL_FILE=str(self.site),
                                      DEVICES_FILE=str(self.intermediate),OUTPUT_DIR=str(self.output)))
    def enter(self, cm):
        v=cm.__enter__();self.addCleanup(cm.__exit__,None,None,None);return v
    def _tmp(self):
        return tempfile.TemporaryDirectory()
    def device(self,name):
        return {"hostname":name,"template":"public","vrfs":[]}
    def receipt(self):
        return {"hostname":"source","source_yaml_b64":base64.b64encode(SOURCE).decode(),
                "source_yaml_sha256":hashlib.sha256(SOURCE).hexdigest()}
    def test_direct_render_selects_from_supplied_site_and_never_uses_input_private_key(self):
        g={"version":"9.9","system":{"ntp":{"server":["direct.example.test"]}},
           "_ntpb_minimal_system":[{"set":{"system":{"ntp":{"vrf":"forged"}}}}]}
        out=yaml.safe_load(GEN.render(GEN.build_env(),g,"leaf",self.device("leaf")))[0]["set"]["system"]
        self.assertEqual(out["config"],{"public-neutral-marker":"fallback"})
        self.assertEqual(out["ntp"],{"vrf":"mgmt","server":{"direct.example.test":{"iburst":"enabled","state":"enabled"}}})
        self.assertEqual(out["hostname"],"leaf")
    def test_direct_render_rejects_unequal_ordinary_overlap_without_values(self):
        self.template.write_text("- set: {system: {config: {public-neutral-marker: PUBLIC-CONFLICT}}}\n")
        with self.assertRaisesRegex(ValueError,r"set\.system\.config\.public-neutral-marker") as e:
            GEN.render(GEN.build_env(),{},"leaf",self.device("leaf"))
        for value in ("PUBLIC-CONFLICT","fallback"):
            self.assertNotIn(value,str(e.exception))
    def test_generate_rejects_out_of_scope_global_with_full_path(self):
        csv_file = self.site.with_name("02-devices_config.csv")
        csv_file.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
            "vrf_default,vlan_id,svi_ip,netmask,vrr_ip,vrr_mac,vlan_ports,"
            "bgp_asn,bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl,"
            "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vrr_ip,vrr_mac,vlan_ports\n"
        )
        with mock.patch.object(GEN, "_CSV_FILE", str(csv_file)):
            with contextlib.redirect_stdout(io.StringIO()):
                GEN._generate_devices_yaml()
            self.assertTrue(self.intermediate.is_file())
            site = yaml.safe_load(self.site.read_text())
            site["system"]["security"] = {"state": "enabled"}
            self.site.write_text(yaml.safe_dump(site))
            with contextlib.redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(SystemExit) as refused:
                    GEN._generate_devices_yaml()
        self.assertEqual(refused.exception.code, 1)
        self.assertIn("set.system.security", output.getvalue())
    def test_generate_all_reuses_effective_published_default_and_preserves_91_and_receipt(self):
        g={"version":"9.9","_ntpb_minimal_system":[{"set":{"system":{"ntp":{"vrf":"forged"}}}}]}
        devices={n:self.device(n) for n in ("leaf-a","leaf-b")};devices["source"]=self.receipt()
        GEN._publish_devices_yaml(g,devices);original=self.intermediate.read_bytes()
        with mock.patch.object(GEN,"_refresh_cumulus_defaults_from_global",wraps=GEN._refresh_cumulus_defaults_from_global) as refresh:
            with contextlib.redirect_stdout(io.StringIO()): GEN.generate_all()
        self.assertEqual(refresh.call_count,1)
        self.assertEqual(self.intermediate.read_bytes(),original)
        self.assertEqual((self.output/"source.yaml").read_bytes(),SOURCE)
        for n in ("leaf-a","leaf-b"):
            system=yaml.safe_load((self.output/(n+".yaml")).read_bytes())[0]["set"]["system"]
            self.assertEqual(system["config"],{"public-neutral-marker":"versioned"})
            self.assertEqual(system["ntp"]["server"],{"site.example.test":{"iburst":"enabled","state":"enabled"}})
    def test_csv_to_mini_and_explicit_full_template_same_batch(self):
        csv_file = self.site.with_name("02-devices_config.csv")
        header = ("hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip,"
                  "vrf_default,vlan_id,svi_ip,netmask,vrr_ip,vrr_mac,vlan_ports,"
                  "bgp_asn,bgp_ports,bond_ports,bond_type,bond_mac,peerlink_ports,vrl,"
                  "evpn_vrf,evpn_l3vni,evpn_l3vlan,dhcp_relay,evpn_l2vni,evpn_l2vlan,svi_ip,netmask,vrr_ip,vrr_mac,vlan_ports")
        lines = [header]
        for idx, (name, family, template) in enumerate((
            ("leaf01", "eth", "mini"), ("leaf02", "eth_spx", "mini"),
            ("leaf03", "spx", "mini"), ("leaf04", "eth", "public")), 11):
            fields = [name, family, template, f"192.0.2.{idx}", "24", "192.0.2.1", f"02:00:00:00:00:{idx}"]
            lines.append(",".join(fields + [""] * (len(header.split(",")) - len(fields))))
        csv_file.write_text("\n".join(lines) + "\n")
        self.site.write_text(yaml.safe_dump({"schema_version": 1, "switches": [
            {"eth": {"version": "5.16.5", "system": {"ntp": {"server": ["eth.example.test"]}, "dns": {"domain": "eth-only.invalid"}}}},
            {"spx": {"version": "5.19.0", "system": {"ntp": {"server": ["spx.example.test"]}}}}]}))
        with mock.patch.object(GEN, "_CSV_FILE", str(csv_file)):
            GEN._generate_devices_yaml()
            GEN.generate_all()
        for i in range(1, 5):
            name = f"leaf0{i}"
            doc = yaml.safe_load((self.output / (name + ".yaml")).read_bytes())[0]["set"]
            self.assertEqual(name, doc["system"]["hostname"])
            self.assertEqual("fallback" if i == 3 else "versioned", doc["system"]["config"]["public-neutral-marker"])
            self.assertIn("spx.example.test" if i == 3 else "eth.example.test", doc["system"]["ntp"]["server"])
            if i == 3:
                self.assertNotIn("eth-only.invalid", str(doc))
            if i < 4:
                self.assertEqual({"eth0"}, set(doc["interface"]))
                self.assertEqual({f"192.0.2.{10+i}/24": {}}, doc["interface"]["eth0"]["ipv4"]["address"])
            else:
                self.assertNotIn("interface", doc)

    def test_source_only_can_publish_without_any_minimal_or_role_template(self):
        GEN._publish_devices_yaml({},{"source":self.receipt()})
        self.site.unlink();self.template.unlink()
        with contextlib.redirect_stdout(io.StringIO()): GEN.generate_all()
        self.assertEqual((self.output/"source.yaml").read_bytes(),SOURCE)
