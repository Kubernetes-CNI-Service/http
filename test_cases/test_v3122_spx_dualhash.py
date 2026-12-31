#!/usr/bin/env python3
"""Direct and multi-script workflow tests for v3.1.22 `P1` Fabric Studio integration,
per-network `yaml-file` sources, `Y22-2` loopback replacement, `R22-4` dual-salt
external YAML verification, `fabricstudio_web_url`, SPX DHCP routing, and `BUG-12`/`BUG-13`.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import importlib.util
from io import BytesIO
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from openpyxl import Workbook
import yaml

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "ztp/tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import tools.device_identity as device_identity  # noqa: E402
from ztp.tools import spx_integration  # noqa: E402


def _load_script(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(name)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        if prev is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prev
    return mod


LOAD = _load_script("v3122_spx_day0_load", "DAY0-Prepare/11-load.py")
DHCP = _load_script("v3122_spx_dhcp_gen", "ztp/config/isc-dhcp-server/c1-generate_dhcp.py")
C2 = _load_script("v3122_spx_c2_gen", "ztp/config/cumulus/template/90-c2-generate_configs.py")
PUB = _load_script("v3122_spx_publisher", "ztp/config/cumulus/d-hostname2mac.py")
PW_TOOL = _load_script("v3122_spx_pw_tool", "tools/password-update.py")


def _sample_global_doc(cumulus_hash: str, *, spx_version: str = "5.19.0", web_url: str | None = None) -> dict:
    http_cfg: dict[str, object] = {
        "status": "enabled",
        "address": "203.0.113.80",
        "http_root": "/var/www/html",
        "package": "apache2",
        "port": 8080,
    }
    if web_url is not None:
        http_cfg["fabricstudio_web_url"] = web_url
    return {
        "schema_version": 2,
        "common": {
            "mgmt": {
                "dhcp-server": {"status": "enabled", "package": "isc-dhcp-server"},
                "http": http_cfg,
                "ztp": {"status": "enabled", "ztp_url_prefix": "/ztp"},
            },
            "switch": {
                "system": {
                    "config": {"auto-save": {"state": "enabled"}},
                    "dns": {"server": ["192.0.2.53", "198.51.100.53"]},
                    "ntp": {"server": ["192.0.2.123"]},
                    "date-time": {"timezone": "Asia/Shanghai"},
                },
            },
        },
        "switches": [
            {
                "eth": {
                    "version": "5.16.4",
                    "yaml-file": {"source": "built-in"},
                    "mlag": {"init-delay": 20, "priority": [100, 200]},
                    "vrr": {"base_mac": "02:00:5e:01:00:00", "gateway_ip": "subnet_maximum"},
                    "system": {
                        "aaa": {
                            "user": {
                                "cumulus": {
                                    "full-name": "cumulus,,,",
                                    "hashed-password": cumulus_hash,
                                },
                            },
                        },
                        "ntp": {"vrf": "mgmt"},
                        "dns": {"vrf": "mgmt", "domain": "mgmt.example.invalid"},
                    },
                },
            },
            {
                "spx": {
                    "version": spx_version,
                    "yaml-file": {"source": "fabricstudio", "input": "fabricstudio/spx.yaml", "planes": [0]},
                },
            },
            {
                "ib": {
                    "version": "25-03-2008",
                    "system": {
                        "aaa": {"user": {"admin": {"password": "*"}}},
                        "security": {"password-hardening": {"state": "disabled"}},
                        "ztp": {"config-save": "enabled"},
                    },
                },
            },
            {
                "nvl": {
                    "version": "25.02.4347",
                    "system": {
                        "aaa": {"user": {"admin": {"password": "*"}}},
                        "security": {"password-hardening": {"state": "disabled"}},
                        "ztp": {"config-save": "enabled"},
                    },
                },
            },
        ],
    }


def _build_eth_site_workbook_bytes(hostname: str = "gen-oob-01") -> bytes:
    from spx_config.site_network.engine import HEADERS, SHEETS

    wb = Workbook()
    wb.remove(wb.active)
    for sheet in sorted(SHEETS):
        hdrs = set(HEADERS.get(sheet, {"Notes"}))
        if sheet == "P2P":
            hdrs.update(("A Bond", "A MLAG", "Z Bond", "Z MLAG", "A EVPN MH ID", "Z EVPN MH ID", "LACP", "LACP Bypass"))
        if sheet == "Devices":
            hdrs.update(("Mgmt IP", "Mgmt Gateway", "Fabric Loopback"))
        wb.create_sheet(sheet).append(sorted(hdrs))

    def _add(sheet_name: str, row_map: dict):
        wb[sheet_name].append([row_map.get(c.value) for c in wb[sheet_name][1]])

    _add("Devices", {
        "Hostname": hostname,
        "Group": "oob_leaf",
        "Mgmt IP": "192.0.2.99/24",
        "Mgmt Gateway": "192.0.2.254",
        "Fabric Loopback": "198.51.100.11/32",
    })
    _add("VLAN", {"Scope Type": "global", "VLAN Template": "OOB", "VLAN ID": 100, "VRF": "default", "VRR State": False})
    _add("BGP", {"BGP Profile": "SITE", "EVPN AF": False})
    _add("Port Profiles", {"Profile": "BMC", "Mode": "access", "VLANs": 100})
    _add("P2P", {"A Device": hostname, "A Port": "1", "Z Device": "bmc-01", "Z Port": "eth0", "Port Profile": "BMC"})
    _add("Interface", {"Managed Device": hostname, "Cumulus Parent Interface": "swp1", "Member Source Ports": "1"})
    buf = BytesIO()
    wb.save(buf)
    wb.close()
    return buf.getvalue()


class FabricStudioZeroModAndIntegrationTests(unittest.TestCase):
    """Verify unmodified `spx_config` package, SPX & ETH generation, `Y22-2`, and `R22-4`."""

    def test_vendored_spx_config_has_no_bytecode_and_matches_upstream_archive_when_present(self):
        spx_root = ROOT / "ztp/tools/spx_config"
        self.assertTrue((spx_root / "__init__.py").is_file())
        self.assertTrue((spx_root / "generator.py").is_file())
        self.assertTrue((spx_root / "site_network/engine.py").is_file())

        actual_files = {
            p.relative_to(spx_root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in spx_root.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc")
        }
        self.assertEqual(166, len(actual_files))

        upstream_tar = Path("/Users/joeyyang/Desktop/logs/fabricstudio/fabricstudio-main.tar.gz")
        if upstream_tar.is_file():
            expected_files = {}
            prefix = "fabricstudio-main/src/spx_config/"
            with tarfile.open(upstream_tar, "r:gz") as tf:
                for member in tf.getmembers():
                    if not member.isfile() or not member.name.startswith(prefix):
                        continue
                    rel = member.name[len(prefix):]
                    if "__pycache__" in rel.split("/") or rel.endswith(".pyc") or rel.endswith(".DS_Store"):
                        continue
                    fh = tf.extractfile(member)
                    assert fh is not None
                    expected_files[rel] = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(expected_files, actual_files)

    def test_spx_two_tier_generation_isolates_inputs_maps_aliases_merges_base_and_remaps_lo_ip(self):
        pw_hash = spx_integration.pure_sha512_crypt("SpxValid#2026!", "SaltAlpha1234567")
        global_doc = _sample_global_doc(pw_hash, spx_version="5.19.0")
        spx_yaml = {
            "schema_version": 1,
            "fabric": {
                "topology": "two-tier",
                "ra_version": "2.4",
                "platform": "GB300",
                "model": "SN5610",
                "cumulus_version": "5.19.0",
                "network_mode": "l3evpn",
                "plane_count": 2,
                "su_count": 1,
                "spine_count": 2,
                "rail_count": 1,
                "leaves_per_rail": 1,
                "hosts_per_su": 1,
            },
            "tenants": [{"name": "tenant01", "vni": 4001, "default": True}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj-spx"
            fs_dir = proj / "fabricstudio"
            fs_dir.mkdir(parents=True)
            in_file = fs_dir / "spx.yaml"
            in_bytes = yaml.safe_dump(spx_yaml, sort_keys=False).encode("utf-8")
            in_file.write_bytes(in_bytes)
            in_sha_before = hashlib.sha256(in_bytes).hexdigest()

            aliases_csv = (
                "P2P Device Name,Alias,Generator Name\n"
                "P2P-SPX-LEAF0,SITE-SPX-LEAF01,leaf-p0-su00-r0-0\n"
                "P2P-SPX-SPINE0,SITE-SPX-SPINE01,spine-p0-s00\n"
            ).encode("utf-8")
            # Note: `spine-p0-s01` intentionally shares the exact CSV hostname (same-name needs no alias row!)
            expected_devices = {
                "site-spx-leaf01": {
                    "hostname": "SITE-SPX-LEAF01",
                    "dev_type": "spx",
                    "eth0_ip_cidr": "198.51.100.11/24",
                    "eth0_gw": "198.51.100.1",
                    "eth1_ip_cidr": "198.51.100.111/24",
                    "eth1_gw": "198.51.100.1",
                    "lo_ip": "192.0.2.201/32",
                },
                "site-spx-spine01": {
                    "hostname": "SITE-SPX-SPINE01",
                    "dev_type": "spx",
                    "eth0_ip_cidr": "198.51.100.12/24",
                    "eth0_gw": "198.51.100.1",
                    "eth1_ip_cidr": "",
                    "eth1_gw": "",
                    "lo_ip": "192.0.2.202/32",
                },
                "spine-p0-s01": {
                    "hostname": "spine-p0-s01",
                    "dev_type": "spx",
                    "eth0_ip_cidr": "198.51.100.13/24",
                    "eth0_gw": "198.51.100.1",
                    "eth1_ip_cidr": "",
                    "eth1_gw": "",
                    "lo_ip": "",
                },
            }
            aliases = device_identity.parse_device_aliases_bytes(
                aliases_csv,
                known_canonicals=[d["hostname"] for d in expected_devices.values()],
                strict_header=True,
            )
            policy = global_doc["switches"][1]["spx"]["yaml-file"]

            outputs = spx_integration.generate_fabricstudio_candidates(
                project_dir=proj,
                family="spx",
                yaml_file_policy=policy,
                global_data=global_doc,
                expected_devices=expected_devices,
                aliases=aliases,
                target_version="5.19.0",
            )

            # Input isolation: `<project>/fabricstudio/spx.yaml` is untouched and clean.
            self.assertEqual(in_sha_before, hashlib.sha256(in_file.read_bytes()).hexdigest())
            self.assertEqual(["spx.yaml"], [p.name for p in fs_dir.iterdir()])
            self.assertEqual(
                {"SITE-SPX-LEAF01.yaml", "SITE-SPX-SPINE01.yaml", "spine-p0-s01.yaml"},
                set(outputs),
            )

            leaf_doc = yaml.safe_load(outputs["SITE-SPX-LEAF01.yaml"])[0]["set"]
            spine_doc = yaml.safe_load(outputs["SITE-SPX-SPINE01.yaml"])[0]["set"]

            # Managed base merge checks
            self.assertEqual("SITE-SPX-LEAF01", leaf_doc["system"]["hostname"])
            self.assertEqual(pw_hash, leaf_doc["system"]["aaa"]["user"]["cumulus"]["hashed-password"])
            self.assertEqual("Asia/Shanghai", leaf_doc["system"]["date-time"]["timezone"])
            self.assertIn("192.0.2.53", leaf_doc["system"]["dns"]["server"])
            self.assertIn("192.0.2.123", leaf_doc["system"]["ntp"]["server"])
            self.assertEqual("enabled", leaf_doc["system"]["config"]["auto-save"]["state"])
            self.assertIn("snippet", leaf_doc["system"]["config"])
            self.assertEqual({"198.51.100.11/24": {}}, leaf_doc["interface"]["eth0"]["ipv4"]["address"])
            self.assertEqual({"198.51.100.1": {}}, leaf_doc["interface"]["eth0"]["ipv4"]["gateway"])
            self.assertEqual({"198.51.100.111/24": {}}, leaf_doc["interface"]["eth1"]["ipv4"]["address"])
            self.assertNotIn("eth1", spine_doc["interface"])

            # Y22-2 structural loopback replacement checks across Leaf & Spine!
            self.assertEqual({"192.0.2.201/32": {}}, leaf_doc["interface"]["lo"]["ipv4"]["address"])
            self.assertEqual("192.0.2.201", leaf_doc["router"]["bgp"]["router-id"])
            self.assertEqual("192.0.2.201", leaf_doc["nve"]["vxlan"]["source"]["address"])
            self.assertEqual("192.0.2.201:4001", leaf_doc["vrf"]["tenant01"]["router"]["bgp"]["rd"])
            self.assertIn("192.0.2.202", leaf_doc["vrf"]["default"]["router"]["bgp"]["neighbor"])
            self.assertIn("192.0.2.201", spine_doc["vrf"]["default"]["router"]["bgp"]["neighbor"])


            # Mini and full business output must agree on the selected network's system.
            spx_hash = spx_integration.pure_sha512_crypt("SpareNetwork#1", "AnotherSalt01234")
            global_doc["switches"][1]["spx"]["system"] = {
                "aaa": {"user": {"cumulus": {"hashed-password": spx_hash}}},
                "ntp": {"server": ["203.0.113.123"]},
            }
            for row in expected_devices.values():
                row["template"] = "mini"
                row["has_eth1"] = bool(row.get("eth1_ip_cidr"))
            minis = {name: doc for _, name, doc in
                     LOAD._mini_documents(PUB, global_doc, expected_devices.values())}
            def generate():
                return spx_integration.generate_fabricstudio_candidates(
                    project_dir=proj, family="spx", yaml_file_policy=policy, global_data=global_doc,
                    expected_devices=expected_devices, aliases=aliases, target_version="5.19.0",
                    mini_by_host=minis)
            candidate = generate()
            body = yaml.safe_load(candidate["SITE-SPX-LEAF01.yaml"])[0]["set"]
            self.assertNotIn("mgmt.example.invalid", str(body["system"]))
            self.assertEqual(spx_hash, body["system"]["aaa"]["user"]["cumulus"]["hashed-password"])
            self.assertEqual({"203.0.113.123"}, set(body["system"]["ntp"]["server"]))
            self.assertIn("snippet", body["system"]["config"])
            self.assertEqual(leaf_doc["router"], body["router"])
            self.assertEqual(leaf_doc["interface"]["eth1"], body["interface"]["eth1"])
            in_file.unlink()
            with self.assertRaises(spx_integration.SpxIntegrationError):
                generate()
            in_file.write_bytes(in_bytes)
            self.assertEqual(candidate, generate())

    def test_eth_site_network_compile_and_render_with_y22_2_swap_safety(self):
        pw_hash = spx_integration.pure_sha512_crypt("EthValid#2026!", "SaltBeta87654321")
        global_doc = _sample_global_doc(pw_hash)
        wb_bytes = _build_eth_site_workbook_bytes("gen-oob-01")

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "site01"
            (proj / "fabricstudio").mkdir(parents=True)
            wb_path = proj / "fabricstudio/eth-inventory.xlsx"
            wb_path.write_bytes(wb_bytes)
            wb_sha = hashlib.sha256(wb_bytes).hexdigest()

            aliases = device_identity.parse_device_aliases_bytes(
                b"P2P Device Name,Alias,Generator Name\nOOB-LEAF-01,PROD-OOB-01,gen-oob-01\n",
                known_canonicals=["PROD-OOB-01"],
                strict_header=True,
            )
            expected_devices = {
                "prod-oob-01": {
                    "hostname": "PROD-OOB-01",
                    "dev_type": "eth",
                    "eth0_ip_cidr": "203.0.113.11/24",
                    "eth0_gw": "203.0.113.1",
                    "eth1_ip_cidr": "",
                    "eth1_gw": "",
                    "lo_ip": "198.51.100.99/32",
                },
            }
            outputs = spx_integration.generate_fabricstudio_candidates(
                project_dir=proj,
                family="eth",
                yaml_file_policy={"source": "fabricstudio", "input": "fabricstudio/eth-inventory.xlsx", "site": "site01"},
                global_data=global_doc,
                expected_devices=expected_devices,
                aliases=aliases,
                target_version="5.18.1",
            )
            self.assertEqual(wb_sha, hashlib.sha256(wb_path.read_bytes()).hexdigest())
            rendered = yaml.safe_load(outputs["PROD-OOB-01.yaml"])[0]["set"]
            self.assertEqual("PROD-OOB-01", rendered["system"]["hostname"])
            self.assertEqual({"203.0.113.11/24": {}}, rendered["interface"]["eth0"]["ipv4"]["address"])
            self.assertEqual({"198.51.100.99/32": {}}, rendered["interface"]["lo"]["ipv4"]["address"])
            self.assertEqual(pw_hash, rendered["system"]["aaa"]["user"]["cumulus"]["hashed-password"])
            self.assertIn("swp1", rendered["interface"])

        # Direct Y22-2 mutual-swap & prefix non-interference test (`192.0.2.1 <-> 192.0.2.2`, `192.0.2.10` untouched)
        doc_a = [{"set": {
            "interface": {"lo": {"type": "loopback", "ipv4": {"address": {"192.0.2.1/32": {}}}}},
            "router": {"bgp": {"router-id": "192.0.2.1"}},
            "nve": {"vxlan": {"source": {"address": "192.0.2.1"}}},
            "vrf": {
                "default": {"router": {"bgp": {"neighbor": {"192.0.2.2": {"peer-group": "overlay"}, "192.0.2.10": {"peer-group": "underlay"}}}}},
                "TEN1": {"router": {"bgp": {"router-id": "192.0.2.1", "rd": "192.0.2.1:4001"}}},
            },
        }}]
        doc_b = [{"set": {
            "interface": {"lo": {"type": "loopback", "ipv4": {"address": {"192.0.2.2/32": {}}}}},
            "router": {"bgp": {"router-id": "192.0.2.2"}},
            "vrf": {"default": {"router": {"bgp": {"neighbor": {"192.0.2.1": {"peer-group": "overlay"}}}}}},
        }}]
        remapped, lo_map = spx_integration.apply_y22_2_loopback_replacement([
            ("SW1", doc_a, {"lo_ip": "192.0.2.2/32"}),
            ("SW2", doc_b, {"lo_ip": "192.0.2.1/32"}),
        ])
        self.assertEqual({"192.0.2.1": "192.0.2.2", "192.0.2.2": "192.0.2.1"}, lo_map)
        sw1 = remapped["SW1"][0]["set"]
        sw2 = remapped["SW2"][0]["set"]
        self.assertEqual({"192.0.2.2/32": {}}, sw1["interface"]["lo"]["ipv4"]["address"])
        self.assertEqual("192.0.2.2:4001", sw1["vrf"]["TEN1"]["router"]["bgp"]["rd"])
        self.assertIn("192.0.2.1", sw1["vrf"]["default"]["router"]["bgp"]["neighbor"])
        self.assertIn("192.0.2.10", sw1["vrf"]["default"]["router"]["bgp"]["neighbor"])
        self.assertEqual({"192.0.2.1/32": {}}, sw2["interface"]["lo"]["ipv4"]["address"])

    def test_r22_4_external_yaml_dual_salt_verification_and_per_network_lookup(self):
        plain_pw = "NetOps#DualSalt99"
        hash_global = spx_integration.pure_sha512_crypt(plain_pw, "GlobalSalt000001")
        hash_external = spx_integration.pure_sha512_crypt(plain_pw, "ExternSalt999999")
        self.assertNotEqual(hash_global, hash_external)
        global_doc = _sample_global_doc(hash_global)

        raw_ext_bytes = (
            "# Imported verbatim comment preserved\n"
            "- set:\n"
            "    system:\n"
            "      hostname: LEAF-EXT-01\n"
            "      aaa:\n"
            "        user:\n"
            "          cumulus:\n"
            f"            hashed-password: '{hash_external}'\n"
            "    interface:\n"
            "      eth0:\n"
            "        ipv4:\n"
            "          address:\n"
            "            192.0.2.11/24: {}\n"
            "          gateway:\n"
            "            192.0.2.1: {}\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "ext-proj"
            batch_dir = proj / "import-configs/eth/20261219_060000"
            batch_dir.mkdir(parents=True)
            ext_file = batch_dir / "LEAF-EXT-01.yaml"
            ext_file.write_bytes(raw_ext_bytes)
            (proj / "01-global.yaml").write_text(yaml.safe_dump(global_doc, sort_keys=False), encoding="utf-8")
            csv_path = proj / "02-devices_config.csv"
            csv_path.write_text(
                "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip\n"
                "LEAF-EXT-01,eth,tan-leaf,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11,NA,NA,NA,NA,NA\n",
                encoding="utf-8",
            )

            # 1) Non-interactive without credentials_fd fails closed on different salt
            with LOAD.select_import_config_set(proj, "", network="eth") as sel:
                self.assertEqual(proj / "import-configs/eth", sel.root_path)
                self.assertEqual("20261219_060000", sel.name)
                with mock.patch("sys.stdin.isatty", return_value=False):
                    with self.assertRaisesRegex(LOAD.LoadError, "salt 不同|--credentials-fd"):
                        LOAD.preflight_import_configs(sel, csv_path, network="eth", global_data=global_doc)

            # 2) Wrong password on --credentials-fd fails closed
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b"WrongPass#999999\n")
            os.close(w_fd)
            try:
                bad_creds = spx_integration.read_credentials_fd(r_fd)
            finally:
                os.close(r_fd)
            with LOAD.select_import_config_set(proj, "", network="eth") as sel:
                with self.assertRaisesRegex(LOAD.LoadError, "双向验密失败"):
                    LOAD.preflight_import_configs(
                        sel, csv_path, network="eth", global_data=global_doc, credentials_map=bad_creds,
                    )

            # 3) Correct password via --credentials-fd passes BOTH hashes and keeps exact original bytes!
            r_fd2, w_fd2 = os.pipe()
            os.write(w_fd2, (plain_pw + "\n").encode("utf-8"))
            os.close(w_fd2)
            try:
                ok_creds = spx_integration.read_credentials_fd(r_fd2)
            finally:
                os.close(r_fd2)
            with LOAD.select_import_config_set(proj, "", network="eth") as sel:
                snap = LOAD.preflight_import_configs(
                    sel, csv_path, network="eth", global_data=global_doc, credentials_map=ok_creds,
                )
            self.assertEqual((("LEAF-EXT-01.yaml", raw_ext_bytes),), snap.files)
            self.assertEqual(raw_ext_bytes, ext_file.read_bytes())

    def test_dhcp_spx_bootstrap_routing_index_html_and_bug12_bug13_contracts(self):
        # 1) index.html rendering with & without fabricstudio_web_url + localhost rejection
        tpl = (ROOT / "index.html").read_text(encoding="utf-8")
        hidden_rendered = spx_integration.render_index_html_text(tpl, None)
        self.assertIn('id="fabricstudio-web-card" href="#"', hidden_rendered)
        self.assertIn("hidden>", hidden_rendered)
        shown_rendered = spx_integration.render_index_html_text(tpl, "https://203.0.113.80:8443/studio")
        self.assertIn('href="https://203.0.113.80:8443/studio"', shown_rendered)
        self.assertNotIn("hidden>", shown_rendered.split('id="fabricstudio-web-card"', 1)[1].split(">", 1)[0] + ">")
        with self.assertRaises(ValueError):
            spx_integration.render_index_html_text(tpl, "https://localhost:8443")

        # 2) DHCP mixed-version ETH + SPX routing (unknown MAC gets lease without default-url)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub_csv = root / "02-subnet_config.csv"
            sub_csv.write_text(
                "shared_network,subnet,netmask,range_start,range_end,routers,ztp_service_ip,cumulus_profile,nvos_ztp\n"
                "prod_shared,198.51.100.0,255.255.255.0,198.51.100.100,198.51.100.200,198.51.100.1,203.0.113.80,oob,no\n",
                encoding="utf-8",
            )
            subnets = DHCP.load_subnet_csv(
                str(sub_csv), "/ztp", port=8080, http_address="203.0.113.80",
                ztp_enabled=True, spx_separate_bootstrap=True,
            )
            recs = [
                {"src": "csv:2", "hostname": "ETH-SW01", "ip": "198.51.100.11", "mac": "02:00:00:00:01:01", "sn": "", "type": "eth", "iface": "eth0", "netmask": "24"},
                {"src": "csv:3", "hostname": "SPX-SW01", "ip": "198.51.100.12", "mac": "02:00:00:00:01:02", "sn": "", "type": "spx", "iface": "eth0", "netmask": "24"},
            ]
            valid_recs, errs = DHCP.validate(recs)
            self.assertEqual([], errs)
            errs.extend(DHCP.plan_dhcp_assignments(valid_recs, subnets, versions={"eth": "5.16.4", "spx": "5.19.0"}))
            self.assertEqual([], errs)
            conf_path = root / "dhcpd.conf"
            hosts_path = root / "dhcpd_eth.hosts"
            DHCP.write_dhcpd_conf(str(conf_path), subnets)
            DHCP.write_hosts(str(hosts_path), valid_recs)
            conf_text = conf_path.read_text(encoding="utf-8")
            hosts_text = hosts_path.read_text(encoding="utf-8")
            # Subnet block omits default cumulus-provision-url so unknown MACs get lease only!
            self.assertNotIn("ztp-bootstrap_oob.sh", conf_text)
            self.assertIn("http://203.0.113.80:8080/ztp/ztp-bootstrap_oob.sh", hosts_text)
            self.assertIn("http://203.0.113.80:8080/ztp/ztp-bootstrap_spx_oob.sh", hosts_text)

        # 3) BUG-12 breakout peerlink + BUG-13 Cumulus VX image candidates
        self.assertEqual(["swp63s0", "swp64s0"], C2._expand_swp_range("swp63s0/swp64s0"))
        with self.assertRaises(ValueError):
            C2._expand_swp_range("swp63/swp63s0")
        self.assertEqual(
            ("cumulus-linux-5.18.3-vx-amd64.bin", "cumulus-linux-5.18.3-mlx-vx.bin"),
            LOAD._cumulus_vx_companion_names("cumulus-linux-5.18.3-mlx-amd64.bin"),
        )

        # 4) 11-load.py SPX bootstrap rendering + one-shot `--import-configs --import-network` policy override
        global_doc = {
            "schema_version": 2,
            "common": {
                "mgmt": {
                    "http": {
                        "address": "203.0.113.80",
                        "port": 8080,
                        "ztp_url_prefix": "/ztp",
                        "fabricstudio_web_url": "https://203.0.113.80:8443/studio",
                    },
                    "ntp": {"enabled": True, "servers": ["203.0.113.10"]},
                    "dns": {"enabled": False},
                    "dhcp": {"enabled": True},
                },
            },
            "switches": [
                {"eth": {"version": "5.16.4", "upgrade": True, "yaml-file": {"source": "built-in"}}},
                {"spx": {"version": "5.19.0", "upgrade": True, "yaml-file": {"source": "fabricstudio", "input": "fabricstudio/spx.yaml"}}},
            ],
        }
        policies = spx_integration.resolve_effective_yaml_file_policies(
            global_doc, cli_import_configs="20261219_010203", cli_import_network="spx",
        )
        self.assertEqual("built-in", policies["eth"]["source"])
        self.assertEqual("external", policies["spx"]["source"])
        self.assertEqual("20261219_010203", policies["spx"]["cli_selector"])
        # Original global_doc was NOT mutated!
        self.assertEqual("fabricstudio", global_doc["switches"][1]["spx"]["yaml-file"]["source"])

        with tempfile.TemporaryDirectory() as tmp2:
            fake_root = Path(tmp2)
            fake_ztp = fake_root / "ztp"
            (fake_ztp / "templates").mkdir(parents=True)
            shutil.copy2(ROOT / "ztp/templates/ztp-bootstrap.sh", fake_ztp / "templates/ztp-bootstrap.sh")
            shutil.copy2(ROOT / "ztp/templates/ztp.json", fake_ztp / "templates/ztp.json")
            pubkey = fake_root / "laptop.pub"
            pubkey.write_text("ssh-ed25519 AAAATEST operator@laptop\n", encoding="utf-8")
            base_tpl = yaml.safe_load((ROOT / "DAY0-Prepare/template/01-global.yaml").read_text(encoding="utf-8"))
            base_tpl["common"]["mgmt"]["http"]["address"] = "203.0.113.80"
            base_tpl["common"]["mgmt"]["http"]["port"] = 8080
            base_tpl["common"]["mgmt"]["http"]["fabricstudio_web_url"] = "https://203.0.113.80:8443/studio"
            base_tpl["common"]["mgmt"]["ztp"]["status"] = "enabled"
            base_tpl["common"]["mgmt"]["ztp"]["ztp_url_prefix"] = "/ztp"
            for item in base_tpl["switches"]:
                if "eth" in item:
                    item["eth"]["version"] = "5.16.4"
            base_tpl["switches"].append({"spx": {"version": "5.19.0", "yaml-file": {"source": "built-in"}}})
            g_file = fake_root / "01-global.yaml"
            g_file.write_text(yaml.safe_dump(base_tpl, sort_keys=False), encoding="utf-8")
            settings = LOAD.load_global(g_file)
            settings = dataclasses.replace(settings, ztp_ips={"prod_oob": ("203.0.113.80",)})
            with mock.patch.multiple(LOAD, HTTP_ROOT=fake_root, ZTP_DIR=fake_ztp):
                LOAD.render_ztp_runtime(
                    settings, (pubkey,), frozenset({"eth", "spx"}),
                    upgrade_enabled=True, dry_run=False,
                )
            self.assertTrue((fake_ztp / "ztp-bootstrap_oob.sh").is_file())
            self.assertTrue((fake_ztp / "ztp-bootstrap_spx_oob.sh").is_file())
            self.assertIn('TARGET_CL_VER="5.16.4"', (fake_ztp / "ztp-bootstrap_oob.sh").read_text(encoding="utf-8"))
            self.assertIn('TARGET_CL_VER="5.19.0"', (fake_ztp / "ztp-bootstrap_spx_oob.sh").read_text(encoding="utf-8"))


class MiniConfigurationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.project = Path(temp.name) / "project"
        self.external = self.project / "import-configs/eth/20261219_060000/leaf01.yaml"
        self.external.parent.mkdir(parents=True)
        self.inventory = self.project / "02-devices_config.csv"
        self.pw = spx_integration.pure_sha512_crypt("MiniValid#2026!", "GlobalSalt000001")
        self.global_doc = _sample_global_doc(self.pw)
        self.header = "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,eth1_ip,netmask,eth1_gw,eth1_mac,lo_ip\n"
        self.inventory.write_text(self.header + "leaf01,eth,mini,192.0.2.11,24,192.0.2.1,02:00:00:00:00:11,NA,NA,NA,NA,NA\n")
        self.business = {
            "system": {"hostname": "leaf01", "aaa": {"user": {"cumulus": {"hashed-password": self.pw}}},
                       "config": {"snippet": {"test": "keep"}}},
            "interface": {"swp1": {"type": "swp"}},
            "router": {"bgp": {"autonomous-system": 65001}},
        }

    def assert_mgmt(self, result):
        self.assertEqual("leaf01", result["system"]["hostname"])
        self.assertEqual(self.pw, result["system"]["aaa"]["user"]["cumulus"]["hashed-password"])
        self.assertIn("192.0.2.123", str(result["system"]["ntp"]))
        self.assertIn("192.0.2.53", str(result["system"]["dns"]))
        self.assertNotIn("eth1", result["interface"])
        ipv4 = result["interface"]["eth0"]["ipv4"]
        self.assertEqual({"192.0.2.11/24": {}}, ipv4["address"])
        self.assertEqual({"192.0.2.1": {}}, ipv4["gateway"])

    def test_explicit_builtin_without_business_template(self):
        for family in ("eth", "eth_spx", "spx"):
            errors = []
            self.assertEqual("mini", C2._resolve_device_csv_template("leaf01", family, "mini", None, errors))
            self.assertFalse(errors)
            self.assertIsNone(C2._resolve_device_csv_template("leaf01", family, "minii", None, errors))
            self.assertTrue(errors)
        text = C2.render(None, {"version": "5.16.4", "system": PUB._global_system(self.global_doc, "eth")},
                         "leaf01", {"template": "mini", "eth0_ip": "192.0.2.11/24", "eth0_gw": "192.0.2.1"})
        result = yaml.safe_load(text)[0]["set"]
        self.assert_mgmt(result)
        self.assertEqual({"eth0"}, set(result["interface"]))
        self.assertNotIn("router", result)

    def test_private_batch_and_preview_five_types(self):
        self.inventory.write_text(self.header + "".join(
            f"sw{n},{kind},mini,192.0.2.{n},24,192.0.2.1,02:00:00:00:00:{n},NA,NA,NA,NA,NA\n"
            for n, kind in enumerate(("eth", "eth_spx", "spx", "ib", "nvl"), 11)))
        def prepare(preview):
            return LOAD.prepare_mini_configs(self.project, self.global_doc, switch_scope="all", preview=preview)
        self.assertIsNone(prepare(True))
        self.assertFalse((self.project / "99-output-ztp").exists())
        batch = prepare(False)
        self.assertEqual(self.project / "99-output-ztp/mini", batch.parent)
        self.assertEqual(0o700, batch.stat().st_mode & 0o777)
        self.assertEqual(5, len(list(batch.glob("*/*.yaml"))))
        for n, family in enumerate(("eth", "eth", "spx", "ib", "nvl"), 11):
            path = batch / family / f"sw{n}.yaml"
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
            self.assertEqual(0o700, path.parent.stat().st_mode & 0o777)
            body = yaml.safe_load(path.read_bytes())[0]["set"]
            self.assertEqual(f"sw{n}", body["system"]["hostname"])
            self.assertIn("192.0.2.123", str(body["system"]["ntp"]))
            self.assertIn("192.0.2.53", str(body["system"]["dns"]))
            self.assertIn("aaa", body["system"])
            self.assertNotIn("router", body)
            ports = body["interface"]
            self.assertEqual({f"192.0.2.{n}/24": {}}, ports["eth0"]["ipv4"]["address"])
            if family in {"ib", "nvl"}:
                self.assertIn("acl-default-loopback", ports["lo"]["acl"])
                self.assertNotIn("vrf", ports["eth0"])
                self.assertEqual("enabled", body["system"]["ztp"]["config-save"])
            else:
                self.assertEqual({"eth0"}, set(ports))
                self.assertEqual("mgmt", ports["eth0"]["vrf"])

    def test_legacy_import_selects_eth_only(self):
        with self.inventory.open("a") as stream:
            stream.write("spx01,spx,mini,192.0.2.12,24,192.0.2.1,02:00:00:00:00:12,NA,NA,NA,NA,NA\n")
        self.assert_mgmt(self.imported())

    def test_bad_credentials_not_erased_by_mini(self):
        self.business["system"]["aaa"]["user"]["cumulus"]["hashed-password"] = (
            spx_integration.pure_sha512_crypt("Different#2026!", "GlobalSalt000001"))
        with mock.patch("sys.stdin.isatty", return_value=False), self.assertRaises(LOAD.LoadError):
            self.imported()

    def test_mini_common_system_plus_own_family_only(self):
        cfg = self.global_doc
        spx = cfg["switches"][1]["spx"]
        spx["system"] = {"ntp": {"server": ["203.0.113.10"]},
                         "aaa": {"user": {"cumulus": {"hashed-password": "*"}}}}
        system = LOAD._mini_system(PUB, cfg, "spx")
        self.assertNotIn("domain", system["dns"])
        self.assertIn("192.0.2.53", system["dns"]["server"])
        self.assertEqual({"203.0.113.10"}, set(system["ntp"]["server"]))
        self.assertEqual("Asia/Shanghai", system["date-time"]["timezone"])
        self.assertNotIn(self.pw, str(system))
        self.assertEqual("mgmt.example.invalid", LOAD._mini_system(PUB, cfg, "eth")["dns"]["domain"])
        cfg["switches"] = [row for row in cfg["switches"] if "eth" not in row]
        self.assertEqual(system, LOAD._mini_system(PUB, cfg, "spx"))

    def test_global_template_has_opt_in_spx_and_minerva(self):
        raw = (ROOT / "DAY0-Prepare/template/01-global.yaml").read_text()
        doc = yaml.safe_load(raw)
        eth = next(row["eth"] for row in doc["switches"] if "eth" in row)
        # This public template is also the starting point for a mini-only project.
        C2._normalize_vrl_config(eth)
        self.assertNotIn("minerva", doc["common"]["mgmt"])
        self.assertFalse(any("spx" in s for s in doc["switches"]))
        pieces = raw.splitlines()
        def example(prefix):
            start = pieces.index(prefix)
            lines = []
            for line in pieces[start:]:
                if not line.strip():
                    break
                lines.append(line.lstrip().removeprefix("# "))
            return yaml.safe_load("\n".join(lines))
        spx = example("# - spx:")[0]["spx"]
        self.assertEqual("5.19.0", spx["version"])
        self.assertEqual("built-in", spx["yaml-file"]["source"])
        self.assertIn("cumulus", spx["system"]["aaa"]["user"])
        minerva = example("    # minerva:")["minerva"]
        self.assertEqual({"status": "disabled", "endpoint": "https://198.51.100.10:443",
                          "cert": "minerva.pem", "key": "minerva.key", "verify_tls": False}, minerva)

    def test_one_network_override_preserves_mini_and_last_release_on_failure(self):
        global_doc = self.global_doc
        plan = {"eth": {"source": "external"}}
        current = self.project / "99-output-ztp/current"
        current.mkdir(parents=True)
        marker = current / "leaf01.yaml"
        marker.write_bytes(b"previous business config")
        batch = LOAD.prepare_mini_configs(self.project, global_doc, switch_scope="eth", preview=False, policies=plan)
        private = batch / "eth/leaf01.yaml"
        before = private.read_bytes()
        self.assert_mgmt(yaml.safe_load(before)[0]["set"])
        with self.assertRaises(LOAD.LoadError):
            LOAD.preview_mini_sources(self.project, global_doc, "eth", plan)
        self.assertEqual(b"previous business config", marker.read_bytes())
        self.assertEqual(before, private.read_bytes())
        self.assertEqual({}, LOAD.preview_mini_sources(self.project, global_doc, "eth", {"eth": {"source": "built-in"}}))
        self.external.write_text(yaml.safe_dump([{"set": self.business}]))
        files = LOAD.preview_mini_sources(self.project, global_doc, "eth", plan)
        self.assertEqual({"leaf01"}, set(files))
        self.assert_mgmt(files["leaf01"][1][0]["set"])
        self.assertEqual(self.business["router"], files["leaf01"][1][0]["set"]["router"])
        self.assertEqual(before, private.read_bytes())
        self.assertEqual(b"previous business config", marker.read_bytes())

    def imported(self):
        raw = yaml.safe_dump([{"set": self.business}]).encode()
        self.external.write_bytes(raw)
        with LOAD.select_import_config_set(self.project, "", network="eth") as selection:
            snapshot = LOAD.preflight_import_configs(selection, self.inventory, network="eth", global_data=self.global_doc)
        self.assertEqual(raw, self.external.read_bytes())
        return yaml.safe_load(snapshot.files[0][1])[0]["set"]

    def test_external_management_override_only_on_copy(self):
        for existing in (False, True):
            if existing:
                self.business["interface"]["eth0"] = {"ipv4": {"address": {"192.0.2.20/25": {}},
                                                               "gateway": {"192.0.2.2": {}}}}
            result = self.imported()
            self.assert_mgmt(result)
            self.assertEqual(self.business["router"], result["router"])
            self.assertEqual({"test": "keep"}, result["system"]["config"]["snippet"])
            self.assertEqual({"type": "swp"}, result["interface"]["swp1"])
            self.business = result
            self.assertEqual(result, self.imported())

    def test_external_identity_and_full_template_remain_strict(self):
        self.business["interface"]["eth0"] = {"ipv4": {"address": {"192.0.2.11/24": {}},
                                                       "gateway": {"192.0.2.1": {}}}}
        self.business["system"]["hostname"] = "other"
        with self.assertRaisesRegex(LOAD.LoadError, "hostname"):
            self.imported()
        self.business["system"]["hostname"] = "leaf01"
        self.inventory.write_text(self.inventory.read_text().replace(",mini,", ",tan-leaf,"))
        self.business["interface"].pop("eth0")
        with self.assertRaisesRegex(LOAD.LoadError, "address differs"):
            self.imported()


if __name__ == "__main__":
    unittest.main()
