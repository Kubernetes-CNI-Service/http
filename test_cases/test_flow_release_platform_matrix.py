#!/usr/bin/env python3
"""Isolated producer-to-consumer release flow for every managed ZTP platform.

The fixture deliberately runs the real Cumulus/NVOS YAML generators, the
shared hostname-to-MAC publisher, the ISC DHCP generator, and the parent
release validator.  All logical service paths point into one temporary DAY0
project; no command reaches a switch, /etc, or the repository's project
outputs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

import yaml

from test_cases.test_ztp_applied_receipt import run_cumulus_mode_bootstrap


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


from test_cases.module_loader import load_script as load_module


CUMULUS_GENERATOR = load_module(
    "flow_release_cumulus_generator",
    ROOT / "ztp/config/cumulus/template/90-c2-generate_configs.py",
)
NVOS_GENERATOR = load_module(
    "flow_release_nvos_generator",
    ROOT / "ztp/config/nvos/template/90-c2-generate_configs.py",
)
PUBLISHER = load_module(
    "flow_release_hostname_publisher",
    ROOT / "ztp/config/cumulus/d-hostname2mac.py",
)
DHCP = load_module(
    "flow_release_dhcp_generator",
    ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py",
)
RUNTIME = load_module(
    "flow_release_dhcp_runtime",
    ROOT / "ztp/tools/dhcp_runtime_inventory.py",
)
LOAD = load_module(
    "flow_release_parent_consumer",
    ROOT / "DAY0-Prepare/11-load.py",
)


class LoadModulePathIsolationTests(unittest.TestCase):
    def test_loader_removes_only_its_entries_and_preserves_module_paths(self):
        original = sys.path[:]
        equal_root = (" " + str(ROOT)).strip()
        sys.path.insert(0, equal_root)
        before = sys.path[:]
        module_name = "flow_release_path_isolation_probe"
        try:
            with tempfile.TemporaryDirectory() as directory:
                module_path = Path(directory) / "probe.py"
                module_owned = str(Path(directory) / "module-owned")
                module_path.write_text(
                    "import sys\n"
                    f"sys.path.insert(0, {module_owned!r})\n",
                    encoding="utf-8",
                )
                load_module(module_name, module_path)
                self.assertEqual([module_owned, *before], sys.path)
                self.assertTrue(any(item is equal_root for item in sys.path))
        finally:
            sys.path[:] = original
            sys.modules.pop(module_name, None)


TIMESTAMP = "20260901_120000"
PROD_HOST = "Prod-Leaf01"
AIR_HOST = "AIR-Prod-Leaf01"
AIR_FW_HOST = "AIR-core-fw-01-north"
IB_HOST = "IB-Leaf01"
NVL_HOST = "NVL-Leaf01"

PROD_MAC = "02:00:00:00:00:10"
AIR_MAC = "02:00:00:00:00:11"
AIR_FW_MAC = "02:00:00:00:00:12"
IB_MAC0 = "02:00:00:00:00:20"
IB_MAC1 = "02:00:00:00:00:21"
NVL_MAC = "02:00:00:00:00:30"
UNKNOWN_MAC = "02:00:00:00:00:99"


def mac_filename(mac: str) -> str:
    return re.sub(r"[^0-9a-f]", "", mac.casefold()) + ".yaml"


class OperatorGuidanceWorkflowTests(unittest.TestCase):
    def test_generator_routes_native_and_docker_to_real_orchestrators(self):
        guidance = "\n".join(
            CUMULUS_GENERATOR._production_handoff_rows(lambda text="": text)
        )
        dhcp_guidance = DHCP._production_handoff_text()
        load_source = (ROOT / "DAY0-Prepare/11-load.py").read_text(encoding="utf-8")
        deploy_source = (ROOT / "host-tools/deploy.sh").read_text(encoding="utf-8")
        dhcp_source = (
            ROOT / "ztp/config/isc-dhcp-server/c1-generate_dhcp.py"
        ).read_text(encoding="utf-8")
        self.assertIn("DAY0-Prepare/11-load.py", guidance)
        self.assertIn("def main(", load_source)
        self.assertIn("--no-upgrade", deploy_source)
        up_branch = deploy_source.split("\n  up)\n", 1)[1].split("\n    ;;", 1)[0]
        load_branch = deploy_source.split("\n  load)\n", 1)[1].split("\n    ;;", 1)[0]
        unload_branch = deploy_source.split("\n  unload)\n", 1)[1].split("\n    ;;", 1)[0]
        self.assertIn("validate_project_and_packages", up_branch)
        self.assertIn("verify_bundle_sha256sums_and_image", up_branch)
        self.assertIn("docker/entrypoint.py\" prepare-load", load_branch)
        self.assertIn("DAY0-Prepare/11-load.py", load_branch)
        self.assertIn("--host-role=management-server", load_branch)
        self.assertIn("docker/entrypoint.py\" post-load", load_branch)
        self.assertIn("write_host_load_receipt", load_branch)
        self.assertIn("DAY0-Prepare/13-unload.py", unload_branch)
        self.assertIn("DAY0-Prepare/11-load.py", dhcp_guidance)
        self.assertIn("print(\"\\n\" + _production_handoff_text())", dhcp_source)
        self.assertNotIn("systemctl", guidance)


class PlatformReleaseFlowTests(unittest.TestCase):
    """Run one real four-device release and inspect each platform boundary."""

    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        try:
            cls._build_flow(Path(cls.temporary.name))
        except BaseException:
            cls.temporary.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_generic_aaa_user_crosses_generator_and_publisher_yaml_boundary(self):
        global_config = {
            "system": {"aaa": {"user": {
                "cumulus": {
                    "full-name": "cumulus,,,,",
                    "hashed-password": "'$6$existing'",
                },
                "ops-reader": {
                    "full-name": "Operations: read only #1",
                    "hashed-password": "$6$example",
                    "role": "nvue-monitor",
                },
            }}}
        }
        malicious = {
            "system": {"aaa": {"user": {
                "cumulus": {"hashed-password": "'$6$existing'"},
                "bad-user:\n          injected": {
                    "hashed-password": "$6$example",
                    "role": "system-admin",
                },
            }}}
        }
        with tempfile.TemporaryDirectory() as directory:
            service = Path(directory)
            templates = service / "template/03-templates-j2"
            templates.mkdir(parents=True)
            # This public role deliberately supplies no AAA users. Normal render
            # must select its neutral file, decode the site, and merge the minimum.
            (service / "default.yaml").write_text("- set: {system: {}}\n", encoding="utf-8")
            (templates / "public.yaml.j2").write_text(
                "- set:\n    system:\n      hostname: {{ d.hostname }}\n", encoding="utf-8")
            output = service / "Prod-Leaf01.yaml"
            device = {"hostname": PROD_HOST, "template": "public", "vrfs": []}
            with mock.patch.multiple(CUMULUS_GENERATOR, SCRIPT_DIR=str(templates.parent),
                                     TEMPLATES_DIR=str(templates)):
                env = CUMULUS_GENERATOR.build_env()
                document = CUMULUS_GENERATOR.render(env, global_config, PROD_HOST, device)
                output.write_text(document, encoding="utf-8")
                generated = output.read_bytes()
                # Independent literal in the full generator's YAML representation,
                # not a fragment reconstructed from the expected Python account.
                self.assertEqual(1, generated.count(
                    b"          ops-reader:\n"
                    b"            full-name: 'Operations: read only #1'\n"
                    b"            hashed-password: $6$example\n"
                    b"            role: nvue-monitor\n"))
                canonical = PUBLISHER._canonical_yaml(str(output))
                parsed = yaml.safe_load(canonical)
                system = parsed[0]["set"]["system"]
                self.assertEqual(PROD_HOST, system["hostname"])
                self.assertEqual({
                    "cumulus": {"full-name": "cumulus,,,,", "hashed-password": "$6$existing"},
                    "ops-reader": {"full-name": "Operations: read only #1", "hashed-password": "$6$example",
                                   "role": "nvue-monitor"},
                }, system["aaa"]["user"])

                with self.assertRaisesRegex(ValueError, "AAA username"):
                    output.write_text(CUMULUS_GENERATOR.render(env, malicious, PROD_HOST, device),
                                      encoding="utf-8")
                self.assertEqual(generated, output.read_bytes())

    def test_site_default_is_release_bound_without_mutating_neutral_source(self):
        self.assertEqual(
            self.cumulus_neutral_default,
            self.cumulus_default.read_bytes(),
        )
        manifest = self.cumulus_air_manifest
        self.assertEqual(
            "effective-default.runtime",
            manifest["effective_default_artifact"],
        )
        self.assertEqual(
            hashlib.sha256(self.cumulus_runtime_default).hexdigest(),
            manifest["effective_default_sha256"],
        )
        self.assertEqual(
            self.cumulus_runtime_default,
            (self.cumulus_release / manifest["effective_default"]).read_bytes(),
        )

    @classmethod
    def _build_flow(cls, root: Path) -> None:
        cls.root = root
        cls.project = root / "DAY0-Prepare/demo"
        cls.project.mkdir(parents=True)
        # R-016 §2 (O4 左列): the readers identify the project through DAY0-Prepare/activate-project.
        (root / "DAY0-Prepare/activate-project").symlink_to("demo")
        cls.ztp = root / "ztp"
        cls.cumulus = cls.ztp / "config/cumulus"
        cls.nvos = cls.ztp / "config/nvos"
        cls.dhcp = cls.ztp / "config/isc-dhcp-server"
        for directory in (cls.cumulus / "template", cls.nvos / "template", cls.dhcp):
            directory.mkdir(parents=True)
        shutil.copy2(ROOT / "ztp/config/nvos/default.yaml", cls.nvos / "default.yaml")

        cls.global_file = cls.project / "01-global.yaml"
        cls.devices_file = cls.project / "02-devices_config.csv"
        cls.subnet_file = cls.project / "02-dhcp-subnet_config.csv"
        cls.p2p_file = cls.project / "p2p.xlsx"
        cls.p2p_source = cls.project / "demo-P2P.xlsx"
        cls.global_file.write_text(
            """schema_version: 1
common:
  mgmt:
    dhcp-server:
      status: enabled
    http:
      status: enabled
      address: 192.0.2.2
    ztp:
      status: enabled
      ztp_url_prefix: /ztp
  switch:
    system:
      date-time:
        timezone: UTC
switches:
  - eth:
      version: 5.16.4
      system: {}
  - ib:
      system:
        date-time:
          timezone: Asia/Taipei
        dns:
          server: [192.0.2.53]
        ntp:
          server: [192.0.2.123]
        aaa:
          user:
            admin:
              password: '$y$ib-family'
  - nvl:
      system:
        date-time:
          timezone: Asia/Tokyo
        dns:
          server: [198.51.100.53]
        ntp:
          server: [198.51.100.123]
        aaa:
          user:
            admin:
              password: '$y$nvl-family'
""",
            encoding="utf-8",
        )
        cls.devices_file.write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac,"
            "eth1_ip,netmask,eth1_gw,eth1_mac\n"
            f"{PROD_HOST},eth,leaf,192.0.2.10,24,192.0.2.1,{PROD_MAC},"
            "NA,NA,NA,NA\n"
            f"{IB_HOST},ib,leaf,192.0.2.20,24,192.0.2.1,{IB_MAC0},"
            f"192.0.3.20,24,192.0.3.1,{IB_MAC1}\n"
            f"{NVL_HOST},nvl,leaf,192.0.2.30,24,192.0.2.1,{NVL_MAC},"
            "NA,NA,NA,NA\n",
            encoding="utf-8",
        )
        cls.subnet_file.write_text(
            "shared_network,subnet,netmask,range_start,range_end,routers,"
            "ztp_service_ip,cumulus_profile,nvos_ztp\n"
            "mgmt,192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,"
            "192.0.2.1,192.0.2.2,oob,yes\n"
            "ib-secondary,192.0.3.0,255.255.255.0,192.0.3.100,192.0.3.200,"
            "192.0.3.1,192.0.2.2,none,yes\n",
            encoding="utf-8",
        )
        # Setup selects a real project-root workbook.  The parent consumer
        # binds the selected source bytes, not opaque content at the alias.
        with zipfile.ZipFile(cls.p2p_source, "w") as workbook:
            workbook.writestr("xl/workbook.xml", "<workbook/>")
        cls.p2p_file.symlink_to(cls.p2p_source.name)

        # setup normally creates these project-input and output links.  Keep
        # that ownership boundary in the fixture instead of redirecting a
        # publisher to an arbitrary directory.
        for template in (cls.cumulus / "template", cls.nvos / "template"):
            (template / "01-global.yaml").symlink_to(cls.global_file)
            (template / "02-devices_config.csv").symlink_to(cls.devices_file)
        (cls.dhcp / "01-global.yaml").symlink_to(cls.global_file)
        (cls.dhcp / "02-devices_config.csv").symlink_to(cls.devices_file)
        (cls.dhcp / "02-subnet_config.csv").symlink_to(cls.subnet_file)

        cls.eth_output_root = cls.project / "99-output-eth"
        cls.nvos_output_root = cls.project / "99-output-ib_nvl"
        cls.eth_output_root.mkdir()
        cls.nvos_output_root.mkdir()
        (cls.cumulus / "template/99-output").symlink_to(cls.eth_output_root)
        (cls.nvos / "template/99-output-ib_nvl").symlink_to(cls.nvos_output_root)

        # One AIR topology node is authoritative for its MAC.  DHCP first
        # rebuilds the AIR row by inheriting the Production addressing, exactly
        # as load does before Cumulus AIR YAML generation.
        p2p_output = cls.cumulus / "template/P2P/output-p2p"
        p2p_output.mkdir(parents=True)
        # 问题文档 I-031: the producer writes the AIR json under the fixed name p2p-air.json.
        cls.air_json = p2p_output / "p2p-air.json"
        cls.air_json.write_text(json.dumps({
            "content": {"nodes": {
                AIR_HOST: {
                    "os": "cumulus-vx-5.16.4",
                    "management_interfaces": {
                        "eth0": {"mac_address": AIR_MAC},
                    },
                },
                AIR_FW_HOST: {
                    "os": "cumulus-vx-5.16.4",
                    "management_interfaces": {
                        "eth0": {"mac_address": AIR_FW_MAC},
                    },
                },
            }, "links": [
                [
                    {"node": AIR_FW_HOST, "interface": "swp7"},
                    {"node": AIR_HOST, "interface": "swp48"},
                ],
                [
                    {"node": AIR_FW_HOST, "interface": "swp8"},
                    {"node": AIR_HOST, "interface": "swp49"},
                ],
            ]},
        }), encoding="utf-8")
        (cls.dhcp / "p2p-air.json").symlink_to(cls.air_json)

        cls._run_dhcp_generator()
        cls._run_cumulus_generator_and_publisher(p2p_output)
        cls._run_nvos_generator_and_publisher()
        cls._run_parent_consumer()

    @classmethod
    def _run_dhcp_generator(cls) -> None:
        bindings = {
            "HTTP_ROOT": str(cls.root),
            "SCRIPT_DIR": str(cls.dhcp),
            "OUTPUT_ETH": str(cls.dhcp / "dhcpd_eth.hosts"),
            "OUTPUT_IB": str(cls.dhcp / "dhcpd_ib.hosts"),
            "OUTPUT_NVL": str(cls.dhcp / "dhcpd_nvl.hosts"),
            "OUTPUT_CONF": str(cls.dhcp / "dhcpd.conf"),
            "OUTPUT_MANIFEST": str(cls.dhcp / "dhcp-release-manifest.json"),
            "SUBNET_CSV": str(cls.dhcp / "02-subnet_config.csv"),
            "GLOBAL_YAML": str(cls.dhcp / "01-global.yaml"),
            "P2P_AIR_JSON": str(cls.dhcp / "p2p-air.json"),
            "DEVICES_CSV": str(cls.dhcp / "02-devices_config.csv"),
            "_AUTO_YES": False,
        }
        with mock.patch.multiple(DHCP, **bindings), mock.patch.object(
            sys, "argv", ["c1-generate_dhcp.py", "-y"],
        ):
            DHCP.main()

    @classmethod
    def _run_cumulus_generator_and_publisher(cls, p2p_output: Path) -> None:
        template = cls.cumulus / "template"
        default = cls.cumulus / "default_5.16.4.yaml"
        default.write_text(
            "- set:\n"
            "    system:\n"
            "      date-time:\n"
            "        timezone: Etc/UTC\n",
            encoding="utf-8",
        )
        cls.cumulus_default = default
        cls.cumulus_neutral_default = default.read_bytes()
        raw_yaml = (
            "- set:\n"
            "    interface:\n"
            "      eth0:\n"
            "        ipv4:\n"
            "          address:\n"
            "            192.0.2.10/24: {}\n"
            "          gateway:\n"
            "            192.0.2.1: {}\n"
            "        type: eth\n"
            "    system:\n"
            f"      hostname: {PROD_HOST}\n"
        )
        encoded = base64.b64encode(raw_yaml.encode()).decode("ascii")
        (template / "91-devices.yaml").write_text(
            yaml.safe_dump({
                "global": {},
                "devices": {PROD_HOST: {
                    "source_yaml_b64": encoded,
                    "source_yaml_sha256": hashlib.sha256(
                        raw_yaml.encode()
                    ).hexdigest(),
                }},
            }, sort_keys=False),
            encoding="utf-8",
        )
        templates = template / "03-templates-j2"
        templates.mkdir()
        production = template / f"99-output/{TIMESTAMP}"
        air = template / f"99-output/{TIMESTAMP}_air"
        with mock.patch.multiple(
            CUMULUS_GENERATOR,
            SCRIPT_DIR=str(template),
            _CSV_FILE=str(template / "02-devices_config.csv"),
            _GLOBAL_FILE=str(template / "01-global.yaml"),
            DEVICES_FILE=str(template / "91-devices.yaml"),
            TEMPLATES_DIR=str(templates),
            P2P_INPUT_DIR=str(p2p_output.parent),
            P2P_OUTPUT_DIR=str(p2p_output),
            OUTPUT_DIR=str(production),
        ):
            CUMULUS_GENERATOR.generate_all()
            CUMULUS_GENERATOR.generate_air_hostname_configs(
                str(production), str(air),
            )
        cls.cumulus_air_manifest = json.loads(
            (air / "air-config-manifest.json").read_text(encoding="utf-8")
        )
        cls.cumulus_runtime_default = (
            air / cls.cumulus_air_manifest["effective_default_artifact"]
        ).read_bytes()

        devices = PUBLISHER.load_csv(cls.devices_file)
        contexts = [
            PUBLISHER._cumulus_dir_context(str(production)),
            PUBLISHER._cumulus_dir_context(str(air)),
        ]
        with mock.patch.object(PUBLISHER, "_AUTO_YES", True):
            published = PUBLISHER._publish_combined_cumulus(contexts, devices)
        if not published:
            raise AssertionError("Cumulus/AIR publisher rejected generated artifacts")
        cls.cumulus_release = (cls.cumulus / "latest_yaml").resolve(strict=True)

    @classmethod
    def _run_nvos_generator_and_publisher(cls) -> None:
        template = cls.nvos / "template"
        ib_dir = template / f"99-output-ib_nvl/{TIMESTAMP}-ib"
        nvl_dir = template / f"99-output-ib_nvl/{TIMESTAMP}-nvl"
        with mock.patch.multiple(
            NVOS_GENERATOR,
            SCRIPT_DIR=str(template),
            _CSV_FILE=str(template / "02-devices_config.csv"),
            _GLOBAL_FILE=str(template / "01-global.yaml"),
            OUTPUT_IB_NVL_ROOT=str(template / "99-output-ib_nvl"),
            OUTPUT_IB_DIR=str(ib_dir),
            OUTPUT_NVL_DIR=str(nvl_dir),
        ):
            generated = NVOS_GENERATOR._generate_all_ib()
        if generated != 2:
            raise AssertionError(f"expected two NVOS configs, generated {generated}")

        devices = PUBLISHER.load_csv(cls.devices_file)
        contexts = [
            PUBLISHER._nvos_dir_context(str(ib_dir)),
            PUBLISHER._nvos_dir_context(str(nvl_dir)),
        ]
        with mock.patch.object(PUBLISHER, "_AUTO_YES", True):
            published = PUBLISHER._publish_combined_nvos(contexts, devices)
        if not published:
            raise AssertionError("NVOS publisher rejected generated IB/NVL artifacts")
        cls.nvos_release = (cls.nvos / "latest_yaml").resolve(strict=True)

    @classmethod
    def _run_parent_consumer(cls) -> None:
        settings = LOAD.GlobalSettings(
            dhcp_enabled=True,
            dhcp_package="isc-dhcp-server",
            http_enabled=True,
            http_package="apache2",
            http_root=cls.root,
            ztp_enabled=True,
            ztp_prefix="/ztp",
            ztp_ips={"prod_oob": ("192.0.2.2",)},
            versions={"cumulus": "5.16.4", "nvos": "25.02"},
        )
        inputs = LOAD.ProjectInputs(
            global_file=cls.global_file,
            devices_file=cls.devices_file,
            subnet_file=cls.subnet_file,
            p2p_file=cls.p2p_file,
            device_types=frozenset({"eth", "air", "ib", "nvl"}),
            pubkeys=(),
            settings=settings,
        )
        with mock.patch.object(LOAD, "ZTP_DIR", cls.ztp):
            cls.parent = LOAD.validate_and_publish_release(
                cls.project, inputs, publish=True,
            )

    def test_cumulus_production_and_air_are_generated_published_and_consumed(self):
        manifest = json.loads(
            (self.cumulus_release / "release-manifest.json").read_text()
        )
        devices = {item["hostname"]: item for item in manifest["devices"]}
        self.assertEqual({PROD_HOST, AIR_HOST, AIR_FW_HOST}, set(devices))
        self.assertEqual("production", devices[PROD_HOST]["environment"])
        self.assertEqual("air", devices[AIR_HOST]["environment"])
        self.assertEqual("replace", devices[PROD_HOST]["apply_mode"])
        self.assertEqual("replace", devices[AIR_HOST]["apply_mode"])
        self.assertEqual("patch", devices[AIR_FW_HOST]["apply_mode"])
        for hostname, mac in (
            (PROD_HOST, PROD_MAC), (AIR_HOST, AIR_MAC),
            (AIR_FW_HOST, AIR_FW_MAC),
        ):
            link = self.cumulus_release / mac_filename(mac)
            self.assertTrue(link.is_symlink())
            self.assertEqual(f"{hostname}.yaml", os.readlink(link))
        firewall = yaml.safe_load(
            (self.cumulus_release / f"{AIR_FW_HOST}.yaml").read_text(
                encoding="utf-8",
            )
        )
        interfaces = {}
        for operation in firewall:
            block = operation.get("set") if isinstance(operation, dict) else None
            if isinstance(block, dict):
                interfaces.update(block.get("interface") or {})
        self.assertEqual({"swp7", "swp8"}, set(interfaces))
        for name in ("swp7", "swp8"):
            self.assertEqual({}, interfaces[name]["link"]["state"]["up"])
            self.assertEqual("swp", interfaces[name]["type"])
        self.assertEqual(
            manifest["release_id"],
            self.parent["components"]["cumulus"]["release_id"],
        )

    def test_cumulus_mode_sidecars_cross_real_publisher_and_bootstrap_consumer(self):
        manifest = json.loads(
            (self.cumulus_release / "release-manifest.json").read_text()
        )
        devices = {item["hostname"]: item for item in manifest["devices"]}
        for hostname, mac in ((PROD_HOST, PROD_MAC), (AIR_HOST, AIR_MAC)):
            mode_name = mac_filename(mac).removesuffix(".yaml") + ".mode"
            sidecar = self.cumulus_release / mode_name
            self.assertTrue(sidecar.is_file(), (hostname, sidecar))
            self.assertEqual(
                (devices[hostname]["apply_mode"] + "\n").encode("ascii"),
                sidecar.read_bytes(),
            )

        rel_id_doc = json.loads(
            (self.cumulus_release / "release.id").read_text(encoding="utf-8")
        )
        prod_id_name = mac_filename(PROD_MAC).removesuffix(".yaml") + ".id"
        prod_id_doc = json.loads(
            (self.cumulus_release / prod_id_name).read_text(encoding="utf-8")
        )
        self.assertEqual(rel_id_doc["generation"], prod_id_doc["generation"])
        self.assertEqual(PROD_MAC.lower(), prod_id_doc["expected_mac"])
        self.assertEqual("replace", prod_id_doc["apply_mode"])
        self.assertEqual(
            hashlib.sha256(
                (self.cumulus_release / mac_filename(PROD_MAC)).read_bytes()
            ).hexdigest(),
            prod_id_doc["yaml_sha256"],
        )

        def stage_release_for_hermetic_curl(dest: Path) -> Path:
            shutil.copytree(self.cumulus_release, dest, symlinks=True)
            # test_ztp_applied_receipt.run_cumulus_mode_bootstrap's fake curl
            # hardcodes */release.id -> generation="g1" while serving *.id from
            # RELEASE_DIR; align only generation="g1" in the staged copy so all
            # real yaml_sha256, apply_mode, and MAC fields are verified live.
            staged_id = dest / prod_id_name
            id_payload = json.loads(staged_id.read_text(encoding="utf-8"))
            id_payload["generation"] = "g1"
            staged_id.write_text(
                json.dumps(id_payload, sort_keys=True, separators=(",", ":")) + "\n",
                encoding="utf-8",
            )
            return dest

        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            intact = stage_release_for_hermetic_curl(root / "intact")
            result, events, receipt = run_cumulus_mode_bootstrap(
                root / "intact-consumer",
                mode_behavior="published",
                release_dir=intact,
                mac=PROD_MAC,
            )
            self.assertEqual(0, result.returncode, result.stderr + result.stdout)
            self.assertTrue(
                any(event.startswith("nv:config replace ") for event in events),
                events,
            )
            self.assertEqual("dedicated", receipt["source_kind"])
            self.assertEqual("replace", receipt["apply_mode"])

            missing = stage_release_for_hermetic_curl(root / "missing")
            mode_name = mac_filename(PROD_MAC).removesuffix(".yaml") + ".mode"
            (missing / mode_name).unlink()
            result, events, receipt = run_cumulus_mode_bootstrap(
                root / "missing-consumer",
                mode_behavior="published",
                release_dir=missing,
                mac=PROD_MAC,
            )
            self.assertEqual(0, result.returncode, result.stderr + result.stdout)
            self.assertFalse(
                any(
                    event.startswith(("nv:config replace ", "nv:config patch "))
                    and mac_filename(PROD_MAC) in event
                    for event in events
                ),
                events,
            )
            self.assertTrue(
                any(event.startswith("nv:config patch ") for event in events),
                events,
            )
            self.assertEqual("fallback_default", receipt["source_kind"])
            self.assertEqual(mode_name, receipt["failed_source_name"])

            hostile = stage_release_for_hermetic_curl(root / "hostile")
            (hostile / mode_name).write_bytes(b"re\x00place\n")
            result, events, receipt = run_cumulus_mode_bootstrap(
                root / "hostile-consumer",
                mode_behavior="published",
                release_dir=hostile,
                mac=PROD_MAC,
            )
            self.assertEqual(0, result.returncode, result.stderr + result.stdout)
            self.assertFalse(
                any(
                    event.startswith(("nv:config replace ", "nv:config patch "))
                    and mac_filename(PROD_MAC) in event
                    for event in events
                ),
                events,
            )
            self.assertTrue(
                any(event.startswith("nv:config patch ") for event in events),
                events,
            )
            self.assertEqual("fallback_default", receipt["source_kind"])
            self.assertEqual(mode_name, receipt["failed_source_name"])
            self.assertIn("mode-sidecar-unavailable", result.stdout)
            self.assertIn("invalid raw bytes", result.stdout)

    def test_nvos_ib_and_nvl_are_generated_published_and_consumed(self):
        manifest = json.loads(
            (self.nvos_release / "release-manifest.json").read_text()
        )
        defaults = manifest["effective_defaults"]
        self.assertEqual({"ib", "nvl"}, set(defaults))
        self.assertEqual("default_ib.yaml", defaults["ib"]["name"])
        self.assertEqual("default_nvl.yaml", defaults["nvl"]["name"])
        for row in defaults.values():
            path = self.nvos_release / row["name"]
            self.assertTrue(path.is_file() and not path.is_symlink())
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), row["sha256"])
            self.assertEqual(path.stat().st_size, row["size"])
            self.assertEqual(0o644, path.stat().st_mode & 0o777)
        ib_text = (self.nvos_release / "default_ib.yaml").read_text(encoding="utf-8")
        nvl_text = (self.nvos_release / "default_nvl.yaml").read_text(encoding="utf-8")
        self.assertIn("Asia/Taipei", ib_text)
        self.assertIn("192.0.2.53", ib_text)
        self.assertIn("192.0.2.123", ib_text)
        self.assertIn("$y$ib-family", ib_text)
        self.assertNotIn("$y$nvl-family", ib_text)
        self.assertIn("Asia/Tokyo", nvl_text)
        self.assertIn("198.51.100.53", nvl_text)
        self.assertIn("198.51.100.123", nvl_text)
        self.assertIn("$y$nvl-family", nvl_text)
        self.assertNotIn("$y$ib-family", nvl_text)
        devices = {item["hostname"]: item for item in manifest["devices"]}
        self.assertEqual({IB_HOST, NVL_HOST}, set(devices))
        self.assertEqual("ib", devices[IB_HOST]["type"])
        self.assertEqual("nvl", devices[NVL_HOST]["type"])
        self.assertEqual({IB_MAC0, IB_MAC1}, set(devices[IB_HOST]["macs"]))
        for hostname, mac in (
            (IB_HOST, IB_MAC0), (IB_HOST, IB_MAC1), (NVL_HOST, NVL_MAC),
        ):
            link = self.nvos_release / mac_filename(mac)
            self.assertTrue(link.is_symlink())
            self.assertEqual(f"{hostname}.yaml", os.readlink(link))
        self.assertEqual(
            manifest["release_id"],
            self.parent["components"]["nvos"]["release_id"],
        )
        self.assertEqual(
            {"dhcp", "cumulus", "nvos"}, set(self.parent["components"]),
        )

    def test_parent_refuses_hostile_nvos_release_defaults(self):
        cases = (
            "missing", "wrong-name", "undeclared", "symlink", "hardlink",
            "hash-drift", "same-size-hash-drift", "extra-family",
            "malformed-yaml",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for case in cases:
                with self.subTest(case=case):
                    release = root / case
                    shutil.copytree(self.nvos_release, release, symlinks=True)
                    manifest_path = release / "release-manifest.json"
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    target = release / "default_ib.yaml"
                    if case == "missing":
                        target.unlink()
                    elif case == "wrong-name":
                        manifest["effective_defaults"]["ib"]["name"] = "default_nvl.yaml"
                    elif case == "undeclared":
                        shutil.copy2(target, release / "default_extra.yaml")
                    elif case == "symlink":
                        target.unlink()
                        target.symlink_to("default_nvl.yaml")
                    elif case == "hardlink":
                        target.unlink()
                        os.link(release / f"{IB_HOST}.yaml", target)
                    elif case == "hash-drift":
                        target.write_bytes(target.read_bytes() + b"\n")
                    elif case == "same-size-hash-drift":
                        original = target.read_bytes()
                        mutated = original.replace(b"192.0.2.53", b"192.0.2.54", 1)
                        self.assertNotEqual(original, mutated)
                        self.assertEqual(len(original), len(mutated))
                        target.write_bytes(mutated)
                    elif case == "extra-family":
                        manifest["effective_defaults"]["eth"] = dict(
                            manifest["effective_defaults"]["ib"]
                        )
                    else:
                        target.write_text("- set: [\n", encoding="utf-8")
                        row = manifest["effective_defaults"]["ib"]
                        row["size"] = target.stat().st_size
                        row["sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
                    with self.assertRaises(LOAD.LoadError):
                        LOAD._validate_child_artifacts(
                            label="nvos", release_dir=release, manifest=manifest,
                        )
    def test_unknown_platform_gets_a_pool_but_no_url_or_release_identity(self):
        config = (self.dhcp / "dhcpd.conf").read_text(encoding="utf-8")
        self.assertIn("range 192.0.2.100 192.0.2.200;", config)
        self.assertIn('option cumulus-provision-url "http://192.0.2.2/ztp/', config)
        self.assertIn('option bootfile-name "http://192.0.2.2/ztp/ztp.json";', config)
        self.assertNotRegex(config, r"(?m)^\s*else\s*\{")

        lease = self.root / "dhcpd.leases"
        lease.write_text(
            "lease 192.0.2.150 {\n"
            "  starts 1 2026/09/01 04:00:00;\n"
            "  ends 1 2099/09/01 05:00:00;\n"
            "  binding state active;\n"
            f"  hardware ethernet {UNKNOWN_MAC};\n"
            "}\n",
            encoding="utf-8",
        )
        journal = (
            "2026-09-01T04:00:00+00:00 host dhcpd[1]: "
            f"ZTP_DHCP_EVENT_V1 event=packet msg=1 mac={UNKNOWN_MAC} ip=- "
            "known=0 lease_state=observed vendor60_hex=- "
            "client61_hex=- user77_hex=-"
        )
        observed = RUNTIME.unknown_dhcp_devices(
            journal_text=journal,
            lease_path=lease,
            inventory_path=self.devices_file,
        )
        self.assertEqual(1, len(observed))
        self.assertEqual("unknown", observed[0]["platform"])
        self.assertEqual("192.0.2.150", observed[0]["ip"])

        inventory_hosts = {item["hostname"] for item in self.parent["inventory"]}
        self.assertEqual(
            {PROD_HOST, AIR_HOST, AIR_FW_HOST, IB_HOST, NVL_HOST},
            inventory_hosts,
        )
        for name in ("dhcpd_eth.hosts", "dhcpd_ib.hosts", "dhcpd_nvl.hosts"):
            self.assertNotIn(UNKNOWN_MAC, (self.dhcp / name).read_text())


if __name__ == "__main__":
    unittest.main()
